"""Calls to Microsoft Graph: only Graph URLs, the token added here and nowhere else, retries on
throttling with Retry-After honoured, and downloads that follow Graph's pre-signed redirect
without sending the token on.

The HTTP layer is a small Transport protocol, so the broker needs no HTTP library and tests use
a fake; UrllibTransport is the standard-library default and never follows a redirect itself."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Protocol
from urllib.parse import urlencode

from .errors import GraphError, Refusal

GRAPH_ROOTS = ("https://graph.microsoft.com/v1.0/", "https://graph.microsoft.com/beta/")
_V1 = GRAPH_ROOTS[0].rstrip("/")
_RETRY_STATUS = frozenset({429, 503, 504})
_MAX_ATTEMPTS = 5
_MAX_WAIT_S = 60
REQUEST_BUDGET_S = 240.0     # all of one broker request's Graph time, retries and waits included


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> dict:
        return json.loads(self.body) if self.body else {}


class Transport(Protocol):
    def request(self, method: str, url: str, *, headers: dict[str, str], body: bytes | None,
                timeout: float, limit: int) -> Response: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect goes back to the caller, never followed here
        return None


@dataclass(frozen=True)
class UrllibTransport:
    """HTTPS only, no redirects followed, body read up to `limit` bytes (one more to detect overflow)."""

    _opener: urllib.request.OpenerDirector = field(default_factory=lambda: urllib.request.build_opener(_NoRedirect()))

    def request(self, method: str, url: str, *, headers: dict[str, str], body: bytes | None,
                timeout: float, limit: int) -> Response:
        if not url.startswith("https://"):
            raise Refusal("graph.https_only", "refused a non-HTTPS URL")
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=timeout) as r:
                return Response(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(limit + 1))
        except urllib.error.HTTPError as e:
            return Response(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read(limit + 1))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if method not in ("GET", "HEAD"):
                raise outcome_unknown(f"Graph didn't answer ({type(e).__name__})") from None
            raise Refusal("graph.network", f"Microsoft Graph could not be reached ({type(e).__name__})",
                          "retry later; the broker's host may be offline") from None


def outcome_unknown(why: str) -> Refusal:
    """A change Graph may or may not have made: the agent must not repeat it blindly."""
    return Refusal("graph.outcome_unknown", f"{why}; the change may have been made",
                   "don't repeat it: check first (Sent Items, the chat, or the folder), then decide")


@dataclass
class GraphClient:
    """One profile's Graph calls. `token(scopes)` comes from the token custody seam."""

    transport: Transport
    token: Callable[[tuple[str, ...]], str]
    sleep: Callable[[float], None] = time.sleep
    timeout: float = 60.0
    budget_s: float = REQUEST_BUDGET_S        # one GraphClient serves one broker request
    clock: Callable[[], float] = time.monotonic
    _deadline: float | None = field(default=None, init=False, repr=False)

    def start_budget(self) -> None:
        """The budget runs from when the request's Graph work runs, which a hook may defer, never from
        when the client was built. Any calls a hook makes before the run
        (a GET or two) use a budget the run then starts afresh."""
        self._deadline = self.clock() + self.budget_s

    def _left(self) -> float:
        if self._deadline is None:
            self.start_budget()
        """Time left in this request's budget; none left refuses before anything more is sent, so the
        broker always answers within its budget and a caller can wait for it."""
        left = self._deadline - self.clock()
        if left < 1.0:
            raise Refusal("graph.budget", f"the request ran past the broker's {self.budget_s:g} seconds for Graph",
                          "if it was a change (send, post, upload), part of it may be done: check before repeating; "
                          "a read can be retried later")
        return left

    def call(self, method: str, path: str, scopes: tuple[str, ...], *, params: dict | None = None,
             json_body: object = None, data: bytes | None = None, headers: dict[str, str] | None = None,
             limit: int = 4 * 1024 * 1024) -> Response:
        url = self._url(path, params)
        body = data if data is not None else (json.dumps(json_body).encode() if json_body is not None else None)
        h = {"Authorization": f"Bearer {self.token(scopes)}", "Accept": "application/json", **(headers or {})}
        if json_body is not None:
            h.setdefault("Content-Type", "application/json")
        r = self._with_retries(method, url, h, body, limit)
        if r.status in (301, 302, 303, 307, 308):
            r = self._follow_presigned(r, limit)
        if len(r.body) > limit:
            raise Refusal("graph.too_large", f"the response is over the {limit // (1024 * 1024)} MB limit",
                          "request less (a smaller page, or files.get for a large file)")
        if r.status >= 500 and r.status != 503 and method not in ("GET", "HEAD"):
            raise outcome_unknown(f"Graph answered {r.status}")      # a 5xx (but 503) may mean it was done
        if r.status >= 400:
            raise _graph_error(r)
        return r

    def _url(self, path: str, params: dict | None) -> str:
        url = path if path.startswith("https://") else _V1 + path
        if not url.startswith(GRAPH_ROOTS) or "@" in url.split("?", 1)[0] or ".." in url.split("?", 1)[0]:
            raise Refusal("graph.url", "refused: not a Microsoft Graph URL", "give a path relative to /v1.0")
        return url + ("?" + urlencode(params) if params else "")

    def _with_retries(self, method: str, url: str, headers: dict[str, str], body: bytes | None, limit: int) -> Response:
        # A 504 doesn't mean Graph didn't act, so a request that changes something is retried only on
        # 429 and 503, which mean it wasn't done: a send never goes out twice.
        retry = _RETRY_STATUS if method in ("GET", "HEAD") else _RETRY_STATUS & {429, 503}
        r = self.transport.request(method, url, headers=headers, body=body, timeout=min(self.timeout, self._left()),
                                   limit=limit)
        for attempt in range(1, _MAX_ATTEMPTS):
            if r.status not in retry:
                break
            wait = _retry_after(r.headers.get("retry-after"), attempt)
            if wait > self._deadline - self.clock() - 2.0:
                break                        # no time to wait it out: Graph's own 429/503 answer stands (not done)
            self.sleep(wait)
            r = self.transport.request(method, url, headers=headers, body=body, timeout=min(self.timeout, self._left()),
                                       limit=limit)
        return r

    def _follow_presigned(self, r: Response, limit: int) -> Response:
        location = r.headers.get("location", "")
        if not location.startswith("https://"):
            raise Refusal("graph.redirect", "refused an unexpected redirect")
        # A pre-signed download URL: the token is never sent on to it.
        return self.transport.request("GET", location, headers={}, body=None, timeout=min(self.timeout * 2, self._left()),
                                      limit=limit)


def _retry_after(value: str | None, attempt: int) -> float:
    try:
        wait = float(value) if value is not None else float(2 ** attempt)
    except ValueError:
        wait = float(2 ** attempt)
    return max(0.0, min(wait, _MAX_WAIT_S))


def _graph_error(r: Response) -> GraphError:
    try:
        err = r.json().get("error") or {}
        detail = f"{err.get('code', '')}: {err.get('message', '')}".strip(": ")[:300]
    except (ValueError, AttributeError):
        detail = ""
    hint = {401: "the sign-in may have expired: a person signs in again with the broker's login command",
            403: "the tenant or the app registration doesn't grant this; check the profile's scopes",
            404: "check the id; list first (mail.search, files.list, teams.chats)"}.get(r.status, "")
    return GraphError("graph.status", f"Graph answered {r.status}" + (f" ({detail})" if detail else ""), hint)
