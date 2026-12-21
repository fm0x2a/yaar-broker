"""Sign-in through the running broker, so a sign-in that isn't remembered lives only in its memory.

A profile's sign-in is remembered (its tokens go to the store on disk and survive a restart) only when
- the broker's config sets remember = true on the profile (the config is root's to write), or
- the person signing in chooses it with m365-broker-login <profile> --remember.
Otherwise the tokens stay in the broker process's memory and are gone when it restarts (
the default is off).

The login command can't hold such a sign-in itself, because it exits. So the broker runs every sign-in:
the login command, run as the broker's own user, connects to the broker's socket and sends these verbs,
which no other uid may send:

    signin.start   {"profile", "redirect_uri", "remember"}  -> {"id", "auth_uri", "state"}
    signin.finish  {"id", "fields"}                          -> {"account", "remembered"}
    signin.logout  {"profile"}                               -> {"removed"}

The browser step stays with the person: they open auth_uri and hand back the redirect's fields (pasted,
or taken by the login command's own listener). The code verifier and the tokens never leave the broker."""
from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .config import BrokerConfig
from .errors import Refusal

VERBS = ("signin.start", "signin.finish", "signin.logout")
OPEN_TTL_S = 900.0             # an unfinished sign-in is dropped after this
MAX_OPEN = 8                   # unfinished sign-ins at once
_REDIRECT = re.compile(r"http://localhost(:\d{1,5})?")
_FIELD_NAMES = ("code", "state", "session_state", "error", "error_description", "client_info")


@dataclass
class _Open:
    profile: str
    flow: dict
    remember: bool
    started: float


@dataclass
class SignInDesk:
    """The broker's side of sign-in. Holds each unfinished sign-in's flow (with its PKCE verifier) in memory."""

    config: BrokerConfig
    custody: object                    # MsalCustody: start_flow, finish_flow, logout, set_remember, remembered
    clock: Callable[[], float] = time.monotonic
    _open: dict[str, _Open] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def handle(self, verb: str, args: dict) -> tuple[dict, dict]:
        """(result, audit targets). Refuses anything but the three sign-in verbs."""
        if verb == "signin.start":
            return self.start(args)
        if verb == "signin.finish":
            return self.finish(args)
        if verb == "signin.logout":
            return self.logout(args)
        raise Refusal("signin.verb", f"the broker's own user may send only {', '.join(VERBS)}",
                      "agents call the broker from their own uid, listed under [callers]")

    def _expire(self) -> None:
        now = self.clock()
        for k in [k for k, o in self._open.items() if now - o.started > OPEN_TTL_S]:
            del self._open[k]

    def start(self, args: dict) -> tuple[dict, dict]:
        profile = self.config.profile(_text(args, "profile"))
        redirect_uri = _text(args, "redirect_uri")
        if not _REDIRECT.fullmatch(redirect_uri):
            raise Refusal("signin.redirect", "the redirect must be http://localhost, with a port or without")
        remember = args.get("remember", False)
        if not isinstance(remember, bool):
            raise Refusal("input.args", "remember is true or false")
        flow = self.custody.start_flow(profile, redirect_uri)
        with self._lock:
            self._expire()
            if len(self._open) >= MAX_OPEN:
                raise Refusal("signin.busy", f"{MAX_OPEN} sign-ins are already unfinished",
                              f"finish one, or wait {OPEN_TTL_S / 60:g} minutes for them to lapse")
            key = secrets.token_urlsafe(16)
            self._open[key] = _Open(profile.name, flow, remember, self.clock())
        return {"id": key, "auth_uri": flow["auth_uri"], "state": flow.get("state", "")}, {"profile": profile.name}

    def finish(self, args: dict) -> tuple[dict, dict]:
        key = _text(args, "id")
        fields = args.get("fields")
        if not isinstance(fields, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in fields.items()):
            raise Refusal("input.args", "fields maps names to text")
        fields = {k: v for k, v in fields.items() if k in _FIELD_NAMES}
        with self._lock:
            self._expire()
            opened = self._open.pop(key, None)       # one try per sign-in, whatever its outcome
        if opened is None:
            raise Refusal("signin.unknown", "no unfinished sign-in has that id (it finished, or lapsed after "
                          f"{OPEN_TTL_S / 60:g} minutes)", "run the login again")
        profile = self.config.profile(opened.profile)
        # redeem first, into the store in use now: a refused finish changes nothing. Only then
        # is the choice applied, carrying the tokens to the store it names.
        account = self.custody.finish_flow(profile, opened.flow, fields)
        self.custody.set_remember(profile, opened.remember)
        remembered = self.custody.remembered(profile)
        return {"account": account, "remembered": remembered}, {"profile": profile.name, "remembered": remembered}

    def logout(self, args: dict) -> tuple[dict, dict]:
        profile = self.config.profile(_text(args, "profile"))
        removed = self.custody.logout(profile)
        self.custody.set_remember(profile, False)
        return {"removed": removed}, {"profile": profile.name}


def _text(args: dict, key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise Refusal("input.args", f"{key} is required text")
    return value
