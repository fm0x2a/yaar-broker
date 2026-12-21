"""Browser sign-in's last step: where Microsoft sends the browser back to, with the code.

The sign-in is the auth code flow with PKCE (MSAL makes the code verifier and challenge, S256, and
checks the state on return). The redirect goes to http://localhost, which Entra accepts on any port
for a public client. Two ways to hand the result back to the broker's user:

- paste (the default): the person signs in in any browser; the page it lands on won't load, and
  they paste that page's whole address into the login command;
- listen: the login command takes one redirect on 127.0.0.1 itself (the browser on this machine,
  or through ssh -L).

Either way, only the sign-in result's own fields are passed on, only from a localhost address, and
only when its state is this sign-in's: the listener answers 400 to any other and keeps waiting, so
another local process can neither end the sign-in nor hand in its own code. Text
from the redirect reaches the terminal escaped."""
from __future__ import annotations

import hmac
import socket
import time
from urllib.parse import parse_qs, urlsplit

from .errors import Refusal

FIELDS = ("code", "state", "session_state", "client_info", "error", "error_description", "error_uri")
LOCAL_HOSTS = ("localhost", "127.0.0.1")
MAX_REQUEST_LINE = 16 * 1024
CONNECTION_READ_S = 3.0        # a browser sends its request line at once; a trickle is cut here


def shown(text: str) -> str:
    """Text for the person's terminal: everything outside printable ASCII as an escape."""
    return "".join(c if 0x20 <= ord(c) <= 0x7E and c != "\\" else
                   ("\\\\" if c == "\\" else f"\\x{ord(c):02x}" if ord(c) <= 0xFF else f"\\u{ord(c):04x}"
                    if ord(c) <= 0xFFFF else f"\\U{ord(c):08x}") for c in text)


def result_fields(query: str, expected_state: str | None = None) -> dict[str, str]:
    """The sign-in result's fields from a query string; anything else is dropped, a field given
    twice is refused, and with expected_state a result from another sign-in is refused (login.state)."""
    parsed = parse_qs(query, keep_blank_values=True)
    if any(len(v) > 1 for k, v in parsed.items() if k in FIELDS):
        raise Refusal("login.redirect", "a sign-in field appears twice in the address", "sign in again")
    out = {k: v[0] for k, v in parsed.items() if k in FIELDS}
    if expected_state is not None and not hmac.compare_digest(out.get("state", "").encode(), expected_state.encode()):
        raise Refusal("login.state", "that sign-in result isn't from this sign-in",
                      "paste the address from the sign-in this command started")
    if "error" in out:
        raise Refusal("login.denied", f"the sign-in returned {shown(out['error'][:80])}: "
                      f"{shown(out.get('error_description', '')[:300])}",
                      "sign in again; if it repeats, check the app registration's redirect URI (http://localhost)")
    if not out.get("code") or not out.get("state"):
        raise Refusal("login.redirect", "the address has no sign-in code in it",
                      "paste the whole address of the page the browser landed on after signing in")
    return out


def _one_matching_state(query: str, expected: str) -> bool:
    states = parse_qs(query, keep_blank_values=True).get("state", [])
    return len(states) == 1 and hmac.compare_digest(states[0].encode(), expected.encode())


def parse_pasted(text: str, port: int | None = None, expected_state: str | None = None) -> dict[str, str]:
    """The address a person pasted: it must be an http://localhost address (on the port, if given)."""
    u = urlsplit(text.strip())
    if u.scheme != "http" or u.hostname not in LOCAL_HOSTS or (port is not None and u.port != port):
        raise Refusal("login.redirect", "that isn't the http://localhost address the sign-in redirected to",
                      "paste the whole address from the browser's address bar, starting http://localhost")
    return result_fields(u.query, expected_state)


class RedirectListener:
    """One-shot HTTP listener on 127.0.0.1 for the sign-in redirect. Bound when made, so the port
    (0 picks a free one) is known before the sign-in address is built."""

    def __init__(self, port: int = 0, *, timeout: float = 300.0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(4)
        self.timeout = timeout
        self.port = self.sock.getsockname()[1]

    @property
    def redirect_uri(self) -> str:
        return f"http://localhost:{self.port}"

    def wait(self, expected_state: str | None = None) -> dict[str, str]:
        """Serve requests until one carries this sign-in's result, all within one overall deadline;
        other paths (a favicon) get a 404, and a result with another state a 400."""
        deadline = time.monotonic() + self.timeout
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise Refusal("login.timeout", "no sign-in came back in time", "run the login again")
                self.sock.settimeout(left)
                try:
                    conn, _ = self.sock.accept()
                except socket.timeout:
                    raise Refusal("login.timeout", "no sign-in came back in time", "run the login again") from None
                with conn:
                    try:
                        fields = self._one(conn, deadline, expected_state)
                    except Refusal:
                        raise                    # this sign-in's own result, refused (denied): it ends here
                    except Exception:            # anything wrong with one connection ends only it
                        continue
                    if fields is not None:
                        return fields
        finally:
            self.sock.close()

    def _one(self, conn: socket.socket, deadline: float, expected_state: str | None) -> dict[str, str] | None:
        """One connection: this sign-in's result, or None (a favicon, another sign-in's result, junk)."""
        line = self._request_line(conn, min(deadline, time.monotonic() + CONNECTION_READ_S))
        parts = line.split(" ")
        target = parts[1] if len(parts) == 3 and parts[0] == "GET" else ""
        u = urlsplit(target)
        if u.path != "/" or not u.query:
            self._send_quietly(conn, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return None
        if expected_state is not None and not _one_matching_state(u.query, expected_state):
            # only a request carrying this sign-in's single state can end it
            self._send_quietly(conn, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return None
        try:
            fields = result_fields(u.query, expected_state)
        except Refusal as r:
            if r.rule == "login.state":
                self._send_quietly(conn, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return None
            try:
                self._reply(conn, f"Sign-in failed: {r.message}")
            except OSError:
                pass
            raise
        try:
            self._reply(conn, "Signed in. You can close this tab.")
        except OSError:
            pass                                 # the browser went; the result is still this sign-in's
        return fields

    @staticmethod
    def _send_quietly(conn: socket.socket, data: bytes) -> None:
        try:
            conn.sendall(data)
        except OSError:
            pass

    @staticmethod
    def _request_line(conn: socket.socket, until: float) -> str:
        """The request line, read before `until` in all, however slowly it trickles."""
        buf = b""
        while b"\r\n" not in buf:
            left = until - time.monotonic()
            if left <= 0:
                raise ValueError("too slow")
            conn.settimeout(left)
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_REQUEST_LINE:
                raise ValueError("request line too long")
        return buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")

    @staticmethod
    def _reply(conn: socket.socket, text: str) -> None:
        body = text.encode()
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n"
                     b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
