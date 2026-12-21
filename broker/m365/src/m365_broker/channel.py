"""The agent-to-broker channel: one JSON request per line, one JSON answer per line.

Linux backend: a Unix stream socket. The caller's identity comes from the kernel (SO_PEERCRED),
never from the request, and is checked against the configured caller list before a byte of the
request is read. Each connection is served on its own thread, at most MAX_PER_UID open at once
per uid, so one caller's idle connections never stand in line ahead of another caller's; the
handler itself runs one request at a time. Windows (a named pipe with an ACL and GetNamedPipeClientProcessId) is a later
backend."""
from __future__ import annotations

import json
import os
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

from .errors import Refusal

SD_LISTEN_FDS_START = 3

MAX_REQUEST = 1024 * 1024
REQUEST_DEADLINE_S = 10.0      # the whole request must arrive within this, however slowly it trickles
MAX_PER_UID = 4                # open connections per caller uid; the next is refused at once
MAX_OPEN = 64                  # open connections in all
HANDLER_WAIT_S = 60.0          # longest a request waits behind its own uid's earlier ones, then "busy, nothing done"
_UCRED = struct.Struct("3i")       # pid, uid, gid


@dataclass(frozen=True)
class Peer:
    pid: int
    uid: int
    gid: int


Handler = Callable[[dict, Peer], dict]


class Channel(Protocol):
    def serve_one(self, handler: Handler) -> None: ...


def peer_of(conn: socket.socket) -> Peer:
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
    return Peer(*_UCRED.unpack(raw))


def read_request(conn: socket.socket, deadline_s: float | None = None) -> dict:
    deadline_s = REQUEST_DEADLINE_S if deadline_s is None else deadline_s
    buf = b""
    deadline = time.monotonic() + deadline_s
    while not buf.endswith(b"\n"):
        left = deadline - time.monotonic()
        if left <= 0:
            raise Refusal("channel.slow", f"the request didn't arrive within {deadline_s:g} seconds")
        conn.settimeout(left)
        try:
            chunk = conn.recv(65536)
        except socket.timeout:
            raise Refusal("channel.slow", f"the request didn't arrive within {deadline_s:g} seconds") from None
        if not chunk:
            break
        buf += chunk
        if len(buf) > MAX_REQUEST:
            raise Refusal("channel.too_large", "the request is over 1 MB", "send file content through the working folder")
    try:
        req = json.loads(buf)
    except (ValueError, RecursionError):
        raise Refusal("channel.json", "the request is not one JSON object on one line") from None
    if not isinstance(req, dict):
        raise Refusal("channel.json", "the request is not a JSON object")
    return req


def _send(conn: socket.socket, answer: dict) -> None:
    conn.sendall(json.dumps(answer, separators=(",", ":")).encode() + b"\n")


@dataclass
class UnixSocketChannel:
    """The listening socket, created by systemd socket activation (owner m365broker, group
    m365broker-clients, mode 0660); every connection's uid is checked again here, at accept."""

    sock: socket.socket
    allowed_uids: frozenset[int]
    max_per_uid: int = MAX_PER_UID
    _open: dict = field(default_factory=dict)                   # uid -> connections open now
    _count_lock: threading.Lock = field(default_factory=threading.Lock)
    _uid_locks: dict = field(default_factory=dict)              # uid -> lock: a uid waits only for itself

    @classmethod
    def from_systemd(cls, allowed_uids: frozenset[int], env: dict[str, str] | None = None) -> "UnixSocketChannel":
        """The listening socket systemd created (socket activation): the path exists before the broker
        runs, owned and moded by the .socket unit, so no process can squat it."""
        env = os.environ if env is None else env
        if env.get("LISTEN_PID") != str(os.getpid()) or env.get("LISTEN_FDS") != "1":
            raise Refusal("channel.activation", "the broker expects one socket from systemd socket activation",
                          "start it with: systemctl start m365-broker.socket")
        s = socket.socket(fileno=SD_LISTEN_FDS_START)
        if s.family != socket.AF_UNIX or s.type != socket.SOCK_STREAM:
            raise Refusal("channel.activation", "the socket systemd passed is not a Unix stream socket")
        s.set_inheritable(False)
        return cls(s, allowed_uids)

    @classmethod
    def bind(cls, path: str, allowed_uids: frozenset[int], *, group: str = "", mode: int = 0o660) -> "UnixSocketChannel":
        """For tests and development only; the service takes its socket from systemd (from_systemd)."""
        if os.path.lexists(path):
            os.unlink(path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        old = os.umask(0o177)
        try:
            s.bind(path)
        finally:
            os.umask(old)
        if group:
            import grp      # POSIX only: imported here so the module (and Peer) still imports on Windows
            os.chown(path, -1, grp.getgrnam(group).gr_gid)
        os.chmod(path, mode)
        s.listen(16)
        return cls(s, allowed_uids)

    def serve_one(self, handler: Handler) -> None:
        """Accept one connection and hand it to its own thread. Whatever happens on it (a caller
        hanging up, a malformed, slow or idle request, an error in the handler) ends that connection
        only, and no caller's connections hold up another's.
        Only the exception's type is written to stderr, never request content."""
        conn, _ = self.sock.accept()
        try:
            peer = peer_of(conn)
        except OSError:
            conn.close()
            return
        with self._count_lock:
            n = self._open.get(peer.uid, 0)
            busy = n >= self.max_per_uid or sum(self._open.values()) >= MAX_OPEN
            if not busy:
                self._open[peer.uid] = n + 1
        if busy:
            self._refuse_busy(conn, f"uid {peer.uid} already has {self.max_per_uid} requests open" if n >= self.max_per_uid
                              else f"the broker already has {MAX_OPEN} requests open")
            return
        try:
            threading.Thread(target=self._serve_conn, args=(conn, peer, handler), daemon=True).start()
        except RuntimeError:                            # no thread to be had: refuse this one, keep serving
            self._done(peer.uid)
            self._refuse_busy(conn, "the broker can't take another request now")

    @staticmethod
    def _refuse_busy(conn: socket.socket, why: str) -> None:
        with conn:
            try:
                conn.settimeout(1)
                _send(conn, {"ok": False, "refusal": Refusal("channel.busy", f"{why}; nothing was done",
                                                             "wait for an answer before sending more").as_wire()})
            except Exception:
                pass

    def _done(self, uid: int) -> None:
        with self._count_lock:
            self._open[uid] -= 1
            if not self._open[uid]:
                del self._open[uid]

    def _uid_lock(self, uid: int) -> threading.Lock:
        """Requests from one uid run one at a time; another uid's never wait for them. Shared state takes its own small locks (the audit log, the token store, and any a
        hook keeps)."""
        with self._count_lock:
            return self._uid_locks.setdefault(uid, threading.Lock())

    def _serve_conn(self, conn: socket.socket, peer: Peer, handler: Handler) -> None:
        with conn:
            try:
                try:
                    if peer.uid not in self.allowed_uids:
                        raise Refusal("channel.caller", f"uid {peer.uid} may not call the broker",
                                      f"a person adds it under [callers] in the broker's config")
                    request = read_request(conn)
                    lock = self._uid_lock(peer.uid)
                    if not lock.acquire(timeout=HANDLER_WAIT_S):
                        raise Refusal("channel.busy", "this uid's earlier requests are still running; nothing was done",
                                      "wait for their answers, then try again")
                    try:
                        answer = handler(request, peer)
                    finally:
                        lock.release()
                except Refusal as r:
                    answer = {"ok": False, "refusal": r.as_wire()}
                conn.settimeout(30)
                _send(conn, answer)
            except Exception as e:
                try:
                    print(f"m365-broker: a connection ended with {type(e).__name__}", file=sys.stderr, flush=True)
                except Exception:
                    pass
            finally:
                self._done(peer.uid)
