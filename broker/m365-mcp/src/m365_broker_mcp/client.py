"""The connector's one way out: a request on the broker's Unix socket.

One JSON request per line, one JSON answer per line (the broker's channel protocol). Only an
AF_UNIX socket is ever opened; the broker learns the caller from the kernel, so nothing here
claims an identity."""
from __future__ import annotations

import json
import os
import socket

DEFAULT_SOCKET = "/run/m365-broker/broker.sock"
MAX_ANSWER = 8 * 1024 * 1024
# Longer than the broker can take to answer: its request deadline (10 s) + its wait for the handler
# (60 s) + its Graph budget (240 s), so a slow write is never called a failure
TIMEOUT_S = 360.0


class BrokerUnreachable(Exception):
    """The request never reached the broker: nothing was done."""


class NoAnswer(Exception):
    """The request reached the broker but no answer came back (a timeout, a hang-up, an answer that
    can't be read): it may have been done."""


def socket_path(env: dict[str, str] | None = None) -> str:
    return (env if env is not None else os.environ).get("M365_BROKER_SOCKET") or DEFAULT_SOCKET


def _early_answer(s: socket.socket) -> dict | None:
    """A refusal the broker sent before it closed, or None. The broker
    refuses before it reads a request it won't run, so nothing was done either way."""
    try:
        s.settimeout(1.0)
        answer = json.loads(s.makefile("rb").readline(64 * 1024))
    except (OSError, ValueError, RecursionError):
        return None
    return answer if isinstance(answer, dict) and answer.get("ok") is False else None


class BrokerClient:
    def __init__(self, path: str, *, timeout: float = TIMEOUT_S, max_answer: int = MAX_ANSWER):
        self.path, self.timeout, self.max_answer = path, timeout, max_answer

    def call(self, verb: str, args: dict, profile: str | None = None) -> dict:
        request: dict[str, object] = {"verb": verb, "args": args}
        if profile:
            request["profile"] = profile
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(self.timeout)
            try:
                s.connect(self.path)
            except OSError as e:
                raise BrokerUnreachable(f"can't reach the broker at {self.path} ({e.strerror or type(e).__name__})") from None
            try:
                s.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")
            except OSError as e:
                early = _early_answer(s)     # the broker refused (busy, not a caller) and closed before reading it all
                if early is not None:
                    return early
                raise BrokerUnreachable(f"the broker closed the connection ({e.strerror or type(e).__name__})") from None
            buf = b""
            while not buf.endswith(b"\n"):
                try:
                    chunk = s.recv(65536)
                except OSError as e:
                    raise NoAnswer(f"no answer came back ({e.strerror or type(e).__name__})") from None
                if not chunk:
                    break
                buf += chunk
                if len(buf) > self.max_answer:
                    raise NoAnswer(f"the broker's answer is over {self.max_answer} bytes")
        finally:
            s.close()
        try:
            answer = json.loads(buf)
        except (ValueError, RecursionError):
            raise NoAnswer("the broker's answer was cut off or not one JSON object") from None
        if not isinstance(answer, dict) or not isinstance(answer.get("ok"), bool):
            raise NoAnswer("the broker's answer was not in the expected shape")
        return answer
