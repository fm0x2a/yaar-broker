"""Write limits: which write verbs a profile may run at all, and within what limits.

A profile runs no write verb unless root's config opts it in, verb by verb, under
`[profiles.<name>.writes]`. Granting Mail.Send in Entra is not enough by itself. Each entry limits
where the write may go (mail recipients, Teams chats or channels, SharePoint sites), how big an
upload may be, and how many may run in an hour.

The broker only refuses. A write outside its limits is refused with the rule and the config line to
change; nothing waits on a person and nothing is routed anywhere. The limits are a plain file root edits.
Checks look at recipients, ids, size and count, never at content.

Recipients are judged on the message the broker sends: mail.send's own recipient list, and for
mail.reply the recipients Outlook put on the reply draft it built, read back before it is sent."""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .errors import Refusal
from .verbs import VERBS

DEFAULT_PER_HOUR = 20
_WINDOW_S = 3600.0

# What each write verb's entry may name; the first key listed (if any) is required.
_KEYS: dict[str, tuple[str, ...]] = {
    "mail.draft": ("max_per_hour",),
    "mail.send": ("to", "max_per_hour"),
    "mail.reply": ("to", "max_per_hour"),
    "teams.send": ("chats", "max_per_hour"),
    "teams.channel_post": ("channels", "max_per_hour"),
    "files.put": ("sites", "max_bytes", "max_per_hour"),
}
_REQUIRED = {"mail.send": "to", "mail.reply": "to", "teams.send": "chats", "teams.channel_post": "channels", "files.put": "sites"}

# A plain ASCII addr-spec: dot-atom local part, LDH domain labels, no trailing dot.
_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_LOCAL = re.compile(rf"{_ATOM}(?:\.{_ATOM})*")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = re.compile(_LABEL + r"(?:\." + _LABEL + r")+")
_ID = re.compile(r"[A-Za-z0-9_\-=+/.,:@!]{1,512}")


def addr_spec(address: object) -> str | None:
    """The address in canonical form (lower case), or None if it isn't a plain ASCII addr-spec:
    no display name, quotes, comments, a second @, a trailing dot or a non-ASCII character."""
    if not isinstance(address, str) or not address.isascii() or len(address) > 254 or address.count("@") != 1:
        return None
    local, domain = address.split("@")
    if len(local) > 64 or not _LOCAL.fullmatch(local) or not _DOMAIN.fullmatch(domain):
        return None
    return f"{local}@{domain}".lower()


def _pattern(p: object, where: str) -> str:
    if p == "*":
        return p
    if isinstance(p, str) and p.startswith("*@"):
        d = p[2:]
        if d.isascii() and _DOMAIN.fullmatch(d):
            return "*@" + d.lower()
    elif (a := addr_spec(p)) is not None:
        return a
    raise ValueError(f"{where}: {p!r} is an address, *@domain (ASCII; punycode for an international domain) or \"*\"")


@dataclass(frozen=True)
class WriteRule:
    verb: str
    to: tuple[str, ...] = ()
    chats: tuple[str, ...] = ()
    channels: tuple[str, ...] = ()       # "<team-id>/<channel-id>"
    sites: tuple[str, ...] = ()
    max_bytes: int | None = None
    max_per_hour: int = DEFAULT_PER_HOUR

    def allows_address(self, address: str) -> bool:
        return any(p == "*" or p == address or (p.startswith("*@") and address.endswith(p[1:])) for p in self.to)


def parse_writes(profile: str, raw: object, scopes_allow) -> tuple[tuple[str, WriteRule], ...]:
    """Root's `writes` table for one profile, checked where it enters."""
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise ValueError(f"profile {profile}: writes is a table of write verbs")
    out = []
    for verb, entry in sorted(raw.items()):
        where = f"profiles.{profile}.writes.{verb!r}"
        if verb not in _KEYS:
            raise ValueError(f"{where}: not a write verb (one of {', '.join(sorted(_KEYS))})")
        if not isinstance(entry, dict) or set(entry) - set(_KEYS[verb]):
            raise ValueError(f"{where}: a table with only {', '.join(_KEYS[verb]) or 'no keys'}")
        if verb in _REQUIRED and _REQUIRED[verb] not in entry:
            raise ValueError(f"{where}: {_REQUIRED[verb]} is required (\"*\" allows any)")
        if not scopes_allow(verb):
            raise ValueError(f"{where}: the profile's scopes don't allow {verb}")
        kw: dict = {}
        for key in ("to", "chats", "channels", "sites"):
            if key in entry:
                v = entry[key]
                if not isinstance(v, list) or not v:
                    raise ValueError(f"{where}: {key} is a non-empty list")
                if key == "to":
                    kw[key] = tuple(_pattern(p, where) for p in v)
                else:
                    if not all(isinstance(x, str) and (x == "*" or _ID.fullmatch(x)) for x in v):
                        raise ValueError(f"{where}: {key} lists ids, or \"*\"")
                    kw[key] = tuple(v)
        for key in ("max_bytes", "max_per_hour"):
            if key in entry:
                v = entry[key]
                if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                    raise ValueError(f"{where}: {key} is a whole number, at least 1")
                kw[key] = v
        out.append((verb, WriteRule(verb, **kw)))
    return tuple(out)


def _refuse(rule: str, message: str, profile: str, verb: str, key: str) -> Refusal:
    return Refusal(rule, message, f"a person changes profiles.{profile}.writes.\"{verb}\".{key} in the broker's config")


def rule_for(profile, verb: str) -> WriteRule:
    """The profile's entry for a write verb, or writes.off."""
    for v, r in profile.writes:
        if v == verb:
            return r
    raise Refusal("writes.off", f"profile {profile.name} doesn't allow {verb}: write limits are off for it",
                  f"a person adds profiles.{profile.name}.writes.\"{verb}\" to the broker's config")


def check_recipients(rule: WriteRule, profile: str, addresses: list[object]) -> list[str]:
    """Every recipient parsed strictly and allowed by the entry, or a refusal naming the first that isn't."""
    out = []
    for a in addresses:
        c = addr_spec(a)
        if c is None:
            raise _refuse("writes.recipient", f"{str(a)[:80]!r} isn't a plain ASCII email address", profile, rule.verb, "to")
        if not rule.allows_address(c):
            raise _refuse("writes.recipient", f"{c} isn't allowed for {rule.verb}", profile, rule.verb, "to")
        out.append(c)
    return out


def check_plan(rule: WriteRule, profile: str, args: dict, details: dict) -> None:
    """The limits that can be judged before anything runs."""
    if "bcc" in args:
        raise _refuse("writes.recipient", "bcc isn't supported", profile, rule.verb, "to")
    if rule.verb == "mail.send":
        check_recipients(rule, profile, list(details.get("to", [])) + list(details.get("cc", [])))
    elif rule.verb == "teams.send":
        if "*" not in rule.chats and details.get("chat_id") not in rule.chats:
            raise _refuse("writes.chat", f"chat {str(details.get('chat_id'))[-40:]} isn't allowed for teams.send",
                          profile, rule.verb, "chats")
    elif rule.verb == "teams.channel_post":
        key = f"{details.get('team_id')}/{details.get('channel_id')}"
        if "*" not in rule.channels and key not in rule.channels:
            raise _refuse("writes.chat", "that channel isn't allowed for teams.channel_post", profile, rule.verb, "channels")
    elif rule.verb == "files.put":
        if "*" not in rule.sites and args.get("site_id") not in rule.sites:
            raise _refuse("writes.site", "that site isn't allowed for files.put", profile, rule.verb, "sites")
        if rule.max_bytes is not None and int(details.get("bytes", 0)) > rule.max_bytes:
            raise _refuse("writes.size", f"{details.get('bytes')} bytes is over the {rule.max_bytes}-byte limit",
                          profile, rule.verb, "max_bytes")


class RateBook:
    """Writes per profile and verb in the last hour, kept on disk (0600, in the broker's 0700 cache)
    so a restart or a crash doesn't reset the count. Unreadable means refuse."""

    def __init__(self, path: Path, clock=time.time) -> None:
        self.path, self.clock, self._lock = path, clock, threading.Lock()

    def charge(self, profile: str, rule: WriteRule) -> None:
        with self._lock:
            book = self._load()
            now = self.clock()
            key = f"{profile} {rule.verb}"
            recent = [t for t in book.get(key, []) if isinstance(t, (int, float)) and now - t < _WINDOW_S]
            if len(recent) >= rule.max_per_hour:
                free = time.strftime("%H:%M:%SZ", time.gmtime(min(recent) + _WINDOW_S))
                raise _refuse("writes.rate", f"{rule.verb} has run {len(recent)} times this hour, its limit; "
                              f"the next is free at {free}", profile, rule.verb, "max_per_hour")
            book[key] = recent + [now]
            try:
                self._save({k: v for k, v in book.items() if any(now - t < _WINDOW_S for t in v)})
            except OSError as e:     # nothing has run: a refusal, never "outcome unknown"
                raise Refusal("writes.rate", f"the write count can't be saved ({e.strerror or type(e).__name__})",
                              "a person frees space or fixes the broker's cache directory") from None

    def _load(self) -> dict:
        try:
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return {}
        except OSError as e:
            raise Refusal("writes.rate", f"the write count can't be read ({e.strerror})",
                          "a person checks the broker's cache directory") from None
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                book = json.load(f)
            if not isinstance(book, dict) or not all(isinstance(v, list) for v in book.values()):
                raise ValueError
            return book
        except ValueError:
            raise Refusal("writes.rate", "the write count file is damaged", f"a person removes {self.path.name} "
                          "from the broker's cache directory (the count starts again)") from None

    def _save(self, book: dict) -> None:
        # A fresh temp name each time, removed on any failure, so one failed save never blocks the next.
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(book, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def is_write(verb: str) -> bool:
    return verb in VERBS and VERBS[verb].writes
