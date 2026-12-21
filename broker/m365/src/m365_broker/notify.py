"""Teams change notifications: the broker keeps Graph subscriptions, and fetches what a notification names.

Graph posts a notification (ids only) to a public HTTPS address; a receiver there (Hermes's msgraph_webhook,
or any other) checks it and calls the broker, which reads the item with its own token. The design
follows a threat model of this path:

- Subscriptions exist only as root's config lists them, under [notifications]. No verb creates,
  renews or deletes one, and nothing a caller sends names an address. The addresses and includeResourceData
  = false come from the config; the broker renews and deletes only subscriptions it created.
- A fetch is built from the broker's own record of the subscription (its chat, or its team and
  channel), never from the notification's resource. The subscription id must be one of the broker's, the
  tenant the profile's, the item id an id; anything else is refused and audited.
- A failed create or renewal, or a lifecycle event (removed, reauthorization, missed), is loud (a
  line on stderr and in the audit log, and notify.status), opens a gap, and the gap stays open until a
  catch-up read (notify.catch_up) has run, so silence is never read as "no messages".
- notify.validating says whether a create or renewal is in flight, so a receiver can echo a
  validation token only then.
- Each (subscription, item, change) is fetched once in a persisted window, and fetches per
  subscription per minute are capped.
- The clientState is read from a file only root can write (made by the install script), at least
  256 random bits, never logged; the broker checks it again on every call.

Graph's limits (Microsoft's docs, 2026-12-18): delegated subscriptions are supported for one chat's
messages (/chats/{id}/messages, Chat.Read) and one channel's messages (/teams/{id}/channels/{id}/messages,
ChannelMessage.Read.All); the all-chats and all-teams forms are application-only. The broker requests 55
minutes and renews 20 minutes before expiry: one page gives three days for these resources, another 60
minutes, and a lifetime over one hour needs a lifecycle address. "missed" isn't sent for Teams messages;
the broker handles it anyway."""
from __future__ import annotations

import datetime as dt
import hmac
import json
import os
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import quote, unquote

from .actions import outside, untrusted
from .errors import Refusal
from .graph import _V1

VERBS = ("notify.fetch", "notify.lifecycle", "notify.status", "notify.catch_up", "notify.validating")
_ID = re.compile(r"[A-Za-z0-9_\-=+,:@!][A-Za-z0-9_\-=+.,:@!]{0,511}")     # no leading dot
_EVENTS = ("reauthorizationRequired", "subscriptionRemoved", "missed")
CATCH_UP_MAX = 50          # one page
CATCH_UP_PAGES = 4         # pages a chat catch-up follows before it calls the read not whole
# A channel catch-up reads every thread with its replies: Graph lists a channel's root
# messages, and a new reply needn't move its root, so no page can show the rest are quiet. It reads up to this many
# pages (1000 threads); a bigger channel's gap stays open, and says why.
CHANNEL_PAGES = 20
# A notification the broker couldn't read opens a gap from this long before: Graph
# delivers within minutes, so the catch-up reads from here and the dedupe drops what was already read.
LOOKBACK = dt.timedelta(minutes=15)
_KNOWN_KEYS = {"url", "lifecycle_url", "client_state_file", "receiver_uids", "watch"}


@dataclass(frozen=True)
class Watch:
    """One subscription root's config lists: a chat's messages, or a channel's."""
    name: str
    profile: str
    chat_id: str = ""
    team_id: str = ""
    channel_id: str = ""

    @property
    def kind(self) -> str:
        return "chat" if self.chat_id else "channel"

    @property
    def verb(self) -> str:
        """The read verb whose scopes the subscription and its fetches use."""
        return "teams.read" if self.chat_id else "teams.channel_read"

    @property
    def resource(self) -> str:
        return (f"/chats/{self.chat_id}/messages" if self.chat_id else
                f"/teams/{self.team_id}/channels/{self.channel_id}/messages")

    def messages_path(self) -> str:
        if self.chat_id:
            return f"/chats/{quote(self.chat_id, safe='')}/messages"
        return f"/teams/{quote(self.team_id, safe='')}/channels/{quote(self.channel_id, safe='')}/messages"

    def where(self) -> dict[str, str]:
        return {"chat_id": self.chat_id} if self.chat_id else {"team_id": self.team_id, "channel_id": self.channel_id}


@dataclass(frozen=True)
class NotifyConfig:
    url: str                                  # notificationUrl: the receiver's public HTTPS address
    lifecycle_url: str                        # lifecycleNotificationUrl
    client_state_file: Path                   # root:<broker group> 0640, made by the install script
    receiver_uids: frozenset[int]             # the uids that may send notify.*, and nothing else of these
    watches: tuple[Watch, ...]
    lifetime_minutes: int = 55
    renew_before_minutes: int = 20
    fetches_per_minute: int = 30
    seen_hours: int = 24


def _https(value: object, key: str) -> str:
    if not isinstance(value, str) or len(value) > 2048 or not re.fullmatch(r"https://[A-Za-z0-9.\-]+(:\d{1,5})?(/[^\s?#@]*)?", value):
        raise ValueError(f"[notifications] {key} must be an https:// address with no user, query or fragment")
    return value


def parse_notifications(raw: object, profiles: dict, uid: Callable[[object], int]) -> NotifyConfig | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("[notifications] is a table")
    state_file = raw.get("client_state_file", "/etc/m365-broker/notify-client-state")
    if not isinstance(state_file, str) or not Path(state_file).is_absolute():
        raise ValueError("[notifications] client_state_file must be an absolute path")
    receivers = raw.get("receiver_uids")
    if not isinstance(receivers, list) or not receivers:
        raise ValueError("[notifications] receiver_uids lists the uids of the receiver that calls notify.*")
    watches, names = [], set()
    for i, w in enumerate(raw.get("watch") or []):
        if not isinstance(w, dict):
            raise ValueError(f"[[notifications.watch]] {i} is a table")
        name, profile = w.get("name"), w.get("profile")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_-]{1,32}", name) or name in names:
            raise ValueError(f"[[notifications.watch]] {i}: name is required, a-z 0-9 _ -, and unique")
        if profile not in profiles:
            raise ValueError(f"[[notifications.watch]] {name}: profile {profile!r} is not a profile")
        ids = {k: w.get(k, "") for k in ("chat_id", "team_id", "channel_id")}
        chat = bool(ids["chat_id"]) and not ids["team_id"] and not ids["channel_id"]
        channel = not ids["chat_id"] and bool(ids["team_id"]) and bool(ids["channel_id"])
        if not (chat or channel) or not all(isinstance(v, str) and (not v or _ID.fullmatch(v)) for v in ids.values()):
            raise ValueError(f"[[notifications.watch]] {name}: give chat_id, or team_id and channel_id, as Graph's ids")
        extra = set(w) - {"name", "profile", "chat_id", "team_id", "channel_id"}
        if extra:
            raise ValueError(f"[[notifications.watch]] {name}: unknown keys {sorted(extra)}")
        names.add(name)
        watches.append(Watch(name, profile, **ids))
    for key in ("include_resource_data", "notification_url_from_caller"):
        if key in raw:
            raise ValueError(f"[notifications] {key} isn't a setting: notifications carry ids only")
    extra = set(raw) - _KNOWN_KEYS                 # a misspelt setting is refused, never ignored
    if extra:
        raise ValueError(f"[notifications]: unknown keys {sorted(extra)}")
    return NotifyConfig(url=_https(raw.get("url"), "url"), lifecycle_url=_https(raw.get("lifecycle_url"), "lifecycle_url"),
                        client_state_file=Path(state_file), receiver_uids=frozenset(uid(u) for u in receivers),
                        watches=tuple(watches))


def read_client_state(path: Path) -> str:
    """The clientState: printable, 43 to 128 characters (Graph's limit is 128; 43 base64 characters are 256 bits).
    The file's ownership is checked at start with the key's rules (preflight.key_problems)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        value = f.read(1024).decode("ascii", "replace").strip()
    if not re.fullmatch(r"[A-Za-z0-9_\-+/=]{43,128}", value):
        raise Refusal("notify.client_state", f"{path} must hold one clientState of 43 to 128 base64 characters (256 bits or more)",
                      "the install script makes it: m365 install.sh --notify")
    return value


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")


_WHEN = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)?")


def _parse(s: str) -> dt.datetime:
    """Graph's times (seven fractional digits, Z) and ours, to the second, as UTC."""
    m = _WHEN.fullmatch(str(s))
    if not m:
        raise ValueError(f"not a time: {str(s)[:40]!r}")
    t = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    off = m.group(2) or "Z"
    if off == "Z":
        return t.replace(tzinfo=dt.timezone.utc)
    sign = 1 if off[0] == "+" else -1
    return (t - sign * dt.timedelta(hours=int(off[1:3]), minutes=int(off[4:6]))).replace(tzinfo=dt.timezone.utc)


@dataclass
class Notifier:
    """Keeps root's subscriptions alive, and answers the receiver's notify.* calls."""

    config: object                                    # BrokerConfig (its notifications are not None)
    graph_for: Callable[[object], object]             # profile -> a fresh GraphClient
    state_path: Path                                  # in the broker's private state directory
    client_state: str
    audit: object
    now: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc)
    mono: Callable[[], float] = time.monotonic
    say: Callable[[str], None] = lambda m: print(f"m365-broker: notifications: {m}", file=sys.stderr, flush=True)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _validating_until: float = 0.0
    _fetches: dict = field(default_factory=dict)     # subscription id -> recent fetch times (monotonic)

    # ------------------------------------------------------------------ state, persisted in the state directory

    @property
    def n(self) -> NotifyConfig:
        return self.config.notifications

    def _load(self) -> dict:
        try:
            fd = os.open(self.state_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                state = json.load(f)
            if not isinstance(state, dict) or not all(isinstance(state.get(k, {}), dict) for k in ("subs", "gaps", "seen", "errors")):
                raise ValueError("not the notifications state")
        except FileNotFoundError:
            state = {}
        except (ValueError, UnicodeDecodeError, RecursionError):
            state = self._unreadable()
        state.setdefault("subs", {})       # subscription id -> {"watch", "expires", "renewed"}
        state.setdefault("gaps", {})       # watch -> {"since", "why"}
        state.setdefault("seen", {})       # "sub|item|change" -> ISO time
        state.setdefault("errors", {})     # watch -> last error
        return state

    def _unreadable(self) -> dict:
        """An unreadable state file is moved aside and the broker starts again, loudly, with a
        gap on every watch from the file's last good write. The subscriptions it recorded lapse on Graph's side within
        their lifetime; new ones are made on this tick."""
        try:
            since = dt.datetime.fromtimestamp(os.lstat(self.state_path).st_mtime, dt.timezone.utc) - LOOKBACK
        except OSError:
            since = self.now() - LOOKBACK
        aside = self.state_path.with_name(f"{self.state_path.name}.unreadable-{int(time.time())}")
        try:
            os.replace(self.state_path, aside)
        except OSError:
            pass
        self.say(f"the notifications state couldn't be read; moved to {aside.name}, starting again")
        state = {"subs": {}, "gaps": {}, "seen": {}, "errors": {}}
        for w in self.n.watches:
            self._gap(state, w, _iso(since), "the broker's notifications state couldn't be read")
        self._save(state)
        return state

    def _save(self, state: dict) -> None:
        tmp = self.state_path.with_name(self.state_path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())                       # the replace never lands an empty file
        os.replace(tmp, self.state_path)

    def _watch(self, name: str) -> Watch | None:
        return next((w for w in self.n.watches if w.name == name), None)

    def _profile(self, w: Watch):
        return self.config.profile(w.profile)

    def _loud(self, state: dict, w: Watch, what: str, outcome: str) -> None:
        state["errors"][w.name] = {"at": _iso(self.now()), "what": what}
        self.say(f"{w.name}: {what}")
        self._audit(f"notify.{outcome}", w.profile, {"watch": w.name}, f"failed: {what[:120]}")

    def _audit(self, verb: str, profile: str, targets: dict, outcome: str, uid: int = -1) -> None:
        try:
            self.audit.record(caller_uid=uid, profile=profile, verb=verb, outcome=outcome, targets=targets)
        except OSError:
            pass

    def _gap(self, state: dict, w: Watch, since: str, why: str) -> None:
        if w.name not in state["gaps"]:
            state["gaps"][w.name] = {"since": since, "why": why}
            self.say(f"{w.name}: messages from {since} on may not have been notified ({why}); notify.catch_up reads them")

    # ------------------------------------------------------------------ the subscriptions themselves

    def tick(self) -> None:
        """Create what is missing, renew what is near expiry, delete what root's config no longer lists."""
        with self._lock:
            state = self._load()
            now = self.now()
            wanted = {w.name for w in self.n.watches}
            for sid, rec in list(state["subs"].items()):
                if rec["watch"] not in wanted:
                    self._delete(state, sid, rec)
            for w in self.n.watches:
                try:
                    self._tend(state, w, now)
                except Exception as e:   # one watch's failure is loud and never stops the others
                    self._loud(state, w, f"the subscription couldn't be kept ({type(e).__name__})", "tick")
                    self._gap(state, w, _iso(now - LOOKBACK), "the subscription couldn't be kept")
            self._prune_seen(state, now)
            self._save(state)

    def _tend(self, state: dict, w: Watch, now: dt.datetime) -> None:
        live = [(sid, r) for sid, r in state["subs"].items() if r["watch"] == w.name]
        if not live:
            self._create(state, w, gap_since=None)
            return
        sid, rec = live[0]
        expires = _parse(rec["expires"])
        if expires <= now:
            del state["subs"][sid]
            self._gap(state, w, rec["expires"], "the subscription expired before it was renewed")
            self._create(state, w, gap_since=rec["expires"])
        elif expires - now <= dt.timedelta(minutes=self.n.renew_before_minutes):
            self._renew(state, sid, rec, w)

    def _open_validation(self) -> None:
        self._validating_until = self.mono() + 30.0

    def _create(self, state: dict, w: Watch, gap_since: str | None) -> None:
        p = self._profile(w)
        expires = self.now() + dt.timedelta(minutes=self.n.lifetime_minutes)
        body = {"changeType": "created,updated", "notificationUrl": self.n.url,
                "lifecycleNotificationUrl": self.n.lifecycle_url, "resource": w.resource,
                "expirationDateTime": _iso(expires), "clientState": self.client_state,
                "includeResourceData": False, "latestSupportedTlsVersion": "v1_2"}
        self._open_validation()
        try:
            g = self.graph_for(p)
            r = g.call("POST", "/subscriptions", p.verb_scopes(w.verb), json_body=body).json()
        except Refusal as e:
            self._loud(state, w, f"the subscription couldn't be made ({e.rule})", "create")
            if gap_since:
                self._gap(state, w, gap_since, "the subscription couldn't be made again")
            return
        except ValueError:      # an answer that isn't JSON: anything Graph made lapses within its lifetime
            self._loud(state, w, "Graph's answer to the subscription couldn't be read", "create")
            self._gap(state, w, gap_since or _iso(self.now() - LOOKBACK), "the subscription couldn't be made")
            return
        finally:
            self._validating_until = 0.0
        sid = str(r.get("id") or "") if isinstance(r, dict) else ""
        if not _ID.fullmatch(sid):
            self._loud(state, w, "Graph's answer had no subscription id", "create")
            return
        state["subs"][sid] = {"watch": w.name, "profile": w.profile, "verb": w.verb,
                              "expires": str(r.get("expirationDateTime") or _iso(expires)), "renewed": _iso(self.now())}
        state["errors"].pop(w.name, None)
        self._audit("notify.create", w.profile, {"watch": w.name, "subscription": sid[-40:]}, "ok")

    def _renew(self, state: dict, sid: str, rec: dict, w: Watch) -> None:
        p = self._profile(w)
        expires = self.now() + dt.timedelta(minutes=self.n.lifetime_minutes)
        self._open_validation()
        try:
            r = self.graph_for(p).call("PATCH", f"/subscriptions/{quote(sid, safe='')}", p.verb_scopes(w.verb),
                                       json_body={"expirationDateTime": _iso(expires)}).json()
        except Refusal as e:
            self._loud(state, w, f"the subscription couldn't be renewed ({e.rule}); it expires {rec['expires']}", "renew")
            if e.message.startswith("Graph answered 404"):         # Graph no longer has it: make it again
                del state["subs"][sid]
                self._gap(state, w, rec["renewed"], "Graph no longer has the subscription")
                self._create(state, w, gap_since=rec["renewed"])
            return
        finally:
            self._validating_until = 0.0
        rec.update(expires=str(r.get("expirationDateTime") or _iso(expires)), renewed=_iso(self.now()))
        state["errors"].pop(w.name, None)
        self._audit("notify.renew", w.profile, {"watch": w.name, "subscription": sid[-40:]}, "ok")

    def _delete(self, state: dict, sid: str, rec: dict) -> None:
        """Only a subscription this broker made (it is in the broker's own record)."""
        try:
            p = self.config.profile(rec["profile"])
            self.graph_for(p).call("DELETE", f"/subscriptions/{quote(sid, safe='')}", p.verb_scopes(rec["verb"]))
        except Refusal as e:
            self.say(f"{rec['watch']}: an old subscription couldn't be deleted ({e.rule}); it lapses by {rec['expires']}")
        state["subs"].pop(sid, None)

    def _prune_seen(self, state: dict, now: dt.datetime) -> None:
        """Drop what was delivered more than seen_hours ago, but never for a watch with an open gap: its catch-up reads back to
        the gap's start, and must still know what it delivered."""
        cut = now - dt.timedelta(hours=self.n.seen_hours)

        def keep(key: str, at: str) -> bool:
            if _parse(at) > cut:
                return True
            watch, version = key.split("|", 1)[0], key.rsplit("|", 1)[-1]
            gap = state["gaps"].get(watch)
            if gap is None or version == "deleted":     # a deletion is never read back by a catch-up
                return False
            # a gap that can't close keeps only what its read can still return: versions no older
            # than the oldest one its last catch-up saw. A version older than that can't come back from a read that starts
            # at the newest page.
            floor = gap.get("floor")
            if floor is None or not version:
                return True
            try:
                return _parse(version) >= _parse(floor)
            except ValueError:
                return True
        state["seen"] = {k: t for k, t in state["seen"].items() if keep(k, t)}

    # ------------------------------------------------------------------ the receiver's verbs

    def handle(self, verb: str, args: dict) -> tuple[object, dict]:
        if verb != "notify.status" and verb != "notify.validating":
            given = args.get("client_state")
            if not isinstance(given, str) or not hmac.compare_digest(given.encode(), self.client_state.encode()):
                raise Refusal("notify.client_state", "the clientState doesn't match")
        if verb == "notify.fetch":
            return self.fetch(args)
        if verb == "notify.lifecycle":
            return self.lifecycle(args)
        if verb == "notify.status":
            return self.status(), {}
        if verb == "notify.catch_up":
            return self.catch_up(args)
        if verb == "notify.validating":
            return {"open": self.mono() < self._validating_until}, {}
        raise Refusal("notify.verb", f"no verb {verb!r}", f"the verbs are {', '.join(VERBS)}")

    def _known(self, state: dict, args: dict) -> tuple[str, dict, Watch]:
        """The subscription is the broker's own, and the tenant its profile's."""
        sid = args.get("subscription_id")
        if not isinstance(sid, str) or sid not in state["subs"]:
            raise Refusal("notify.unknown_subscription", "that subscription isn't one this broker keeps")
        rec = state["subs"][sid]
        w = self._watch(rec["watch"])
        if w is None:
            raise Refusal("notify.unknown_subscription", "that subscription's watch is no longer in the config")
        if args.get("tenant_id") != self._profile(w).tenant_id:
            raise Refusal("notify.tenant", "the notification's tenant isn't the profile's")
        return sid, rec, w

    def fetch(self, args: dict) -> tuple[object, dict]:
        """One notified message, read from the subscription's own chat or channel. The dedupe key is the message's
        version (its lastModifiedDateTime), so a second edit is read again, and it is saved
        only once the message is read. A notification the broker can't read, for any reason including the rate cap,
        opens a gap on its watch, so notify.catch_up reads it."""
        with self._lock:
            state = self._load()
            sid, rec, w = self._known(state, args)
            item, change, parent = args.get("id"), args.get("change_type"), args.get("reply_to")
            if not isinstance(item, str) or not _ID.fullmatch(item):
                raise Refusal("notify.id", "the item id is not an id")
            if parent is not None and (w.kind != "channel" or not isinstance(parent, str) or not _ID.fullmatch(parent)):
                raise Refusal("notify.id", "reply_to is a channel message's id, for a reply in a channel watch")
            if change not in ("created", "updated", "deleted"):
                raise Refusal("notify.change", "change_type is created, updated or deleted")
            targets = {"watch": w.name, "subscription": sid[-40:], "item": item[-40:], "change": change}
            out = {"watch": w.name, "kind": w.kind, **w.where(), "change": change}
            if change == "deleted":
                key = _seen_key(w, item, "deleted")
                if key in state["seen"]:
                    raise Refusal("notify.seen", "that notification was already fetched", "nothing to do: it's a repeat")
                state["seen"][key] = _iso(self.now())
                self._save(state)
                return {**out, "message": None}, targets
            recent = [t for t in self._fetches.get(sid, []) if self.mono() - t < 60.0]
            if len(recent) >= self.n.fetches_per_minute:
                self._loud(state, w, f"over {self.n.fetches_per_minute} fetches a minute; a message wasn't read", "fetch")
                self._gap(state, w, _iso(self.now() - LOOKBACK), "a notification was over the fetch rate")
                self._save(state)
                raise Refusal("notify.rate", f"over {self.n.fetches_per_minute} fetches a minute for this subscription",
                              "a gap is open on the watch: notify.catch_up reads what came in")
            self._fetches[sid] = recent + [self.mono()]
        p = self._profile(w)
        path = w.messages_path() + (f"/{quote(parent, safe='')}/replies" if parent else "") + f"/{quote(item, safe='')}"
        try:
            m = self.graph_for(p).call("GET", path, p.verb_scopes(w.verb)).json()
            if not isinstance(m, dict):
                raise ValueError("not an object")
        except (Refusal, ValueError) as e:
            with self._lock:
                state = self._load()
                why = e.rule if isinstance(e, Refusal) else "an answer that couldn't be read"
                self._loud(state, w, f"a notified message couldn't be read ({why})", "fetch")
                self._gap(state, w, _iso(self.now() - LOOKBACK), "a notified message couldn't be read")
                self._save(state)
            if isinstance(e, Refusal):
                raise
            raise Refusal("notify.fetch", "Graph's answer couldn't be read", "a gap is open: notify.catch_up reads it") from None
        version = str(m.get("lastModifiedDateTime") or m.get("createdDateTime") or "")
        with self._lock:
            state = self._load()
            key = _seen_key(w, item, version)
            if key in state["seen"]:
                raise Refusal("notify.seen", "that version of the message was already fetched", "nothing to do: it's a repeat")
            state["seen"][key] = _iso(self.now())
            self._save(state)
        return {**out, "message": _message(m)}, targets

    def lifecycle(self, args: dict) -> tuple[object, dict]:
        event = args.get("event")
        if event not in _EVENTS:
            raise Refusal("notify.event", f"event is one of {', '.join(_EVENTS)}")
        with self._lock:
            state = self._load()
            sid, rec, w = self._known(state, args)
            self._loud(state, w, f"Graph sent {event}", "lifecycle")
            if event == "reauthorizationRequired":
                self._renew(state, sid, rec, w)
            elif event == "subscriptionRemoved":
                # delete what is recorded; the next tick (within a minute) makes one, so any
                # number of these events makes at most one subscription a tick and leaves none behind
                self._delete(state, sid, rec)
                self._gap(state, w, rec["renewed"], "Graph removed the subscription")
            else:
                self._gap(state, w, rec["renewed"], "Graph missed notifications")
            self._save(state)
        return {"watch": w.name, "event": event, "gap": event != "reauthorizationRequired"}, {"watch": w.name, "event": event}

    def status(self) -> list[dict]:
        with self._lock:
            state = self._load()
        out = []
        for w in self.n.watches:
            sub = next((r for r in state["subs"].values() if r["watch"] == w.name), None)
            out.append({"watch": w.name, "kind": w.kind, **w.where(), "subscribed": sub is not None,
                        "expires": sub["expires"] if sub else None, "gap": state["gaps"].get(w.name),
                        # "too large to prove quiet" is a gap no catch-up can close, apart from one still recovering
                        "gap_state": (None if w.name not in state["gaps"] else
                                      "too large to prove quiet" if state["gaps"][w.name].get("stuck") else "recovering"),
                        "last_error": state["errors"].get(w.name)})
        return out

    def catch_up(self, args: dict) -> tuple[object, dict]:
        """Messages since a watch's gap opened (at most CATCH_UP_MAX, newest first). The gap closes only when the
        subscription is live again and the read came back whole."""
        name = args.get("watch")
        w = self._watch(name) if isinstance(name, str) else None
        if w is None:
            raise Refusal("notify.watch", "no such watch", "notify.status lists them")
        with self._lock:
            state = self._load()
            gap = state["gaps"].get(w.name)
        if gap is None:
            return {"watch": w.name, "kind": w.kind, "gap": None, "closed": True, "messages": []}, {"watch": w.name}
        p = self._profile(w)
        params = {"$top": CATCH_UP_MAX}
        if w.chat_id:
            params.update({"$orderby": "lastModifiedDateTime desc", "$filter": f"lastModifiedDateTime gt {gap['since']}"})
        else:
            params["$expand"] = "replies"
        since = _parse(gap["since"])
        own = _V1 + w.messages_path()
        g, path, page, msgs, whole, partial = self.graph_for(p), w.messages_path(), 0, [], False, False
        oldest = None                                  # the oldest version time anywhere in this read
        cap = CHANNEL_PAGES if w.channel_id else CATCH_UP_PAGES
        while True:
            r = g.call("GET", path, p.verb_scopes(w.verb), params=params).json()
            for m in (m for m in r.get("value", []) if isinstance(m, dict)):
                replies = [x for x in (m.get("replies") or []) if isinstance(x, dict)] if w.channel_id else []
                if w.channel_id and m.get("replies@odata.nextLink"):
                    partial = True              # Graph capped this thread's replies: the gap stays open
                for x in (m, *replies):
                    t = _parse(str(x.get("lastModifiedDateTime") or x.get("createdDateTime") or gap["since"]))
                    oldest = t if oldest is None or t < oldest else oldest
                    if x.get("messageType") == "message" and t > since:
                        msgs.append(x)
            nxt = r.get("@odata.nextLink")
            page += 1
            # whole only with no next page left
            if not nxt:
                whole = not partial
                break
            # follow a next page only on the watch's own messages address, and only so far
            if not isinstance(nxt, str) or not unquote(nxt).startswith(unquote(own) + "?") or page >= cap:
                break
            # the path stays the watch's own; only Graph's query (its skip token) is taken from the link
            path, params = w.messages_path() + "?" + nxt.split("?", 1)[1], None
        why = None
        if not whole:
            why = ("a thread had more replies than one read returns" if partial and not nxt else
                   f"the catch-up read {page} pages and there were more" if nxt else "the read wasn't whole")
        with self._lock:
            state = self._load()
            # a catch-up delivers each version once, as fetch does, whatever the gap's state; a
            # repeat catch-up on a gap that stays open returns only what is new
            fresh = []
            for m in msgs:
                key = _seen_key(w, str(m.get("id") or ""), str(m.get("lastModifiedDateTime") or m.get("createdDateTime") or ""))
                if key not in state["seen"]:
                    state["seen"][key] = _iso(self.now())
                    fresh.append(m)
            live = any(rec["watch"] == w.name for rec in state["subs"].values())
            if whole and live:
                state["gaps"].pop(w.name, None)
            elif why and w.name in state["gaps"]:
                # a gap no read can close says so in status, apart from one still recovering
                state["gaps"][w.name]["stuck"] = why
                if oldest is not None:
                    state["gaps"][w.name]["floor"] = _iso(oldest)
                self._loud(state, w, f"the gap couldn't be closed: {why}", "catch_up")
            self._save(state)
        return ({"watch": w.name, "kind": w.kind, "gap": gap, "closed": whole and live, "messages": [_message(m) for m in fresh]},
                {"watch": w.name, "count": len(fresh)})


def _seen_key(w: Watch, item: str, version: str) -> str:
    """Delivered once per watch, message and version. The watch, not the subscription: a subscription made again after a gap
    keeps what the old one delivered."""
    return f"{w.name}|{item}|{version}"


def _message(m: dict) -> dict:
    return {"id": m.get("id"), "at": m.get("createdDateTime"), "reply_to": m.get("replyToId") or None,
            "from": outside(((m.get("from") or {}).get("user") or {}).get("displayName")),
            "text": untrusted("teams", (m.get("body") or {}).get("content", ""))}


def run_forever(notifier: Notifier, every_s: float = 60.0, sleep: Callable[[float], None] = time.sleep) -> None:
    """The broker's renewal loop: one tick a minute. A tick that fails says so and the loop carries on."""
    while True:
        try:
            notifier.tick()
        except Exception as e:                 # the loop must outlive any one failure; it says what failed
            notifier.say(f"a renewal pass failed ({type(e).__name__})")
        sleep(every_s)
