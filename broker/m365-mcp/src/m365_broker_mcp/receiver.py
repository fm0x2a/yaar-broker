"""The receiver's side of Teams change notifications: what a webhook receiver (Hermes's msgraph_webhook, through
its scheduler hook, or any other) does with what Graph posts. No web server here and nothing from Hermes: the
receiver's own HTTP layer calls these three functions.

- validation(token, broker): the token to echo, only while the broker has a create or renewal in flight,
  with the headers to send; otherwise a 403 with no token.
- notifications(body, client_state, broker): each notification in Graph's batch is checked (shape, clientState
  in constant time), and only its subscription id, tenant id, item id and change type go to the broker's
  notify.fetch. What an agent reads is rendered here from a fixed template around the fetched message, which the
  broker has already wrapped as outside text. Nothing from the notification itself, its resource or any other
  field, ever reaches that text. A notification that can't be handled this way is refused, with
  no fallback to passing its JSON on.
- lifecycle(body, client_state, broker): lifecycle events go to notify.lifecycle; after one that opens a gap,
  notify.catch_up is read and rendered the same way.

broker is a callable (verb, args) -> the broker's answer ({"ok", "result" | "refusal"}), e.g. client.Broker.call."""
from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from typing import Callable

BrokerCall = Callable[[str, dict], dict]
_ID = re.compile(r"[A-Za-z0-9_\-=+.,:@!]{1,512}")
_WHEN = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z?")
_WATCH = re.compile(r"[a-z0-9_-]{1,32}")
_TOKEN = re.compile(r"[\x21-\x7e ]{1,1024}")
_CHANGES = ("created", "updated", "deleted")
_EVENTS = ("reauthorizationRequired", "subscriptionRemoved", "missed")
MAX_BATCH = 100


@dataclass(frozen=True)
class Reply:
    status: int
    headers: dict
    body: str


def validation(token: object, broker: BrokerCall) -> Reply:
    """Graph's validation handshake: 200, text/plain, the token, within 10 seconds; only while one of the broker's
    subscriptions is being made or renewed. Anyone else's subscription aimed at this address doesn't validate."""
    headers = {"Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff"}
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return Reply(400, headers, "")
    answer = broker("notify.validating", {})
    if not (answer.get("ok") and (answer.get("result") or {}).get("open") is True):
        return Reply(403, headers, "")
    return Reply(200, headers, token)


def _same(given: object, client_state: str) -> bool:
    return isinstance(given, str) and hmac.compare_digest(given.encode(), client_state.encode())


def _items(body: object) -> list:
    items = body.get("value") if isinstance(body, dict) else None
    if not isinstance(items, list) or not 0 < len(items) <= MAX_BATCH:
        raise ValueError("not a Graph notification batch")
    return items


def notifications(body: object, client_state: str, broker: BrokerCall) -> list[str]:
    """The texts an agent may read, one per message fetched. Repeats are dropped quietly; anything refused becomes a
    fixed line naming the broker's rule, never the notification's own text."""
    out = []
    for n in _items(body):
        if not isinstance(n, dict) or not _same(n.get("clientState"), client_state):
            out.append(REFUSED.format(rule="receiver.client_state"))
            continue
        data = n.get("resourceData") if isinstance(n.get("resourceData"), dict) else {}
        args = {"subscription_id": n.get("subscriptionId"), "tenant_id": n.get("tenantId"), "id": data.get("id"),
                "change_type": n.get("changeType"), "client_state": client_state}
        parent = _reply_parent(n.get("resource"), data.get("id"))
        if parent:
            args["reply_to"] = parent
        if not all(isinstance(args[k], str) and _ID.fullmatch(args[k]) for k in ("subscription_id", "tenant_id", "id")) \
                or args["change_type"] not in _CHANGES:
            out.append(REFUSED.format(rule="receiver.shape"))
            continue
        answer = broker("notify.fetch", args)
        if not answer.get("ok"):
            rule = str((answer.get("refusal") or {}).get("rule", "broker"))
            if rule != "notify.seen":
                out.append(REFUSED.format(rule=_rule(rule)))
            continue
        out.append(render(answer["result"]))
    return out


def lifecycle(body: object, client_state: str, broker: BrokerCall) -> list[str]:
    out = []
    for n in _items(body):
        if not isinstance(n, dict) or not _same(n.get("clientState"), client_state) or n.get("lifecycleEvent") not in _EVENTS:
            out.append(REFUSED.format(rule="receiver.lifecycle"))
            continue
        answer = broker("notify.lifecycle", {"subscription_id": n.get("subscriptionId"), "tenant_id": n.get("tenantId"),
                                              "event": n["lifecycleEvent"], "client_state": client_state})
        if not answer.get("ok"):
            out.append(REFUSED.format(rule=_rule(str((answer.get("refusal") or {}).get("rule", "broker")))))
            continue
        r = answer["result"]
        watch = _watch(r.get("watch"))
        if r.get("gap"):
            out.append(GAP.format(watch=watch))
            caught = broker("notify.catch_up", {"watch": watch, "client_state": client_state})
            if caught.get("ok"):
                for m in caught["result"].get("messages") or []:
                    out.append(render({"watch": watch, "kind": caught["result"].get("kind", "chat"), "change": "created", "message": m}))
                if not caught["result"].get("closed"):
                    out.append(STILL_OPEN.format(watch=watch))
    return out


_REPLY = re.compile(r".*/messages\('([^'/]{1,512})'\)/replies\('([^'/]{1,512})'\)")


def _reply_parent(resource: object, item: object) -> str | None:
    """A channel reply's notification names its parent message in resource; only that id is taken, only when the
    reply id matches the notification's own, and the broker still builds the read from its own record."""
    m = _REPLY.fullmatch(resource) if isinstance(resource, str) else None
    return m.group(1) if m and m.group(2) == item and _ID.fullmatch(m.group(1)) else None


def _rule(rule: str) -> str:
    return rule if re.fullmatch(r"[a-z_]{1,20}\.[a-z_]{1,40}", rule) else "broker"


def _watch(name: object) -> str:
    return name if isinstance(name, str) and _WATCH.fullmatch(name) else "?"


REFUSED = "[m365 notifications] a notification was refused ({rule}); nothing was read."
GAP = ("[m365 notifications] the Teams feed for watch {watch} had a gap: messages in it may not have been notified. "
       "What the catch-up read found follows.")
STILL_OPEN = ("[m365 notifications] the gap on watch {watch} is still open (the catch-up read wasn't whole, or the "
              "subscription isn't live yet). Don't read quiet as no messages; check notify.status.")
TEMPLATE = ("[m365 notifications] a Teams message was {change} in watch {watch} ({kind}).\n"
            "at: {at}\nfrom: {sender}\n{text}")


def render(result: dict) -> str:
    """The one template. Fields from the broker that other people wrote (from, text) arrive wrapped; the rest are
    checked against fixed shapes and replaced by "?" when they don't fit."""
    m = result.get("message") or {}
    change = result.get("change") if result.get("change") in _CHANGES else "?"
    kind = result.get("kind") if result.get("kind") in ("chat", "channel") else "?"
    at = m.get("at") if isinstance(m.get("at"), str) and _WHEN.fullmatch(m["at"]) else "?"
    if change == "deleted" or not m:
        return TEMPLATE.format(change=change, watch=_watch(result.get("watch")), kind=kind, at="?", sender="?",
                               text="(no content: the message was deleted)")
    sender, text = m.get("from"), m.get("text")
    sender = sender if isinstance(sender, str) and sender.startswith("<untrusted-content") else "?"
    text = text if isinstance(text, str) and text.startswith("<untrusted-content") and text.endswith("</untrusted-content>") \
        else "(the message's text didn't come back wrapped, so it isn't shown)"
    return TEMPLATE.format(change=change, watch=_watch(result.get("watch")), kind=kind, at=at, sender=sender, text=text)
