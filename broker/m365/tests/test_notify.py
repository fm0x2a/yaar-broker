"""Teams change notifications: one test per condition of the threat model in notify.py's docstring, each failing if
its condition is unmet."""
import datetime as dt
import importlib
import json
import os
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
from test_broker import APP, TENANT, FakeCustody, FakeTransport, MemoryFiles  # noqa: E402

import m365_broker as B  # noqa: E402

notify = importlib.import_module("m365_broker.notify")
audit = importlib.import_module("m365_broker.audit")
channel = importlib.import_module("m365_broker.channel")
preflight = importlib.import_module("m365_broker.preflight")

SECRET = "A" * 22 + "b" * 22                       # 44 base64 characters: 264 bits' worth of length
RECEIVER = channel.Peer(pid=5, uid=1500, gid=1500)
CALLER = channel.Peer(pid=6, uid=1001, gid=1001)
CHAT = "19:abc@thread.v2"
T0 = dt.datetime(2026, 12, 18, 20, 0, tzinfo=dt.timezone.utc)


class Answer:
    def __init__(self, body):
        self.body = body

    def json(self):
        if self.body is NOT_JSON:
            raise ValueError("Expecting value")
        return self.body


NOT_JSON = object()


class FakeGraph:
    """Records each call; answers from a queue of (method, body or Refusal)."""
    def __init__(self, answers=()):
        self.answers, self.calls = list(answers), []

    def call(self, method, path, scopes, *, params=None, json_body=None, **kw):
        self.calls.append({"method": method, "path": path, "scopes": tuple(scopes), "params": params, "body": json_body})
        if not self.answers:
            return Answer({})
        want, body = self.answers.pop(0)
        assert want == method, f"expected a {want}, got {method} {path}"
        if isinstance(body, B.Refusal):
            raise body
        return Answer(body)


def make_cfg(tmp_path, **over):
    n = {"url": "https://hooks.example.org/msgraph", "lifecycle_url": "https://hooks.example.org/msgraph/lifecycle",
         "client_state_file": str(tmp_path / "notify-client-state"), "receiver_uids": [1500],
         "watch": [{"name": "ops", "profile": "work", "chat_id": CHAT},
                   {"name": "leads", "profile": "work", "team_id": "t1", "channel_id": "19:c@thread.tacv2"}]}
    n.update(over)
    raw = {"state_dir": str(tmp_path / "state"), "callers": {"1001": ["work"]}, "notifications": n,
           "profiles": {"work": {"tenant_id": TENANT, "client_id": APP,
                                 "scopes": ["Chat.Read", "ChannelMessage.Read.All", "ChatMessage.Send"]}}}
    (tmp_path / "state").mkdir(exist_ok=True)
    return B.parse_config(raw, config_path=tmp_path / "etc" / "config.toml")


class Clock:
    def __init__(self):
        self.t, self.m = T0, 0.0

    def now(self):
        return self.t

    def mono(self):
        return self.m

    def advance(self, minutes):
        self.t += dt.timedelta(minutes=minutes)
        self.m += minutes * 60


def make_notifier(tmp_path, graph, clock=None, cfg=None):
    clock = clock or Clock()
    said = []
    n = notify.Notifier(cfg or make_cfg(tmp_path), lambda p: graph, tmp_path / "state" / "notify.json", SECRET,
                        audit.AuditLog(tmp_path / "state" / "audit.jsonl"), now=clock.now, mono=clock.mono, say=said.append)
    n.said = said
    return n, clock


def created(sid, minutes=55, at=T0):
    return ("POST", {"id": sid, "expirationDateTime": (at + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")})


def audit_lines(tmp_path):
    p = tmp_path / "state" / "audit.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def fetch_args(sid, item="m1", change="created", tenant=TENANT, state=SECRET):
    return {"subscription_id": sid, "tenant_id": tenant, "id": item, "change_type": change, "client_state": state}


# ----------------------------------------------------------------------------- only root's config names where notifications go

def test_subscriptions_take_their_addresses_and_ids_only_settings_from_roots_config(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    bodies = [c["body"] for c in g.calls]
    assert [b["resource"] for b in bodies] == [f"/chats/{CHAT}/messages", "/teams/t1/channels/19:c@thread.tacv2/messages"]
    for b in bodies:
        assert b["notificationUrl"] == "https://hooks.example.org/msgraph"
        assert b["lifecycleNotificationUrl"] == "https://hooks.example.org/msgraph/lifecycle"
        assert b["includeResourceData"] is False and b["clientState"] == SECRET
    assert [c["scopes"] for c in g.calls] == [("Chat.Read",), ("ChannelMessage.Read.All",)]
    assert SECRET not in json.dumps(audit_lines(tmp_path)) and SECRET not in "".join(n.said)


def test_no_verb_makes_renews_or_deletes_a_subscription_and_none_takes_an_address(tmp_path):
    assert not [v for v in B.VERBS if "subscri" in v]
    assert set(notify.VERBS) == {"notify.fetch", "notify.lifecycle", "notify.status", "notify.catch_up", "notify.validating"}
    cfg = make_cfg(tmp_path)
    br = B.Broker(config=cfg, custody=FakeCustody(), transport=FakeTransport(), files=MemoryFiles(),
                  audit=audit.AuditLog(tmp_path / "state" / "audit.jsonl"))
    br.notifier, _ = make_notifier(tmp_path, FakeGraph(), cfg=cfg)
    for verb in ("notify.subscribe", "notify.create", "subscriptions.create"):
        out = br.handle({"verb": verb, "args": {"notificationUrl": "https://evil.example/x"}}, RECEIVER)
        assert not out["ok"]
    out = br.handle({"verb": "notify.fetch", "args": fetch_args("s")}, CALLER)       # an agent uid, not the receiver
    assert out["refusal"]["rule"] == "channel.caller"
    assert RECEIVER.uid in br.allowed_uids


@pytest.mark.parametrize("over, why", [
    ({"url": "http://hooks.example.org/msgraph"}, "https://"),
    ({"url": "https://user@hooks.example.org/x"}, "https://"),
    ({"lifecycle_url": "https://hooks.example.org/x?y=1"}, "https://"),
    ({"include_resource_data": True}, "ids only"),
    ({"receiver_uids": []}, "receiver_uids"),
    ({"watch": [{"name": "x", "profile": "work", "chat_id": CHAT, "team_id": "t1"}]}, "chat_id, or team_id"),
    ({"watch": [{"name": "x", "profile": "nobody", "chat_id": CHAT}]}, "not a profile"),
])
def test_the_notifications_config_is_refused_whole_when_any_part_is_wrong(tmp_path, over, why):
    with pytest.raises(ValueError, match=why.replace("(", r"\(")):
        make_cfg(tmp_path, **over)


def test_the_broker_renews_and_deletes_only_subscriptions_it_made(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, clock = make_notifier(tmp_path, g)
    n.tick()
    with pytest.raises(B.Refusal, match="isn't one this broker keeps"):
        n.handle("notify.lifecycle", {"subscription_id": "someone-elses", "tenant_id": TENANT, "event": "reauthorizationRequired",
                                      "client_state": SECRET})
    cfg2 = make_cfg(tmp_path, watch=[{"name": "ops", "profile": "work", "chat_id": CHAT}])   # root drops "leads"
    n2, _ = make_notifier(tmp_path, g, clock=clock, cfg=cfg2)
    n2.tick()
    assert [(c["method"], c["path"]) for c in g.calls[2:]] == [("DELETE", "/subscriptions/s-leads")]


# ----------------------------------------------------------------------------- the fetch comes from the broker's own record

def test_a_fetch_reads_the_item_from_the_subscriptions_own_chat_never_a_path_the_notification_names(tmp_path):
    msg = {"id": "m1", "createdDateTime": "t", "from": {"user": {"displayName": "Sam"}}, "body": {"content": "hello"}}
    g = FakeGraph([created("s-ops"), created("s-leads"), ("GET", msg)])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    args = dict(fetch_args("s-ops"), resource="chats('19:other@thread.v2')/messages('m1')")
    out, targets = n.handle("notify.fetch", args)
    assert g.calls[-1]["path"] == "/chats/19%3Aabc%40thread.v2/messages/m1" and g.calls[-1]["scopes"] == ("Chat.Read",)
    assert out["watch"] == "ops" and out["chat_id"] == CHAT and out["message"]["text"].startswith("<untrusted-content")
    assert "hello" not in json.dumps(targets)


@pytest.mark.parametrize("args, rule", [
    (fetch_args("not-ours"), "notify.unknown_subscription"),
    (fetch_args("s-ops", tenant="another-tenant"), "notify.tenant"),
    (fetch_args("s-ops", item="../../me/messages"), "notify.id"),
    (fetch_args("s-ops", change="read"), "notify.change"),
    (fetch_args("s-ops", state="wrong" * 9), "notify.client_state"),
])
def test_a_notification_that_isnt_one_of_ours_reads_nothing(tmp_path, args, rule):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    with pytest.raises(B.Refusal) as e:
        n.handle("notify.fetch", args)
    assert e.value.rule == rule and [c["method"] for c in g.calls] == ["POST", "POST"]


# ----------------------------------------------------------------------------- a lapse is loud, and caught up

def test_a_failed_renewal_is_loud_and_an_expiry_opens_a_gap_then_a_new_subscription(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads"),
                   ("PATCH", B.Refusal("graph.status", "Graph answered 503")), ("PATCH", {"expirationDateTime": "2026-12-18T21:40:00Z"})])
    n, clock = make_notifier(tmp_path, g)
    n.tick()
    clock.advance(40)                                    # 15 minutes left: both renew; ops fails
    n.tick()
    st = {s["watch"]: s for s in n.status()}
    assert "couldn't be renewed" in st["ops"]["last_error"]["what"] and st["leads"]["last_error"] is None
    assert any("ops: the subscription couldn't be renewed" in m for m in n.said)
    assert any(x["verb"] == "notify.renew" and x["outcome"].startswith("failed") for x in audit_lines(tmp_path))
    clock.advance(20)                                    # ops expired unrenewed
    g.answers = [created("s-ops2", at=clock.t)]
    n.tick()
    st = {s["watch"]: s for s in n.status()}
    assert st["ops"]["subscribed"] and st["ops"]["gap"]["why"] == "the subscription expired before it was renewed"
    assert any("may not have been notified" in m for m in n.said)


def test_catch_up_reads_the_gap_and_closes_it_only_when_whole_and_subscribed(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, clock = make_notifier(tmp_path, g)
    n.tick()
    n.handle("notify.lifecycle", {"subscription_id": "s-ops", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    gap = n.status()[0]["gap"]
    assert gap is not None
    late = {"value": [{"id": "m7", "messageType": "message", "lastModifiedDateTime": "2026-12-18T20:30:00Z",
                       "createdDateTime": "2026-12-18T20:30:00Z", "body": {"content": "sent in the gap"}},
                      {"id": "m0", "messageType": "message", "lastModifiedDateTime": "2026-12-18T19:00:00Z", "body": {"content": "old"}}]}
    g.answers = [("GET", late)]
    out, _ = n.handle("notify.catch_up", {"watch": "ops", "client_state": SECRET})
    assert [m["id"] for m in out["messages"]] == ["m7"] and out["closed"] is True and n.status()[0]["gap"] is None
    assert g.calls[-1]["params"]["$filter"].startswith("lastModifiedDateTime gt 2026-12-18T20:00:00")


def test_subscription_removed_deletes_the_record_opens_a_gap_and_the_next_tick_makes_one_and_reauthorization_renews(tmp_path):
    """Repeated subscriptionRemoved events make no subscription themselves and leave none behind."""
    g = FakeGraph([created("s-ops"), created("s-leads"), ("DELETE", {})])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    removed = {"subscription_id": "s-ops", "tenant_id": TENANT, "event": "subscriptionRemoved", "client_state": SECRET}
    out, _ = n.handle("notify.lifecycle", removed)
    assert out["gap"] and n.status()[0]["gap"]["why"] == "Graph removed the subscription"
    for _ in range(2):
        with pytest.raises(B.Refusal, match="isn't one this broker keeps"):
            n.handle("notify.lifecycle", removed)
    assert [(c["method"], c["path"]) for c in g.calls[2:]] == [("DELETE", "/subscriptions/s-ops")]
    g.answers = [created("s-ops2"), ("PATCH", {"expirationDateTime": "2026-12-18T21:00:00Z"})]
    n.tick()
    assert [c["method"] for c in g.calls[3:]] == ["POST"] and n.status()[0]["subscribed"]
    n.handle("notify.lifecycle", {"subscription_id": "s-leads", "tenant_id": TENANT, "event": "reauthorizationRequired",
                                  "client_state": SECRET})
    assert g.calls[-1]["method"] == "PATCH" and n.status()[1]["gap"] is None


def test_a_profile_that_isnt_signed_in_is_loud_not_quiet(tmp_path):
    g = FakeGraph([("POST", B.Refusal("custody.signed_out", "profile work is not signed in")), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    assert not n.status()[0]["subscribed"] and "custody.signed_out" in n.status()[0]["last_error"]["what"]


# ----------------------------------------------------------------------------- the validation echo, the dedupe window, the clientState

def test_validation_is_open_only_while_a_create_or_renewal_is_in_flight(tmp_path):
    seen = []

    class Watching(FakeGraph):
        def call(self, method, path, scopes, **kw):
            seen.append(n.handle("notify.validating", {})[0]["open"])
            return super().call(method, path, scopes, **kw)
    g = Watching([created("s-ops"), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    assert n.handle("notify.validating", {})[0] == {"open": False}
    n.tick()
    assert seen == [True, True] and n.handle("notify.validating", {})[0] == {"open": False}


def test_the_same_version_is_delivered_once_even_after_a_restart_and_fetches_are_capped(tmp_path):
    msg = {"id": "m1", "lastModifiedDateTime": "2026-12-18T20:01:00Z", "body": {"content": "x"}}
    g = FakeGraph([created("s-ops"), created("s-leads"), ("GET", msg), ("GET", msg)])
    n, clock = make_notifier(tmp_path, g)
    n.tick()
    n.handle("notify.fetch", fetch_args("s-ops"))
    again, _ = make_notifier(tmp_path, g, clock=clock)              # a new process: the window is on disk
    with pytest.raises(B.Refusal) as e:
        again.handle("notify.fetch", fetch_args("s-ops"))
    assert e.value.rule == "notify.seen"
    done = 1                                                         # the repeat's read counts toward the cap
    while True:
        try:
            again.handle("notify.fetch", fetch_args("s-ops", item=f"m{done + 1}"))
        except B.Refusal as refused:
            assert refused.rule == "notify.rate"
            break
        done += 1
    assert done == 30


# ----------------------------------------------------------------------------- silence never reads as no messages

def test_a_rate_refused_notification_opens_a_gap_that_catch_up_reads(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, clock = make_notifier(tmp_path, g)
    n.tick()
    n._fetches["s-ops"] = [clock.mono()] * 30
    with pytest.raises(B.Refusal) as e:
        n.handle("notify.fetch", fetch_args("s-ops", item="m31"))
    gap = n.status()[0]["gap"]
    assert e.value.rule == "notify.rate" and gap is not None and gap["since"] <= "2026-12-18T19:45:00Z"
    assert "a message wasn't read" in n.status()[0]["last_error"]["what"]
    g.answers = [("GET", {"value": [{"id": "m31", "messageType": "message", "lastModifiedDateTime": "2026-12-18T19:59:00Z",
                                     "body": {"content": "the 31st"}}]})]
    out, _ = n.handle("notify.catch_up", {"watch": "ops", "client_state": SECRET})
    assert [m["id"] for m in out["messages"]] == ["m31"] and out["closed"]


def test_a_failed_fetch_opens_a_gap_and_graphs_retry_is_read_not_refused_as_seen(tmp_path):
    msg = {"id": "m1", "lastModifiedDateTime": "2026-12-18T20:01:00Z", "body": {"content": "x"}}
    g = FakeGraph([created("s-ops"), created("s-leads"), ("GET", B.Refusal("graph.status", "Graph answered 503")),
                   ("GET", NOT_JSON), ("GET", msg)])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    with pytest.raises(B.Refusal) as e:
        n.handle("notify.fetch", fetch_args("s-ops"))
    assert e.value.rule == "graph.status" and n.status()[0]["gap"]["why"] == "a notified message couldn't be read"
    with pytest.raises(B.Refusal) as e:
        n.handle("notify.fetch", fetch_args("s-ops"))
    assert e.value.rule == "notify.fetch"
    out, _ = n.handle("notify.fetch", fetch_args("s-ops"))
    assert out["message"]["id"] == "m1"


def test_each_edit_of_a_message_is_delivered(tmp_path):
    """The dedupe key is the message's version."""
    v1 = {"id": "m1", "lastModifiedDateTime": "2026-12-18T20:01:00Z", "body": {"content": "first edit"}}
    v2 = {"id": "m1", "lastModifiedDateTime": "2026-12-18T20:02:00Z", "body": {"content": "second edit"}}
    g = FakeGraph([created("s-ops"), created("s-leads"), ("GET", v1), ("GET", v2)])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    a, _ = n.handle("notify.fetch", fetch_args("s-ops", change="updated"))
    b, _ = n.handle("notify.fetch", fetch_args("s-ops", change="updated"))
    assert "first edit" in a["message"]["text"] and "second edit" in b["message"]["text"]


def test_catch_up_follows_its_own_next_pages_and_a_read_with_more_pages_keeps_the_gap(tmp_path):
    own = "https://graph.microsoft.com/v1.0/chats/19%3Aabc%40thread.v2/messages?$skiptoken=x"
    m = lambda i: {"id": f"m{i}", "messageType": "message", "lastModifiedDateTime": "2026-12-18T20:30:00Z",   # noqa: E731
                   "body": {"content": str(i)}}
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    n.handle("notify.lifecycle", {"subscription_id": "s-ops", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    g.answers = [("GET", {"value": [m(1)], "@odata.nextLink": "https://graph.microsoft.com/v1.0/me/messages?$skiptoken=x"})]
    out, _ = n.handle("notify.catch_up", {"watch": "ops", "client_state": SECRET})
    assert out["closed"] is False and n.status()[0]["gap"] is not None and len(g.calls) == 3     # not another address
    g.answers = [("GET", {"value": [m(1)], "@odata.nextLink": own}), ("GET", {"value": [m(2)]})]
    out, _ = n.handle("notify.catch_up", {"watch": "ops", "client_state": SECRET})
    assert [x["id"] for x in out["messages"]] == ["m2"] and out["closed"]          # m1 was delivered by the first read
    assert g.calls[-1]["path"] == "/chats/19%3Aabc%40thread.v2/messages?$skiptoken=x"
    n.handle("notify.lifecycle", {"subscription_id": "s-ops", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    g.answers = [("GET", {"value": [m(i)], "@odata.nextLink": own}) for i in range(10, 14)]
    out, _ = n.handle("notify.catch_up", {"watch": "ops", "client_state": SECRET})
    assert out["closed"] is False and len(out["messages"]) == 4                                 # page cap: still open


CHANNEL_NEXT = "https://graph.microsoft.com/v1.0/teams/t1/channels/19%3Ac%40thread.tacv2/messages?$skiptoken=y"


def _channel_gap(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    n.handle("notify.lifecycle", {"subscription_id": "s-leads", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    return n, g


def test_a_channel_catch_up_reads_replies_posted_in_the_gap_under_old_threads(tmp_path):
    """An old thread's new reply is read, and the gap closes only after it."""
    n, g = _channel_gap(tmp_path)
    old_root = {"id": "p1", "messageType": "message", "lastModifiedDateTime": "2026-12-01T10:00:00Z",
                "replies": [{"id": "r0", "messageType": "message", "replyToId": "p1", "lastModifiedDateTime": "2026-12-01T11:00:00Z"},
                            {"id": "r1", "messageType": "message", "replyToId": "p1", "lastModifiedDateTime": "2026-12-18T20:20:00Z",
                             "body": {"content": "a reply in the gap"}}]}
    g.answers = [("GET", {"value": [old_root]})]
    out, _ = n.handle("notify.catch_up", {"watch": "leads", "client_state": SECRET})
    assert g.calls[-1]["params"]["$expand"] == "replies"
    assert [(m["id"], m["reply_to"]) for m in out["messages"]] == [("r1", "p1")] and out["closed"]


def test_a_thread_whose_replies_graph_capped_keeps_the_gap_open_and_says_why(tmp_path):
    n, g = _channel_gap(tmp_path)
    g.answers = [("GET", {"value": [{"id": "p1", "messageType": "message", "lastModifiedDateTime": "2026-12-01T10:00:00Z",
                                     "replies": [], "replies@odata.nextLink": "https://graph.microsoft.com/v1.0/x"}]})]
    out, _ = n.handle("notify.catch_up", {"watch": "leads", "client_state": SECRET})
    assert out["closed"] is False and n.status()[1]["gap"] is not None
    assert "more replies than one read returns" in n.status()[1]["last_error"]["what"]


def test_a_channel_catch_up_reads_to_the_last_page_and_a_bigger_channel_stays_open_and_says_so(tmp_path):
    """No page shows the rest of a channel is quiet (a reply needn't move its root), so a channel reads to the end."""
    n, g = _channel_gap(tmp_path)
    old = [{"id": f"o{i}", "messageType": "message", "lastModifiedDateTime": "2026-12-01T10:00:00Z"} for i in range(50)]
    g.answers = [("GET", {"value": old, "@odata.nextLink": CHANNEL_NEXT}), ("GET", {"value": old})]
    out, _ = n.handle("notify.catch_up", {"watch": "leads", "client_state": SECRET})
    assert out["closed"] is True and out["messages"] == [] and len([c for c in g.calls if c["method"] == "GET"]) == 2
    n.handle("notify.lifecycle", {"subscription_id": "s-leads", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    g.answers = [("GET", {"value": old, "@odata.nextLink": CHANNEL_NEXT})] * 20
    out, _ = n.handle("notify.catch_up", {"watch": "leads", "client_state": SECRET})
    assert out["closed"] is False and "read 20 pages and there were more" in n.status()[1]["last_error"]["what"]


def test_an_unreadable_state_file_is_moved_aside_and_every_watch_gets_a_gap(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    (tmp_path / "state" / "notify.json").write_text('{"subs": {"s-o')
    st = n.status()
    assert all(s["gap"] and "couldn't be read" in s["gap"]["why"] for s in st) and not any(s["subscribed"] for s in st)
    assert [p.name for p in (tmp_path / "state").glob("notify.json.unreadable-*")] and n.said
    g.answers = [created("s-ops2"), created("s-leads2")]
    n.tick()
    assert all(s["subscribed"] for s in n.status())


def test_a_create_answer_that_isnt_json_is_loud_and_the_other_watches_are_still_kept(tmp_path):
    g = FakeGraph([("POST", NOT_JSON), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    st = n.status()
    assert not st[0]["subscribed"] and st[0]["gap"] and "couldn't be read" in st[0]["last_error"]["what"]
    assert st[1]["subscribed"]


def test_a_tick_carries_on_past_any_one_watchs_failure(tmp_path):
    class Boom(FakeGraph):
        def call(self, method, path, scopes, **kw):
            if kw.get("json_body", {}).get("resource", "").startswith("/chats"):
                raise KeyError("boom")
            return super().call(method, path, scopes, **kw)
    g = Boom([created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    st = n.status()
    assert "KeyError" in st[0]["last_error"]["what"] and st[0]["gap"] and st[1]["subscribed"]


def test_a_reply_in_a_channel_is_read_under_its_parent_from_the_watchs_own_channel(tmp_path):
    g = FakeGraph([created("s-ops"), created("s-leads"), ("GET", {"id": "r1", "body": {"content": "a reply"}})])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    out, _ = n.handle("notify.fetch", dict(fetch_args("s-leads", item="r1"), reply_to="p1"))
    assert g.calls[-1]["path"] == "/teams/t1/channels/19%3Ac%40thread.tacv2/messages/p1/replies/r1"
    with pytest.raises(B.Refusal, match="reply_to"):
        n.handle("notify.fetch", dict(fetch_args("s-ops", item="r2"), reply_to="p1"))          # a chat has no replies


@pytest.mark.parametrize("item", [".", "..", ".hidden"])
def test_an_item_id_never_starts_with_a_dot(tmp_path, item):
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    with pytest.raises(B.Refusal) as e:
        n.handle("notify.fetch", fetch_args("s-ops", item=item))
    assert e.value.rule == "notify.id"


def test_a_misspelt_notifications_setting_is_refused(tmp_path):
    with pytest.raises(ValueError, match="unknown keys"):
        make_cfg(tmp_path, lifecyle_url="https://hooks.example.org/x")


def test_the_client_state_file_is_kept_as_the_key_is_and_must_hold_256_bits(tmp_path):
    f = tmp_path / "notify-client-state"
    f.write_text("short\n")
    f.chmod(0o640)
    with pytest.raises(B.Refusal, match="43 to 128"):
        notify.read_client_state(f)
    f.write_text(SECRET + "\n")
    assert notify.read_client_state(f) == SECRET
    assert preflight.client_state_problems(f, os.getegid(), root=os.geteuid()) == []
    f.chmod(0o644)
    assert any("must be mode 640" in p for p in preflight.client_state_problems(f, os.getegid(), root=os.geteuid()))
    assert "is missing" in preflight.client_state_problems(tmp_path / "none", os.getegid())[0]


# ----------------------------------------------------------------------------- each version once, whatever the gap

def test_a_gap_that_stays_open_delivers_each_message_once_across_catch_ups(tmp_path):
    """A probe: a capped thread with a reply in the gap, caught up three times."""
    n, g = _channel_gap(tmp_path)
    capped = {"id": "p1", "messageType": "message", "lastModifiedDateTime": "2026-12-01T10:00:00Z",
              "replies@odata.nextLink": "https://graph.microsoft.com/v1.0/x",
              "replies": [{"id": "r9", "messageType": "message", "replyToId": "p1", "lastModifiedDateTime": "2026-12-18T20:20:00Z"}]}
    got = []
    for _ in range(3):
        g.answers = [("GET", {"value": [capped]})]
        out, _ = n.handle("notify.catch_up", {"watch": "leads", "client_state": SECRET})
        got.append([m["id"] for m in out["messages"]])
        assert out["closed"] is False
    assert got == [["r9"], [], []]
    st = n.status()[1]
    assert st["gap_state"] == "too large to prove quiet" and n.status()[0]["gap_state"] is None


def test_a_message_fetched_from_its_notification_isnt_delivered_again_by_catch_up(tmp_path):
    msg = {"id": "m7", "messageType": "message", "lastModifiedDateTime": "2026-12-18T20:30:00Z", "body": {"content": "once"}}
    g = FakeGraph([created("s-ops"), created("s-leads"), ("GET", msg)])
    n, _ = make_notifier(tmp_path, g)
    n.tick()
    n.handle("notify.fetch", fetch_args("s-ops", item="m7"))
    n.handle("notify.lifecycle", {"subscription_id": "s-ops", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    assert n.status()[0]["gap_state"] == "recovering"
    g.answers = [("GET", {"value": [msg, dict(msg, id="m8")]})]
    out, _ = n.handle("notify.catch_up", {"watch": "ops", "client_state": SECRET})
    assert [m["id"] for m in out["messages"]] == ["m8"] and out["closed"]


def test_what_a_watch_delivered_is_kept_past_the_window_while_its_gap_is_open(tmp_path):
    msg = {"id": "m1", "lastModifiedDateTime": "2026-12-18T20:01:00Z", "body": {"content": "x"}}
    g = FakeGraph([created("s-ops"), created("s-leads"), ("GET", msg)])
    n, clock = make_notifier(tmp_path, g)
    n.tick()
    n.handle("notify.fetch", fetch_args("s-ops"))
    n.handle("notify.lifecycle", {"subscription_id": "s-ops", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    clock.advance(26 * 60)
    g.answers = [created("x1", at=clock.t), created("x2", at=clock.t)]          # both expired: made again
    n.tick()                                                             # prunes the window
    state = json.loads((tmp_path / "state" / "notify.json").read_text())
    assert any(k.startswith("ops|m1|") for k in state["seen"])



def test_a_gap_that_cant_close_keeps_only_the_keys_its_read_can_still_return(tmp_path):
    """Past the window, a stuck gap prunes versions older than its last read's oldest."""
    g = FakeGraph([created("s-ops"), created("s-leads")])
    n, clock = make_notifier(tmp_path, g)
    n.tick()
    n.handle("notify.lifecycle", {"subscription_id": "s-leads", "tenant_id": TENANT, "event": "missed", "client_state": SECRET})
    old = {"id": "o1", "messageType": "message", "lastModifiedDateTime": "2026-12-01T10:00:00Z"}
    thread = {"id": "p1", "messageType": "message", "lastModifiedDateTime": "2026-12-05T10:00:00Z",
              "replies": [{"id": "r1", "messageType": "message", "replyToId": "p1", "lastModifiedDateTime": "2026-12-18T20:20:00Z"}]}
    g.answers = [("GET", {"value": [thread, old], "@odata.nextLink": CHANNEL_NEXT})] + \
                [("GET", {"value": [old], "@odata.nextLink": CHANNEL_NEXT})] * 19
    out, _ = n.handle("notify.catch_up", {"watch": "leads", "client_state": SECRET})
    assert [m["id"] for m in out["messages"]] == ["r1"] and n.status()[1]["gap"]["floor"].startswith("2026-12-01T10:00:00")
    path = tmp_path / "state" / "notify.json"
    state = json.loads(path.read_text())
    state["seen"]["leads|gone|2026-11-01T00:00:00.0000000Z"] = state["seen"]["leads|r1|2026-12-18T20:20:00Z"]
    path.write_text(json.dumps(state))
    clock.advance(26 * 60)
    g.answers = [created("x1", at=clock.t), created("x2", at=clock.t)]
    n.tick()
    seen = json.loads(path.read_text())["seen"]
    assert "leads|r1|2026-12-18T20:20:00Z" in seen and "leads|gone|2026-11-01T00:00:00.0000000Z" not in seen
