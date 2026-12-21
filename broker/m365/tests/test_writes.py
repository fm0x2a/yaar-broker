"""Write limits (writes.py): off by default, opted in per verb, judged on what is sent, counted on disk.

The broker only refuses: a write outside its limits is refused, never rewritten or kept for later."""
from __future__ import annotations

import hashlib
import json

import pytest

from test_broker import CALLER, MemoryFiles, audit_lines, make_broker, make_config, B

SCOPES = ["User.Read", "Mail.ReadWrite", "Mail.Send", "Sites.ReadWrite.All", "Chat.ReadWrite", "ChatMessage.Send"]


def send(to, cc=None, **extra):
    return {"verb": "mail.send", "args": {"to": to, **({"cc": cc} if cc else {}), "subject": "s", "body": "b", **extra}}


def refused(answer):
    assert answer["ok"] is False, answer
    return answer["refusal"]["rule"]


# ----------------------------------------------------------------------------- off by default

def test_a_profile_without_a_writes_table_runs_no_write_verb_whatever_its_scopes(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={})
    for req in (send(["a@example.com"]), {"verb": "teams.send", "args": {"chat_id": "19:x@thread.v2", "body": "hi"}},
                {"verb": "mail.draft", "args": {"to": ["a@example.com"], "body": "b"}}):
        assert refused(br.handle(req, CALLER)) == "writes.off"
    assert t.calls == []                                   # nothing reached Graph
    assert all(line["outcome"] == "refused: writes.off" for line in audit_lines(tmp_path))
    r = br.handle(send(["a@example.com"]), CALLER)["refusal"]
    assert 'profiles.work.writes."mail.send"' in r["next_step"]


def test_reads_are_untouched_by_write_limits(tmp_path):
    br, t = make_broker(tmp_path, (200, {"value": []}, {}), scopes=SCOPES, writes={})
    assert br.handle({"verb": "mail.search", "args": {"query": "x"}}, CALLER)["ok"] is True


@pytest.mark.parametrize("writes,match", [
    ({"mail.forward": {}}, "not a write verb"),
    ({"mail.send": {}}, "to is required"),
    ({"mail.send": {"to": []}}, "non-empty list"),
    ({"mail.send": {"to": ["*@exämple.com"]}}, "ASCII"),
    ({"mail.send": {"to": ["Name <a@example.com>"]}}, "is an address"),
    ({"mail.send": {"to": ["*"], "chats": ["*"]}}, "a table with only"),
    ({"mail.send": {"to": ["*"], "max_per_hour": 0}}, "at least 1"),
    ({"mail.send": {"to": ["*"], "max_per_hour": True}}, "whole number"),
])
def test_a_bad_writes_table_stops_the_config_from_loading(tmp_path, writes, match):
    with pytest.raises(ValueError, match=match):
        make_config(tmp_path, SCOPES, writes)


def test_a_write_the_scopes_dont_allow_cant_be_opted_in(tmp_path):
    with pytest.raises(ValueError, match="scopes don't allow mail.send"):
        make_config(tmp_path, ["User.Read", "Mail.Read"], {"mail.send": {"to": ["*"]}})


# ----------------------------------------------------------------------------- recipients

LIMITED = {"mail.send": {"to": ["*@example.com", "boss@partner.example.org"]}}


@pytest.mark.parametrize("to,ok", [
    (["a@example.com"], True),
    (["A.B@Example.COM", "boss@partner.example.org"], True),
    (["a@evil.example.net"], False),
    (["a@example.com.evil.net"], False),
    (["a@sub.example.com"], False),            # *@domain is that domain, not its subdomains
    (["\u0430@example.com"], False),           # Cyrillic а: not ASCII
    (["a@example.com."], False),
    (["boss@partner.example.org", "x@other.org"], False),   # one outside refuses the whole send
])
def test_mail_send_goes_only_to_allowed_recipients(tmp_path, to, ok):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes=LIMITED)
    answer = br.handle(send(to), CALLER)
    if ok:
        assert answer["ok"] is True and len(t.calls) == 1
    else:
        assert refused(answer) in ("writes.recipient", "input.email") and t.calls == []


def test_cc_is_judged_like_to(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes=LIMITED)
    assert refused(br.handle(send(["a@example.com"], cc=["leak@evil.example.net"]), CALLER)) == "writes.recipient"
    assert t.calls == []


def test_bcc_is_refused(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={"mail.send": {"to": ["*"]}})
    assert refused(br.handle(send(["a@example.com"], bcc=["x@example.com"]), CALLER)) == "writes.recipient"
    assert t.calls == []


def test_sharp_mode_allows_any_plain_address_but_still_parses_strictly(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={"mail.send": {"to": ["*"]}})
    assert br.handle(send(["anyone@anywhere.example"]), CALLER)["ok"] is True
    assert refused(br.handle(send(["\u0430dmin@example.com"]), CALLER)) == "writes.recipient"


def test_an_unattended_sends_audit_line_names_its_recipients(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes=LIMITED)
    br.handle(send(["A@example.com"], cc=["boss@partner.example.org"]), CALLER)
    done = [line for line in audit_lines(tmp_path) if line["outcome"] == "ok"][0]
    assert done["to"] == "A@example.com,boss@partner.example.org"


# ----------------------------------------------------------------------------- mail.reply: judged on the built draft

def _draft(*addresses, key="toRecipients"):
    return (201, {"id": "draft-1", key: [{"emailAddress": {"address": a}} for a in addresses]}, {})


def test_a_reply_to_an_allowed_sender_is_sent(tmp_path):
    br, t = make_broker(tmp_path, _draft("a@example.com"), scopes=SCOPES, writes={"mail.reply": {"to": ["*@example.com"]}})
    assert br.handle({"verb": "mail.reply", "args": {"message_id": "m1", "body": "thanks"}}, CALLER)["ok"] is True
    assert [c["method"] for c in t.calls] == ["POST", "PATCH", "POST"]
    assert t.calls[-1]["url"].endswith("/send")


@pytest.mark.parametrize("draft", [_draft("attacker@evil.example.net"), _draft("a@example.com", "x@evil.example.net"),
                                   _draft("a@example.com", key="ccRecipients") , _draft("hidden@evil.example.net", key="bccRecipients"),
                                   (201, {"id": "draft-1"}, {})])
def test_a_reply_outlook_addresses_outside_the_limits_is_deleted_unsent(tmp_path, draft):
    # (the third case is allowed: a cc'd allowed address; it checks cc is read at all)
    br, t = make_broker(tmp_path, draft, scopes=SCOPES, writes={"mail.reply": {"to": ["*@example.com"]}})
    answer = br.handle({"verb": "mail.reply", "args": {"message_id": "m1", "body": "b", "reply_all": True}}, CALLER)
    methods = [c["method"] for c in t.calls]
    if draft[1].get("ccRecipients"):
        assert answer["ok"] is True
        return
    assert refused(answer) == "writes.recipient"
    assert methods == ["POST", "DELETE"] and "/send" not in t.calls[-1]["url"]
    assert t.calls[1]["url"].endswith("/me/messages/draft-1")


# ----------------------------------------------------------------------------- Teams and files

def test_teams_send_and_channel_post_go_only_to_listed_ids(tmp_path):
    w = {"teams.send": {"chats": ["19:ok@thread.v2"]}, "teams.channel_post": {"channels": ["team-1/chan-1"]}}
    br, t = make_broker(tmp_path, scopes=SCOPES + ["ChannelMessage.Send"], writes=w)
    assert br.handle({"verb": "teams.send", "args": {"chat_id": "19:ok@thread.v2", "body": "hi"}}, CALLER)["ok"] is True
    assert refused(br.handle({"verb": "teams.send", "args": {"chat_id": "19:other@thread.v2", "body": "hi"}}, CALLER)) == "writes.chat"
    assert br.handle({"verb": "teams.channel_post", "args": {"team_id": "team-1", "channel_id": "chan-1", "body": "x"}},
                     CALLER)["ok"] is True
    assert refused(br.handle({"verb": "teams.channel_post", "args": {"team_id": "team-1", "channel_id": "chan-2", "body": "x"}},
                             CALLER)) == "writes.chat"
    assert len(t.calls) == 2


def _put(site="site-a", data=b"hello"):
    return {"verb": "files.put", "args": {"site_id": site, "path": "f.txt", "src": "f.txt",
                                          "sha256": hashlib.sha256(data).hexdigest()}}


def test_files_put_goes_only_to_listed_sites_and_under_the_size_limit(tmp_path):
    files = MemoryFiles({1001: {"f.txt": b"hello"}})
    br, t = make_broker(tmp_path, (201, {"id": "i"}, {}), scopes=SCOPES, files=files,
                        writes={"files.put": {"sites": ["site-a"], "max_bytes": 5}})
    assert br.handle(_put(), CALLER)["ok"] is True
    assert refused(br.handle(_put("site-b"), CALLER)) == "writes.site"
    files.outbox[1001]["f.txt"] = b"hello!"
    assert refused(br.handle(_put(data=b"hello!"), CALLER)) == "writes.size"
    assert len(t.calls) == 1


# ----------------------------------------------------------------------------- the hourly count

def test_the_hourly_cap_refuses_and_survives_a_restart(tmp_path):
    w = {"mail.send": {"to": ["*"], "max_per_hour": 2}}
    br, t = make_broker(tmp_path, scopes=SCOPES, writes=w)
    assert br.handle(send(["a@example.com"]), CALLER)["ok"] is True
    assert br.handle(send(["a@example.com"]), CALLER)["ok"] is True
    r = br.handle(send(["a@example.com"]), CALLER)
    assert refused(r) == "writes.rate" and "next is free at" in r["refusal"]["message"]
    again, t2 = make_broker(tmp_path, scopes=SCOPES, writes=w)          # a new broker process, same cache
    assert refused(again.handle(send(["a@example.com"]), CALLER)) == "writes.rate"
    assert t2.calls == [] and len(t.calls) == 2


def test_a_refused_write_is_not_counted(tmp_path):
    w = {"mail.send": {"to": ["*@example.com"], "max_per_hour": 1}}
    br, t = make_broker(tmp_path, scopes=SCOPES, writes=w)
    assert refused(br.handle(send(["x@evil.example.net"]), CALLER)) == "writes.recipient"
    assert br.handle(send(["a@example.com"]), CALLER)["ok"] is True


def test_the_count_is_per_verb(tmp_path):
    w = {"mail.send": {"to": ["*"], "max_per_hour": 1}, "mail.draft": {"max_per_hour": 1}}
    br, t = make_broker(tmp_path, (201, {"id": "d"}, {}), scopes=SCOPES, writes=w)
    assert br.handle(send(["a@example.com"]), CALLER)["ok"] is True
    assert br.handle({"verb": "mail.draft", "args": {"to": ["a@example.com"], "body": "b"}}, CALLER)["ok"] is True


def test_a_damaged_count_file_refuses_writes_rather_than_resetting(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={"mail.send": {"to": ["*"]}})
    (tmp_path / "state" / "cache" / "write-rates.json").write_text("{not json")
    assert refused(br.handle(send(["a@example.com"]), CALLER)) == "writes.rate"
    assert t.calls == []


def test_the_count_file_is_private(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={"mail.send": {"to": ["*"]}})
    br.handle(send(["a@example.com"]), CALLER)
    p = tmp_path / "state" / "cache" / "write-rates.json"
    assert p.stat().st_mode & 0o777 == 0o600
    assert list(json.loads(p.read_text())) == ["work mail.send"]


def test_a_failed_save_of_the_count_refuses_cleanly_and_never_blocks_the_next_write(tmp_path, monkeypatch):
    """A save that fails is a refusal (nothing ran), not "outcome unknown", and leaves no temp file."""
    import errno
    import m365_broker.writes as W
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={"mail.send": {"to": ["*"]}})
    real = W.os.fsync
    calls = {"n": 0}

    def full_disk(fd):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd)
    monkeypatch.setattr(W.os, "fsync", full_disk)
    r = br.handle(send(["a@example.com"]), CALLER)
    assert refused(r) == "writes.rate" and "can't be saved" in r["refusal"]["message"] and t.calls == []
    assert not list((tmp_path / "state" / "cache").glob("*.tmp"))
    assert br.handle(send(["a@example.com"]), CALLER)["ok"] is True


def test_a_refused_reply_whose_draft_cant_be_deleted_still_says_why_and_sends_nothing(tmp_path):
    """The DELETE's own error doesn't replace the refusal; the next step names the draft."""
    br, t = make_broker(tmp_path, _draft("x@evil.example.net"), (403, {"error": {"code": "ErrorAccessDenied"}}, {}),
                        scopes=SCOPES, writes={"mail.reply": {"to": ["*@example.com"]}})
    r = br.handle({"verb": "mail.reply", "args": {"message_id": "m1", "body": "b"}}, CALLER)
    assert refused(r) == "writes.recipient" and "Drafts" in r["refusal"]["next_step"]
    assert [c["method"] for c in t.calls] == ["POST", "DELETE"]


# ----------------------------------------------------------------------------- composing with a deployment hook

class _Hook(B.NoHook):
    pass


class _DecidingHook:
    decides_writes = True

    def __init__(self):
        self.seen = []

    def uids(self):
        return frozenset()

    def verbs(self):
        return {}

    def around(self, call, proceed):
        self.seen.append(call.verb)
        return proceed()


def test_a_hook_that_decides_writes_judges_profiles_with_no_writes_table(tmp_path):
    hook = _DecidingHook()
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={}, hook=hook)
    assert br.handle(send(["anyone@elsewhere.example"]), CALLER)["ok"] is True
    assert hook.seen == ["mail.send"] and len(t.calls) == 1


def test_a_hook_that_doesnt_declare_it_leaves_writes_off(tmp_path):
    br, t = make_broker(tmp_path, scopes=SCOPES, writes={}, hook=_Hook())
    assert refused(br.handle(send(["a@example.com"]), CALLER)) == "writes.off" and t.calls == []


def test_with_a_writes_table_both_the_table_and_a_deciding_hook_must_allow(tmp_path):
    hook = _DecidingHook()
    br, t = make_broker(tmp_path, scopes=SCOPES, writes=LIMITED, hook=hook)
    assert refused(br.handle(send(["x@evil.example.net"]), CALLER)) == "writes.recipient"
    assert hook.seen == [] and t.calls == []
    assert br.handle(send(["a@example.com"]), CALLER)["ok"] is True and hook.seen == ["mail.send"]
