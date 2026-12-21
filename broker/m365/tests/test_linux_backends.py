"""m365-broker, Linux backends: the socket's caller check (SO_PEERCRED), confinement that never
follows a symlink, the store directory check, and the refusal to run code anyone but root can change."""

import importlib
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

import m365_broker as B

LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux backends")

channel = importlib.import_module("m365_broker.channel")
confine = importlib.import_module("m365_broker.confine")
custody = importlib.import_module("m365_broker.custody")
serve = importlib.import_module("m365_broker.serve")
preflight = importlib.import_module("m365_broker.preflight")


def _ask(path, payload: bytes):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.connect(path)
        c.sendall(payload)
        return json.loads(c.makefile("rb").readline())


def _serve_once(ch, handler):
    t = threading.Thread(target=ch.serve_one, args=(handler,), daemon=True)
    t.start()
    return t


@LINUX
def test_the_caller_is_the_kernels_answer_and_must_be_allowed(tmp_path):
    path = str(tmp_path / "b.sock")
    seen = []
    ok = channel.UnixSocketChannel.bind(path, frozenset({os.getuid()}))
    t = _serve_once(ok, lambda req, peer: seen.append(peer) or {"ok": True, "result": req["verb"]})
    assert _ask(path, b'{"verb": "whoami", "uid": 0}\n') == {"ok": True, "result": "whoami"}
    t.join(10)
    assert seen[0].uid == os.getuid() and seen[0].pid == os.getpid()       # from the kernel, not from the request
    ok.sock.close()

    shut = channel.UnixSocketChannel.bind(path, frozenset({os.getuid() + 1}))
    t = _serve_once(shut, lambda req, peer: pytest.fail("a refused caller must not reach the handler"))
    assert _ask(path, b'{"verb": "whoami"}\n')["refusal"]["rule"] == "channel.caller"
    t.join(10)
    shut.sock.close()


@LINUX
def test_the_socket_is_not_open_to_others_and_oversize_requests_are_refused(tmp_path):
    path = str(tmp_path / "b.sock")
    ch = channel.UnixSocketChannel.bind(path, frozenset({os.getuid()}))
    assert os.stat(path).st_mode & 0o007 == 0
    t = _serve_once(ch, lambda req, peer: {"ok": True})
    assert _ask(path, b"x" * (channel.MAX_REQUEST + 10))["refusal"]["rule"] == "channel.too_large"
    t.join(10)
    ch.sock.close()


ME = os.getuid()


@pytest.fixture
def box(tmp_path):
    root = tmp_path / "files"
    (root / str(ME) / "inbox").mkdir(parents=True)
    (root / str(ME) / "outbox").mkdir()
    (root / str(ME) / "outbox" / "in.txt").write_bytes(b"inside")
    (tmp_path / "secret.txt").write_bytes(b"outside")
    return root, confine.PosixConfinement(str(root))


@LINUX
@pytest.mark.parametrize("name", ["../secret.txt", "/etc/passwd", "a/../../secret.txt", "", "a\x00b", "x" * 256])
def test_a_name_outside_the_folder_is_refused(box, name):
    _, files = box
    with pytest.raises(B.Refusal):
        files.read_outbox(ME, name, 1024)
    with pytest.raises(B.Refusal):
        files.write_inbox(ME, name, b"x")


@LINUX
def test_no_symlink_is_followed_at_any_depth(box, tmp_path):
    root, files = box
    out = root / str(ME) / "outbox"
    (out / "link.txt").symlink_to(tmp_path / "secret.txt")
    (out / "dirlink").symlink_to(tmp_path)
    for name in ("link.txt", "dirlink/secret.txt"):
        with pytest.raises(B.Refusal, match="never follows a link"):
            files.read_outbox(ME, name, 1024)


@LINUX
def test_a_parent_swapped_for_a_link_mid_write_never_sends_the_write_outside(box, tmp_path, monkeypatch):
    """Swap the inbox for a link between the broker reaching it and
    writing the file. The write lands in the folder the broker holds open, never through the link."""
    root, files = box
    inbox, elsewhere = root / str(ME) / "inbox", tmp_path / "elsewhere"
    elsewhere.mkdir()
    real_token_hex = confine.secrets.token_hex

    def swap_then_name(n):
        inbox.rename(root / str(ME) / "moved")
        inbox.symlink_to(elsewhere)
        return real_token_hex(n)

    monkeypatch.setattr(confine.secrets, "token_hex", swap_then_name)
    files.write_inbox(ME, "planted.txt", b"x")
    assert list(elsewhere.iterdir()) == [] and (root / str(ME) / "moved" / "planted.txt").read_bytes() == b"x"
    monkeypatch.setattr(confine.secrets, "token_hex", real_token_hex)
    with pytest.raises(B.Refusal, match="never follows a link"):            # and once it is a link, it is refused
        files.write_inbox(ME, "again.txt", b"x")
    assert list(elsewhere.iterdir()) == []


@LINUX
def test_downloads_land_whole_readable_by_the_group_and_never_overwrite(box):
    root, files = box
    old = os.umask(0o077)
    try:
        assert files.write_inbox(ME, "new.bin", b"abc") == 3
    finally:
        os.umask(old)
    landed = root / str(ME) / "inbox" / "new.bin"
    assert landed.read_bytes() == b"abc" and landed.stat().st_mode & 0o777 == 0o640
    assert [p.name for p in landed.parent.iterdir()] == ["new.bin"]          # no temp file left behind
    with pytest.raises(B.Refusal, match="never overwrites"):
        files.write_inbox(ME, "new.bin", b"x")
    assert landed.read_bytes() == b"abc"
    with pytest.raises(B.Refusal, match="no folders"):
        files.write_inbox(ME, "sub/new.bin", b"x")


@LINUX
def test_outbox_files_are_read_only_if_the_callers_own_with_one_link(box):
    """A hard link isn't a symlink; the file must be the caller's, with no other name."""
    root, files = box
    out = root / str(ME) / "outbox"
    (out / "in.txt").chmod(0o640)
    files = confine.PosixConfinement(str(root), group=(out / "in.txt").stat().st_gid)
    assert files.read_outbox(ME, "in.txt", 1024) == b"inside"
    os.link(out / "in.txt", out / "second-name.txt")
    with pytest.raises(B.Refusal, match="no other links"):
        files.read_outbox(ME, "in.txt", 1024)
    os.unlink(out / "second-name.txt")
    (root / str(ME + 1) / "outbox").mkdir(parents=True)                 # another caller's outbox, holding ME's file
    (root / str(ME + 1) / "outbox" / "mine.txt").write_bytes(b"x")
    with pytest.raises(B.Refusal, match="caller owns"):
        files.read_outbox(ME + 1, "mine.txt", 1024)
    with pytest.raises(B.Refusal, match="limit"):
        files.read_outbox(ME, "in.txt", 3)
    (out / "in.txt").chmod(0o600)                                         # group read stripped
    with pytest.raises(B.Refusal, match="isn't readable by the broker") as e:
        files.read_outbox(ME, "in.txt", 1024)
    assert "chmod g+r" in e.value.next_step and "2750" in e.value.next_step
    (out / "in.txt").chmod(0o640)
    other_group = confine.PosixConfinement(str(root), group=(out / "in.txt").stat().st_gid + 1)   # setgid dropped: wrong group
    with pytest.raises(B.Refusal, match="isn't readable by the broker"):
        other_group.read_outbox(ME, "in.txt", 1024)
    os.mkfifo(out / "pipe")
    with pytest.raises(B.Refusal, match="regular file"):
        files.read_outbox(ME, "pipe", 1024)


@LINUX
def test_the_token_store_directory_must_be_private_to_the_brokers_user(tmp_path):
    d = tmp_path / "store"
    d.mkdir(mode=0o700)
    custody.check_private_dir(d)
    d.chmod(0o750)
    with pytest.raises(B.Refusal, match="0700"):
        custody.check_private_dir(d)
    d.chmod(0o700)
    with pytest.raises(B.Refusal):
        custody.check_private_dir(d, uid=os.getuid() + 1)
    link = tmp_path / "link"
    link.symlink_to(d)
    with pytest.raises(B.Refusal):
        custody.check_private_dir(link)


@LINUX
@pytest.mark.skipif(os.geteuid() == 0, reason="as root every file is root's")
def test_the_broker_refuses_code_that_anyone_but_root_can_change(tmp_path):
    pkg = tmp_path / "broker"
    pkg.mkdir()
    (pkg / "x.py").write_text("")
    assert set(serve.code_writers(pkg)) == {str(pkg), str(pkg / "x.py")}


@LINUX
def test_the_service_takes_its_socket_only_from_systemd(tmp_path):
    for env in ({}, {"LISTEN_PID": "1", "LISTEN_FDS": "1"}, {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2"}):
        with pytest.raises(B.Refusal, match="socket activation"):
            channel.UnixSocketChannel.from_systemd(frozenset({ME}), env)


@LINUX
def test_preflight_names_each_bad_setting_and_layout_fault(tmp_path):
    values = {"/proc/sys/fs/protected_hardlinks": "0\n", "/proc/sys/kernel/yama/ptrace_scope": "1\n"}
    problems = preflight.sysctl_problems(read=values.__getitem__)
    assert len(problems) == 1 and "protected_hardlinks is 0" in problems[0]
    state, files = tmp_path / "state", tmp_path / "files"
    for d, mode in ((state, 0o700), (files, 0o711), (files / "1001", 0o750),
                    (files / "1001" / "inbox", 0o2750), (files / "1001" / "outbox", 0o2750)):
        d.mkdir()
        d.chmod(mode)
    gid = state.stat().st_gid                       # what new folders here get (a setgid tmp dir may differ from ours)
    good = dict(broker_uid=ME, broker_gid=gid, agent_uids=[1001], name_of=lambda uid: "agent",
                gid_of={"m365a-1001": gid}.__getitem__)
    out = preflight.layout_problems(state, files, members=lambda g: {"agent"}, **good)
    assert out == [f"{files / '1001' / 'outbox'} must be owned by 1001:{gid}, is {ME}:{gid}"]
    (files / "1001" / "inbox").chmod(0o750)                               # setgid dropped
    state.chmod(0o711)                                                     # the state dir opened to others
    text = "\n".join(preflight.layout_problems(state, files, members=lambda g: {"agent", "other"}, **good))
    assert "must be mode 2750, is 750" in text and "must be mode 700, is 711" in text and "only member" in text
    assert f"must be owned by {ME}:{gid + 1}" in "\n".join(preflight.layout_problems(
        state, files, members=lambda g: {"agent"}, **{**good, "broker_gid": gid + 1}))    # the state dir's group is checked
    text = "\n".join(preflight.layout_problems(state, files, members=lambda g: {"agent"},
                                                **{**good, "gid_of": {}.__getitem__}))
    assert "group m365a-1001 is missing" in text


# ----------------------------------------------------------------------------- browser sign-in: the one-shot redirect listener

redirect = importlib.import_module("m365_broker.redirect")


def _get(port, target):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
        c.sendall(f"GET {target} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n".encode())
        data = b""
        while chunk := c.recv(4096):
            data += chunk
    return data.decode()


@LINUX
def test_the_listener_binds_loopback_only_and_takes_one_sign_in_result():
    lis = redirect.RedirectListener(0, timeout=10)
    assert lis.sock.getsockname()[0] == "127.0.0.1" and lis.redirect_uri == f"http://localhost:{lis.port}"
    got, replies = {}, []
    t = threading.Thread(target=lambda: got.update(lis.wait()))
    t.start()
    replies.append(_get(lis.port, "/favicon.ico"))                        # not the result: 404, keeps waiting
    replies.append(_get(lis.port, "/?code=abc&state=s1&other=dropped"))
    t.join(10)
    assert got == {"code": "abc", "state": "s1"}
    assert replies[0].startswith("HTTP/1.1 404") and "Signed in" in replies[1]
    with pytest.raises(OSError):                                          # one result, then it's closed
        socket.create_connection(("127.0.0.1", lis.port), timeout=2).close()


@LINUX
def test_the_listener_refuses_an_error_result_and_times_out():
    lis = redirect.RedirectListener(0, timeout=10)
    errors = []

    def run():
        try:
            lis.wait()
        except B.Refusal as r:
            errors.append(r.rule)
    t = threading.Thread(target=run)
    t.start()
    assert "Sign-in failed" in _get(lis.port, "/?error=access_denied&error_description=declined")
    t.join(10)
    assert errors == ["login.denied"]
    with pytest.raises(B.Refusal, match="in time"):
        redirect.RedirectListener(0, timeout=0.2).wait()


@LINUX
def test_login_with_listen_takes_the_redirect_on_the_port_it_bound(tmp_path, capsys):
    from test_broker import SIGNED_IN, FakeMsalApp, _desk, _login_config
    app, made = FakeMsalApp(result=SIGNED_IN), []

    def factory(port):
        lis = redirect.RedirectListener(port, timeout=10)
        made.append(lis)
        threading.Thread(target=lambda: _get(lis.port, "/?code=abc&state=s1"), daemon=True).start()
        return lis
    cfg_path = _login_config(tmp_path)
    assert importlib.import_module("m365_broker.login").main(
        ["work", "--listen"], signin=_desk(tmp_path, app, cfg_path), config=cfg_path,
        listener_factory=factory, code_check=lambda: []) == 0
    assert app.redirect_uri == f"http://localhost:{made[0].port}" and app.exchanged == {"code": "abc", "state": "s1"}


# ----------------------------------------------------------------------------- the serve loop, the code check, the unit, the inbox

def _serve(tmp_path, n):
    """A channel on a scratch socket serving n connections in a thread; returns (path, thread)."""
    path = str(tmp_path / "b.sock")
    ch = channel.UnixSocketChannel.bind(path, frozenset({os.getuid()}))
    t = threading.Thread(target=lambda: [ch.serve_one(lambda req, peer: {"ok": True, "result": req.get("n")}) for _ in range(n)],
                         daemon=True)
    t.start()
    return path, t


def _send_raw(path, payload, *, close_early=False):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(path)
        try:
            s.sendall(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass    # the broker may answer (busy, not a caller) and close before reading it all: read that answer
        if close_early:
            return None
        return s.makefile("rb").readline()


@LINUX
@pytest.mark.parametrize("bad", ["hang_up", "deep", "slow"])
def test_one_misbehaving_caller_never_stops_the_broker_for_the_next(tmp_path, bad, monkeypatch):
    """(a) a caller that hangs up, (b) a deeply nested request, (c) a request that
    trickles in; each ends only its own connection, and the next caller is answered."""
    monkeypatch.setattr(channel, "REQUEST_DEADLINE_S", 1.0)
    path, t = _serve(tmp_path, 2)
    if bad == "hang_up":
        _send_raw(path, b'{"n": 0}\n', close_early=True)
    elif bad == "deep":
        assert b"channel.json" in _send_raw(path, b"[" * 200000 + b"]" * 200000 + b"\n")
    else:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow:
            slow.settimeout(5)                              # the 1 s deadline answers well inside this
            slow.connect(path)
            slow.sendall(b"{")
            assert b"channel.slow" in slow.makefile("rb").readline()
    assert json.loads(_send_raw(path, b'{"n": 7}\n')) == {"ok": True, "result": 7}
    t.join(10)
    assert not t.is_alive()


@LINUX
def test_the_code_check_counts_a_symlinks_owner_not_its_mode(tmp_path):
    """Every venv has symlinks (mode 0777); only their owner means anything."""
    import stat as st_
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("")
    (tmp_path / "pkg" / "python").symlink_to("/usr/bin/python3")
    modes = {"pkg": (0, st_.S_IFDIR | 0o755), "mod.py": (0, st_.S_IFREG | 0o644), "python": (0, st_.S_IFLNK | 0o777)}

    class St:
        def __init__(self, uid, mode):
            self.st_uid, self.st_mode = uid, mode
    real = serve.Path.lstat
    try:
        serve.Path.lstat = lambda p: St(*modes[p.name])
        assert serve.code_writers(tmp_path / "pkg") == []
        modes["python"] = (1001, st_.S_IFLNK | 0o777)
        modes["mod.py"] = (0, st_.S_IFREG | 0o664)
        assert sorted(Path(p).name for p in serve.code_writers(tmp_path / "pkg")) == ["mod.py", "python"]
    finally:
        serve.Path.lstat = real


@LINUX
def test_the_working_directory_on_the_import_path_is_checked(tmp_path, monkeypatch):
    """Python -m puts the working directory first on sys.path."""
    (tmp_path / "msal.py").write_text("")
    monkeypatch.chdir(tmp_path)
    found = serve.import_path_writers(["", str(tmp_path / "absent")])
    assert str(tmp_path / "msal.py") in found


def test_the_unit_runs_with_a_safe_path_a_memory_cap_and_no_configuration_directory():
    unit = (Path(__file__).resolve().parents[1] / "systemd" / "m365-broker.service").read_text()
    lines = [x for x in unit.splitlines() if not x.startswith("#")]
    assert any(x.startswith("ExecStart=") and " -I -m m365_broker.serve " in x for x in lines)
    assert "MemoryMax=2G" in lines and "StateDirectoryMode=0700" in lines
    assert "ReadWritePaths=/var/lib/m365-broker-files" in lines
    assert not [x for x in lines if x.startswith("ConfigurationDirectory")]


@LINUX
def test_the_inbox_refuses_a_download_past_its_quota(tmp_path):
    """One agent can't fill the broker's disk."""
    (tmp_path / str(ME) / "inbox").mkdir(parents=True)
    box = confine.PosixConfinement(str(tmp_path), inbox_quota=10)
    assert box.write_inbox(ME, "a.txt", b"123456") == 6
    with pytest.raises(B.Refusal) as e:
        box.write_inbox(ME, "b.txt", b"12345")
    assert e.value.rule == "files.inbox_full" and sorted(os.listdir(tmp_path / str(ME) / "inbox")) == ["a.txt"]


# ----------------------------------------------------------------------------- further checks

def _serving(tmp_path, monkeypatch, deadline=5.0):
    monkeypatch.setattr(channel, "REQUEST_DEADLINE_S", deadline)
    path = str(tmp_path / "b.sock")
    ch = channel.UnixSocketChannel.bind(path, frozenset({os.getuid()}))

    def loop():
        while True:
            try:
                ch.serve_one(lambda req, peer: {"ok": True, "result": req.get("n")})
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return path, ch


def _stop(ch):
    """shutdown wakes the serving thread's accept(); close alone may leave it blocked on an fd number
    the next test's socket reuses."""
    try:
        ch.sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    ch.sock.close()


def _idle(path, n):
    out = []
    for _ in range(n):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        out.append(s)
    time.sleep(0.2)
    return out


@LINUX
def test_idle_connections_never_hold_up_a_request_behind_them(tmp_path, monkeypatch):
    """Three silent connections, then a real request, answered at once."""
    path, ch = _serving(tmp_path, monkeypatch)
    idle = _idle(path, 3)
    try:
        start = time.monotonic()
        assert json.loads(_send_raw(path, b'{"n": 5}\n')) == {"ok": True, "result": 5}
        assert time.monotonic() - start < 2.0
    finally:
        for s in idle:
            s.close()
        _stop(ch)


@LINUX
def test_a_uid_past_its_open_connection_cap_is_refused_at_once(tmp_path, monkeypatch):
    path, ch = _serving(tmp_path, monkeypatch)
    idle = _idle(path, channel.MAX_PER_UID)
    try:
        start = time.monotonic()
        assert b"channel.busy" in _send_raw(path, b'{"n": 5}\n') and time.monotonic() - start < 2.0
        for s in idle:                                  # once they close, the uid is served again
            s.close()
        for _ in range(100):
            if not ch._open:
                break
            time.sleep(0.02)
        assert json.loads(_send_raw(path, b'{"n": 6}\n')) == {"ok": True, "result": 6}
    finally:
        for s in idle:
            s.close()
        _stop(ch)


@LINUX
def test_the_broker_removes_old_inbox_files_so_the_quota_is_never_a_lifetime_cap(tmp_path):
    inbox = tmp_path / str(ME) / "inbox"
    inbox.mkdir(parents=True)
    box = confine.PosixConfinement(str(tmp_path), inbox_quota=10)
    assert box.write_inbox(ME, "old.txt", b"123456") == 6
    with pytest.raises(B.Refusal) as e:
        box.write_inbox(ME, "new.txt", b"12345")
    assert "after 7 days" in e.value.next_step
    eight_days = time.time() - 8 * 86400
    os.utime(inbox / "old.txt", (eight_days, eight_days))
    assert box.write_inbox(ME, "new.txt", b"12345") == 5 and sorted(os.listdir(inbox)) == ["new.txt"]


@LINUX
def test_the_listener_answers_400_to_another_sign_ins_result_and_keeps_waiting():
    """Another local process can't hand in its own code or end the sign-in."""
    lis = redirect.RedirectListener(0, timeout=10)
    got = {}
    t = threading.Thread(target=lambda: got.update(lis.wait("s1")))
    t.start()
    assert _get(lis.port, "/?code=evil&state=other").startswith("HTTP/1.1 400")
    assert _get(lis.port, "/?error=access_denied&state=other").startswith("HTTP/1.1 400")
    assert "Signed in" in _get(lis.port, "/?code=abc&state=s1")
    t.join(10)
    assert got == {"code": "abc", "state": "s1"}


@LINUX
def test_the_listener_has_one_overall_deadline_a_silent_client_cant_stretch():
    lis = redirect.RedirectListener(0, timeout=1.0)
    errors = []

    def run():
        try:
            lis.wait("s1")
        except B.Refusal as r:
            errors.append(r.rule)
    t = threading.Thread(target=run)
    start = time.monotonic()
    t.start()
    with socket.create_connection(("127.0.0.1", lis.port)):
        t.join(5)
    assert errors == ["login.timeout"] and time.monotonic() - start < 3.0


@LINUX
def test_a_request_that_cant_get_the_handler_in_time_is_refused_with_nothing_done(tmp_path, monkeypatch):
    """The wait for the handler is bounded, so the broker's answer time is too."""
    monkeypatch.setattr(channel, "HANDLER_WAIT_S", 0.3)
    path = str(tmp_path / "b.sock")
    ch = channel.UnixSocketChannel.bind(path, frozenset({os.getuid()}))
    ch._uid_lock(os.getuid()).acquire()             # this uid's earlier request still runs
    try:
        t = threading.Thread(target=lambda: ch.serve_one(lambda req, peer: pytest.fail("must not run")), daemon=True)
        t.start()
        out = _send_raw(path, b'{"n": 1}\n')
        assert b"channel.busy" in out and b"nothing was done" in out
    finally:
        ch._uid_lock(os.getuid()).release()
        _stop(ch)


# ----------------------------------------------------------------------------- further checks

@LINUX
def test_another_uids_requests_never_wait_for_a_busy_uid(tmp_path, monkeypatch):
    """One uid's slow calls never hold up another uid's requests."""
    monkeypatch.setattr(channel, "HANDLER_WAIT_S", 0.5)
    path, ch = _serving(tmp_path, monkeypatch)
    busy = ch._uid_lock(os.getuid() + 1)
    busy.acquire()                                  # another uid's request is running
    try:
        start = time.monotonic()
        assert json.loads(_send_raw(path, b'{"n": 3}\n')) == {"ok": True, "result": 3}
        assert time.monotonic() - start < 0.5
    finally:
        busy.release()
        _stop(ch)


@LINUX
def test_a_thread_that_cant_start_refuses_that_request_and_the_broker_carries_on(tmp_path, monkeypatch):
    path, ch = _serving(tmp_path, monkeypatch)
    real, failed = threading.Thread.start, []

    def start(self):
        if getattr(self, "_target", None) == ch._serve_conn and not failed:
            failed.append(1)
            raise RuntimeError("can't start new thread")
        return real(self)
    monkeypatch.setattr(threading.Thread, "start", start)
    try:
        assert b"channel.busy" in _send_raw(path, b'{"n": 1}\n')
        assert json.loads(_send_raw(path, b'{"n": 2}\n')) == {"ok": True, "result": 2}
        for _ in range(100):                        # the worker counts itself out just after it answers
            if not ch._open.get(os.getuid()):
                break
            time.sleep(0.02)
        assert not ch._open.get(os.getuid())
    finally:
        _stop(ch)


@LINUX
def test_the_listener_ends_only_on_this_sign_ins_single_state_and_cuts_a_trickle():
    lis = redirect.RedirectListener(0, timeout=10)
    got = {}
    t = threading.Thread(target=lambda: got.update(lis.wait("s1")))
    start = time.monotonic()
    t.start()
    assert _get(lis.port, "/?code=x&state=a&state=b").startswith("HTTP/1.1 400")
    assert _get(lis.port, "/?error=x&state=s1&state=s1").startswith("HTTP/1.1 400")
    slow = socket.create_connection(("127.0.0.1", lis.port))

    def trickle():
        try:
            for ch_ in b"GET /?code=evil":
                slow.sendall(bytes([ch_]))
                time.sleep(0.4)
        except OSError:
            pass
    threading.Thread(target=trickle, daemon=True).start()
    time.sleep(0.2)
    assert "Signed in" in _get(lis.port, "/?code=abc&state=s1")
    t.join(10)
    slow.close()
    assert got == {"code": "abc", "state": "s1"} and time.monotonic() - start < 6.0


@LINUX
def test_a_malformed_request_or_a_reset_ends_only_that_connection_not_the_sign_in():
    lis = redirect.RedirectListener(0, timeout=10)
    got = {}
    t = threading.Thread(target=lambda: got.update(lis.wait("s1")))
    t.start()
    with socket.create_connection(("127.0.0.1", lis.port), timeout=5) as c:
        c.sendall(b"GET //[zz/?a=1 HTTP/1.1\r\n\r\n")
        c.recv(100)
    import struct
    c = socket.create_connection(("127.0.0.1", lis.port), timeout=5)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.sendall(b"GET /favicon.ico HTTP/1.1\r\n\r\n")
    c.close()                                                   # a reset, not a clean close
    assert "Signed in" in _get(lis.port, "/?code=abc&state=s1")
    t.join(10)
    assert got == {"code": "abc", "state": "s1"}
