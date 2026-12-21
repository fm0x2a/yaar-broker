"""install.sh run for real, twice, in a temp root (M365_INSTALL_ROOT), with tests/fakehost.py standing in for the
user and owner commands. The root-level run in a container, with the full deployment, is a separate check
kept outside this package."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
SCRIPT = PKG / "install" / "install.sh"
FAKES = ("useradd", "groupadd", "usermod", "getent", "id", "chown", "install", "stat", "mv", "systemctl", "python3")

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the install script is for Linux hosts")


@pytest.fixture
def host(tmp_path):
    if not shutil.which("openssl"):
        pytest.fail("openssl is needed: the install script makes the broker's key with it")
    root, bin_ = tmp_path / "root", tmp_path / "bin"
    root.mkdir()
    bin_.mkdir()
    for name in FAKES:
        f = bin_ / name
        f.write_text(f"#!/bin/sh\nexec {sys.executable} {HERE / 'fakehost.py'} {name} \"$@\"\n")
        f.chmod(0o755)
    for d in ("etc", "usr/lib", "var/lib", "etc/systemd/system", "run/systemd/system"):
        (root / d).mkdir(parents=True, exist_ok=True)
    src = tmp_path / "src"
    shutil.copytree(PKG.parent, src / "broker", ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.egg-info"))
    sha = _commit(src)
    (tmp_path / "t").mkdir()
    env = dict(os.environ, M365_INSTALL_ROOT=str(root), FAKEHOST_PYTHON=sys.executable, TMPDIR=str(tmp_path / "t"),
               PATH=f"{bin_}:{os.environ['PATH']}")

    def run(*extra, sha=sha, src=src):
        return subprocess.run(["bash", str(SCRIPT), "--src", str(src), "--sha", sha, "--caller", "m365c-alice",
                               "--create-caller", *extra], env=env, capture_output=True, text=True, timeout=180)
    run.src, run.sha, run.env = src, sha, env

    def db():
        return json.loads((root / ".fakehost.json").read_text())

    return root, run, db


GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"]


def _commit(src: Path) -> str:
    subprocess.run(GIT + ["init", "-q", str(src)], check=True)
    subprocess.run(GIT + ["-C", str(src), "add", "-A"], check=True)
    subprocess.run(GIT + ["-C", str(src), "commit", "-q", "-m", "reviewed"], check=True)
    return subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_install_twice_in_a_temp_root_is_idempotent_and_keeps_the_key(host):
    root, run, db = host
    first = run()
    assert first.returncode == 0, first.stdout + first.stderr
    key, cert = root / "etc/m365-broker/broker-cert.key", root / "etc/m365-broker/broker-cert.pem"
    k1, c1 = _sha(key), _sha(cert)
    owners = db()["owners"]
    uid = db()["users"]["m365c-alice"]["uid"]
    assert owners[str(key)] == "root:m365broker" and oct(key.stat().st_mode & 0o777) == "0o640"
    assert owners[str(root / f"var/lib/m365-broker-files/{uid}/outbox")] == "m365c-alice:m365broker"
    assert oct((root / f"var/lib/m365-broker-files/{uid}/inbox").stat().st_mode & 0o7777) == "0o2750"
    assert db()["groups"][f"m365a-{uid}"]["members"] == ["m365c-alice"]
    assert "thumbprint sha1" in first.stdout and "upload" in first.stdout
    pkgs = next(l for l in first.stdout.splitlines() if l.startswith("packages")).split()[1:]
    assert pkgs[0] == "m365" and len(pkgs) >= 2                                      # every broker package found, core first

    second = run()
    assert second.returncode == 0, second.stdout + second.stderr
    assert "key and certificate exist and match, kept" in second.stdout
    assert (_sha(key), _sha(cert)) == (k1, c1)
    d = db()
    assert sorted(d["users"]) == ["m365broker", "m365c-alice", "root"]                 # nobody made twice
    assert d["groups"][f"m365a-{uid}"]["members"] == ["m365c-alice"]
    assert d["groups"]["m365broker-clients"]["members"] == ["m365c-alice"]
    assert [c for c in d["log"] if c[0] == "useradd"].__len__() == 2                  # both on the first run only
    assert not (root / "usr/lib/m365-broker/venv.prev").exists()


def test_a_dry_run_on_a_fresh_root_makes_nothing(host):
    root, run, db = host
    r = run("--dry-run")
    assert r.returncode == 0, r.stderr
    assert not (root / "etc/m365-broker").exists() and not (root / "var/lib/m365-broker").exists()
    assert "m365broker" not in db()["users"]


def test_a_kept_key_without_its_certificate_or_a_symlinked_key_stops_the_install(host, tmp_path):
    root, run, db = host
    assert run().returncode == 0
    cert = root / "etc/m365-broker/broker-cert.pem"
    key = root / "etc/m365-broker/broker-cert.key"
    k1 = _sha(key)
    cert.rename(tmp_path / "cert.away")
    r = run()
    assert r.returncode != 0 and "not making a new key over a kept one" in r.stderr and _sha(key) == k1
    (tmp_path / "cert.away").rename(cert)
    key.rename(tmp_path / "key.away")
    key.symlink_to(tmp_path / "key.away")
    r = run()
    assert r.returncode != 0 and "is a link" in r.stderr


def test_the_temp_root_must_be_absolute_and_not_slash(host):
    root, run, db = host
    for bad in ("relative/dir", "/"):
        r = subprocess.run(["bash", str(SCRIPT)], env=dict(os.environ, M365_INSTALL_ROOT=bad), capture_output=True, text=True)
        assert r.returncode == 2 and "M365_INSTALL_ROOT" in r.stderr


# ---- further checks

def test_the_install_builds_only_the_reviewed_commit_from_a_git_directory_nobody_else_can_change(host, tmp_path):
    """--sha must be HEAD; a tree git can't answer for is refused, not installed unchecked; .git must be
    root's alone (the test's own user stands in for root); the build is an export of the sha, so a change in the
    working tree never reaches it."""
    root, run, db = host
    r = run(sha="0" * 40)
    assert r.returncode != 0 and "not the reviewed" in r.stderr
    r = run(sha="abc")
    assert r.returncode != 0 and "full 40-character commit" in r.stderr
    plain = tmp_path / "plain"
    shutil.copytree(run.src / "broker", plain / "broker")
    r = run(src=plain)
    assert r.returncode != 0 and "not a git clone" in r.stderr and not (root / "etc/m365-broker").exists()
    head = run.src / ".git" / "HEAD"
    head.chmod(0o664)
    r = run()
    assert r.returncode != 0 and "not root's alone" in r.stderr and not (root / "etc/m365-broker").exists()
    head.chmod(0o644)
    (run.src / "broker" / "m365" / "install" / "requirements.txt").write_text("# changed after review\n")
    planted = run.src / "broker" / "m365zz"
    planted.mkdir()
    (planted / "pyproject.toml").write_text("[project]\nname = 'planted'\n")
    r = run()
    assert r.returncode == 0, r.stdout + r.stderr
    pkgs = next(l for l in r.stdout.splitlines() if l.startswith("packages")).split()[1:]
    assert "m365zz" not in pkgs and "--require-hashes" in json.dumps(db()["log"])
    reads = [c[1] for c in db()["log"] if c[0] == "requirements-read"]
    assert reads and all("--hash=sha256:" in t and "changed after review" not in t for t in reads)
    assert not list((tmp_path / "t").iterdir())                                       # the export is removed


def test_a_dangling_link_at_the_key_name_stops_the_install_and_nothing_is_written_through_it(host, tmp_path):
    """A link at the key's name stops the install whatever it points at."""
    root, run, db = host
    etc = root / "etc/m365-broker"
    etc.mkdir(parents=True)
    target = tmp_path / "elsewhere.key"
    (etc / "broker-cert.key").symlink_to(target)
    r = run()
    assert r.returncode != 0 and "is a link" in r.stderr and not target.exists()


SAFE = PKG / "install" / "safe_dir.py"


def _safe(path, mode="0750", env=None):
    return subprocess.run([sys.executable, "-I", str(SAFE), str(path), str(os.geteuid()), str(os.getegid()), mode, "a:b"],
                          capture_output=True, text=True, env=env or dict(os.environ, M365_INSTALL_ROOT="/x"))


def test_safe_dir_follows_no_link_on_the_way_or_at_the_end_and_changes_the_directory_itself(tmp_path):
    """Owner and mode change through a descriptor; a link anywhere is refused and its target untouched."""
    victim = tmp_path / "victim"
    victim.mkdir(mode=0o755)
    base = tmp_path / "base"
    base.mkdir()
    (base / "cache").symlink_to(victim)
    r = _safe(base / "cache", "0700")
    assert r.returncode == 1 and "is a link or not a directory" in r.stderr and oct(victim.stat().st_mode & 0o777) == "0o755"
    (base / "parent").symlink_to(victim)
    r = _safe(base / "parent" / "inbox", "0700")
    assert r.returncode == 1 and not (victim / "inbox").exists()
    (base / "file").write_text("x")
    assert _safe(base / "file").returncode == 1
    r = _safe(base / "new", "2750")
    assert r.returncode == 0 and f"OWNER {base / 'new'} a:b" in r.stdout
    assert oct((base / "new").stat().st_mode & 0o7777) in ("0o2750", "0o750")          # setgid kept where the group allows
    assert _safe(f"{base}/../base/x").returncode == 2


def test_the_temp_root_needs_an_unprivileged_run_and_the_script_says_so(host):
    root, run, db = host
    text = SCRIPT.read_text()
    assert '[ -n "$R" ] && [ "$EUID" = 0 ]' in text                                    # can't be root in the suite; read


# ---- further checks

def _git(src, *args):
    return subprocess.run(GIT + ["-C", str(src), *args], check=True, capture_output=True, text=True).stdout.strip()


def test_a_replace_ref_or_borrowed_objects_in_the_clone_stop_the_install(host):
    """Either makes the reviewed sha export other bytes; the install refuses the clone."""
    root, run, db = host
    req = "broker/m365/install/requirements.txt"
    blob = _git(run.src, "rev-parse", f"HEAD:{req}")
    forged = subprocess.run(["git", "-C", str(run.src), "hash-object", "-w", "--stdin"], input="evil==1\n",
                            capture_output=True, text=True, check=True).stdout.strip()
    _git(run.src, "replace", blob, forged)
    r = run()
    assert r.returncode != 0 and "refs/replace/" in r.stderr and not (root / "etc/m365-broker").exists()
    _git(run.src, "replace", "-d", blob)
    alt = run.src / ".git" / "objects" / "info" / "alternates"
    alt.write_text("/elsewhere/objects\n")
    r = run()
    assert r.returncode != 0 and "objects/info/alternates" in r.stderr
    alt.unlink()
    assert run().returncode == 0


def test_the_export_must_match_the_tree_file_for_file(host):
    """A committed link, or an attribute that rewrites a file at export, stops the install."""
    root, run, db = host
    link = run.src / "broker" / "m365" / "install" / "outside.txt"
    link.symlink_to("/etc/hostname")
    _git(run.src, "add", "-A")
    _git(run.src, "commit", "-q", "-m", "a link")
    r = run(sha=_git(run.src, "rev-parse", "HEAD"))
    assert r.returncode != 0 and "only regular files" in r.stderr
    link.unlink()
    (run.src / "broker" / ".gitattributes").write_text("m365/README.md export-subst\n")
    with open(run.src / "broker" / "m365" / "README.md", "a") as f:
        f.write("\n$Format:%H$\n")
    _git(run.src, "add", "-A")
    _git(run.src, "commit", "-q", "-m", "export-subst")
    r = run(sha=_git(run.src, "rev-parse", "HEAD"))
    assert r.returncode != 0 and "differs from its blob" in r.stderr


def test_the_core_package_comes_from_the_export_not_the_working_tree(host):
    """An edit to the core package after the reviewed commit never reaches the venv."""
    root, run, db = host
    init = run.src / "broker" / "m365" / "src" / "m365_broker" / "__init__.py"
    init.write_text(init.read_text() + "\nEDITED_AFTER_REVIEW = True\n")
    r = run()
    assert r.returncode == 0, r.stdout + r.stderr
    installed = [c[1] for c in db()["log"] if c[0] == "core-installed"]
    assert installed and all("EDITED_AFTER_REVIEW" not in t for t in installed)


def test_config_is_read_through_no_link_and_copied_root_broker_0640(host, tmp_path):
    """--config is read once through a descriptor; a link at it is refused."""
    root, run, db = host
    conf = tmp_path / "conf" / "config.toml"
    conf.parent.mkdir()
    conf.write_text("# a config\n")
    r = run("--config", str(conf))
    assert r.returncode == 0, r.stdout + r.stderr
    dest = root / "etc/m365-broker/config.toml"
    assert dest.read_text() == "# a config\n" and oct(dest.stat().st_mode & 0o777) == "0o640"
    assert db()["owners"][str(dest)] == "root:m365broker" and "install_check       clean" in r.stdout
    other = tmp_path / "conf" / "other.toml"
    other.write_text("# not this one\n")
    swapped = tmp_path / "conf" / "swapped.toml"
    swapped.symlink_to(other)
    r = run("--config", str(swapped))
    assert r.returncode != 0 and "is a link" in r.stderr and dest.read_text() == "# a config\n"


def test_only_the_reviewed_copy_of_the_script_runs(host, tmp_path):
    """The script compares itself with its blob at --sha."""
    root, run, db = host
    copy = tmp_path / "install.sh"
    copy.write_text(SCRIPT.read_text() + "\n# changed\n")
    r = subprocess.run(["bash", str(copy), "--src", str(run.src), "--sha", run.sha, "--caller", "m365c-alice", "--create-caller"],
                       env=run.env, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "not broker/m365/install/install.sh at" in r.stderr


def test_notify_makes_the_client_state_root_broker_0640_once_and_keeps_it(host):
    """256 bits or more, made at install, root's file, read by the broker's group only."""
    root, run, db = host
    first = run("--notify")
    assert first.returncode == 0, first.stdout + first.stderr
    f = root / "etc/m365-broker/notify-client-state"
    value = f.read_text().strip()
    assert len(value) == 64 and db()["owners"][str(f)] == "root:m365broker" and oct(f.stat().st_mode & 0o777) == "0o640"
    assert value not in first.stdout + first.stderr                                   # never printed
    again = run("--notify")
    assert again.returncode == 0 and "clientState exists, kept" in again.stdout and f.read_text().strip() == value
    f.chmod(0o644)
    assert run("--notify").returncode != 0                                           # a kept one with the wrong mode stops it
    f.unlink()
    f.symlink_to(root / "etc/m365-broker/broker-cert.pem")
    r = run("--notify")
    assert r.returncode != 0 and "is a link" in r.stderr
