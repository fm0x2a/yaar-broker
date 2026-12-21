"""Install-time checks that need root: there must be no path from an agent's uid to the broker's user,
or to any other user the broker lets in (a hook's uids).

    sudo /usr/lib/m365-broker/venv/bin/m365-broker-install-check /etc/m365-broker/config.toml

Checked for each agent uid under [callers]:
  * its groups include none that reach the broker or the machine (m365broker, docker, disk, lxd,
    libvirt, incus-admin, adm, root, sudo, wheel) or any other listed user's primary group;
  * `sudo -l -U <agent>` grants nothing at all (any rule lets it run as someone else);
  * no other listed user's home, shell start-up files, ssh folder or other start-up paths is writable
    by the agent, which could otherwise act as that user at their next login. Writability is put
    to the kernel as the agent itself (setpriv, then access(2) from this venv's python), so groups
    and ACLs count, not just mode bits; a symlink's target is tested too. A test that can't run
    fails the install.
The output is the install record; it exits 1 if anything is wrong."""
from __future__ import annotations

import grp
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path
from typing import Callable

from .config import load_config
from .serve import load_hook

REACHING_GROUPS = frozenset({"m365broker", "docker", "disk", "lxd", "libvirt", "incus-admin", "adm", "root", "sudo",
                             "wheel"})
START_UP_FILES = (".", ".profile", ".bash_profile", ".bash_login", ".bashrc", ".bash_logout", ".zshenv", ".zprofile",
                  ".zshrc", ".zlogin", ".pam_environment", ".config", ".config/fish", ".ssh", ".ssh/authorized_keys",
                  ".ssh/rc", ".ssh/config", ".local", ".local/bin", "bin", ".bash_aliases", ".bashrc.d",
                  ".config/systemd", ".config/systemd/user", ".gitconfig", ".config/git", ".config/git/config",
                  ".config/fish/config.fish", ".config/autostart", ".config/environment.d")

# Tested as the agent: access(2) on the path (it follows a symlink to its target). Not test(1): on a
# host whose /usr/bin/test is the uutils build, test -w ignores groups and ACLs.
_ACCESS = "import os, sys; sys.exit(0 if os.access(sys.argv[1], os.W_OK) else 1)"


class CheckFailed(Exception):
    """The as-agent test didn't give a yes or a no."""


def group_problems(agent: str, groups: set[str], other_groups: set[str]) -> list[str]:
    bad = sorted(groups & (REACHING_GROUPS | other_groups))
    return [f"{agent} is in group(s) {', '.join(bad)}, which reach the broker, the machine or another listed user"] if bad else []


def sudo_problems(agent: str, sudo_l: str) -> list[str]:
    """`sudo -l -U <agent>` output: any 'may run the following commands' section is a way to another uid."""
    lines = sudo_l.splitlines()
    for i, line in enumerate(lines):
        if "may run the following commands" in line:
            rules = "; ".join(x.strip() for x in lines[i + 1:] if x.strip())
            return [f"{agent} has sudo rules ({rules[:200]}); an agent must have none"]
    if "is not allowed to run sudo" in sudo_l:
        return []
    return [f"couldn't read {agent}'s sudo rules: {sudo_l.strip()[:200]!r}"]


def writable_by(st: os.stat_result, uid: int, gids: set[int]) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return st.st_uid == uid
    return st.st_uid == uid or bool(st.st_mode & 0o002) or (st.st_gid in gids and bool(st.st_mode & 0o020))


# Start-up folders whose every entry runs or is read at login: each entry is checked too.
START_UP_DIRS = (".bashrc.d", ".config/autostart", ".config/environment.d", ".config/systemd/user",
                 ".config/fish/conf.d", ".local/bin", "bin")


DIR_DEPTH = 3
MAX_HOPS = 40


def _walk(top: Path, listdir, lstat, depth: int) -> list[Path]:
    """Every entry under top, depth levels down, never through a symlink (as root)."""
    out: list[Path] = []
    try:
        names = sorted(listdir(top))
    except OSError:
        return out
    for n in names:
        p = top / n
        out.append(p)
        try:
            if depth > 1 and stat.S_ISDIR(lstat(p).st_mode):
                out += _walk(p, listdir, lstat, depth - 1)
        except OSError:
            pass
    return out


def _link_chain(p: Path, readlink, lstat) -> list[Path]:
    """Each hop of a symlink chain (as root), and every folder above each hop: the agent writing any
    of them could re-point the chain, create a missing path, or swap a folder link."""
    out: list[Path] = []
    cur = p
    for _ in range(MAX_HOPS):
        try:
            nxt = Path(os.path.normpath(cur.parent / readlink(cur)))
        except OSError:
            break
        out += [nxt, *nxt.parents]
        try:
            if not stat.S_ISLNK(lstat(nxt).st_mode):
                break
        except OSError:
            break                                   # missing: its folders above are already listed
        cur = nxt
    return list(dict.fromkeys(out))


def home_problems(owner: str, home: Path, agent: str, uid: int, gids: set[int],
                  lstat: Callable[[Path], os.stat_result] = os.lstat,
                  can_write: Callable[[Path], bool] | None = None,
                  listdir: Callable[[Path], list[str]] = os.listdir,
                  readlink: Callable[[Path], str] = os.readlink) -> list[str]:
    """can_write tests a path as the agent itself (it sees groups and ACLs); without it, mode bits are
    read. A symlink is followed here, as root, one hop at a time, and every folder on the way to each
    hop is tested as the agent: the agent may not be able to search the home the link sits in, and a
    hop, a missing path or a folder link it can change is as bad as a writable target. Start-up folders are walked DIR_DEPTH levels down."""
    paths: list[Path] = []
    for name in START_UP_FILES + tuple(n for n in START_UP_DIRS if n not in START_UP_FILES):
        paths.append(home / name)
    for name in START_UP_DIRS:
        paths += _walk(home / name, listdir, lstat, DIR_DEPTH)
    out = []
    for p in dict.fromkeys(paths):
        try:
            st = lstat(p)
        except FileNotFoundError:
            continue
        bad = writable_by(st, uid, gids)
        if not bad and can_write is not None:
            if stat.S_ISLNK(st.st_mode):
                tests = _link_chain(p, readlink, lstat)
            else:
                tests = [p]
            try:
                bad = any(can_write(t) for t in tests)
            except CheckFailed as e:
                out.append(f"{p} (user {owner}): couldn't test it as agent {agent} ({e}); fix the check and run it again")
                continue
        if bad:
            out.append(f"{p} (user {owner}) is writable by agent {agent}")
    return out


def as_agent(uid: int, gid: int, run=subprocess.run, python: str = sys.executable) -> Callable[[Path], bool]:
    """A writability test run as the agent (root drops to the agent's uid, gid and groups), so ACLs
    and every group the agent has count. Exit 0 is writable, 1 is not; anything else
    (setpriv or python missing, a timeout) is CheckFailed, never "not writable"."""
    def can_write(p: Path) -> bool:
        try:
            r = run(["setpriv", f"--reuid={uid}", f"--regid={gid}", "--init-groups", python, "-I", "-c", _ACCESS, str(p)],
                    capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError) as e:
            raise CheckFailed(type(e).__name__) from None
        if r.returncode not in (0, 1):
            raise CheckFailed(f"exit {r.returncode}")
        return r.returncode == 0
    return can_write


def _run_sudo_l(agent: str) -> str:
    r = subprocess.run(["sudo", "-n", "-l", "-U", agent], capture_output=True, text=True, timeout=30, check=False)
    return r.stdout + r.stderr


def problems(config_path: Path, *, run_sudo_l=_run_sudo_l, users=pwd.getpwuid, groups_of=os.getgrouplist,
             gname=lambda gid: grp.getgrgid(gid).gr_name, lstat=os.lstat, writable_as=as_agent) -> list[str]:
    cfg = load_config(config_path)
    others = [users(u) for u in sorted(load_hook(cfg).uids())]
    other_groups = {gname(o.pw_gid) for o in others}
    out = []
    for uid in sorted(cfg.callers):
        a = users(uid)
        gids = set(groups_of(a.pw_name, a.pw_gid))
        out += group_problems(a.pw_name, {gname(g) for g in gids} - {a.pw_name}, other_groups)
        out += sudo_problems(a.pw_name, run_sudo_l(a.pw_name))
        can_write = writable_as(uid, a.pw_gid) if writable_as else None
        for o in others:
            out += home_problems(o.pw_name, Path(o.pw_dir), a.pw_name, uid, gids, lstat, can_write)
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: sudo m365-broker-install-check <config.toml>", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("install_check reads every user's sudo rules and homes; run it as root", file=sys.stderr)
        return 2
    from .serve import unsafe_code
    writable = unsafe_code()
    if writable:
        print(f"install_check: refusing to run code that anyone but root can change: {writable[0]} "
              "(run the m365-broker-install-check script from the broker's venv)", file=sys.stderr)
        return 2
    found = problems(Path(argv[0]))
    print("\n".join(f"FAIL {p}" for p in found) or "OK: no path from an agent's uid to the broker or another listed user")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))


def cli() -> None:
    raise SystemExit(main(sys.argv[1:]))
