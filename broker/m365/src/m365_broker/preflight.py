"""Start-time checks that the OS gives the boundary the broker relies on: kernel settings that stop
hard-link and ptrace tricks, and the owners and modes of the files layout. Each returns problems as
plain sentences; serve refuses to start on any. Checks that need root (the agents' groups, sudo rules) belong to the install script."""
from __future__ import annotations

import grp
import os
import pwd
import stat
from pathlib import Path


def sysctl_problems(read=lambda p: Path(p).read_text()) -> list[str]:
    out = []
    for path, least, why in (("/proc/sys/fs/protected_hardlinks", 1, "an agent could hard-link files it can't read into its outbox"),
                             ("/proc/sys/kernel/yama/ptrace_scope", 1, "an agent's process could trace others of the same kind")):
        try:
            value = int(read(path).strip())
        except (OSError, ValueError):
            out.append(f"{path} is unreadable; {why}")
            continue
        if value < least:
            out.append(f"{path} is {value}, needs >= {least}: {why}")
    return out


def _check(path: Path, uid: int, gid: int | None, mode: int, what: str) -> list[str]:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return [f"{path} is missing ({what}); the install script creates it"]
    out = []
    if not stat.S_ISDIR(st.st_mode):
        out.append(f"{path} is not a real directory")
    if st.st_uid != uid or (gid is not None and st.st_gid != gid):
        out.append(f"{path} must be owned by {uid}:{gid if gid is not None else '*'}, is {st.st_uid}:{st.st_gid}")
    if stat.S_IMODE(st.st_mode) != mode:
        out.append(f"{path} must be mode {mode:o}, is {stat.S_IMODE(st.st_mode):o}")
    return out


def group_members(gid: int) -> set[str]:
    """Everyone in a group: its listed members and everyone whose primary group it is."""
    return set(grp.getgrgid(gid).gr_mem) | {p.pw_name for p in pwd.getpwall() if p.pw_gid == gid}


def agent_group(uid: int) -> str:
    return f"m365a-{uid}"


def _gid(name: str, lookup) -> int | None:
    try:
        return lookup(name)
    except KeyError:
        return None


def layout_problems(state_dir: Path, root: Path, broker_uid: int, broker_gid: int, agent_uids, *,
                    members=group_members, name_of=lambda uid: pwd.getpwuid(uid).pw_name,
                    gid_of=lambda name: grp.getgrnam(name).gr_gid) -> list[str]:
    """The files layout (README, "Files"):
        <state_dir>                m365broker:m365broker   0700   (cache/ inside, checked by custody)
        <root>                     m365broker:*            0711   (outside state_dir)
        <root>/<uid>               m365broker:m365a-<uid>  0750
        <root>/<uid>/inbox         m365broker:m365a-<uid>  2750   setgid: downloads take the agent's group
        <root>/<uid>/outbox        <uid>:m365broker        2750   setgid: uploads take the broker's group
    m365a-<uid> is a group for that one agent, so no other user can read its downloads."""
    out = _check(state_dir, broker_uid, broker_gid, 0o700, "the state directory")
    out += _check(root, broker_uid, None, 0o711, "the files root")
    for uid in sorted(agent_uids):
        base, group = root / str(uid), agent_group(uid)
        gid = _gid(group, gid_of)
        if gid is None:
            out.append(f"group {group} is missing; the install script creates it with uid {uid}'s user as its only member")
        elif members(gid) != {name_of(uid)}:
            out.append(f"group {group} must have uid {uid}'s user as its only member, has {sorted(members(gid))}")
        out += _check(base, broker_uid, gid, 0o750, f"uid {uid}'s folder")
        out += _check(base / "inbox", broker_uid, gid, 0o2750, f"uid {uid}'s inbox")
        out += _check(base / "outbox", uid, broker_gid, 0o2750, f"uid {uid}'s outbox")
    return out


def _file_problems(st: os.stat_result, path: Path, want: int | None, what: str, broker_gid: int, root: int) -> list[str]:
    """One stat (an lstat of the name, or an fstat of the open descriptor) against the key or certificate rules."""
    if stat.S_ISLNK(st.st_mode):
        return [f"{path} is a symlink ({what} must be a real file)"]
    if not stat.S_ISREG(st.st_mode):
        return [f"{path} is not a regular file ({what})"]
    out = []
    if st.st_nlink != 1:
        out.append(f"{path} has {st.st_nlink} links ({what} must have one)")
    mode = stat.S_IMODE(st.st_mode)
    if want is not None:
        if st.st_uid != root or st.st_gid != broker_gid:
            out.append(f"{path} must be owned by {root}:{broker_gid}, is {st.st_uid}:{st.st_gid}")
        if mode != want:
            out.append(f"{path} must be mode {want:o}, is {mode:o}")
    else:
        if st.st_uid != root:
            out.append(f"{path} must be owned by {root}, is {st.st_uid}")
        if mode & 0o022:
            out.append(f"{path} must not be writable by the group or others, is mode {mode:o}")
    return out


_KEY_RULES = (0o640, "the certificate's private key")
_CERT_RULES = (None, "the certificate")


def client_state_problems(path: Path, broker_gid: int, *, root: int = 0) -> list[str]:
    """The notifications' clientState file: kept as the key is (root:<the broker's group> 0640, a real file, one
    link), since anyone holding it can forge a notification the receiver accepts."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return [f"{path} is missing (the notifications' clientState); the install script makes it (--notify)"]
    return _file_problems(st, path, 0o640, "the notifications' clientState", broker_gid, root)


def config_problems(path: Path, *, root: int = 0) -> list[str]:
    """The config names which profiles' sign-ins are remembered on disk, which callers may use which profile, and
    the key: only root may change it. The file and its directory: owned by root, not writable by the group or others."""
    out = []
    for p, what in ((path, "the broker's config"), (path.parent, "the broker's config directory")):
        try:
            st = p.lstat()
        except FileNotFoundError:
            out.append(f"{p} is missing ({what})")
            continue
        if p == path:
            out += _file_problems(st, p, None, what, -1, root)
        elif not stat.S_ISDIR(st.st_mode):
            out.append(f"{p} is not a directory ({what})")
        else:
            if st.st_uid != root:
                out.append(f"{p} must be owned by {root}, is {st.st_uid}")
            if stat.S_IMODE(st.st_mode) & 0o022:
                out.append(f"{p} must not be writable by the group or others, is mode {stat.S_IMODE(st.st_mode):o}")
    return out


def key_problems(key: Path, cert: Path, broker_gid: int, *, root: int = 0) -> list[str]:
    """The broker's certificate key and certificate (confidential client). The key: a real file,
    not a symlink, one link only, owned root:<the broker's group>, mode 0640, so the broker's user can read it
    and nobody can change it. The certificate: a real file owned by root that the group and others can't write."""
    out = []
    for path, (want, what) in ((key, _KEY_RULES), (cert, _CERT_RULES)):
        try:
            st = path.lstat()
        except FileNotFoundError:
            out.append(f"{path} is missing ({what}); the install script makes it")
            continue
        out += _file_problems(st, path, want, what, broker_gid, root)
    return out


def read_key(key: Path, cert: Path, broker_gid: int, *, root: int = 0) -> tuple[bytes, bytes]:
    """Read the key and certificate. Each is opened without following a link, and the same rules are applied
    to fstat of the open descriptor, the file actually read: a file swapped in between
    a check of the name and the open is judged itself."""
    problems = key_problems(key, cert, broker_gid, root=root)
    if problems:
        raise ValueError("; ".join(problems))
    out = []
    for path, (want, what) in ((key, _KEY_RULES), (cert, _CERT_RULES)):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            problems = _file_problems(os.fstat(fd), path, want, what, broker_gid, root)
            if problems:
                raise ValueError("; ".join(problems) + " (the file opened, not the one checked)")
            out.append(os.read(fd, 1 << 20))
        finally:
            os.close(fd)
    return out[0], out[1]


def broker_group_problems(broker_gid: int, broker_name: str, *, members=group_members) -> list[str]:
    """The broker's group reads the key (0640) and the config: only the broker's user may be in it."""
    others = sorted(members(broker_gid) - {broker_name})
    return [f"group {broker_gid} (the broker's) has other members {others}: they could read the certificate's key"] if others else []
