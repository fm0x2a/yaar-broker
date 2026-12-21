"""Local file confinement: downloads go to the caller's inbox, uploads come from its outbox.

The POSIX backend never resolves a path and then opens it (a symlink could be swapped in
between). It opens the working folder once and walks each component with `openat`-style calls
under O_NOFOLLOW, so no symlink is followed at any depth, at the moment of use. Windows gets its
own backend (junctions, reparse points, alternate data streams, device and 8.3 names, UNC and
case-folding) in a later release; until then the broker refuses to start there."""
from __future__ import annotations

import errno
import os
import secrets
import stat
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Callable, Protocol

from .errors import Refusal

MAX_DEPTH = 16
MAX_NAME = 255


class Confinement(Protocol):
    def read_outbox(self, uid: int, name: str, limit: int) -> bytes: ...

    def write_inbox(self, uid: int, name: str, data: bytes) -> int: ...


def _parts(name: str) -> list[str]:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise Refusal("files.name", "give a file name relative to the folder")
    p = PurePosixPath(name)
    parts = list(p.parts)
    if p.is_absolute() or not parts or len(parts) > MAX_DEPTH or any(
            x in (".", "..") or len(x.encode()) > MAX_NAME for x in parts):
        raise Refusal("files.outside", f"{name[:80]!r} is not a plain path inside the folder",
                      "name the file relative to the folder, with no '..' and no leading '/'")
    return parts


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(frozen=True)
class PosixConfinement:
    """Per agent uid: <root>/<uid>/inbox, which only the broker writes (downloads land there; the
    agent's own group reads it), and <root>/<uid>/outbox, which the agent writes and the broker only
    reads. The install script creates both (owners and modes in the README); the broker never
    creates them, so a missing folder is an install fault, not something to paper over."""
    root: str
    group: int = field(default_factory=os.getegid)     # the broker's group, which outbox files must carry
    inbox_quota: int = 2 * 1024 ** 3                   # bytes per agent's inbox
    inbox_days: int = 7                                # the broker removes inbox files older than this
    clock: Callable[[], float] = field(default_factory=lambda: time.time)

    def _outbox_unreadable(self, name: str) -> Refusal:
        return Refusal("files.outbox_unreadable", f"outbox file {name[:80]!r} isn't readable by the broker",
                       "chmod g+r it, or restore the outbox folder's setgid (chmod 2750) and copy the file in again")

    def _open_dir(self, parts: list[str]) -> int:
        """An fd for root/parts..., reached one component at a time without following any symlink."""
        fd = os.open(self.root, _DIR)
        try:
            for part in parts:
                nxt = os.open(part, _DIR, dir_fd=fd)
                os.close(fd)
                fd = nxt
            return fd
        except OSError as e:
            os.close(fd)
            raise _refusal(e) from None

    def read_outbox(self, uid: int, name: str, limit: int) -> bytes:
        parts = _parts(name)
        dfd = self._open_dir([str(uid), "outbox", *parts[:-1]])
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
        except PermissionError:
            raise self._outbox_unreadable(name) from None
        except OSError as e:
            raise _refusal(e) from None
        finally:
            os.close(dfd)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise Refusal("files.not_regular", f"{name[:80]!r} is not a regular file")
            # A hard link isn't a symlink, so O_NOFOLLOW doesn't stop one: the file must be the caller's
            # own, with no other name, or the broker would read for the agent what only it can read.
            if st.st_uid != uid or st.st_nlink != 1:
                raise Refusal("files.not_owned", f"{name[:80]!r} must be a file the caller owns, with no other links",
                              "copy the file into the outbox (cp, not ln) as the agent's own user")
            # The agent owns the outbox, so it can drop the folder's setgid or write a file 0600. That only
            # breaks its own uploads, but it should say so, not fail as a bare OS error.
            if st.st_gid != self.group or not st.st_mode & stat.S_IRGRP:
                raise self._outbox_unreadable(name)
            data = f.read(limit + 1)
        if len(data) > limit:
            raise Refusal("files.too_large", f"{name[:80]!r} is over the {limit // (1024 * 1024)} MB limit")
        return data

    def _age_out(self, dfd: int) -> int:
        """Removes inbox files older than inbox_days (the agent can read its inbox but not delete from
        it, so a quota alone would be a lifetime cap). Returns the bytes left."""
        cutoff, used = self.clock() - self.inbox_days * 86400, 0
        with os.scandir(dfd) as entries:
            for e in entries:
                if not e.is_file(follow_symlinks=False):
                    continue
                st = e.stat(follow_symlinks=False)
                if st.st_mtime < cutoff:
                    os.unlink(e.name, dir_fd=dfd)
                else:
                    used += st.st_size
        return used

    def write_inbox(self, uid: int, name: str, data: bytes) -> int:
        """Written to a temp name inside the inbox's directory fd, then linked to the final name, which
        fails if the name exists: no check-then-write by name, and never an overwrite."""
        parts = _parts(name)
        if len(parts) != 1:
            raise Refusal("files.name", "inbox names are plain file names, with no folders")
        dfd = self._open_dir([str(uid), "inbox"])
        tmp = f".part-{secrets.token_hex(8)}"
        try:
            used = self._age_out(dfd)
            if used + len(data) > self.inbox_quota:
                raise Refusal("files.inbox_full", f"the inbox would pass its {self.inbox_quota // 1024 ** 2} MB limit",
                              f"the broker removes inbox files after {self.inbox_days} days; copy out what you need "
                              "and have a person clear the inbox if it can't wait")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640, dir_fd=dfd)
            with os.fdopen(fd, "wb") as f:
                os.fchmod(f.fileno(), 0o640)     # the unit's UMask=0077 would leave the agent's group out
                f.write(data)
                os.fsync(f.fileno())
            try:
                os.link(tmp, parts[0], src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            except FileExistsError:
                raise Refusal("files.exists", f"{name[:80]!r} is already in the inbox",
                              "choose a new name; the broker never overwrites") from None
            return len(data)
        except OSError as e:
            raise _refusal(e) from None
        finally:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except FileNotFoundError:
                pass
            os.close(dfd)


def _refusal(e: OSError) -> Refusal:
    if e.errno == errno.ELOOP or isinstance(e, NotADirectoryError):
        return Refusal("files.symlink", "a symlink or non-folder is in the way; the broker never follows a link",
                       "use a real file inside the working folder")
    if isinstance(e, FileNotFoundError):
        return Refusal("files.missing", "no such file in the working folder", "check the name")
    return Refusal("files.os", f"the working folder refused the call ({e.strerror})")
