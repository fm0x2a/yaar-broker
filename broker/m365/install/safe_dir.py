"""Make or adopt one directory and set its owner and mode through a descriptor, never through a path that
can be swapped for a link between a check and the change.

    python3 -I safe_dir.py PATH UID GID MODE LABEL

Walks PATH from / one component at a time with openat(O_DIRECTORY | O_NOFOLLOW): a link anywhere on the way,
or a last component that isn't a directory, refuses (exit 1). The last component is made if missing, then
opened the same way and changed with fchown and fchmod. LABEL ("owner:group" names) is only for the line it
prints. When not running as root (the temp-root test only, M365_INSTALL_ROOT set) it sets the mode, leaves the
owner and prints "OWNER <path> <label>" for the test's stand-in to record."""
from __future__ import annotations

import os
import sys


def main(argv: list[str]) -> int:
    path, uid, gid, mode, label = argv[0], int(argv[1]), int(argv[2]), int(argv[3], 8), argv[4]
    if not path.startswith("/") or "//" in path or "/./" in path or "/../" in path or path.endswith(("/.", "/..")):
        print(f"safe_dir: {path} must be a plain absolute path", file=sys.stderr)
        return 2
    parts = [p for p in path.split("/") if p]
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for i, name in enumerate(parts):
            last = i == len(parts) - 1
            if last:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                nfd = os.open(name, flags, dir_fd=fd)
            except OSError as e:
                print(f"safe_dir: {'/' + '/'.join(parts[:i + 1])} is a link or not a directory ({e.strerror})", file=sys.stderr)
                return 1
            os.close(fd)
            fd = nfd
        test_mode = os.geteuid() != 0 and os.environ.get("M365_INSTALL_ROOT")
        if test_mode:
            print(f"OWNER {path} {label}")
        else:
            os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)           # after fchown: a chown clears the setgid bit
    finally:
        os.close(fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
