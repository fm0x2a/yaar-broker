"""The broker's entry point, started by systemd socket activation:
`python -m m365_broker.serve /etc/m365-broker/config.toml`.

It refuses to start as root, on a platform without a backend yet, from code anyone but root can
change, when its own user is a caller, or when the OS checks or the files layout
(preflight) fail; then it serves one connection at a time on the socket systemd passed it."""
from __future__ import annotations

import importlib
import os
import pwd
import stat
import sys
from pathlib import Path

from .audit import AuditLog
from .channel import UnixSocketChannel
from .config import BrokerConfig, load_config
from .confine import PosixConfinement
from .custody import MsalCustody, check_private_dir
from .graph import UrllibTransport
from .preflight import broker_group_problems, client_state_problems, config_problems, key_problems, layout_problems, sysctl_problems
from .service import Broker, Hook, NoHook
from .signin import SignInDesk


def code_writers(path: Path) -> list[str]:
    """Files under path that anyone but root could change. The broker holds the tokens, so code the
    agent's user can edit would undo the whole boundary. A symlink's own mode means nothing, so for
    one only its owner is checked (what it points at is checked where it lives)."""
    bad = []
    for p in [path, *(path.rglob("*") if path.is_dir() and not path.is_symlink() else ())]:
        st = p.lstat()
        if st.st_uid != 0 or (not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022):
            bad.append(str(p))
    return bad


def import_path_writers(entries: list[str]) -> list[str]:
    """code_writers over every place Python imports from (sys.path), the working directory included
    when it is on the path."""
    bad: list[str] = []
    for entry in dict.fromkeys(entries):
        p = Path(entry or ".")
        if p.exists():
            bad += code_writers(p.resolve())
    return bad


def unsafe_code() -> list[str]:
    """Everything this process imports from that anyone but root could change: the package, every
    sys.path entry, and the venv. serve, login and install_check all refuse to run if it's not empty."""
    bad = code_writers(Path(__file__).resolve().parent) + import_path_writers(sys.path)
    if sys.prefix != sys.base_prefix:           # a venv: its packages (msal among them) run as the broker too
        bad += code_writers(Path(sys.prefix))
    return bad


def load_hook(cfg: BrokerConfig) -> Hook:
    """[extension] factory = "module:function": the function gets the config and returns a Hook. It is
    imported from the broker's own root-owned venv, which code_writers has already checked."""
    if not cfg.extension:
        return NoHook()
    module, _, attr = cfg.extension.partition(":")
    return getattr(importlib.import_module(module), attr)(cfg)


def start_notifier(cfg: BrokerConfig, broker: Broker):
    """Teams change notifications: the clientState from root's file, and the renewal loop on its own thread."""
    import threading
    from .graph import GraphClient
    from .notify import Notifier, read_client_state, run_forever
    notifier = Notifier(cfg, lambda p: GraphClient(broker.transport, lambda scopes: broker.custody.token(p, scopes)),
                        cfg.cache_dir / "notify.json", read_client_state(cfg.notifications.client_state_file), broker.audit)
    threading.Thread(target=run_forever, args=(notifier,), daemon=True, name="m365-notify").start()
    return notifier


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m m365_broker.serve <config.toml>", file=sys.stderr)
        return 2
    if not sys.platform.startswith("linux"):
        print("m365-broker: only the Linux backend exists so far", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        print("m365-broker: refusing to run as root; run it as its own user (see the systemd unit)", file=sys.stderr)
        return 2
    writable = unsafe_code()
    if writable:
        print(f"m365-broker: refusing to run code that anyone but root can change: {writable[0]}"
              f"{f' and {len(writable) - 1} more' if len(writable) > 1 else ''}", file=sys.stderr)
        return 2
    cfg = load_config(Path(argv[0]))
    hook = load_hook(cfg)
    receivers = cfg.notifications.receiver_uids if cfg.notifications else frozenset()
    if os.geteuid() in frozenset(cfg.callers) | hook.uids() | receivers:
        print("m365-broker: the broker's own user is listed as a caller; callers must be other users", file=sys.stderr)
        return 2
    problems = config_problems(Path(argv[0])) + sysctl_problems() + layout_problems(cfg.state_dir, cfg.files_root, os.geteuid(), os.getegid(), cfg.callers)
    for key, cert in sorted({(p.key_file, p.cert_file) for p in cfg.profiles.values()}):
        problems += key_problems(key, cert, os.getegid())
    if cfg.notifications:
        problems += client_state_problems(cfg.notifications.client_state_file, os.getegid())
    problems += broker_group_problems(os.getegid(), pwd.getpwuid(os.geteuid()).pw_name)
    if problems:
        print("m365-broker: refusing to start:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 2
    check_private_dir(cfg.cache_dir)
    custody = MsalCustody(cfg.cache_dir, cfg.allow_plaintext_store)
    for name in custody.forget_unremembered(cfg.profiles.values()):
        print(f"m365-broker: removed the stored sign-in of profile {name}: it isn't set to remember", file=sys.stderr)
    broker = Broker(config=cfg, custody=custody,
                    transport=UrllibTransport(), files=PosixConfinement(str(cfg.files_root)),
                    audit=AuditLog(cfg.cache_dir / "audit.jsonl"), hook=hook,
                    own_uid=os.geteuid(), signin=SignInDesk(cfg, custody))
    if cfg.notifications:
        broker.notifier = start_notifier(cfg, broker)
    channel = UnixSocketChannel.from_systemd(broker.allowed_uids)
    while True:
        channel.serve_one(broker.handle)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
