"""The broker's configuration, parsed once where it enters into frozen dataclasses.

The broker runs as its own OS user, so its config, token cache and audit log live in that user's
directories (systemd's ConfigurationDirectory and StateDirectory), never in an agent's home. The
files root (each agent's inbox and outbox) must not sit in the cache or the config directory."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .errors import Refusal
from .verbs import VERBS
from .writes import WriteRule, parse_writes

_PROFILE_NAME = re.compile(r"[a-z0-9_-]{1,32}")
_GUID_OR_DOMAIN = re.compile(r"[A-Za-z0-9.\-]{1,253}")
_SCOPE = re.compile(r"[A-Za-z]+(\.[A-Za-z]+){1,3}")


DEFAULT_FILES_ROOT = Path("/var/lib/m365-broker-files")
DEFAULT_CERT = Path("/etc/m365-broker/broker-cert.pem")     # made by the install script; only this is uploaded to the app
DEFAULT_KEY = Path("/etc/m365-broker/broker-cert.key")      # root:m365broker 0640, made on this host, never copied off it

@dataclass(frozen=True)
class Profile:
    """One account: a tenant, its app registration, and the delegated scopes it is signed in with.
    The profile can use every verb those scopes satisfy, and nothing else."""

    name: str
    tenant_id: str
    client_id: str
    scopes: frozenset[str]
    login_hint: str = ""
    cert_file: Path = DEFAULT_CERT     # the confidential client's certificate; per profile, one per app
    key_file: Path = DEFAULT_KEY
    remember: bool = False             # keep its sign-in on disk across restarts (default off)
    writes: tuple[tuple[str, WriteRule], ...] = ()   # write limits (writes.py): no entry, no write verb

    def verb_scopes(self, verb: str) -> tuple[str, ...]:
        needs = VERBS[verb].scopes_for(self.scopes)
        if needs is None:
            wanted = " or ".join("+".join(alt) for alt in VERBS[verb].needs)
            raise Refusal("scope.missing", f"profile {self.name} isn't granted the scopes {verb} needs ({wanted})",
                          f"a person adds one to profiles.{self.name}.scopes and signs in again")
        return needs

    @property
    def verbs(self) -> tuple[str, ...]:
        return tuple(v for v in VERBS if VERBS[v].scopes_for(self.scopes) is not None)


@dataclass(frozen=True)
class BrokerConfig:
    profiles: dict[str, Profile]
    default_profile: str
    state_dir: Path            # m365broker:m365broker, 0700: holds cache/ (0700); no agent reaches it
    files_root: Path           # <files_root>/<uid>/inbox (broker writes) and /outbox (agent writes)
    socket_path: Path          # created by systemd socket activation
    callers: dict[int, frozenset[str]]     # agent uid -> the profiles it may use
    allow_plaintext_store: bool = False
    extension: str = ""        # optional "module:factory" for a request hook (see service.Hook)
    extension_config: dict = field(default_factory=dict)
    notifications: object = None     # notify.NotifyConfig: Teams change notifications, from root's config only

    @property
    def cache_dir(self) -> Path:
        """Tokens and the audit log: 0700, the broker's user only."""
        return self.state_dir / "cache"

    def profile(self, name: str | None) -> Profile:
        key = name or self.default_profile
        if key not in self.profiles:
            raise Refusal("config.profile", f"no profile {key!r}", f"use one of {sorted(self.profiles)}")
        return self.profiles[key]

    def profile_for(self, uid: int, name: str | None) -> Profile:
        profile = self.profile(name)
        if profile.name not in self.callers.get(uid, frozenset()):
            raise Refusal("channel.profile", f"uid {uid} may not use profile {profile.name}",
                          f"a person adds {profile.name!r} to callers.{uid} in the broker's config")
        return profile


def _profile(name: str, raw: dict) -> Profile:
    if not _PROFILE_NAME.fullmatch(name):
        raise ValueError(f"profile name {name!r}: use a-z, 0-9, _ or -")
    for key in ("tenant_id", "client_id"):
        if not _GUID_OR_DOMAIN.fullmatch(str(raw.get(key, ""))):
            raise ValueError(f"profile {name}: {key} is required (a GUID or a domain)")
    scopes = raw.get("scopes")
    if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) and _SCOPE.fullmatch(s) for s in scopes):
        raise ValueError(f"profile {name}: scopes lists the delegated scopes to sign in with, e.g. [\"Mail.Read\"]")
    files = {}
    for key, default in (("cert_file", DEFAULT_CERT), ("key_file", DEFAULT_KEY)):
        value = raw.get(key, str(default))
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise ValueError(f"profile {name}: {key} must be an absolute path")
        files[key] = Path(value)
    remember = raw.get("remember", False)
    if not isinstance(remember, bool):
        raise ValueError(f"profile {name}: remember is true or false")
    granted = frozenset(scopes)
    writes = parse_writes(name, raw.get("writes"), lambda verb: VERBS[verb].scopes_for(granted) is not None)
    profile = Profile(name=name, tenant_id=str(raw["tenant_id"]), client_id=str(raw["client_id"]),
                      scopes=granted, login_hint=str(raw.get("login_hint", "")), remember=remember, writes=writes, **files)
    if not profile.verbs:
        raise ValueError(f"profile {name}: scopes {sorted(scopes)} satisfy no verb")
    return profile


def _separate(files_root: Path, *own: Path) -> None:
    f = files_root.resolve()
    for d in own:
        r = d.resolve()
        if f == r or f.is_relative_to(r) or r.is_relative_to(f):
            raise ValueError(f"files_root {f} must be separate from {r}, which only the broker's user may read")


def _uid(key: object) -> int:
    if isinstance(key, str) and key.isdigit():
        key = int(key)
    if not isinstance(key, int) or isinstance(key, bool) or key <= 0:
        raise ValueError(f"{key!r} is not a non-root uid")
    return key


def _callers(raw: object, profiles: dict) -> dict[int, frozenset[str]]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError("[callers]: map each agent's uid to the profiles it may use, e.g. 1001 = [\"work\"]")
    out = {}
    for key, names in raw.items():
        unknown = set(names) - set(profiles) if isinstance(names, list) else {"(not a list)"}
        if unknown:
            raise ValueError(f"callers.{key}: {sorted(unknown)} are not profiles")
        out[_uid(key)] = frozenset(names)
    return out


def parse_config(raw: dict, *, config_path: Path) -> BrokerConfig:
    profiles = {name: _profile(name, d) for name, d in (raw.get("profiles") or {}).items()}
    if not profiles:
        raise ValueError(f"{config_path}: define at least one [profiles.<name>]")
    default = raw.get("default_profile") or next(iter(profiles))
    if default not in profiles:
        raise ValueError(f"default_profile {default!r} is not a profile")
    ext = raw.get("extension") or {}
    if ext and not ext.get("factory"):
        # An [extension] table with no factory would start with no hook at all.
        raise ValueError(f"{config_path}: [extension] has settings but no factory = \"module:function\"")
    cfg = BrokerConfig(profiles=profiles, default_profile=default,
                       state_dir=Path(raw["state_dir"]),
                       files_root=Path(raw.get("files_root") or DEFAULT_FILES_ROOT),
                       socket_path=Path(raw.get("socket_path", "/run/m365-broker/broker.sock")),
                       callers=_callers(raw.get("callers"), profiles),
                       allow_plaintext_store=bool(raw.get("allow_plaintext_store", False)),
                       extension=str(ext.get("factory", "")), extension_config=dict(ext),
                       notifications=_notifications(raw.get("notifications"), profiles))
    # Outside the state directory: systemd may re-own a StateDirectory recursively.
    _separate(cfg.files_root, cfg.state_dir, config_path.parent)
    return cfg


def _notifications(raw: object, profiles: dict):
    from .notify import parse_notifications       # here: notify reads actions, which reads this module
    return parse_notifications(raw, profiles, _uid)


def load_config(path: Path) -> BrokerConfig:
    return parse_config(tomllib.loads(path.read_text(encoding="utf-8")), config_path=path)
