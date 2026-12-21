"""Token custody: the broker's user holds the Microsoft tokens; the agent never sees one.

The boundary is the separate OS user, not the file mode. The store sits in the broker's own
state directory, which systemd creates owned by the broker's user with mode 0700, and this module
refuses to use a store directory that another user owns or that the group or others can read.

The broker is a confidential client: MSAL's ConfidentialClientApplication with a certificate
credential, so a refresh token in the store works only together with the certificate's private key, which is
made on this host and readable only by the broker's user (preflight.key_problems). There is no public-client
path. Sign-in is the auth code flow with PKCE (see redirect.py); the device-code flow needs public-client
flows, which stay off, so it is refused.

Linux backend: MSAL's token cache, encrypted through msal-extensions where the system keyring is
reachable (libsecret); otherwise a 0600 file in that directory, only if the config says
allow_plaintext_store. Windows (DPAPI under the service account) is a later backend."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from .config import Profile
from .errors import Refusal
from .preflight import read_key
from .redirect import RedirectListener, parse_pasted


class TokenCustody(Protocol):
    def token(self, profile: Profile, scopes: tuple[str, ...]) -> str: ...


def check_private_dir(path: Path, *, uid: int | None = None) -> None:
    """Refuse a store directory the broker's user doesn't own, or that the group or others can reach."""
    st = os.stat(path, follow_symlinks=False)
    owner = os.geteuid() if uid is None else uid
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o077:
        raise Refusal("custody.store_dir",
                      "the token store's directory must be a real directory owned by the broker's user, mode 0700",
                      "install the broker with its systemd unit, which creates it that way")


_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")


def thumbprint(cert_pem: bytes) -> str:
    """The certificate's SHA-1 thumbprint, as Entra shows it: the hash of the DER bytes inside the PEM."""
    m = _PEM_CERT.search(cert_pem)
    if not m:
        raise ValueError("not a PEM certificate")
    return hashlib.sha1(base64.b64decode(b"".join(m.group(1).split()), validate=True)).hexdigest().upper()


def credential(profile: Profile, *, root: int = 0, broker_gid: int | None = None) -> dict:
    """The certificate credential for MSAL. Refuses before any request if the key is missing or not kept as
    preflight requires: without the key there is no redeem and no refresh."""
    try:
        key, cert = read_key(profile.key_file, profile.cert_file,
                             os.getegid() if broker_gid is None else broker_gid, root=root)
        return {"private_key": key.decode("ascii"), "thumbprint": thumbprint(cert)}
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise Refusal("custody.key", f"profile {profile.name}'s certificate can't be used ({e})",
                      "run the install script, which makes the key root:m365broker 0640 and its certificate, "
                      "and upload only the certificate to the app registration") from None


@dataclass
class MsalCustody:
    """One MSAL confidential-client app per profile, with the certificate credential and its own cache file."""

    store_dir: Path
    allow_plaintext: bool = False
    key_owner: int = 0                     # root owns the key; tests name their own uid
    key_group: int | None = None           # the broker's group; None: this process's group
    _apps: dict[str, object] = field(default_factory=dict)
    _memory: dict[str, object] = field(default_factory=dict)     # profile -> its in-memory cache, when not remembered
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _app(self, profile: Profile):
        with self._lock:                # callers run in parallel; each profile's app is made once
            return self._make_app(profile)

    def _make_app(self, profile: Profile):
        if profile.name not in self._apps:
            import msal
            check_private_dir(self.store_dir)
            cred = credential(profile, root=self.key_owner, broker_gid=self.key_group)
            self._apps[profile.name] = msal.ConfidentialClientApplication(
                profile.client_id, client_credential=cred,
                authority=f"https://login.microsoftonline.com/{profile.tenant_id}",
                token_cache=self._cache(profile))
        return self._apps[profile.name]

    # ------------------------------------------------------------------ remember (default off)

    def _marker(self, profile: Profile) -> Path:
        return self.store_dir / f"{profile.name}.remember"

    def _stored(self, profile: Profile) -> tuple[Path, ...]:
        """The files a remembered sign-in is kept in: the encrypted store, or the plain file."""
        return (self.store_dir / f"{profile.name}.bin", self.store_dir / f"{profile.name}.json")

    def remembered(self, profile: Profile) -> bool:
        """Whether the profile's sign-in goes to the store on disk: set in the config (root's to write),
        or chosen at sign-in with --remember. Otherwise it stays in this process's memory."""
        return profile.remember or self._marker(profile).is_file()

    def set_remember(self, profile: Profile, on: bool) -> None:
        """The choice made at a sign-in, applied only after the sign-in succeeded. Off removes
        the choice and anything stored for the profile, unless the config says remember. When that changes where
        the tokens go, they are carried across (the store to memory, or memory to the store), never dropped."""
        with self._lock:
            before = self.remembered(profile)
            old = self._apps.get(profile.name)
            carried = old.token_cache.serialize() if old is not None and hasattr(old, "token_cache") else None
            if on and not profile.remember:
                fd = os.open(self._marker(profile), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                os.close(fd)
            elif not on and not profile.remember:
                for path in (self._marker(profile), *self._stored(profile)):
                    path.unlink(missing_ok=True)
            if self.remembered(profile) == before:
                return
            self._apps.pop(profile.name, None)         # made again on the store the choice names
            if carried is None:
                self._memory.pop(profile.name, None)
            elif self.remembered(profile):
                self._memory.pop(profile.name, None)
                old_mask = os.umask(0o077)
                try:
                    self._persistence(profile).save(carried)
                finally:
                    os.umask(old_mask)
            else:
                import msal
                cache = msal.SerializableTokenCache()
                cache.deserialize(carried)
                self._memory[profile.name] = cache

    def forget_unremembered(self, profiles) -> list[str]:
        """At start: remove what is stored for any profile not set to remember (a sign-in from before the option,
        or a choice the config has since dropped). Returns the profiles it removed something for."""
        out = []
        for profile in profiles:
            if self.remembered(profile):
                continue
            gone = False
            for path in self._stored(profile):
                if path.exists():
                    path.unlink()
                    gone = True
            if gone:
                out.append(profile.name)
        return out

    def _cache(self, profile: Profile):
        if not self.remembered(profile):
            import msal                                 # memory only: never written, gone with the process
            return self._memory.setdefault(profile.name, msal.SerializableTokenCache())
        from msal_extensions import PersistedTokenCache
        persistence = self._persistence(profile)
        old = os.umask(0o077)
        try:
            return PersistedTokenCache(persistence)
        finally:
            os.umask(old)

    def _persistence(self, profile: Profile):
        """Where a remembered sign-in is kept: the encrypted store, or (allow_plaintext_store) the plain file."""
        from msal_extensions import FilePersistence, build_encrypted_persistence
        try:
            return build_encrypted_persistence(str(self._stored(profile)[0]))
        except Exception as e:  # msal-extensions raises a range of keyring errors; any one means "no keyring"
            if not self.allow_plaintext:
                raise Refusal("custody.no_keyring", f"no encrypted store is available here ({type(e).__name__})",
                              "set allow_plaintext_store = true: the store stays readable only by the broker's user"
                              ) from None
            # On a host that has a keyring, a passing keyring error would otherwise move the
            # store to plain text in silence. Name the profile and the error's type, never its text (it can carry paths).
            print(f"m365-broker: warning: no encrypted store for profile {profile.name} ({type(e).__name__}); "
                  "its token cache is a plain file readable only by the broker's user", file=sys.stderr)
        return FilePersistence(str(self._stored(profile)[1]))

    def login(self, profile: Profile, show: Callable[[str], None], *, read: Callable[[str], str] = input,
              method: str = "browser", listener: "RedirectListener | None" = None) -> str:
        """Sign-in run by a person as the broker's user; requests exactly the profile's scopes.

        browser, the only method: the auth code flow with PKCE. The person opens the address shown in
        any browser and signs in; then either pastes back the address the browser landed on, or, with
        a listener, the redirect comes straight back to 127.0.0.1. The device-code flow is refused: it
        needs public-client flows, and the broker is a confidential client."""
        if method != "browser":
            raise Refusal("login.method", f"no sign-in method {method!r}: the broker is a confidential client, "
                          "and only browser sign-in works with it", "use the browser sign-in (paste back, or --listen)")
        redirect_uri = listener.redirect_uri if listener else "http://localhost"
        flow = self.start_flow(profile, redirect_uri)
        show(f"Open this address in a browser and sign in:\n\n{flow['auth_uri']}\n")
        if listener:
            show(f"Waiting for the browser to come back to {redirect_uri} ...")
            fields = listener.wait(flow.get("state"))
        else:
            show("The browser then lands on a page that won't load (http://localhost/...). "
                 "Copy that page's whole address and paste it here.")
            fields = parse_pasted(read("address: "), expected_state=flow.get("state"))
        return self.finish_flow(profile, flow, fields)

    def start_flow(self, profile: Profile, redirect_uri: str) -> dict:
        """The auth code flow with PKCE, begun: MSAL's flow (with its code verifier), which stays with the caller."""
        flow = self._app(profile).initiate_auth_code_flow(scopes=sorted(profile.scopes), redirect_uri=redirect_uri,
                                                          login_hint=profile.login_hint or None)
        if "auth_uri" not in flow:
            raise Refusal("custody.login", f"the sign-in could not start ({flow.get('error', 'no sign-in address')})",
                          "check the profile's tenant_id and client_id, and that the app registration has the "
                          "redirect URI http://localhost under Web, and the broker's certificate")
        return flow

    def finish_flow(self, profile: Profile, flow: dict, fields: dict) -> str:
        """Redeem the redirect's fields for the flow; the tokens go to the profile's cache (memory, or the store)."""
        try:
            result = self._app(profile).acquire_token_by_auth_code_flow(flow, fields)
        except ValueError as e:      # MSAL: the state doesn't match this sign-in
            raise Refusal("custody.login", f"that sign-in result isn't from this sign-in ({e})",
                          "run the login again and paste the address from that same sign-in") from None
        return self._signed_in(result)

    @staticmethod
    def _signed_in(result: dict) -> str:
        if "access_token" not in result:
            raise Refusal("custody.login", f"the sign-in did not complete ({result.get('error', 'no token')})",
                          "run the login again")
        return (result.get("id_token_claims") or {}).get("preferred_username", "")

    def logout(self, profile: Profile) -> int:
        app = self._app(profile)
        accounts = app.get_accounts()
        for account in accounts:
            app.remove_account(account)
        return len(accounts)

    def token(self, profile: Profile, scopes: tuple[str, ...]) -> str:
        app = self._app(profile)
        # with a login_hint, only that account: never a different one that happens to be cached
        accounts = app.get_accounts(username=profile.login_hint) if profile.login_hint else app.get_accounts()
        if not accounts:
            why = "" if self.remembered(profile) else " (its sign-in isn't remembered, so a broker restart ends it)"
            raise Refusal("custody.signed_out", f"profile {profile.name} is not signed in{why}",
                          f"a person runs: sudo -u m365broker /usr/lib/m365-broker/venv/bin/m365-broker-login {profile.name}")
        result = app.acquire_token_silent(list(scopes or ("User.Read",)), account=accounts[0]) or {}
        if "access_token" not in result:
            raise Refusal("custody.expired",
                          f"profile {profile.name}'s sign-in doesn't cover this (expired, revoked, or the profile's scopes grew)",
                          f"a person runs: sudo -u m365broker /usr/lib/m365-broker/venv/bin/m365-broker-login {profile.name}")
        return result["access_token"]
