"""A person signs a profile in (or out), as the broker's user:

    sudo -u m365broker /usr/lib/m365-broker/venv/bin/m365-broker-login <profile> [option] [--remember]

    (no option)      browser sign-in (auth code with PKCE): open the address it prints in any
                     browser, sign in, then paste back the address the browser lands on
    --listen[=PORT]  browser sign-in, with the redirect taken on 127.0.0.1 (a browser on this
                     machine, or through ssh -L PORT:127.0.0.1:PORT)
    --remember       keep this sign-in on disk, so it survives a broker restart. Without it the
                     sign-in stays in the broker's memory only (the default is off),
                     unless the config sets remember = true on the profile
    --device-code    refused: it needs public-client flows, and the broker is a confidential client
    --logout         remove the profile's signed-in accounts, and its --remember choice

The running broker does the sign-in (signin.py): this command sends it the profile and the browser's
answer over the broker's socket, so the token lands in the broker's memory or its store and this
command never holds it. Run the installed script, not python -m: the script's own directory (the
root-owned venv) leads the import path, never the working directory. login also refuses to run code
anyone but root can change, as serve does: it runs as the broker's user, which holds every profile's
tokens."""
from __future__ import annotations

import json
import re
import socket
import sys
from pathlib import Path

from .config import load_config
from .errors import Refusal
from .redirect import RedirectListener, parse_pasted

CONFIG = Path("/etc/m365-broker/config.toml")
USAGE = "usage: m365-broker-login <profile> [--listen[=PORT]] [--remember] | <profile> --logout"
DEVICE_CODE_OFF = ("m365-broker login: --device-code is off: it needs public-client flows, and the broker is a "
                   "confidential client (a certificate). Sign in with the browser: run without an option and paste "
                   "back the address, or use --listen[=PORT].")


TIMEOUT_S = 120.0       # a finish waits on Entra; the broker's channel ends nothing sooner


class BrokerSignIn:
    """The broker's sign-in verbs over its socket (only the broker's own user may send them)."""

    def __init__(self, path: Path):
        self.path = str(path)

    def __call__(self, verb: str, args: dict) -> dict:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(TIMEOUT_S)
                s.connect(self.path)
                s.sendall(json.dumps({"verb": verb, "args": args}).encode() + b"\n")
                answer = json.loads(s.makefile("rb").readline())
        except (OSError, ValueError) as e:
            raise Refusal("login.broker", f"the broker didn't answer on {self.path} ({type(e).__name__})",
                          "start it: systemctl start m365-broker.socket, then run the login again") from None
        if not answer.get("ok"):
            r = answer.get("refusal") or {}
            raise Refusal(str(r.get("rule", "login.broker")), str(r.get("message", "refused")), str(r.get("next_step", "")))
        return answer["result"]


def main(argv: list[str], *, signin=None, config: Path = CONFIG,
         read=input, listener_factory=RedirectListener, code_check=None) -> int:
    from .serve import unsafe_code
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))     # it runs under sudo, outside the unit's LimitCORE=0
    writable = (code_check or unsafe_code)()
    if writable:
        print(f"m365-broker login: refusing to run code that anyone but root can change: {writable[0]}"
              f"{f' and {len(writable) - 1} more' if len(writable) > 1 else ''} (run the m365-broker-login script "
              "from the broker's venv)", file=sys.stderr)
        return 2
    if "--device-code" in argv:
        print(DEVICE_CODE_OFF, file=sys.stderr)
        return 2
    remember = "--remember" in argv
    rest = [a for a in argv if a != "--remember"]
    option = rest[1] if len(rest) == 2 else None
    listen = re.fullmatch(r"--listen(?:=(\d{1,5}))?", option or "")
    if (not rest or rest[0].startswith("-") or len(rest) > 2 or argv.count("--remember") > 1
            or option not in (None, "--logout") and not listen
            or remember and option == "--logout"
            or listen and listen.group(1) and not 1024 <= int(listen.group(1)) <= 65535):
        print(USAGE, file=sys.stderr)
        return 2
    cfg = load_config(config)
    call = signin or BrokerSignIn(cfg.socket_path)
    say = lambda m: print(m, file=sys.stderr)  # noqa: E731
    try:
        profile = cfg.profile(rest[0])
        if option == "--logout":
            print(f"{profile.name}: removed {call('signin.logout', {'profile': profile.name})['removed']} signed-in account(s)")
            return 0
        listener = listener_factory(int(listen.group(1) or 0)) if listen else None
        redirect_uri = listener.redirect_uri if listener else "http://localhost"
        opened = call("signin.start", {"profile": profile.name, "redirect_uri": redirect_uri, "remember": remember})
        say(f"Open this address in a browser and sign in:\n\n{opened['auth_uri']}\n")
        if listener:
            say(f"Waiting for the browser to come back to {redirect_uri} ...")
            fields = listener.wait(opened.get("state"))
        else:
            say("The browser then lands on a page that won't load (http://localhost/...). "
                "Copy that page's whole address and paste it here.")
            fields = parse_pasted(read("address: "), expected_state=opened.get("state"))
        done = call("signin.finish", {"id": opened["id"], "fields": fields})
        kept = ("remembered: it stays on disk across broker restarts" if done["remembered"] else
                "not remembered: it stays in the broker's memory until the broker restarts (--remember keeps it)")
        print(f"{profile.name}: signed in as {done['account'] or '?'} with {', '.join(sorted(profile.scopes))}; {kept}")
    except Refusal as r:
        print(f"refused: {r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))


def cli() -> None:
    raise SystemExit(main(sys.argv[1:]))
