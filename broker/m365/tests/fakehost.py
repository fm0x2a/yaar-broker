"""Stand-ins for the user and owner commands install.sh runs (useradd, groupadd, usermod, getent, id, chown,
install, stat, mv, systemctl, python3 for the venv), so tests/test_install.py can run the real script twice in a
temp root without being root. State lives in <root>/.fakehost.json; passwd and group files are written out
under <root>/etc for the script's own awk. Not shipped; tests only."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(os.environ["M365_INSTALL_ROOT"])
DB = ROOT / ".fakehost.json"
REAL_PY = os.environ["FAKEHOST_PYTHON"]


def load() -> dict:
    if DB.exists():
        return json.loads(DB.read_text())
    return {"users": {"root": {"uid": 0, "gid": 0}}, "groups": {"root": {"gid": 0, "members": []}}, "owners": {}, "log": []}


def save(db: dict) -> None:
    tmp = DB.with_name(f"{DB.name}.{os.getpid()}")
    tmp.write_text(json.dumps(db))
    os.replace(tmp, DB)                 # whole or not at all: a reader never sees a half-written file
    (ROOT / "etc").mkdir(exist_ok=True)
    (ROOT / "etc/passwd").write_text("".join(f"{n}:x:{u['uid']}:{u['gid']}::/nonexistent:/usr/sbin/nologin\n"
                                             for n, u in db["users"].items()))
    (ROOT / "etc/group").write_text("".join(f"{n}:x:{g['gid']}:{','.join(g['members'])}\n" for n, g in db["groups"].items()))


def next_id(db, kind):
    used = {v["uid"] for v in db["users"].values()} if kind == "uid" else {v["gid"] for v in db["groups"].values()}
    return max([999] + [i for i in used if i < 60000]) + 1


def owner(db, path: str) -> str:
    return db["owners"].get(os.path.abspath(path), "root:root")


def main(name: str, args: list[str]) -> int:
    import fcntl
    lock = open(ROOT / ".fakehost.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX)    # stand-ins in one pipeline run at once; one at a time here
    db = load()
    db["log"].append([name] + args)
    rc = 0
    if name == "getent" and args == ["passwd"]:
        for n, u in db["users"].items():
            print(f"{n}:x:{u['uid']}:{u['gid']}::/nonexistent:/usr/sbin/nologin")
    elif name == "getent":
        table, key = args
        if table == "passwd" and key in db["users"]:
            u = db["users"][key]
            print(f"{key}:x:{u['uid']}:{u['gid']}::/nonexistent:/usr/sbin/nologin")
        elif table == "group" and key in db["groups"]:
            g = db["groups"][key]
            print(f"{key}:x:{g['gid']}:{','.join(g['members'])}")
        else:
            rc = 2
    elif name == "id":
        if args == ["-u"]:
            print(0)
        elif args[0] == "-u":
            print(db["users"][args[1]]["uid"])
        elif args[0] == "-nG":
            u = args[1]
            print(" ".join(n for n, g in db["groups"].items() if u in g["members"] or g["gid"] == db["users"][u]["gid"]))
    elif name == "groupadd":
        g = args[-1]
        db["groups"][g] = {"gid": next_id(db, "gid"), "members": []}
    elif name == "useradd":
        u = args[-1]
        gid = 0
        if "--user-group" in args:
            gid = next_id(db, "gid")
            db["groups"][u] = {"gid": gid, "members": []}
        else:
            gid = next_id(db, "gid")
            db["groups"][u] = {"gid": gid, "members": []}
        db["users"][u] = {"uid": next_id(db, "uid"), "gid": gid}
    elif name == "usermod":
        groups, u = args[args.index("-aG") + 1].split(","), args[-1]
        for g in groups:
            if u not in db["groups"][g]["members"]:
                db["groups"][g]["members"].append(u)
    elif name == "chown":
        recursive = args[0] == "-R"
        who, path = args[-2], args[-1]
        for p in ([path] + [str(Path(d) / f) for d, ds, fs in os.walk(path) for f in ds + fs]) if recursive else [path]:
            db["owners"][os.path.abspath(p)] = who
    elif name == "install":
        mode, o, g = args[args.index("-m") + 1], args[args.index("-o") + 1], args[args.index("-g") + 1]
        src, dst = args[-2], args[-1]
        shutil.copyfile(src, dst)
        os.chmod(dst, int(mode, 8))
        db["owners"][os.path.abspath(dst)] = f"{o}:{g}"
    elif name == "stat":
        fmt, path = args[1], args[2]
        st = os.lstat(path)
        print(fmt.replace("%U:%G", owner(db, path)).replace("%a", f"{stat.S_IMODE(st.st_mode):o}").replace("%i", str(st.st_ino)).replace("%h", str(st.st_nlink)))
    elif name == "mv":
        rc = subprocess.call(["/bin/mv"] + args) if os.path.exists("/bin/mv") else subprocess.call(["/usr/bin/mv"] + args)
        if rc == 0:
            src, dst = os.path.abspath(args[-2]), os.path.abspath(args[-1])
            for k in [k for k in db["owners"] if k == src or k.startswith(src + "/")]:
                db["owners"][dst + k[len(src):]] = db["owners"].pop(k)
    elif name == "systemctl":
        pass
    elif name == "python3":
        if "-m" in args and args[args.index("-m") + 1] == "venv":
            venv = Path(args[-1])
            (venv / "bin").mkdir(parents=True)
            py = venv / "bin/python"
            py.write_text(f"#!/bin/sh\nexec {REAL_PY} {__file__} venvpython \"$@\"\n")
            py.chmod(0o755)
            check = venv / "bin/m365-broker-install-check"
            check.write_text("#!/bin/sh\nexit 0\n")
            check.chmod(0o755)
        elif any(a.endswith("safe_dir.py") for a in args):
            r = subprocess.run([REAL_PY] + args, capture_output=True, text=True)
            for line in r.stdout.splitlines():
                if line.startswith("OWNER "):
                    _, path, who = line.split(" ", 2)
                    db["owners"][os.path.abspath(path)] = who
                else:
                    print(line)
            sys.stderr.write(r.stderr)
            rc = r.returncode
        else:
            save(db)
            fcntl.flock(lock, fcntl.LOCK_UN)
            return subprocess.call([REAL_PY] + args)
    elif name == "venvpython":
        if "--no-deps" in args:
            init = Path(args[-1]) / "src" / "m365_broker" / "__init__.py"
            if init.exists():
                db["log"].append(["core-installed", init.read_text()])
        if "--require-hashes" in args:
            req = Path(args[args.index("-r") + 1])
            db["log"].append(["requirements-read", req.read_text()])
            lines = [l for l in req.read_text().splitlines() if l.strip() and not l.startswith("#")]
            rc = 0 if lines and all("--hash=sha256:" in l for l in lines) else 1
    save(db)
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2:]))
