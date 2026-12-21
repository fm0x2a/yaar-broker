#!/bin/bash
# m365-broker install (Linux, systemd). Creates what the README's "Files" section and the systemd units expect,
# builds the root-owned venv from a hash-pinned requirements file, makes the broker's certificate, and runs
# install_check. Idempotent: an existing user, group, folder or key is checked and kept, never replaced.
#
#   sudo broker/m365/install/install.sh --src <root-owned clone of this repo> --sha <reviewed commit> \
#        --caller <agent user> [--caller ...] [--create-caller] [--config <config.toml>] [--notify] [--enable] [--dry-run]
#
#   --src            a clone of this repo whose git directory is root's alone (owned by root, nothing in it
#                    writable by the group or others); its HEAD must be --sha
#   --sha            the full commit that was reviewed. broker/ is exported from that commit with git archive
#                    into a fresh private directory and built from there, never from the --src working tree
#   --caller USER    an agent user that may call the broker (repeatable). It gets its own group m365a-<uid>
#                    (only member) and joins m365broker-clients. It must have no sudo rules (install_check).
#   --create-caller  create each --caller that doesn't exist as a system user with no home and no login shell
#   --config FILE    copy FILE to /etc/m365-broker/config.toml (root:m365broker 0640) and run install_check on it
#   --notify         make the Teams change notifications' clientState (/etc/m365-broker/notify-client-state,
#                    root:m365broker 0640, 384 random bits); an existing one is checked and kept. The receiver
#                    gets its own copy from root, owner-only (README "Teams change notifications")
#   --enable         after a clean install_check, enable and start m365-broker.socket
#   --dry-run        print every action, change nothing
#
# Not here, on purpose: signing in (a person, after install: m365-broker-login), uploading the certificate to the
# app registration (a person, in Entra: only the .pem, never the key), and any host firewall (a host's own runbook).
set -euo pipefail

# M365_INSTALL_ROOT: tests only. Every path below sits under it (a temp root; tests/test_install.py), and the
# user and owner commands are the test's stand-ins. Unset on a real host: the paths are the real ones.
R=${M365_INSTALL_ROOT:-}
if [ -n "$R" ]; then case "$R" in /*) [ "$R" != / ] && [ -d "$R" ] || { echo "install: M365_INSTALL_ROOT must be an existing directory other than /" >&2; exit 2; };; *) echo "install: M365_INSTALL_ROOT must be absolute" >&2; exit 2;; esac; fi
# Really root (not the test's stand-in for id): a test root would send real useradd and systemctl at this host.
if [ -n "$R" ] && [ "$EUID" = 0 ]; then echo "install: M365_INSTALL_ROOT is for the unprivileged test only; unset it to install" >&2; exit 2; fi
TRUST_UID=0; [ -z "$R" ] || TRUST_UID=$EUID       # who must own --src's git directory: root, or the test's own user
BROKER=m365broker; CLIENTS=m365broker-clients
PREFIX=$R/usr/lib/m365-broker; VENV=$PREFIX/venv
ETC=$R/etc/m365-broker; STATE=$R/var/lib/m365-broker; FILES=$R/var/lib/m365-broker-files
UNITS=$R/etc/systemd/system
KEY=$ETC/broker-cert.key; CERT=$ETC/broker-cert.pem; CERT_DAYS=730
NOTIFY=$ETC/notify-client-state

src=""; sha=""; config=""; enable=""; dry=""; create=""; notify=""; callers=()
while [ $# -gt 0 ]; do
  case "$1" in
    --src) src=$2; shift 2;;
    --sha) sha=$2; shift 2;;
    --caller) callers+=("$2"); shift 2;;
    --create-caller) create=1; shift;;
    --config) config=$2; shift 2;;
    --notify) notify=1; shift;;
    --enable) enable=1; shift;;
    --dry-run) dry=1; shift;;
    *) echo "install: unknown argument $1" >&2; exit 2;;
  esac
done
die() { echo "install: $*" >&2; exit 1; }
run() { if [ -n "$dry" ]; then printf 'DRY:'; printf ' %q' "$@"; echo; else "$@"; fi; }
say() { echo "== $*"; }

[ "$(id -u)" = 0 ] || die "run as root"
[ -n "$src" ] && [ -d "$src" ] || die "--src must be a clone of this repo"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "--sha must be the full 40-character commit that was reviewed"
[ ${#callers[@]} -gt 0 ] || die "name at least one --caller"

# 0. The source: the reviewed commit only, from a git directory nobody but root can change ----------------------
# git refuses a repository another user owns ("dubious ownership"), and that refusal stops the install: no
# fallback to an unchecked tree. A writer of .git could change what a sha names, so all of it must be root's.
# git reads no config but the clone's own, no GIT_* setting from the caller, and no replace refs; a clone that
# borrows objects (alternates) or rewrites history (grafts, replace refs) is refused, since those make the sha
# export other bytes.
while IFS= read -r v; do unset "$v"; done < <(compgen -e | grep '^GIT_' || true)
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1
g() { git --no-replace-objects -C "$src" "$@"; }
gitdir=$(g rev-parse --absolute-git-dir 2>/dev/null) || die "$src is not a git clone git will read as this user (a clone another user owns is refused): clone it as root"
common=$(g rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || die "git could not name $src's common git directory"
for d in "$gitdir" "$common"; do
  bad=$(find "$d" ! -type l \( ! -user "$TRUST_UID" -o -perm -g+w -o -perm -o+w \) -print -quit 2>/dev/null) || die "could not check $d"
  [ -z "$bad" ] || die "$bad is not root's alone (owned by root, not writable by group or others): the commit it names can't be trusted"
  for f in objects/info/alternates objects/info/http-alternates info/grafts; do
    [ ! -e "$d/$f" ] && [ ! -L "$d/$f" ] || die "$src has $f: its objects or history come from elsewhere; use a plain clone made as root"
  done
done
[ -z "$(g for-each-ref --format='%(refname)' refs/replace/)" ] || die "$src has refs/replace/: a replace ref changes what a sha exports; use a plain clone made as root"
head=$(g rev-parse --verify -q HEAD) || die "git could not read $src's HEAD"
[ "$head" = "$sha" ] || die "$src is at $head, not the reviewed $sha"
g cat-file -e "$sha^{commit}" || die "$sha is not a commit in $src"
# This script itself must be the reviewed commit's copy.
self=$(git hash-object --no-filters -- "${BASH_SOURCE[0]}") || die "could not hash this script"
[ "$self" = "$(g rev-parse --verify -q "$sha:broker/m365/install/install.sh")" ] || die "this script is not broker/m365/install/install.sh at $sha: run the reviewed copy"
PY=$(command -v python3) || die "python3 not found"
"$PY" -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "python3 >= 3.11 needed"
tmpbase=/tmp; [ "$EUID" = 0 ] || tmpbase=${TMPDIR:-/tmp}      # really root: TMPDIR is the caller's, so not used
BUILD=$(mktemp -d "$tmpbase/m365-broker-build.XXXXXXXX") || die "could not make a build directory"
trap 'rm -rf -- "$BUILD"' EXIT
g archive --format=tar "$sha" -- broker | tar -x -C "$BUILD" --no-same-owner || die "could not export broker/ at $sha"
# The export must be the tree, file for file: regular files only (no committed link, no submodule), each hashing to
# its blob (no export-subst or other attribute rewrote it), and nothing extra or missing.
n=0
while IFS= read -r -d '' entry; do
  meta=${entry%%$'\t'*}; path=${entry#*$'\t'}
  read -r mode type obj <<<"$meta"
  { [ "$type" = blob ] && { [ "$mode" = 100644 ] || [ "$mode" = 100755 ]; }; } || die "$path at $sha is a $type of mode $mode: only regular files may be installed"
  f=$BUILD/$path
  [ -f "$f" ] && [ ! -L "$f" ] || die "the export of $path is not a regular file"
  [ "$(git hash-object --no-filters -- "$f")" = "$obj" ] || die "the export of $path differs from its blob at $sha"
  n=$((n + 1))
done < <(g ls-tree -r -z --full-tree "$sha" -- broker)
[ "$n" -gt 0 ] && [ "$(find "$BUILD" -type f | wc -l)" -eq "$n" ] && [ -z "$(find "$BUILD" ! -type f ! -type d -print -quit)" ] \
  || die "the export of broker/ at $sha doesn't match its tree ($n files listed)"
B=$BUILD/broker
REQ=$B/m365/install/requirements.txt
SAFE=$B/m365/install/safe_dir.py
[ -f "$REQ" ] && [ -f "$SAFE" ] || die "$sha has no broker/m365/install (requirements.txt, safe_dir.py)"
SHA=$sha
say "installing m365-broker from $src at $SHA (exported to $BUILD)"

# 1. Users and groups ------------------------------------------------------------------------------------------
if ! getent passwd $BROKER >/dev/null; then
  run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin $BROKER
fi
getent group $CLIENTS >/dev/null || run groupadd --system $CLIENTS
for u in "${callers[@]}"; do
  [ "$u" != $BROKER ] && [ "$u" != root ] || die "$u can't be a caller"
  if ! getent passwd "$u" >/dev/null; then
    [ -n "$create" ] || die "caller $u doesn't exist (--create-caller makes it a system user with no home or login)"
    run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group "$u"
  fi
done
# The rest of the caller loop needs real uids; a dry run that would create a user stops here.
for u in "${callers[@]}"; do getent passwd "$u" >/dev/null || { [ -n "$dry" ] && { echo "DRY: (stopping: $u not created yet)"; exit 0; }; }; done
for u in "${callers[@]}"; do
  uid=$(id -u "$u"); ag=m365a-$uid
  getent group "$ag" >/dev/null || run groupadd --system "$ag"
  members=$(getent group "$ag" | cut -d: -f4)
  [ -z "$members" ] || [ "$members" = "$u" ] || die "group $ag has members other than $u: $members"
  agid=$(getent group "$ag" | cut -d: -f3)
  primaries=$(getent passwd | awk -F: -v g="$agid" -v u="$u" '$4==g && $1!=u {print $1}')
  [ -z "$primaries" ] || die "group $ag is the primary group of: $primaries"
  run usermod -aG "$ag,$CLIENTS" "$u"
done

# 2. Folders (README "Files"; serve's preflight checks the same table) -----------------------------------------
# Owner and mode change only through a descriptor opened without following a link at any step (safe_dir.py):
# the broker's user owns several of these parents and could swap a name for a link to a root file between a
# test and a chown.
mk() { local p=$1 o=$2 g=$3 m=$4 ou og
  ou=$(getent passwd "$o" | cut -d: -f3); og=$(getent group "$g" | cut -d: -f3)
  [ -n "$ou" ] && [ -n "$og" ] || die "$o or group $g doesn't exist"
  run "$PY" -I "$SAFE" "$p" "$ou" "$og" "$m" "$o:$g" || die "$p: refused (above)"; }
mk "$STATE" $BROKER $BROKER 0700
mk "$STATE/cache" $BROKER $BROKER 0700
mk "$FILES" $BROKER $BROKER 0711
for u in "${callers[@]}"; do
  uid=$(id -u "$u"); ag=m365a-$uid
  mk "$FILES/$uid" $BROKER "$ag" 0750
  mk "$FILES/$uid/inbox" $BROKER "$ag" 2750
  mk "$FILES/$uid/outbox" "$u" $BROKER 2750
done
mk "$ETC" root $BROKER 0750

# 3. The venv: root-owned, from hashes only, then the broker's own packages without dependencies --------------
# A venv can't be built elsewhere and moved (its scripts name their own path), so an existing one is moved aside,
# the new one is built in place, and a failed build puts the old one back: a bad re-run never leaves no venv.
# set -e does not apply inside a function called from `if`, so every step below returns on its own failure.
build_venv() {
  run "$PY" -I -m venv "$VENV" || return 1
  run "$VENV/bin/python" -I -m pip install --isolated --quiet --no-cache-dir --require-hashes --only-binary=:all: -r "$REQ" || return 1
  for pkg in "${PKGS[@]}"; do
    run "$VENV/bin/python" -I -m pip install --isolated --quiet --no-cache-dir --no-deps --no-build-isolation --no-index "$pkg" || return 1
  done
}
# Every broker package in the reviewed commit (broker/m365*/ with a pyproject.toml), named by what is there, not
# listed here: the core stands alone, and a commit without a layer simply installs without it. What can reach the
# root venv is exactly what the reviewed sha holds; the install record names each package.
[ -f "$B/m365/pyproject.toml" ] || die "the core package broker/m365 is missing at $SHA"
PKGS=("$B/m365")                                # the core first; then each layer found beside it
for d in "$B"/m365?*/; do [ -f "$d/pyproject.toml" ] && PKGS+=("${d%/}"); done
mk "$PREFIX" root root 0755
PREV=$VENV.prev
[ ! -e "$PREV" ] || die "$PREV exists: an earlier install stopped mid-rebuild; check it, then remove it or move it back to $VENV"
if [ -e "$VENV" ]; then say "venv exists at $VENV: rebuilding it (old one kept until the new one is built)"; run mv -- "$VENV" "$PREV"; fi
if ! build_venv; then
  run rm -rf -- "$VENV"
  if [ -e "$PREV" ]; then run mv -- "$PREV" "$VENV"; die "venv build failed; the previous venv is back in place"; fi
  die "venv build failed"
fi
[ ! -e "$PREV" ] || run rm -rf -- "$PREV"
run chown -R root:root "$PREFIX"; run chmod -R go-w "$PREFIX"
REQSHA=$(sha256sum "$REQ" | cut -d' ' -f1)

# 4. The broker's certificate (confidential client). The key is made here and never leaves this host. ----------
# A link at either name stops the install, whatever it points at (a dangling one too). A new pair is
# made under temporary names in $ETC (root's) and renamed into place: a rename replaces a name, never follows it.
[ ! -L "$KEY" ] && [ ! -L "$CERT" ] || die "$KEY or $CERT is a link: the key and certificate must be real files here"
if [ -e "$KEY" ]; then
  [ -f "$KEY" ] && [ "$(stat -c '%U:%G %a %h' "$KEY")" = "root:$BROKER 640 1" ] || die "$KEY exists with the wrong owner, mode or link count (want root:$BROKER 640, one link)"
  [ -f "$CERT" ] || die "$KEY exists but $CERT doesn't: not making a new key over a kept one; check, then move both aside"
  [ "$(openssl pkey -in "$KEY" -pubout)" = "$(openssl x509 -in "$CERT" -noout -pubkey)" ] || die "$CERT is not the certificate of $KEY"
  say "key and certificate exist and match, kept: $KEY"
elif [ -n "$dry" ]; then
  [ ! -e "$CERT" ] || die "$CERT exists without $KEY: check, then move it aside"
  echo "DRY: make a key and certificate in $ETC (openssl req -x509 -newkey rsa:3072), key root:$BROKER 0640"
else
  [ ! -e "$CERT" ] || die "$CERT exists without $KEY: check, then move it aside"
  old_umask=$(umask); umask 077   # the key is never readable beyond root, even between openssl and the chmod below
  tkey=$(mktemp "$ETC/.broker-cert.key.XXXXXXXX") && tcert=$(mktemp "$ETC/.broker-cert.pem.XXXXXXXX") || die "could not make temporary files in $ETC"
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days $CERT_DAYS \
      -subj "/CN=m365-broker $(hostname -s)" -keyout "$tkey" -out "$tcert" 2>/dev/null || { rm -f -- "$tkey" "$tcert"; die "openssl could not make the key"; }
  umask "$old_umask"
  chown root:$BROKER "$tkey"; chmod 0640 "$tkey"
  chown root:root "$tcert"; chmod 0644 "$tcert"
  mv -fT -- "$tcert" "$CERT"; mv -fT -- "$tkey" "$KEY"
fi

# 4b. The notifications' clientState (--notify): the one secret on the notification path ---------
if [ -n "$notify" ]; then
  [ ! -L "$NOTIFY" ] || die "$NOTIFY is a link: the clientState must be a real file here"
  if [ -e "$NOTIFY" ]; then
    [ -f "$NOTIFY" ] && [ "$(stat -c '%U:%G %a %h' "$NOTIFY")" = "root:$BROKER 640 1" ] || die "$NOTIFY exists with the wrong owner, mode or link count (want root:$BROKER 640, one link)"
    say "the notifications' clientState exists, kept: $NOTIFY"
  elif [ -n "$dry" ]; then
    echo "DRY: make $NOTIFY (openssl rand -base64 48), root:$BROKER 0640"
  else
    old_umask=$(umask); umask 077
    tns=$(mktemp "$ETC/.notify-client-state.XXXXXXXX") || die "could not make a temporary file in $ETC"
    openssl rand -base64 48 > "$tns" || { rm -f -- "$tns"; die "openssl could not make the clientState"; }
    umask "$old_umask"
    chown root:$BROKER "$tns"; chmod 0640 "$tns"
    mv -fT -- "$tns" "$NOTIFY"
  fi
fi

# 5. systemd units (installed, enabled only with --enable after a clean check) --------------------------------
for f in m365-broker.service m365-broker.socket; do
  run install -m 0644 -o root -g root "$B/m365/systemd/$f" "$UNITS/$f"
done
if [ -d "$R/run/systemd/system" ]; then run systemctl daemon-reload; else say "no systemd running here: units copied, not loaded"; fi

# 6. Config and install_check --------------------------------------------------------------------------------
check=skipped
if [ -n "$config" ]; then
  # Read once, through a descriptor opened without following a link at any step, then written under a temporary
  # name in $ETC and renamed in: --config may sit where another user can swap it.
  if [ -n "$dry" ]; then echo "DRY: copy $config to $ETC/config.toml (root:$BROKER 0640)"; else
    tconf=$(mktemp "$ETC/.config.toml.XXXXXXXX") || die "could not make a temporary file in $ETC"
    "$PY" -I - "$config" "$tconf" <<'PYREAD' || { rm -f -- "$tconf"; die "--config must be a regular file reached through no link (above)"; }
import os, stat, sys
path, out = sys.argv[1], sys.argv[2]
flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
parts = [p for p in os.path.abspath(path).split("/") if p]
fd = os.open("/", flags | os.O_DIRECTORY)
for i, name in enumerate(parts):
    try:
        nfd = os.open(name, flags | (0 if i == len(parts) - 1 else os.O_DIRECTORY), dir_fd=fd)
    except OSError as e:
        sys.exit(f"install: {path}: {'/'.join(parts[:i + 1])} is a link or missing ({e.strerror})")
    os.close(fd)
    fd = nfd
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 20:
    sys.exit(f"install: {path} is not a regular file under 1 MB")
data = b""
while chunk := os.read(fd, 65536):
    data += chunk
with open(out, "wb") as f:
    f.write(data)
PYREAD
    chown root:$BROKER "$tconf"; chmod 0640 "$tconf"; mv -fT -- "$tconf" "$ETC/config.toml"
  fi
  if [ -z "$dry" ]; then
    if "$VENV/bin/m365-broker-install-check" "$ETC/config.toml"; then check=clean; else check=FAILED; fi
  fi
fi

# 7. The install record ---------------------------------------------------------------------------------------
[ -n "$dry" ] && { echo "DRY: done"; exit 0; }
thumb1=$(openssl x509 -in "$CERT" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)
thumb256=$(openssl x509 -in "$CERT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :)
cat <<EOF
== install record $(date -u +%FT%TZ) on $(hostname -s)
source commit       $SHA
requirements sha256 $REQSHA
venv                $VENV (root-owned, go-w)
packages            $(for p in "${PKGS[@]}"; do printf '%s ' "${p##*/}"; done)
callers             $(for u in "${callers[@]}"; do printf '%s(%s) ' "$u" "$(id -u "$u")"; done)
certificate         $CERT  expires $(openssl x509 -in "$CERT" -noout -enddate | cut -d= -f2)
  thumbprint sha1   $thumb1   (Entra shows this one)
  thumbprint sha256 $thumb256
key                 $KEY  ($(stat -c '%U:%G %a' "$KEY"))
install_check       $check
EOF
if [ "$check" = FAILED ]; then die "install_check found problems (above); the socket is not enabled"; fi
if [ -n "$enable" ]; then
  [ "$check" = clean ] || die "--enable needs --config and a clean install_check"
  systemctl enable --now m365-broker.socket
  echo "socket enabled: $(systemctl is-active m365-broker.socket)"
fi
echo "next: upload $CERT (never the key) to the app registration; then a person signs in with m365-broker-login"
