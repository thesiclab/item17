#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

usage() { echo 'usage: install.sh install|uninstall --operator LOGIN [--prefix NAME]' >&2; exit 2; }
fail() { echo "scripts: $*" >&2; exit 1; }
[[ $# -ge 1 ]] || usage
mode=$1; shift
operator= prefix=trailcam
while [[ $# -gt 0 ]]; do
    case "$1" in
        --operator) [[ $# -ge 2 ]] || usage; operator=$2; shift 2 ;;
        --prefix) [[ $# -ge 2 ]] || usage; prefix=$2; shift 2 ;;
        *) usage ;;
    esac
done
[[ $mode == install || $mode == uninstall ]] || usage
[[ -n $operator ]] || usage
[[ $EUID == 0 ]] || fail 'run as root'

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
core=${src%/addons/scripts}
[[ $core != "$src" ]] || core=${src%-scripts}-fw
/usr/bin/python3 -IB - "$core" "$prefix" <<'PY' || exit 2
import sys
sys.path.insert(0, sys.argv[1])
from cli import layout
try:
    layout.check_name(sys.argv[2])
except ValueError as e:
    sys.exit(f"scripts: --prefix: {e}")
PY
account=$prefix-scripts
framework=/usr/local/lib/$prefix-fw
native=$framework/tools/item17-native
addon=/usr/local/lib/$account
state=/var/lib/$account
unit=/etc/systemd/system
door=/etc/$prefix/doors/scripts.json
class=/etc/$prefix/jobs/script-review.toml
[[ -x $native ]] || fail "install Item 17 as $prefix first"

# One question covers everything below, so the native commands do not ask again.
run_native() (cd -- "$framework" && ITEM17_CONFIRMED=1 "$native" "$@" --operator "$operator" --prefix "$prefix")
fill() { sed "s|@PREFIX@|$prefix|g" "$src/$1" >"$stage/$2"; chmod 0644 "$stage/$2"; }
ask() {
    local answer
    read -r -p 'Go ahead? [y/N] ' answer </dev/tty
    [[ $answer == [yY] ]] || exit 0
}
running() {
    local active
    active=$(systemctl show --property=ActiveState --value "$account-run.service") || return 0
    [[ $active == inactive || $active == failed ]] || return 0
    systemctl is-active --quiet "$account.service" && grep -qs '"state": "starting"' "$state"/r*/run.json
}
remove() {      # each step is skipped when it is already done, so it can run again
    if running; then echo 'scripts: a script is running; try again when it has ended' >&2; return 1; fi
    if [[ -f $door ]]; then run_native door remove scripts || return 1; fi
    if [[ -f $unit/$account.service ]]; then
        systemctl stop "$account.service" "$account.socket" || return 1
        if running; then       # a waiting script was approved just now
            systemctl start "$account.socket" "$account.service"
            echo 'scripts: a script has just started; try again when it has ended' >&2
            return 1
        fi
        systemctl disable "$account.service" "$account.socket" || return 1
        rm -f -- "$unit/$account.service" "$unit/$account.socket"
        systemctl daemon-reload
    fi
    if [[ -f $class ]]; then run_native klass remove script-review || return 1; fi
    rm -rf -- "$addon"
}

if [[ $mode == uninstall ]]; then
    if running; then fail 'a script is running; try again when it has ended'; fi
    echo "Remove the scripts door, the runner $account.service, the reviewer job script-review and $addon."
    echo "Keep the run records in $state."
    ask
    remove || fail 'not finished; run the uninstall again'
    echo "Script runner removed. The run records are in $state."
    exit
fi

trusted_dir() {
    local dir=$1 mode
    while :; do
        [[ -d $dir && ! -L $dir ]] || fail "not a real directory: $dir"
        mode=$(stat -c '%u:%g:%a' -- "$dir")
        [[ $mode == 0:0:* && $((8#${mode##*:} & 022)) == 0 ]] || fail "untrusted directory: $dir"
        [[ $dir != / ]] || break
        dir=${dir%/*}; dir=${dir:-/}
    done
}

trusted_dir "${addon%/*}"
trusted_dir "$framework"
trusted_dir "$src"
unsafe=$(find "$src" \( ! -user root -o ! -group root -o -perm /022 -o ! \( -type d -o -type f \) \) -print -quit)
[[ -z $unsafe ]] || fail "untrusted release file: $unsafe"
for path in "$addon" "$unit/$account.service" "$unit/$account.socket" "$door" "$class"; do
    [[ ! -e $path && ! -L $path ]] || fail "already there, uninstall it first: $path"
done
for file in approve_operator_wire.py approve_gate.py; do
    cmp -s -- "$core/adapt/$file" "$framework/adapt/$file" || fail 'update Item 17 to this release first'
done
systemctl is-active --quiet "$prefix-approve.service" || fail 'set up approvals first (docs/approve.md)'

undo="$addon/install.sh uninstall --operator $operator --prefix $prefix"
cat <<EOF
Install the script runner for $operator:
- its code in $addon and its run records in $state
- the reviewer job script-review, which asks a model through the door named in its job.toml
- $account.service, which runs as root and starts a script only after a review and a touch
- the door scripts, for the operator's session only
- TEST: one harmless script that prints a line. It waits for your touch.
If a step fails, everything but the run records is removed again.
Undo later: $undo
EOF
ask

stage= installed=0
rollback() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [[ -n $stage ]]; then rm -rf -- "$stage"; fi
    if (( rc != 0 && installed )); then
        echo 'scripts: the install failed; removing it again' >&2
        if ! remove; then
            echo "scripts: could not remove everything. Run: $undo" >&2
        fi
    fi
    exit "$rc"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM

stage=$(mktemp -d "$addon.XXXXXX")
for subdir in scripts jobs/script_review examples/classes/script-review templates/scripts; do
    install -d -o root -g root -m 0755 "$stage/$subdir"
done
install -o root -g root -m 0644 "$src"/scripts/*.py "$stage/scripts/"
install -o root -g root -m 0644 "$src"/jobs/script_review/{*.py,prompt.txt,schema.json} "$stage/jobs/script_review/"
fill examples/classes/script-review/job.toml examples/classes/script-review/job.toml
fill scripts.json scripts.json
for kind in service socket; do
    fill "templates/scripts/@PREFIX@-scripts.$kind" "templates/scripts/$account.$kind"
done
install -o root -g root -m 0755 "$src/install.sh" "$stage/"
chown root:root "$stage"
chmod 0755 "$stage"
mv -T -- "$stage" "$addon"
installed=1
stage=

run_native klass add "$addon/examples/classes/script-review/job.toml"      # makes the folders the runner needs
install -o root -g root -m 0644 "$addon/templates/scripts/$account".{service,socket} "$unit/"
systemctl daemon-reload
systemctl enable --now "$account.socket" "$account.service"
run_native door add "$addon/scripts.json"

cd /
runuser -u "$operator" -- /usr/bin/python3 -I - "$framework/tools/item17-door" <<'PY'
import json
import subprocess
import sys
import time


def door(method, path, body=""):
    p = subprocess.run([sys.argv[1], "scripts", method, path], input=body, capture_output=True, text=True)
    if p.returncode:
        sys.exit(f"TEST failed: {p.stderr.strip()} {p.stdout.strip()}")
    return json.loads(p.stdout)


run = door("POST", "/submit", json.dumps({
    "name": "install-test", "why": "show that an approved script runs on this machine",
    "script": "echo 'Item 17 ran this approved script.'\n", "undo": "none: it only prints one line"}))["run"]
says = {"reviewing": "the reviewer reads the script",
        "waiting": "approve it now, on the approval page or with your key"}
state = None
while state in (None, "reviewing", "waiting", "starting"):
    step = next(r for r in door("GET", "/runs")["runs"] if r["run"] == run)["script"]
    if step["state"] != state:
        state = step["state"]
        print(f"TEST: {says.get(state, state)}", flush=True)
    time.sleep(1)
if state != "done" or "Item 17 ran this approved script." not in step["output"]:
    sys.exit(f"TEST failed: {state}: {step.get('reason') or step.get('output')}")
PY
echo "Script runner installed. How to use it: addons/scripts/docs/scripts.md"
