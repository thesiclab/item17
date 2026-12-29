#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

usage() { echo 'usage: install.sh install|uninstall --operator LOGIN [--prefix NAME] [--subscriptions]' >&2; exit 2; }
fail() { echo "wallet: $*" >&2; exit 1; }
[[ $# -ge 1 ]] || usage
mode=$1; shift
operator= prefix=trailcam subscriptions=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --operator) [[ $# -ge 2 ]] || usage; operator=$2; shift 2 ;;
        --prefix) [[ $# -ge 2 ]] || usage; prefix=$2; shift 2 ;;
        --subscriptions) subscriptions=1; shift ;;
        *) usage ;;
    esac
done
[[ $mode == install || ( $mode == uninstall && $subscriptions == 0 ) ]] || usage
[[ -n $operator ]] || usage
[[ $EUID == 0 ]] || fail 'run as root'

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
name=()   # Item 17 before 0.3 knows only trailcam and has no --prefix
if [[ $prefix != trailcam ]]; then
    name=(--prefix "$prefix")
    core=${src%/addons/wallet}
    [[ $core != "$src" ]] || core=${src%-wallet}-fw
    /usr/bin/python3 -IB - "$core" "$prefix" <<'PY' || exit 2
import sys
sys.path.insert(0, sys.argv[1])
from cli import layout
try:
    layout.check_name(sys.argv[2])
except ValueError as e:
    sys.exit(f"wallet: --prefix: {e}")
PY
fi
account=$prefix-wallet
framework=/usr/local/lib/$prefix-fw
native=$framework/tools/item17-native
addon=/usr/local/lib/$account
etc=/etc/$prefix
seal=/etc/credstore.encrypted/$account
sysusers=/etc/sysusers.d/$account.conf
unit=/etc/systemd/system
[[ -x $native ]] || fail "install Item 17 as $prefix first"
run_native() (cd -- "$framework" && "$native" "$@" --operator "$operator" "${name[@]}")
fill() { sed "s|@PREFIX@|$prefix|g" "$src/$1" >"$stage/$2"; chmod 0644 "$stage/$2"; }

if [[ $mode == uninstall ]]; then
    if [[ -f $etc/jobs/wallet-subs.toml ]]; then
        run_native klass remove wallet-subs
        [[ ! -f $etc/jobs/wallet-subs.toml ]] || fail 'subscription class remains installed'
    fi
    if [[ -f $etc/doors/wallet.json ]]; then
        run_native door remove wallet
        [[ ! -f $etc/doors/wallet.json ]] || fail 'wallet door remains installed'
    fi
    if [[ -f $unit/$account.service ]]; then
        systemctl disable --now "$account.service" "$account.socket"
        rm -- "$unit/$account.service" "$unit/$account.socket"
        systemctl daemon-reload
    fi
    rm -f -- "$sysusers"
    rm -rf -- "$addon"
    echo 'Wallet removed; config, sealed keys, signer account and state retained.'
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
[[ -s $seal/wallet-key && -s $seal/wallet-door-secret ]] || fail 'initialize the wallet keys first (see docs/wallet.md)'
state=/var/lib/$account
door=$etc/doors/wallet.json
fresh=1
if [[ -f $door ]]; then
    fresh=0
    trusted_dir "$addon"
    [[ -f $unit/$account.service && -f $unit/$account.socket ]] || fail 'wallet installation is incomplete'
    [[ $subscriptions == 1 && ! -f $etc/jobs/wallet-subs.toml ]] || exit 0
else
    trusted_dir "$src"
    unsafe=$(find "$src" \( ! -user root -o ! -group root -o -perm /022 -o ! \( -type d -o -type f \) \) -print -quit)
    [[ -z $unsafe ]] || fail "untrusted release file: $unsafe"
    for path in "$addon" "$sysusers" "$unit/$account.service" "$unit/$account.socket" \
        "/etc/credstore.encrypted/$prefix-agw/wallet-door-secret"; do
        [[ ! -e $path && ! -L $path ]] || fail "existing wallet footprint: $path"
    done
fi

if [[ $fresh == 1 ]]; then
    echo "Install the wallet signer, enroll its door for $operator and TEST GET /status before enabling it."
fi
if [[ $subscriptions == 1 ]]; then echo 'Enroll and TEST the wallet subscription class.'; fi
read -r -p 'Go ahead? [y/N] ' answer </dev/tty
[[ $answer == [yY] ]] || exit 0

stage= installed=0 units=0 enrolled=0 new_user=0 new_group=0 new_state=0 new_sysusers=0
rollback() {
    local rc=$?
    trap - EXIT
    if (( rc != 0 && fresh )); then
        if (( enrolled )); then
            if ! /usr/bin/python3 -IB - "$framework" "$etc/site.toml" <<'PY'
import fcntl
import os
import sys

sys.path.insert(0, sys.argv[1])
from cli.door import Host, Pipeline
from cli.native import native_state
from common import config

lock = os.open("/root", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
fcntl.flock(lock, fcntl.LOCK_EX)
site = config.load(sys.argv[2])
with config.using(site):
    pipe = Pipeline(Host(site), native_state(site))
    pipe.remove(pipe.check_remove("wallet"))
PY
            then
                echo 'wallet: could not roll back door enrollment; keeping the signer and its files for recovery' >&2
                exit "$rc"
            fi
        fi
        if (( units )); then
            systemctl disable --now "$account.service" "$account.socket" || :
            rm -f -- "$unit/$account.service" "$unit/$account.socket" "$sysusers"
            systemctl daemon-reload || :
        fi
        if (( new_sysusers )); then rmdir -- "${sysusers%/*}"; fi
        if (( new_state )); then rm -rf -- "$state"; fi
        if (( new_user )) && getent passwd "$account" >/dev/null; then userdel "$account" || :; fi
        if (( new_group )) && getent group "$account" >/dev/null; then groupdel "$account" || :; fi
        if (( installed )); then rm -rf -- "$addon"; fi
    fi
    if [[ -n $stage ]]; then rm -rf -- "$stage"; fi
    exit "$rc"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM

if (( fresh )); then
    stage=$(mktemp -d "${addon}.XXXXXX")
    for subdir in wallet tools jobs/wallet_subs examples/classes/wallet-subs templates/wallet; do
        install -d -o root -g root -m 0755 "$stage/$subdir"
    done
    install -o root -g root -m 0644 "$src"/wallet/*.py "$stage/wallet/"
    install -o root -g root -m 0644 "$src/tools/wallet.py" "$stage/tools/"
    install -o root -g root -m 0755 "$src/tools/item17-wallet" "$stage/tools/"
    install -o root -g root -m 0644 "$src"/jobs/wallet_subs/*.py "$stage/jobs/wallet_subs/"
    fill examples/classes/wallet-subs/job.toml examples/classes/wallet-subs/job.toml
    fill wallet.json wallet.json
    for kind in conf service socket; do
        fill "templates/wallet/@PREFIX@-wallet.$kind" "templates/wallet/$account.$kind"
    done
    install -o root -g root -m 0755 "$src/install.sh" "$stage/"
    chown root:root "$stage"
    chmod 0755 "$stage"
    mv -T -- "$stage" "$addon"
    installed=1
    stage=
fi

/usr/bin/python3 -IB - "$addon" "$framework" "/etc/$account/wallet.toml" "$subscriptions" <<'PY'
import sys
sys.path[:0] = sys.argv[1:3]
from wallet.conf import load
c = load(sys.argv[3])
if not c.safe or not c.module_address:
    sys.exit("Finish the hardware-wallet setup before installing the wallet door.")
if sys.argv[4] == "1" and c.module != "roles":
    sys.exit("Subscriptions require the Roles module.")
PY

if (( fresh )); then
    if ! getent passwd "$account" >/dev/null; then new_user=1; fi
    if ! getent group "$account" >/dev/null; then new_group=1; fi
    if [[ ! -e $state && ! -L $state ]]; then new_state=1; fi
    units=1
    if [[ ! -d ${sysusers%/*} ]]; then
        install -d -o root -g root -m 0755 "${sysusers%/*}"
        new_sysusers=1
    fi
    install -o root -g root -m 0644 "$addon/templates/wallet/$account.conf" "$sysusers"
    install -o root -g root -m 0644 "$addon/templates/wallet/$account".{service,socket} "$unit/"
    systemd-sysusers "$sysusers"
    systemctl daemon-reload
    systemctl start "$account.service"
    run_native door add "$addon/wallet.json" --secret-fd 3 \
        3< <(systemd-creds decrypt --name=wallet-door-secret "$seal/wallet-door-secret" -)
    [[ -f $door ]] || fail 'wallet door was not installed'
    enrolled=1
    systemctl enable "$account.socket" "$account.service"
fi
if [[ $subscriptions == 1 && ! -f $etc/jobs/wallet-subs.toml ]]; then
    run_native klass add "$addon/examples/classes/wallet-subs/job.toml"
    [[ -f $etc/jobs/wallet-subs.toml ]] || fail 'subscription class was not installed'
fi
