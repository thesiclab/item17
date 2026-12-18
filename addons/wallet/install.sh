#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

usage() { echo 'usage: install.sh install|uninstall --operator LOGIN [--subscriptions]' >&2; exit 2; }
fail() { echo "wallet: $*" >&2; exit 1; }
[[ $# -ge 1 ]] || usage
mode=$1; shift
operator= subscriptions=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --operator) [[ $# -ge 2 ]] || usage; operator=$2; shift 2 ;;
        --subscriptions) subscriptions=1; shift ;;
        *) usage ;;
    esac
done
[[ $mode == install || ( $mode == uninstall && $subscriptions == 0 ) ]] || usage
[[ -n $operator ]] || usage
[[ $EUID == 0 ]] || fail 'run as root'

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
framework=/usr/local/lib/trailcam-fw
native=$framework/tools/item17-native
addon=/usr/local/lib/trailcam-wallet
etc=/etc/trailcam
seal=/etc/credstore.encrypted/trailcam-wallet
unit=/etc/systemd/system
[[ -x $native ]] || fail 'install Item 17 first'
run_native() (cd -- "$framework" && "$native" "$@")

if [[ $mode == uninstall ]]; then
    if [[ -f $etc/jobs/wallet-subs.toml ]]; then
        run_native klass remove wallet-subs --operator "$operator"
        [[ ! -f $etc/jobs/wallet-subs.toml ]] || fail 'subscription class remains installed'
    fi
    if [[ -f $etc/doors/wallet.json ]]; then
        run_native door remove wallet --operator "$operator"
        [[ ! -f $etc/doors/wallet.json ]] || fail 'wallet door remains installed'
    fi
    if [[ -f $unit/trailcam-wallet.service ]]; then
        systemctl disable --now trailcam-wallet.service trailcam-wallet.socket
        rm -- "$unit/trailcam-wallet.service" "$unit/trailcam-wallet.socket"
        systemctl daemon-reload
    fi
    rm -f -- /etc/sysusers.d/trailcam-wallet.conf
    rm -rf -- "$addon"
    echo 'Wallet removed; config, sealed keys, signer account and state retained.'
    exit
fi

[[ -s $seal/wallet-key && -s $seal/wallet-door-secret ]] || fail 'initialize the wallet keys first (see docs/wallet.md)'
/usr/bin/python3 -I - "$src" "$framework" "$etc/wallet.toml" "$subscriptions" <<'PY'
import sys
sys.path[:0] = sys.argv[1:3]
from wallet.conf import load
c = load(sys.argv[3])
if not c.safe or not c.module_address:
    sys.exit("Finish the hardware-wallet setup before installing the wallet door.")
if sys.argv[4] == "1" and c.module != "roles":
    sys.exit("Subscriptions require the Roles module.")
PY

for subdir in wallet tools jobs/wallet_subs examples/classes/wallet-subs templates/wallet; do
    install -d -m 0755 "$addon/$subdir"
done
if [[ $src != "$addon" ]]; then
    install -m 0644 "$src"/wallet/*.py "$addon/wallet/"
    install -m 0644 "$src/tools/wallet.py" "$addon/tools/"
    install -m 0755 "$src/tools/item17-wallet" "$addon/tools/"
    install -m 0644 "$src"/jobs/wallet_subs/*.py "$addon/jobs/wallet_subs/"
    install -m 0644 "$src/examples/classes/wallet-subs/job.toml" "$addon/examples/classes/wallet-subs/"
    install -m 0644 "$src/wallet.json" "$addon/"
    install -m 0644 "$src"/templates/wallet/trailcam-wallet.* "$addon/templates/wallet/"
    install -m 0755 "$src/install.sh" "$addon/"
fi
install -d -m 0755 /etc/sysusers.d
install -m 0644 "$addon/templates/wallet/trailcam-wallet.conf" /etc/sysusers.d/
install -m 0644 "$addon"/templates/wallet/trailcam-wallet.{service,socket} "$unit/"
systemd-sysusers /etc/sysusers.d/trailcam-wallet.conf
systemctl daemon-reload
systemctl enable --now trailcam-wallet.socket trailcam-wallet.service
if [[ ! -f $etc/doors/wallet.json ]]; then
    run_native door add "$addon/wallet.json" --operator "$operator" --secret-fd 3 \
        3< <(systemd-creds decrypt --name=wallet-door-secret "$seal/wallet-door-secret" -)
    [[ -f $etc/doors/wallet.json ]] || fail 'wallet door was not installed'
fi
if [[ $subscriptions == 1 && ! -f $etc/jobs/wallet-subs.toml ]]; then
    run_native klass add "$addon/examples/classes/wallet-subs/job.toml" --operator "$operator"
    [[ -f $etc/jobs/wallet-subs.toml ]] || fail 'subscription class was not installed'
fi
