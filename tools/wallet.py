"""item17-wallet: set up and run the wallet door (docs/wallet.md). Root runs it on the box (the commands that touch
the door key); the agent never runs it, it uses the `wallet` door.

    item17-wallet init   --conf F                      mint the door key and seal it (systemd-creds), print its address
    item17-wallet setup  --conf F --owner 0x.. [--owner 0x..] [--module auto|roles|allowance]
                                                       deploy the Safe (+ Roles), write F, prepare the turn-on transaction
    item17-wallet status | sweep | send TO AMOUNT | pay URL
    item17-wallet policy | lockdown | assign           prepare a Ledger-signed change
    item17-wallet submit ID SIGNATURE | cancel ID
    item17-wallet sub list | pay-due | skip NAME | pause NAME | resume NAME
    item17-wallet serve  --port N                      the signer service (systemd runs it)

Every command takes --conf (default /etc/<prefix>/wallet.toml), --state (default /var/lib/<prefix>-wallet) and
--key-file (default $CREDENTIALS_DIRECTORY/wallet-key, the sealed door key systemd opens for the service).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import config, paths, root_files  # noqa: E402
from wallet import conf as confmod, core, evm, server, setup  # noqa: E402

CRED_NAME = "wallet-key"
SECRET_NAME = "wallet-door-secret"


def _key(path: str) -> evm.Key:
    with open(path) as f:
        return evm.Key.from_hex(f.read())


def _say(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _seal(name: str, value: str, out: str) -> None:
    with root_files.parent(out, create=True) as (directory, basename):
        key = "host+tpm2" if subprocess.run(["systemd-creds", "has-tpm2"], capture_output=True).returncode == 0 else "host"
        with root_files.replace_file(directory, basename, mode=0o600) as sealed:
            subprocess.run(["systemd-creds", "encrypt", f"--with-key={key}", f"--name={name}", "-", "-"],
                           input=value.encode(), stdout=sealed, check=True)
    if key == "host":
        print("sealed with the host key (trial mode, weaker: a copy of this disk can open it)")


def cmd_init(a) -> int:
    k = evm.Key.new()
    secret = secrets.token_urlsafe(32)
    if a.plain:   # tests and fork rehearsals only: plain files, never on a real box
        os.makedirs(a.plain, mode=0o700, exist_ok=True)
        for n, v in ((CRED_NAME, k.secret_hex()), (SECRET_NAME, secret)):
            fd = os.open(os.path.join(a.plain, n), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, v.encode())
            os.close(fd)
    else:
        _seal(CRED_NAME, k.secret_hex(), os.path.join(a.credstore, CRED_NAME))
        _seal(SECRET_NAME, secret, os.path.join(a.credstore, SECRET_NAME))
    print(f"door key: {k.address}")
    print("Send it a little ETH on the wallet's chain for gas (it pays for the setup and each Free payment).")
    print(f"The door's bearer secret ({SECRET_NAME}) is the key `item17-native door add wallet.json` seals for "
          "agentgateway: pipe it in from the sealed copy, never print it.")
    return 0


def cmd_setup(a) -> int:
    c = confmod.load(a.conf)
    door = _key(a.key_file)
    c.owners = [evm.checksum(o) for o in a.owner]
    rpc = evm.Rpc(c.rpc)
    if rpc.chain_id() != c.chain_id:
        print(f"the RPC answers chain {rpc.chain_id()}, the conf says {c.chain_id}", file=sys.stderr)
        return 2
    if rpc.balance(door.address) < c.gas_floor_wei:
        print(f"the door key {door.address} has no gas yet: send it a little ETH first", file=sys.stderr)
        return 2
    if a.module == "auto":
        c.module = setup.choose_module(c)
    else:
        c.module = a.module
    if c.module == "allowance" and c.subs:
        print("Subscriptions are off with the Allowance Module (it cannot tie an allowance to a payee).")
    print(f"Deploying the Safe (owners {', '.join(c.owners)}, threshold 1)"
          + (" and its Roles mod" if c.module == "roles" else "") + "; the door key pays the gas.")
    c.safe, c.module_address = setup.deploy(rpc, c, door, int.from_bytes(os.urandom(8), "big"))
    confmod.save(a.conf, c)
    print(f"Safe {c.safe}; module {c.module} at {c.module_address}; {a.conf} updated.")
    w = core.Wallet(c, door, a.state, rpc)
    _say(w.prepare_setup())
    print("Sign it on the hardware wallet (check to = MultiSendCallOnly, operation 1, the nonce), then run the "
          "submit line with the signature.")
    return 0


def _wallet(a) -> core.Wallet:
    return core.Wallet(confmod.load(a.conf), _key(a.key_file), a.state)


def cmd_simple(a) -> int:
    w = _wallet(a)
    try:
        if a.cmd == "status":
            _say(w.status())
        elif a.cmd == "sweep":
            _say(w.sweep())
        elif a.cmd == "send":
            _say(w.send(a.to, a.amount))
        elif a.cmd == "pay":
            r = w.pay_x402(a.url)
            r["body"] = r["body"][:2000].decode("utf-8", "replace")
            _say(r)
        elif a.cmd == "policy":
            _say(w.prepare_policy())
        elif a.cmd == "lockdown":
            _say(w.prepare_lockdown())
        elif a.cmd == "assign":
            _say(w.prepare_assign())
        elif a.cmd == "submit":
            _say(w.submit(a.id, a.signature))
        elif a.cmd == "cancel":
            _say(w.cancel(a.id))
        elif a.cmd == "sub":
            if a.action == "list":
                _say({"subscriptions": w.subs_status(), "due": w.subs_due()})
            elif a.action == "pay-due":
                _say(server.pay_due(w))
            elif a.action == "skip":
                _say(w.skip_sub(a.name))
            else:
                _say(w.pause_sub(a.name, a.action == "pause"))
    except core.NeedsLedger as e:
        print(f"Needs the Ledger: {e.why}")
        _say(e.pending)
        return 3
    except core.Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


def cmd_serve(a) -> int:
    w = _wallet(a)
    with open(a.secret_file) as f:
        secret = f.read().strip()
    srv = server.make_server(w, a.port, secret)
    stop = threading.Event()
    if a.lockup:
        threading.Thread(target=server.lockup_watch, args=(w, a.lockup, stop), daemon=True).start()
    print(f"wallet signer on 127.0.0.1:{a.port}, door key {w.key.address}", flush=True)
    try:
        srv.serve_forever()
    finally:
        stop.set()
    return 0


def main(argv=None) -> int:
    creds = os.environ.get("CREDENTIALS_DIRECTORY", "")
    p = argparse.ArgumentParser(prog="item17-wallet")
    p.add_argument("--site", help="site.toml used for default paths")
    p.add_argument("--conf", help="wallet config (default: [paths] wallet_config)")
    p.add_argument("--state", help="wallet state (default: /var/lib/<prefix>-wallet)")
    p.add_argument("--key-file", default=os.path.join(creds, CRED_NAME) if creds else "")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--credstore", help="sealed credentials (default: [paths] wallet_credstore)")
    i.add_argument("--plain", help=argparse.SUPPRESS)
    s = sub.add_parser("setup")
    s.add_argument("--owner", action="append", required=True)
    s.add_argument("--module", choices=("auto", "roles", "allowance"), default="auto")
    for n in ("status", "sweep", "policy", "lockdown", "assign"):
        sub.add_parser(n)
    x = sub.add_parser("send")
    x.add_argument("to")
    x.add_argument("amount")
    x = sub.add_parser("pay")
    x.add_argument("url")
    x = sub.add_parser("submit")
    x.add_argument("id")
    x.add_argument("signature")
    x = sub.add_parser("cancel")
    x.add_argument("id")
    x = sub.add_parser("sub")
    x.add_argument("action", choices=("list", "pay-due", "skip", "pause", "resume"))
    x.add_argument("name", nargs="?", default="")
    x = sub.add_parser("serve")
    x.add_argument("--port", type=int, required=True)
    x.add_argument("--secret-file", default=os.path.join(creds, SECRET_NAME) if creds else "")
    x.add_argument("--lockup", default="", help="Item 17's lockup.json: sweep after each lock up")
    a = p.parse_args(argv)
    needs_site = ((a.cmd != "init" and (a.conf is None or a.state is None)) or
                  (a.cmd == "init" and not a.plain and a.credstore is None))
    if a.site or needs_site:
        try:
            n = paths.table(config.load(a.site) if a.site else config.site())
        except config.SiteError as e:
            p.error(str(e))
        if a.cmd == "init":
            if a.credstore is None:
                a.credstore = n["WALLET_CREDSTORE"]
        else:
            if a.conf is None:
                a.conf = n["WALLET_CONFIG"]
            if a.state is None:
                a.state = n["WALLET_STATE"]
    try:
        if a.cmd == "init":
            return cmd_init(a)
        if a.cmd == "setup":
            return cmd_setup(a)
        if a.cmd == "serve":
            return cmd_serve(a)
        return cmd_simple(a)
    except (OSError, confmod.ConfError, subprocess.CalledProcessError) as e:
        p.error(str(e))


if __name__ == "__main__":
    sys.exit(main())
