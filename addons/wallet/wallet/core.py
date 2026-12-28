"""The wallet door's logic (docs/wallet.md). Two money levels:

- Free: the door key signs by itself; the chain holds it to the allowlist, the per-payment cap and the daily caps
  (Roles v2), or to one daily total (the Allowance Module fallback, where this code keeps the allowlist and the cap).
- Ledger: everything else becomes a Safe transaction written to `pending/<id>.json` as EIP-712 typed data; the
  operator signs it on the hardware wallet and hands back the signature (`submit`). The chain checks the owner's
  signature, so nothing on this box can stand in for it.
"""

from __future__ import annotations

import errno
import http.client
import ipaddress
import json
import os
import secrets
import socket
import ssl
import tempfile
import threading
import time
import urllib.parse

from wallet import conf as confmod, evm, safe as S, x402

UA = "item17-wallet/1"
FETCH_MAX = 4 * 1024 * 1024


def _own(addr: str) -> bool:
    """Whether this machine holds the address: only its own addresses can be bound."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((addr, 0))
    except OSError as e:
        if e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return False
        raise
    return True


def _public_only(host: str, port: int) -> list[str]:
    """The host's addresses, all public: x402 resources are on the public internet, never the box's own or LAN."""
    try:
        addrs = list(dict.fromkeys(a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    except OSError:
        raise Refused("x402: host does not resolve") from None
    ips = [ipaddress.ip_address(a.split("%")[0]) for a in addrs]
    if not ips or not all((getattr(ip, "ipv4_mapped", None) or ip).is_global for ip in ips):
        raise Refused("x402: public addresses only")
    if any(_own(a) for a in addrs):
        raise Refused("x402: public addresses only, not this machine's own")
    return addrs


def _connect(addrs: list[str], port: int, timeout: float) -> socket.socket:
    """A TCP connection to the first of these addresses that answers."""
    for i, addr in enumerate(addrs, 1):
        try:
            return socket.create_connection((addr, port), timeout=timeout)
        except OSError:
            if i == len(addrs):
                raise


class NeedsLedger(Exception):
    """The request is past the Free level: `pending` names the Safe transaction waiting for the hardware wallet."""

    def __init__(self, why: str, pending: dict):
        super().__init__(why)
        self.why, self.pending = why, pending


class Refused(Exception):
    pass


def _write_json(path: str, obj) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def _read_json(path: str, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


class Wallet:
    def __init__(self, c: confmod.Conf, key: evm.Key, state_dir: str, rpc: evm.Rpc | None = None, clock=time.time):
        self.c, self.key, self.dir = c, key, state_dir
        self.rpc = rpc or evm.Rpc(c.rpc)
        self.subs = c.subs
        self.clock = clock
        self.lock = threading.Lock()
        os.makedirs(os.path.join(state_dir, "pending"), mode=0o700, exist_ok=True)

    # ------------------------------------------------------------ reads
    def status(self) -> dict:
        c = self.c
        out = {"chain": c.network, "token": c.token, "safe": c.safe, "module": c.module, "door_key": self.key.address,
               "per_payment_cap": c.show(c.per_payment_cap), "day_cap": c.show(c.day_cap),
               "x402_daily": c.show(c.x402_daily), "x402_over_cap": c.x402_over_cap,
               "allowlist": dict(c.allowlist), "owners": list(c.owners)}
        eth = self.rpc.balance(self.key.address)
        out["door_key_eth_wei"] = str(eth)
        out["gas_low"] = eth < c.gas_floor_wei
        out["pocket"] = c.show(self.rpc.token_balance(c.token, self.key.address))
        if c.safe:
            out["safe_balance"] = c.show(self.rpc.token_balance(c.token, c.safe))
            if c.module == "roles":
                out["send_left_today"] = c.show(S.roles_left(self.rpc, c.module_address, S.KEY_SEND))
                out["pocket_left_today"] = c.show(S.roles_left(self.rpc, c.module_address, S.KEY_POCKET))
            else:
                out["left_today"] = c.show(S.allowance_left(self.rpc, c.safe, c.token, self.key.address))
        out["subscriptions"] = self.subs_status()
        out["pending"] = sorted(n[:-5] for n in os.listdir(os.path.join(self.dir, "pending")) if n.endswith(".json"))
        return out

    # ------------------------------------------------------------ the Free level
    def _module_transfer(self, to: str, amount: int) -> str:
        c = self.c
        if c.module == "roles":
            rc = evm.send_tx(self.rpc, self.key, c.module_address, S.roles_transfer_data(c.token, to, amount))
        else:
            rc = evm.send_tx(self.rpc, self.key, S.ALLOWANCE_MODULE,
                             S.allowance_transfer_data(c.safe, c.token, to, amount, self.key.address))
        return rc["transactionHash"]

    def send(self, to: str, amount_text: str) -> dict:
        c = self.c
        amount = c.units(amount_text)
        if amount <= 0:
            raise Refused("amount must be above 0")
        dest = c.address_for(to)
        with self.lock:
            if dest and amount <= c.per_payment_cap:
                try:
                    return {"level": "free", "to": dest, "amount": c.show(amount), "tx": self._module_transfer(dest, amount)}
                except evm.TxFailed as e:
                    raise Refused(f"the chain refused it (today's cap is spent, or the rule changed): {e}") from None
            if not evm.is_address(to) and not dest:
                raise Refused(f"{to!r} is not on the allowlist; give a full 0x address to send it with the Ledger")
            target = dest or evm.checksum(to)
            why = "not on the allowlist" if not dest else f"over the per-payment cap of {c.show(c.per_payment_cap)}"
            p = self.prepare("send", S.single(c.token, evm.calldata(S.TRANSFER, target, amount)),
                             f"Send {c.show(amount)} of {c.token} from the Safe to {target}")
            raise NeedsLedger(why, p)

    def sweep(self) -> dict:
        """Pocket money back to the Safe (Lock up). A plain token transfer by the door key."""
        c = self.c
        with self.lock:
            bal = self.rpc.token_balance(c.token, self.key.address)
            if not bal or not c.safe:
                return {"swept": "0"}
            rc = evm.send_tx(self.rpc, self.key, c.token, evm.calldata(S.TRANSFER, c.safe, bal))
            return {"swept": c.show(bal), "tx": rc["transactionHash"]}

    def _top_up(self, need: int) -> str | None:
        have = self.rpc.token_balance(self.c.token, self.key.address)
        if have >= need:
            return None
        return self._module_transfer(self.key.address, need - have)

    # ------------------------------------------------------------ x402
    def _request(self, method: str, url: str, body: bytes | None, headers: dict) -> tuple[int, dict, bytes]:
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise Refused("x402: http(s) URLs only")
        port = u.port or (443 if u.scheme == "https" else 80)
        conn = (http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection)(
            u.hostname, port, timeout=60)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        try:
            # http.client would look the name up again: hand it a socket to a checked address
            conn.sock = _connect(_public_only(u.hostname, port), port, conn.timeout)
            if u.scheme == "https":
                tls = ssl.create_default_context()
                tls.minimum_version = ssl.TLSVersion.TLSv1_2
                tls.set_alpn_protocols(["http/1.1"])
                conn.sock = tls.wrap_socket(conn.sock, server_hostname=u.hostname)
            conn.request(method, path, body=body, headers={"user-agent": UA, **headers})
            r = conn.getresponse()
            data = r.read(FETCH_MAX + 1)
            if len(data) > FETCH_MAX:
                raise Refused("x402: answer over 4 MiB")
            return r.status, dict(r.getheaders()), data
        finally:
            conn.close()

    def pay_x402(self, url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None) -> dict:
        c = self.c
        headers = dict(headers or {})
        status, h, data = self._request(method, url, body, headers)
        if status != 402:
            return {"status": status, "paid": None, "headers": h, "body": data}
        doc = x402.required(h, data)
        offer = x402.pick(doc, c.network, c.token)
        amount = int(offer["amount"])
        with self.lock:
            have = self.rpc.token_balance(c.token, self.key.address)
            if c.module == "roles":
                room = have + S.roles_left(self.rpc, c.module_address, S.KEY_POCKET)
            else:
                room = have + S.allowance_left(self.rpc, c.safe, c.token, self.key.address)
            granted = self._take_grant(offer["payTo"], amount)
            if not granted and (amount > c.per_payment_cap or amount > room):
                why = (f"x402 asks {c.show(amount)}, over the per-payment cap of {c.show(c.per_payment_cap)}"
                       if amount > c.per_payment_cap else f"x402 asks {c.show(amount)}, more than today's pocket money")
                if c.x402_over_cap == "refuse":
                    raise Refused(why)
                p = self.prepare("x402-topup", S.single(c.token, evm.calldata(S.TRANSFER, self.key.address, amount)),
                                 f"Top up the agent's pocket money by {c.show(amount)} for one x402 payment of "
                                 f"{c.show(amount)} to {evm.checksum(offer['payTo'])} ({url})",
                                 grant={"pay_to": evm.checksum(offer["payTo"]), "amount": amount})
                raise NeedsLedger(why + "; ask again after the Ledger signature is submitted", p)
            top = None if granted else (self._top_up(amount) if amount > have else None)
            dom = self.rpc.eth_call(c.token, evm.calldata("DOMAIN_SEPARATOR()"))
            value, auth = x402.payment(doc, offer, self.key, c.chain_id, int(self.clock()), c.x402_valid_seconds, dom)
        status, h, data = self._request(method, url, body, {**headers, "PAYMENT-SIGNATURE": value})
        return {"status": status, "paid": c.show(amount), "pay_to": auth["to"], "top_up_tx": top,
                "payment_response": {k: v for k, v in h.items() if k.lower() == "payment-response"},
                "headers": h, "body": data}

    # ------------------------------------------------------------ the Ledger level
    def _take_grant(self, pay_to: str, amount: int) -> bool:
        """A one-time x402 payment the operator approved with a Ledger top-up."""
        path = os.path.join(self.dir, "grants.json")
        gs = _read_json(path, [])
        for i, g in enumerate(gs):
            if g["pay_to"] == evm.checksum(pay_to) and g["amount"] == amount:
                del gs[i]
                _write_json(path, gs)
                return True
        return False

    def prepare(self, kind: str, tx: dict, card: str, grant: dict | None = None) -> dict:
        c = self.c
        if not c.safe:
            raise Refused("no Safe yet: run setup first")
        nonce = S.safe_nonce(self.rpc, c.safe)
        doc = {"kind": kind, "card": card, "created": int(self.clock()),
               "typed_data": S.typed_data(c.chain_id, c.safe, tx, nonce)}
        if grant:
            doc["grant"] = grant
        pid = time.strftime("%Y%m%d-%H%M%S", time.gmtime(self.clock())) + "-" + secrets.token_hex(3)
        path = self._pending_path(pid, ".json")
        _write_json(path, doc)
        td = self._pending_path(pid, ".typed.json")
        _write_json(td, doc["typed_data"])
        return {"id": pid, "card": card, "nonce": nonce, "typed_data_file": td,
                "sign": f"cast wallet sign --ledger --data --from-file {td}",
                "submit": f"item17-wallet submit {pid} <signature>"}

    def prepare_policy(self) -> dict:
        """The whole policy from wallet.toml (caps, allowlist, subscriptions) as one Ledger-signed change."""
        c, now = self.c, self.rpc.block_time()
        if c.module == "roles":
            calls = S.roles_policy_calls(c.module_address, c.token, list(c.allowlist.values()), c.per_payment_cap,
                                         c.day_cap, c.x402_daily, self.key.address, now, self.sub_rules(now))
        else:
            calls = S.allowance_policy_calls(c.token, c.day_cap + c.x402_daily, self.key.address, now)
        card = (f"Set the wallet rules: {c.show(c.per_payment_cap)} per payment, {c.show(c.day_cap)} a day to "
                f"{len(c.allowlist)} allowlisted address(es), {c.show(c.x402_daily)} x402 pocket money a day, "
                f"{len(self.subs)} subscription(s)")
        return self.prepare("policy", S.multisend(calls), card)

    def prepare_setup(self) -> dict:
        from wallet import setup
        tx, card = setup.setup_tx(self.c, self.key.address, self.rpc.block_time())
        return self.prepare("setup", tx, card)

    def prepare_lockdown(self) -> dict:
        c = self.c
        if c.module == "roles":
            tx = S.single(c.module_address, S.assign_call(self.key.address, False))
        else:
            tx = S.single(S.ALLOWANCE_MODULE, S.remove_delegate_call(self.key.address))
        return self.prepare("lockdown", tx, f"Take all spending power from the door key {self.key.address}")

    def prepare_assign(self) -> dict:
        """Give a new door key (after a wipe) the role on an existing Safe."""
        c = self.c
        if c.module == "roles":
            tx = S.single(c.module_address, S.assign_call(self.key.address, True))
            return self.prepare("assign", tx, f"Give the new door key {self.key.address} the wallet role")
        now = self.rpc.block_time()
        tx = S.multisend([(S.ALLOWANCE_MODULE, evm.calldata("addDelegate(address)", self.key.address))]
                         + S.allowance_policy_calls(c.token, c.day_cap + c.x402_daily, self.key.address, now))
        return self.prepare("assign", tx, f"Give the new door key {self.key.address} the daily allowance")

    def submit(self, pid: str, signature: str) -> dict:
        if not pid.replace("-", "").isalnum():
            raise Refused("bad pending id")
        path = self._pending_path(pid, ".json")
        doc = _read_json(path, None)
        if doc is None:
            raise Refused(f"no pending transaction {pid}")
        chain_id, safe, tx, nonce = S.from_typed_data(doc["typed_data"])
        if chain_id != self.c.chain_id or safe != self.c.safe:
            raise Refused("the pending transaction is for another chain or Safe")
        with self.lock:
            rc = S.exec_safe_tx(self.rpc, self.key, chain_id, safe, tx, nonce, [evm.unhex(signature.strip())])
        if doc.get("grant"):
            gpath = os.path.join(self.dir, "grants.json")
            _write_json(gpath, _read_json(gpath, []) + [doc["grant"]])
        for p in (path, self._pending_path(pid, ".typed.json")):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
        return {"done": doc["kind"], "card": doc["card"], "tx": rc["transactionHash"]}

    def _pending_path(self, pid: str, suffix: str) -> str:
        base = os.path.realpath(os.path.join(self.dir, "pending"))
        path = os.path.realpath(os.path.join(base, pid + suffix))
        if not pid.replace("-", "").isalnum() or os.path.dirname(path) != base:
            raise Refused("bad pending id")
        return path

    def cancel(self, pid: str) -> dict:
        if not pid.replace("-", "").isalnum():
            raise Refused("bad pending id")
        n = 0
        for suffix in (".json", ".typed.json"):
            try:
                os.unlink(self._pending_path(pid, suffix))
                n += 1
            except FileNotFoundError:
                pass
        if not n:
            raise Refused(f"no pending transaction {pid}")
        return {"cancelled": pid}

    # ------------------------------------------------------------ subscriptions (push payments)
    def sub_rules(self, now: int) -> list[tuple]:
        return [(n, s["payee"], s["amount"], s["period"], s["first_due"] or now) for n, s in sorted(self.subs.items())]

    def _sub_state(self) -> dict:
        return _read_json(os.path.join(self.dir, "subs.json"), {})

    def subs_status(self) -> dict:
        st, out = self._sub_state(), {}
        for n, s in sorted(self.subs.items()):
            x = st.get(n, {})
            out[n] = {"payee": s["payee"], "amount": self.c.show(s["amount"]), "period_days": s["period"] // 86400,
                      "next_due": x.get("next_due", s["first_due"]), "paused": bool(x.get("paused"))}
        return out

    def subs_due(self, now: int | None = None) -> list[str]:
        now = int(self.clock()) if now is None else now
        return [n for n, s in self.subs_status().items() if not s["paused"] and s["next_due"] <= now]

    def _bump(self, name: str, **set_) -> dict:
        if name not in self.subs:
            raise Refused(f"no subscription {name!r}")
        path = os.path.join(self.dir, "subs.json")
        st = self._sub_state()
        x = st.setdefault(name, {"next_due": self.subs[name]["first_due"]})
        x.update(set_)
        _write_json(path, st)
        return x

    def pay_sub(self, name: str) -> dict:
        if self.c.module != "roles":
            raise Refused("subscriptions need the Roles module")
        s = self.subs.get(name)
        if s is None:
            raise Refused(f"no subscription {name!r}")
        if name not in self.subs_due():
            raise Refused(f"{name} is not due (or paused)")
        with self.lock:
            try:
                h = self._module_transfer(s["payee"], s["amount"])
            except evm.TxFailed as e:
                raise Refused(f"the chain refused {name}: {e}") from None
        nd = (self.subs_status()[name]["next_due"] or int(self.clock())) + s["period"]
        self._bump(name, next_due=nd, last_tx=h)
        return {"paid": name, "payee": s["payee"], "amount": self.c.show(s["amount"]), "tx": h, "next_due": nd}

    def skip_sub(self, name: str) -> dict:
        nd = self.subs_status().get(name, {}).get("next_due")
        if nd is None:
            raise Refused(f"no subscription {name!r}")
        return {"skipped": name, **self._bump(name, next_due=(nd or int(self.clock())) + self.subs[name]["period"])}

    def pause_sub(self, name: str, paused: bool) -> dict:
        return {"subscription": name, **self._bump(name, paused=paused)}

    # ------------------------------------------------------------ Lock up
    def lockup_check(self, lockup_path: str) -> dict | None:
        """Sweep once for each new lock up (Item 17 writes lockup.json when the operator locks up)."""
        try:
            at = int(os.stat(lockup_path).st_mtime)
        except FileNotFoundError:
            return None
        seen_path = os.path.join(self.dir, "lockup-seen.json")
        if _read_json(seen_path, {}).get("at", 0) >= at:
            return None
        r = self.sweep()
        _write_json(seen_path, {"at": at})
        return r
