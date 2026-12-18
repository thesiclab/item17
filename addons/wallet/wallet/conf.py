"""The wallet door's settings: /etc/trailcam-wallet/wallet.toml (root 0644), strict like site.toml (docs/wallet.md).

    chain_id = 8453                       Base (default); 84532 = Base Sepolia
    rpc = "https://mainnet.base.org"
    token = "0x8335..."                   default: USDC on the chain above
    token_decimals = 6
    safe = "0x..."                        written by `item17-wallet setup`
    module = "roles"                      "roles" or "allowance" (the fallback), written by setup
    module_address = "0x..."              the Safe's Roles proxy, or the Allowance Module
    owners = ["0x..."]                    the hardware wallet address(es)
    per_payment_cap = "1"                 Free per payment or send (token units)
    day_cap = "20"                        Free sends a day (token units)
    x402_daily = "5"                      x402 pocket money a day (token units)
    x402_valid_seconds = 600              longest validBefore the door key signs
    x402_over_cap = "ledger-topup"        or "refuse": an x402 payment over the cap or the pocket money
    gas_floor_eth = "0.0005"              warn below this
    [allowlist]                           name = address; mirrored on-chain (roles)
    bob = "0x..."
    [subscriptions.hosting]               push payments (roles only): payee, amount, period_days (30), first_due
    payee = "0x..."
    amount = "12"
"""

from __future__ import annotations

import datetime as _dt
import os
import re
import tomllib
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

from common import root_files
from wallet import evm

USDC = {8453: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 84532: "0x036CbD53842c5426634e7929541eC2318f3dCF7e"}
RPC = {8453: "https://mainnet.base.org", 84532: "https://sepolia.base.org"}
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
OVER_CAP = ("ledger-topup", "refuse")
MODULES = ("roles", "allowance")
KEYS = {"chain_id", "rpc", "token", "token_decimals", "safe", "module", "module_address", "owners",
        "per_payment_cap", "day_cap", "x402_daily", "x402_valid_seconds", "x402_over_cap", "gas_floor_eth",
        "allowlist", "subscriptions"}
SUB_KEYS = {"payee", "amount", "period_days", "first_due"}


class ConfError(ValueError):
    pass


@dataclass
class Conf:
    chain_id: int = 8453
    rpc: str = ""
    token: str = ""
    token_decimals: int = 6
    safe: str = ""
    module: str = "roles"
    module_address: str = ""
    owners: list = field(default_factory=list)
    per_payment_cap: int = 0        # atomic units
    day_cap: int = 0
    x402_daily: int = 0
    x402_valid_seconds: int = 600
    x402_over_cap: str = "ledger-topup"
    gas_floor_wei: int = 0
    allowlist: dict = field(default_factory=dict)   # name -> checksummed address
    subs: dict = field(default_factory=dict)        # name -> {"payee", "amount", "period", "first_due"} (units, s)

    @property
    def network(self) -> str:
        return f"eip155:{self.chain_id}"

    def units(self, text: str) -> int:
        return units(text, self.token_decimals)

    def show(self, amount: int) -> str:
        q = Decimal(amount) / (Decimal(10) ** self.token_decimals)
        return f"{q.normalize():f}"

    def address_for(self, name_or_address: str) -> str | None:
        """An allowlisted address by name or by address; None when it is not on the allowlist."""
        if name_or_address in self.allowlist:
            return self.allowlist[name_or_address]
        if evm.is_address(name_or_address):
            a = evm.checksum(name_or_address)
            return a if a in self.allowlist.values() else None
        return None


def units(text, decimals: int) -> int:
    try:
        d = Decimal(str(text))
    except InvalidOperation:
        raise ConfError(f"not an amount: {text!r}") from None
    v = d * (Decimal(10) ** decimals)
    if d < 0 or v != v.to_integral_value():
        raise ConfError(f"amount {text!r}: not a whole number of the token's smallest units")
    return int(v)


def parse(doc: dict, source: str = "wallet.toml") -> Conf:
    extra = set(doc) - KEYS
    if extra:
        raise ConfError(f"{source}: unknown keys {sorted(extra)}")
    c = Conf()
    cid = doc.get("chain_id", 8453)
    if not isinstance(cid, int) or isinstance(cid, bool) or cid <= 0:
        raise ConfError(f"{source}: chain_id is a positive integer")
    c.chain_id = cid
    c.rpc = doc.get("rpc", RPC.get(cid, ""))
    if not isinstance(c.rpc, str) or not c.rpc.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ConfError(f"{source}: rpc is an https:// URL (or a loopback http:// one)")
    try:
        c.token = evm.checksum(doc.get("token", USDC.get(cid, "")))
        c.safe = evm.checksum(doc["safe"]) if doc.get("safe") else ""
        c.module_address = evm.checksum(doc["module_address"]) if doc.get("module_address") else ""
        c.owners = [evm.checksum(o) for o in doc.get("owners", [])]
        c.allowlist = {}
        for k, v in (doc.get("allowlist") or {}).items():
            if not NAME_RE.fullmatch(k):
                raise ConfError(f"{source}: allowlist name {k!r} is [a-z][a-z0-9-]")
            c.allowlist[k] = evm.checksum(v)
    except ValueError as e:
        if isinstance(e, ConfError):
            raise
        raise ConfError(f"{source}: {e} (token, safe, module_address, owners and allowlist take 0x addresses; "
                        "token has no default on this chain)") from None
    if len(set(c.allowlist.values())) != len(c.allowlist):
        raise ConfError(f"{source}: an address is on the allowlist twice")
    dec = doc.get("token_decimals", 6)
    if not isinstance(dec, int) or isinstance(dec, bool) or not 0 <= dec <= 36:
        raise ConfError(f"{source}: token_decimals is 0-36")
    c.token_decimals = dec
    c.module = doc.get("module", "roles")
    if c.module not in MODULES:
        raise ConfError(f"{source}: module is one of {list(MODULES)}")
    c.per_payment_cap = units(doc.get("per_payment_cap", "1"), dec)
    c.day_cap = units(doc.get("day_cap", "20"), dec)
    c.x402_daily = units(doc.get("x402_daily", "5"), dec)
    if c.per_payment_cap <= 0 or c.day_cap < c.per_payment_cap or c.x402_daily <= 0:
        raise ConfError(f"{source}: per_payment_cap > 0, day_cap >= per_payment_cap, x402_daily > 0")
    vs = doc.get("x402_valid_seconds", 600)
    if not isinstance(vs, int) or isinstance(vs, bool) or not 30 <= vs <= 3600:
        raise ConfError(f"{source}: x402_valid_seconds is 30-3600")
    c.x402_valid_seconds = vs
    c.x402_over_cap = doc.get("x402_over_cap", "ledger-topup")
    if c.x402_over_cap not in OVER_CAP:
        raise ConfError(f"{source}: x402_over_cap is one of {list(OVER_CAP)}")
    c.gas_floor_wei = units(doc.get("gas_floor_eth", "0.0005"), 18)
    subs = doc.get("subscriptions") or {}
    if not isinstance(subs, dict):
        raise ConfError(f"{source}: [subscriptions.<name>] tables")
    for n, t in subs.items():
        w = f"{source}: subscription {n}"
        if not NAME_RE.fullmatch(n) or not isinstance(t, dict) or not {"payee", "amount"} <= set(t) <= SUB_KEYS:
            raise ConfError(f"{w}: name [a-z][a-z0-9-], keys payee, amount (and period_days, first_due)")
        if not evm.is_address(t["payee"]):
            raise ConfError(f"{w}: payee is a 0x address")
        payee = evm.checksum(t["payee"])
        if payee in c.allowlist.values() or payee in (x["payee"] for x in c.subs.values()):
            raise ConfError(f"{w}: the payee is already on the allowlist or another subscription")
        amount = units(t["amount"], dec)
        days = t.get("period_days", 30)
        if amount <= 0 or not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 400:
            raise ConfError(f"{w}: amount > 0, period_days 1-400")
        first = t.get("first_due", "")
        if first and not (isinstance(first, (str, _dt.date)) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(first))):
            raise ConfError(f"{w}: first_due is YYYY-MM-DD")
        ts = int(_dt.datetime.fromisoformat(str(first)).replace(tzinfo=_dt.timezone.utc).timestamp()) if first else 0
        c.subs[n] = {"payee": payee, "amount": amount, "period": days * 86400, "first_due": ts}
    return c


def load(path: str) -> Conf:
    try:
        with root_files.parent(path) as (directory, name), root_files.open_file(directory, name) as f:
            return parse(tomllib.load(f), path)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfError(f"{path}: {e}") from None


def save(path: str, c: Conf) -> None:
    """Replace the checked config without changing its group or access permissions."""
    with root_files.parent(path) as (directory, name):
        with root_files.open_file(directory, name) as current:
            st = os.fstat(current.fileno())
        with root_files.replace_file(directory, name, mode=st.st_mode & 0o777, group=st.st_gid) as f:
            f.write(dumps(c).encode("utf-8"))


def dumps(c: Conf) -> str:
    """The file `setup` writes back (same keys, amounts as decimal text)."""
    q = lambda v: '"' + v + '"'  # noqa: E731
    lines = [f"chain_id = {c.chain_id}", f"rpc = {q(c.rpc)}", f"token = {q(c.token)}",
             f"token_decimals = {c.token_decimals}"]
    if c.safe:
        lines.append(f"safe = {q(c.safe)}")
    lines.append(f"module = {q(c.module)}")
    if c.module_address:
        lines.append(f"module_address = {q(c.module_address)}")
    lines += [f"owners = [{', '.join(q(o) for o in c.owners)}]",
              f"per_payment_cap = {q(c.show(c.per_payment_cap))}", f"day_cap = {q(c.show(c.day_cap))}",
              f"x402_daily = {q(c.show(c.x402_daily))}", f"x402_valid_seconds = {c.x402_valid_seconds}",
              f"x402_over_cap = {q(c.x402_over_cap)}",
              f'gas_floor_eth = "{(Decimal(c.gas_floor_wei) / Decimal(10) ** 18).normalize():f}"', "", "[allowlist]"]
    lines += [f"{k} = {q(v)}" for k, v in sorted(c.allowlist.items())]
    for n, t in sorted(c.subs.items()):
        lines += ["", f"[subscriptions.{n}]", f"payee = {q(t['payee'])}", f"amount = {q(c.show(t['amount']))}",
                  f"period_days = {t['period'] // 86400}"]
        if t["first_due"]:
            lines.append(f"first_due = {q(_dt.datetime.fromtimestamp(t['first_due'], _dt.timezone.utc).date().isoformat())}")
    return "\n".join(lines) + "\n"
