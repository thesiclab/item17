"""The wallet door end to end on Base Sepolia (docs/wallet.md, Testnet run; the spec's testnet steps 1-7).

    python3 -m tests.wallet_e2e_sepolia [--rpc URL] [--wait-minutes 120]

Not part of the unit suite: it sends real testnet transactions. Every key is made here and lives only in this
process (no file, never printed): the door key, and a throwaway owner key standing in for the hardware wallet (it
signs the same EIP-712 SafeTx digest a Ledger signs; the one run with a real Ledger is in docs/wallet.md). The
script prints the door key's address and waits until it holds test ETH and test USDC from the public faucets
(Base Sepolia ETH from any faucet, USDC from https://faucet.circle.com): that is the only manual step. Then:

  1. module choice (a Roles rehearsal on a local anvil fork when anvil is installed), Safe + Roles deployed by the
     door key, the test USDC moved into the Safe, the setup transaction signed by the owner key and submitted
  2. x402 within the cap: a local seller asks 0.005, the door key pays from its pocket money (topped up within the
     on-chain pocket allowance); the seller settles the EIP-3009 authorization on Base Sepolia
  3. x402 over the cap parks as Ledger; the owner signs the one-off top-up; the payment goes through
  4. a Free send to the allowlist passes; a send to another address parks as Ledger and passes once signed
  5. sends until the day cap; the chain refuses the next; the owner raises the cap; the next send passes
  6. Lock up sweeps the pocket money; the owner signs the lockdown; the next Free send is refused
  7. a new door key; the owner signs the assign; a Free send passes

Caps are tiny (0.01 per payment, 0.03 a day, 0.02 pocket money) so one faucet drip covers several runs. Exit 0 only
when every step passed. What is left stays in the testnet Safe.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time

from tests.test_wallet_fork import Seller, ledger_sign
from wallet import conf, core, evm, setup

CHAIN = 84532
NEED_WEI = 5 * 10**14            # 0.0005 test ETH: setup and every transaction of the run, with room
NEED_USDC = 10**6                # 1 test USDC (all of it moves into the Safe)


def say(msg: str) -> None:
    print(msg, flush=True)


def wait_funded(rpc: evm.Rpc, token: str, addr: str, minutes: float) -> None:
    say(f"Fund the door key {addr} on Base Sepolia: at least 0.0005 test ETH (any Base Sepolia faucet) and 1 test "
        "USDC (https://faucet.circle.com, network Base Sepolia). Waiting...")
    end = time.monotonic() + minutes * 60
    while True:
        eth, usdc = rpc.balance(addr), rpc.token_balance(token, addr)
        if eth >= NEED_WEI and usdc >= NEED_USDC:
            say(f"funded: {eth / 1e18:.6f} ETH, {usdc / 1e6:.2f} USDC")
            return
        if time.monotonic() > end:
            raise SystemExit(f"not funded after {minutes:g} minutes ({eth} wei, {usdc} USDC units): nothing was done")
        time.sleep(30)


def run(rpc_url: str, wait_minutes: float) -> int:
    owner, door = evm.Key.new(), evm.Key.new()
    bob, stranger = evm.Key.new().address, evm.Key.new().address
    c = conf.parse({"chain_id": CHAIN, "rpc": rpc_url, "allowlist": {"bob": bob}, "owners": [owner.address],
                    "per_payment_cap": "0.01", "day_cap": "0.03", "x402_daily": "0.02"})
    rpc = evm.Rpc(c.rpc, timeout=60)
    if rpc.chain_id() != CHAIN:
        raise SystemExit(f"{rpc_url} is not Base Sepolia")
    wait_funded(rpc, c.token, door.address, wait_minutes)
    state = tempfile.TemporaryDirectory()
    w = core.Wallet(c, door, state.name, rpc)
    passed: list[str] = []

    def ok(step: str, cond: bool, detail: object = "") -> None:
        say(f"{'PASS' if cond else 'FAIL'} {step} {detail}".rstrip())
        if not cond:
            raise SystemExit(f"stopped at: {step}; passed: {', '.join(passed) or 'none'}")
        passed.append(step.split(":")[0])

    def sign(pending: dict) -> dict:
        return w.submit(pending["id"], ledger_sign(owner, pending))

    def refused(fn, *a) -> bool:
        try:
            fn(*a)
        except core.Refused:
            return True
        return False

    # 1. setup
    c.module = setup.choose_module(c, say)
    c.safe, c.module_address = setup.deploy(rpc, c, door, int.from_bytes(os.urandom(8), "big"))
    funds = rpc.token_balance(c.token, door.address)       # all of it: the pocket starts empty
    evm.send_tx(rpc, door, c.token, evm.calldata("transfer(address,uint256)", c.safe, funds))
    r = sign(w.prepare_setup())
    ok("1: setup", rpc.token_balance(c.token, c.safe) == funds, f"Safe {c.safe}, module {c.module}, {r['tx']}")
    # the seller's facilitator (pays the settlement gas): the owner key, given a little ETH by the door key
    evm.send_tx(rpc, door, owner.address, value=rpc.balance(door.address) // 5)

    # 2. x402 within the cap
    payee = evm.Key.new().address
    seller = Seller(rpc, c.token, CHAIN, owner, payee, 5_000)
    try:
        r = w.pay_x402(seller.url)
        ok("2: x402 Free", r["status"] == 200 and rpc.token_balance(c.token, payee) == 5_000, seller.settled)
        # 3. x402 over the cap
        big = Seller(rpc, c.token, CHAIN, owner, payee, 50_000)
        try:
            try:
                w.pay_x402(big.url)
                parked = None
            except core.NeedsLedger as e:
                parked = e.pending
            ok("3a: x402 over the cap parks", parked is not None)
            sign(parked)
            r = w.pay_x402(big.url)
            ok("3: x402 after the Ledger top-up", r["status"] == 200 and rpc.token_balance(c.token, payee) == 55_000)
        finally:
            big.close()
    finally:
        seller.close()

    # 4. sends
    ok("4a: Free send to the allowlist", w.send("bob", "0.01")["level"] == "free" and
       rpc.token_balance(c.token, bob) == 10_000)
    try:
        w.send(stranger, "0.01")
        parked = None
    except core.NeedsLedger as e:
        parked = e.pending
    ok("4b: off the allowlist parks", parked is not None)
    sign(parked)
    ok("4: off the allowlist after the Ledger", rpc.token_balance(c.token, stranger) == 10_000)

    # 5. day cap
    w.send("bob", "0.01")
    w.send("bob", "0.01")
    ok("5a: the chain refuses past the day cap", refused(w.send, "bob", "0.01"))
    c.day_cap = c.units("0.05")
    sign(w.prepare_policy())
    ok("5: after the Ledger raised the cap", w.send("bob", "0.01")["level"] == "free")

    # 6. lock up and lockdown
    w._module_transfer(door.address, 10_000)            # pocket money, as an x402 top-up leaves it
    ok("6a: lock up sweeps the pocket", w.sweep().get("swept") == "0.01" and
       rpc.token_balance(c.token, door.address) == 0)
    sign(w.prepare_lockdown())
    ok("6: lockdown refuses Free sends", refused(w.send, "bob", "0.01"))

    # 7. a new door key
    new = evm.Key.new()
    evm.send_tx(rpc, door, new.address, value=rpc.balance(door.address) // 2)
    w = core.Wallet(c, new, state.name, rpc)
    sign(w.prepare_assign())
    ok("7: new door key sends", w.send("bob", "0.01")["level"] == "free")
    say(f"ALL PASSED on Base Sepolia: Safe {c.safe} ({c.module}); door keys {door.address}, {new.address}")
    state.cleanup()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rpc", default=conf.RPC[CHAIN])
    ap.add_argument("--wait-minutes", type=float, default=120)
    a = ap.parse_args()
    return run(a.rpc, a.wait_minutes)


if __name__ == "__main__":
    sys.exit(main())
