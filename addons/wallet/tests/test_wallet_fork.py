"""The wallet door on an anvil fork of Base (docs/wallet.md). Skipped without anvil. Every key is made by the test;
the hardware wallet is played by a throwaway owner key that signs the same EIP-712 digest a Ledger would."""

import base64
import json
import os
import tempfile
import threading
import unittest
import unittest.mock
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.wallet_fork import USDC, Fork, needs_anvil
from wallet import conf, core, evm, safe as S, setup, x402

DAY = 86_400


def ledger_sign(owner: evm.Key, pending: dict) -> str:
    """What the operator does with `cast wallet sign --ledger --data --from-file`."""
    with open(pending["typed_data_file"]) as f:
        chain_id, safe, tx, nonce = S.from_typed_data(json.load(f))
    return evm.tohex(owner.sign(S.safe_tx_digest(chain_id, safe, tx, nonce)))


class Seller:
    """A local x402 resource: 402 first, then checks the signature and settles it itself (the facilitator key pays
    the gas). Used on the fork and on Base Sepolia (tests/wallet_e2e_sepolia.py)."""

    def __init__(self, rpc: evm.Rpc, token: str, chain_id: int, facilitator: evm.Key, pay_to: str, amount: int):
        self.settled = []
        name = evm.abi_decode_string(rpc.eth_call(token, evm.calldata("name()")))
        offer = {"scheme": "exact", "network": f"eip155:{chain_id}", "amount": str(amount), "asset": token,
                 "payTo": pay_to, "maxTimeoutSeconds": 120, "extra": {"name": name, "version": "2"}}
        doc = {"x402Version": 2, "resource": {"url": "http://127.0.0.1/report"}, "accepts": [offer]}
        dom = rpc.eth_call(token, evm.calldata("DOMAIN_SEPARATOR()"))
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                sig = self.headers.get("PAYMENT-SIGNATURE")
                if not sig:
                    self.send_response(402)
                    self.send_header("PAYMENT-REQUIRED", x402.b64json(doc))
                    self.end_headers()
                    return
                p = json.loads(base64.b64decode(sig))
                a, s = p["payload"]["authorization"], evm.unhex(p["payload"]["signature"])
                assert evm.recover(x402.authorization_digest(dom, a), s) == a["from"]
                assert p["accepted"] == offer
                rc = evm.send_tx(rpc, facilitator, token, evm.calldata(
                    "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)",
                    a["from"], a["to"], int(a["value"]), int(a["validAfter"]), int(a["validBefore"]), a["nonce"],
                    s[64], s[:32], s[32:64]))
                outer.settled.append(rc["transactionHash"])
                body = b'{"report": "paid content"}'
                self.send_response(200)
                self.send_header("PAYMENT-RESPONSE", x402.b64json({"success": True, "transaction": rc["transactionHash"]}))
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/report"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@needs_anvil
class WalletOnFork(unittest.TestCase):
    module = "roles"

    @classmethod
    def setUpClass(cls):
        cls.fork = Fork()

    @classmethod
    def tearDownClass(cls):
        cls.fork.close()

    def setUp(self):
        # the local x402 seller listens on loopback; the public-address rule has its own offline test
        patcher = unittest.mock.patch.object(core, "_public_only", lambda host, port: [host])
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.owner, self.door = evm.Key.new(), evm.Key.new()
        self.bob, self.payee = evm.Key.new().address, evm.Key.new().address
        self.fork.fund_eth(self.door.address)
        doc = {"chain_id": 8453, "rpc": self.fork.url, "allowlist": {"bob": self.bob}, "module": self.module,
               "owners": [self.owner.address]}
        if self.module == "roles":
            doc["subscriptions"] = {"host": {"payee": self.payee, "amount": "12"}}
        self.c = conf.parse(doc)
        self.c.safe, self.c.module_address = setup.deploy(self.fork.rpc, self.c, self.door, 1)
        self.w = core.Wallet(self.c, self.door, self.tmp.name, self.fork.rpc,
                             clock=lambda: self.fork.rpc.block_time())
        p = self.w.prepare_setup()
        self.w.submit(p["id"], ledger_sign(self.owner, p))
        self.fork.mint_usdc(self.c.safe, 1000 * 10**6)

    def tearDown(self):
        self.tmp.cleanup()

    def seller(self, amount: int) -> Seller:
        facilitator = evm.Key.new()
        self.fork.fund_eth(facilitator.address)
        return Seller(self.fork.rpc, USDC, 8453, facilitator, evm.Key.new().address, amount)

    def ledger(self, pending):
        return self.w.submit(pending["id"], ledger_sign(self.owner, pending))

    def test_free_send_inside_the_rules(self):
        r = self.w.send("bob", "1")
        self.assertEqual(r["level"], "free")
        self.assertEqual(self.fork.usdc(self.bob), 10**6)

    def test_over_the_cap_or_off_the_allowlist_needs_the_ledger(self):
        with self.assertRaises(core.NeedsLedger) as e:
            self.w.send("bob", "4")
        self.assertEqual(self.fork.usdc(self.bob), 0)
        self.ledger(e.exception.pending)
        self.assertEqual(self.fork.usdc(self.bob), 4 * 10**6)
        stranger = evm.Key.new().address
        with self.assertRaises(core.NeedsLedger):
            self.w.send(stranger, "0.5")
        with self.assertRaises(core.Refused):
            self.w.send("carol", "0.5")

    def test_a_ledger_signature_from_anyone_else_is_refused(self):
        with self.assertRaises(core.NeedsLedger) as e:
            self.w.send("bob", "4")
        with self.assertRaises(ValueError):
            self.w.submit(e.exception.pending["id"], ledger_sign(evm.Key.new(), e.exception.pending))

    def test_hacked_box_spends_at_most_the_daily_caps(self):
        """The test holds the door key, like an attacker on the box, and tries everything the module allows."""
        start = self.fork.usdc(self.c.safe)
        to = self.c.module_address if self.module == "roles" else S.ALLOWANCE_MODULE
        for day in range(2):
            for dest in (self.bob, self.door.address, evm.Key.new().address):
                for _ in range(25):
                    data = (S.roles_transfer_data(USDC, dest, 10**6) if self.module == "roles"
                            else S.allowance_transfer_data(self.c.safe, USDC, dest, 10**6, self.door.address))
                    if not setup._try(self.fork.rpc, self.door, to, data):
                        break
            self.fork.warp(DAY)
        spent = start - self.fork.usdc(self.c.safe)
        self.assertLessEqual(spent, 2 * (self.c.day_cap + self.c.x402_daily))

    def test_x402_payment_through_the_pocket(self):
        seller = self.seller(50_000)
        try:
            r = self.w.pay_x402(seller.url)
        finally:
            seller.close()
        self.assertEqual((r["status"], r["paid"]), (200, "0.05"))
        self.assertEqual(len(seller.settled), 1)
        self.assertIsNotNone(r["top_up_tx"])
        self.assertEqual(self.fork.usdc(self.door.address), 0)   # topped up exactly the shortfall

    def test_x402_over_the_cap_waits_for_a_ledger_top_up(self):
        seller = self.seller(3 * 10**6)
        try:
            with self.assertRaises(core.NeedsLedger) as e:
                self.w.pay_x402(seller.url)
            self.ledger(e.exception.pending)
            r = self.w.pay_x402(seller.url)
            self.assertEqual(r["status"], 200)
            with self.assertRaises(core.NeedsLedger):      # the approval was for one payment
                self.w.pay_x402(seller.url)
        finally:
            seller.close()

    def test_x402_refuse_setting(self):
        self.c.x402_over_cap = "refuse"
        seller = self.seller(3 * 10**6)
        try:
            with self.assertRaises(core.Refused):
                self.w.pay_x402(seller.url)
        finally:
            seller.close()

    def test_lock_up_sweeps_the_pocket(self):
        self.w._module_transfer(self.door.address, 2 * 10**6)
        lk = os.path.join(self.tmp.name, "lockup.json")
        with open(lk, "w") as f:
            f.write("{}")
        before = self.fork.usdc(self.c.safe)
        r = self.w.lockup_check(lk)
        self.assertEqual(r["swept"], "2")
        self.assertEqual(self.fork.usdc(self.c.safe), before + 2 * 10**6)
        self.assertIsNone(self.w.lockup_check(lk))      # once per lock up

    def test_lockdown_then_a_new_door_key(self):
        self.ledger(self.w.prepare_lockdown())
        with self.assertRaises(core.Refused):
            self.w.send("bob", "1")
        new = evm.Key.new()
        self.fork.fund_eth(new.address)
        w2 = core.Wallet(self.c, new, self.tmp.name, self.fork.rpc)
        self.w = w2
        self.ledger(w2.prepare_assign())
        self.assertEqual(w2.send("bob", "1")["level"], "free")

    def test_raise_a_limit_on_the_ledger(self):
        self.w.send("bob", "1")
        self.c.per_payment_cap = 5 * 10**6
        self.ledger(self.w.prepare_policy())
        self.assertEqual(self.w.send("bob", "5")["level"], "free")

    def test_subscription_once_per_period_skip_and_pause(self):
        if self.module != "roles":
            self.skipTest("subscriptions need Roles")
        self.assertEqual(self.w.subs_due(), ["host"])
        r = self.w.pay_sub("host")
        self.assertEqual(self.fork.usdc(self.payee), 12 * 10**6)
        self.assertEqual(self.w.subs_due(), [])
        # a hacked box paying the payee again inside the period: the chain refuses
        self.assertFalse(setup._try(self.fork.rpc, self.door, self.c.module_address,
                                    S.roles_transfer_data(USDC, self.payee, 1)))
        self.fork.warp(30 * DAY)
        self.assertEqual(self.w.subs_due(), ["host"])
        self.w.skip_sub("host")
        self.assertEqual(self.w.subs_due(), [])
        self.fork.warp(30 * DAY)
        self.w.pause_sub("host", True)
        self.assertEqual(self.w.subs_due(), [])
        self.w.pause_sub("host", False)
        self.w.pay_sub("host")
        self.assertEqual(self.fork.usdc(self.payee), 24 * 10**6)
        self.assertGreater(self.w.subs_status()["host"]["next_due"], r["next_due"])


class AllowanceOnFork(WalletOnFork):
    """The fallback: the chain caps the day; the door keeps the allowlist and the per-payment cap."""
    module = "allowance"


@needs_anvil
class ForkStart(unittest.TestCase):
    def upstream(self, answer) -> str:
        """A local RPC to fork from; answer(path, request body) gives the HTTP status and the body."""
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                status, body = answer(self.path, self.rfile.read(int(self.headers["content-length"])))
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except ConnectionError:
                    pass  # anvil was stopped while it still had requests open

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    def test_starts_when_the_newest_block_cannot_be_read_yet(self):
        base = Fork()
        self.addCleanup(base.close)
        base.rpc.call("anvil_mine", hex(12))
        newest = base.rpc.call("eth_getBlockByNumber", "latest", False)["hash"]

        def answer(path, body):
            q = json.loads(body)
            if any(isinstance(p, dict) and p.get("blockHash") == newest for p in q.get("params") or []):
                error = {"code": -32001, "message": f"block not found: hash {newest}"}
                return 200, json.dumps({"jsonrpc": "2.0", "id": q["id"], "error": error}).encode()
            req = urllib.request.Request(base.url, body, {"content-type": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return 200, r.read()

        Fork(self.upstream(answer)).close()

    def test_a_failed_start_shows_why_and_hides_the_key(self):
        url = self.upstream(lambda path, body: (403, f"no access for {path}".encode()))
        with self.assertRaises(RuntimeError) as e:
            Fork(f"{url}/v2/not-a-real-key")
        self.assertIn("exit code 1", str(e.exception))
        self.assertIn("HTTP error 403 with body: no access for", str(e.exception))
        self.assertNotIn("not-a-real-key", str(e.exception))


@needs_anvil
class ModuleChoice(unittest.TestCase):
    def test_rehearsal_passes_and_a_failure_falls_back(self):
        fork = Fork()
        self.addCleanup(fork.close)
        c = conf.parse({"chain_id": 8453, "rpc": fork.url, "allowlist": {"bob": evm.Key.new().address}})
        self.assertEqual(setup.rehearse_roles(fork.rpc, c, lambda token, to, amount: fork.mint_usdc(to, amount)), [])
        orig = setup.rehearse_roles
        setup.rehearse_roles = lambda *a: ["a send over the per-payment cap is refused"]
        try:
            said = []
            c = conf.parse({"chain_id": 8453, "rpc": fork.url})
            self.assertEqual(setup.choose_module(c, said.append), "allowance")
            self.assertTrue(any("Falling back" in s for s in said))
        finally:
            setup.rehearse_roles = orig


if __name__ == "__main__":
    unittest.main()
