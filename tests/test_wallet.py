"""The wallet door, offline (docs/wallet.md): the EVM primitives against vectors from Foundry's `cast`, the config,
the Roles condition tree, the Safe typed data, x402 signing, the door file and the signer's door check."""

import base64
import json
import os
import subprocess
import tempfile
import threading
import tomllib
import unittest
import urllib.error
import urllib.request
from unittest.mock import call, patch
from pathlib import Path
from types import SimpleNamespace

from agentgateway import gen
from common import config, doors, paths, tokens
from common.httpmini import Request
from gate import verbs
from gate.server import Gate
from install import render
from jobs.wallet_subs import pay
from manifest.schema import ManifestError, parse
from tests.helpers import root_owned_fixture
from tools import wallet as wallet_cli
from wallet import conf, evm, safe as S, server, x402
from wallet.core import Wallet

A1 = "0x1111111111111111111111111111111111111111"
A2 = "0x2222222222222222222222222222222222222222"
FW = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CliPaths(unittest.TestCase):
    def test_site_paths_and_explicit_overrides(self):
        s = config.loads('schema = 1\n[site]\nname = "box"\nprefix = "lab"\n[paths]\n'
                         'wallet_config = "/etc/lab/custom.toml"\nwallet_credstore = "/etc/credstore.encrypted/lab-keys"')
        with config.using(s), patch.object(wallet_cli, "cmd_simple", return_value=0) as command:
            self.assertEqual(wallet_cli.main(["status"]), 0)
            a = command.call_args.args[0]
            self.assertEqual((a.conf, a.state), ("/etc/lab/custom.toml", "/var/lib/lab-wallet"))
            self.assertEqual(wallet_cli.main(["--conf", "/tmp/wallet.toml", "--state", "/tmp/wallet", "status"]), 0)
            a = command.call_args.args[0]
            self.assertEqual((a.conf, a.state), ("/tmp/wallet.toml", "/tmp/wallet"))
        with config.using(s), patch.object(wallet_cli, "cmd_init", return_value=0) as init:
            self.assertEqual(wallet_cli.main(["init"]), 0)
            self.assertEqual(init.call_args.args[0].credstore, "/etc/credstore.encrypted/lab-keys")


class ConfigBoundary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.path = self.directory / "wallet.toml"
        self.path.write_text('chain_id = 84532\n')
        self.enterContext(root_owned_fixture(self.directory))

    def test_signer_and_setup_refuse_config_below_writable_directory(self):
        self.directory.chmod(0o775)
        a = SimpleNamespace(conf=str(self.path), key_file="unused", state="unused", owner=[A1], module="roles")
        with patch.object(wallet_cli, "_key") as key, patch.object(evm, "Rpc") as rpc, \
                patch.object(wallet_cli.core, "Wallet"):
            rpc.return_value.chain_id.return_value = 1
            for command in (wallet_cli._wallet, wallet_cli.cmd_setup):
                with self.subTest(command=command), self.assertRaisesRegex(conf.ConfError, "root-owned.*not.*writable"):
                    command(a)
            key.assert_not_called()

    def test_setup_does_not_use_a_fixed_staging_file(self):
        staging = self.path.with_suffix(".toml.new")
        staging.write_text("unrelated notes\n")
        self.path.chmod(0o640)
        a = SimpleNamespace(conf=str(self.path), key_file="unused", state="unused", owner=[A1], module="roles")
        with patch.object(wallet_cli, "_key"), patch.object(evm, "Rpc") as rpc, \
                patch.object(wallet_cli.setup, "deploy", return_value=(A1, A2)), \
                patch.object(wallet_cli.core, "Wallet"), patch("builtins.print"):
            rpc.return_value.chain_id.return_value = 84532
            rpc.return_value.balance.return_value = 10**18
            self.assertEqual(wallet_cli.cmd_setup(a), 0)
        self.assertEqual(staging.read_text(), "unrelated notes\n")
        self.assertEqual(tomllib.loads(self.path.read_text())["safe"], A1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)

    def test_credential_directory_is_checked_before_encryption(self):
        self.directory.chmod(0o775)
        out = self.directory / "wallet-key"

        def fake_creds(argv, **kwargs):
            if argv[1] == "encrypt":
                out.write_bytes(b"sealed fixture")
            return SimpleNamespace(returncode=0)

        with patch.object(wallet_cli.subprocess, "run", side_effect=fake_creds) as creds:
            with self.assertRaisesRegex(OSError, "root-owned.*not.*writable"):
                wallet_cli._seal("wallet-key", "fixture", str(out))
        creds.assert_not_called()
        self.assertFalse(out.exists())

    def test_config_must_be_regular_and_not_writable_by_others(self):
        self.assertEqual(conf.load(str(self.path)).chain_id, 84532)
        self.path.chmod(0o664)
        with self.assertRaisesRegex(conf.ConfError, "not group- or other-writable"):
            conf.load(str(self.path))
        path = self.directory / "other.toml"
        path.mkdir()
        with self.assertRaisesRegex(conf.ConfError, "regular file"):
            conf.load(str(path))
        path.rmdir()
        path.symlink_to(self.path)
        with self.assertRaises(conf.ConfError):
            conf.load(str(path))
        linked_parent = self.directory / "linked"
        linked_parent.symlink_to(self.directory)
        with self.assertRaises(conf.ConfError):
            conf.load(str(linked_parent / self.path.name))

    def test_credential_publication_is_private_and_requires_success(self):
        store = self.directory / "store"
        out = store / "wallet-key"

        def fake_creds(argv, **kwargs):
            if argv[1] == "encrypt":
                self.assertEqual(argv[-1], "-")
                kwargs["stdout"].write(b"sealed fixture")
            return SimpleNamespace(returncode=0)

        with patch.object(wallet_cli.subprocess, "run", side_effect=fake_creds) as creds:
            wallet_cli._seal("wallet-key", "fixture", str(out))
            self.assertEqual(store.stat().st_mode & 0o777, 0o700)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            creds.side_effect = [SimpleNamespace(returncode=0), subprocess.CalledProcessError(1, "systemd-creds")]
            with self.assertRaises(subprocess.CalledProcessError):
                wallet_cli._seal("wallet-key", "fixture", str(out))
        self.assertEqual(out.read_bytes(), b"sealed fixture")
        self.assertEqual(list(store.iterdir()), [out])


class Primitives(unittest.TestCase):
    def test_keccak(self):
        self.assertEqual(evm.keccak(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(evm.keccak(b"transfer(address,uint256)").hex(),
                         "a9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b")
        # longer than one 136-byte block
        self.assertEqual(evm.keccak(b"a" * 200).hex(),
                         "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d")

    def test_abi_dynamic_arrays(self):
        got = evm.calldata("assignRoles(address,bytes32[],bool[])", A1, [b"\x22" * 32], [True]).hex()
        self.assertEqual(got, "957ed2b3" + "00" * 12 + "11" * 20 + f"{0x60:064x}" + f"{0xa0:064x}" + f"{1:064x}"
                         + "22" * 32 + f"{1:064x}" + f"{1:064x}")

    def test_rlp(self):
        self.assertEqual(evm.rlp([1, b"", bytes.fromhex("deadbeef"), [2]]).hex(), "c9018084deadbeefc102")

    def test_checksum(self):
        self.assertEqual(evm.checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
                         "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
        with self.assertRaises(ValueError):
            evm.checksum("0x1234")

    def test_sign_recover_low_s(self):
        k = evm.Key.new()
        for i in range(8):
            d = evm.keccak(bytes([i]))
            sig = k.sign(d)
            self.assertLessEqual(int.from_bytes(sig[32:64], "big"), evm._N // 2)
            self.assertIn(sig[64], (27, 28))
            self.assertEqual(evm.recover(d, sig), k.address)
        self.assertNotIn(k.secret_hex(), repr(k))


class Config(unittest.TestCase):
    def test_defaults(self):
        c = conf.parse({})
        self.assertEqual((c.chain_id, c.token_decimals, c.per_payment_cap, c.day_cap, c.x402_daily),
                         (8453, 6, 1_000_000, 20_000_000, 5_000_000))
        self.assertEqual(c.x402_over_cap, "ledger-topup")
        self.assertEqual(c.token, conf.USDC[8453])

    def test_refusals(self):
        for bad in ({"x": 1}, {"per_payment_cap": "0.0000001"}, {"day_cap": "0.5"}, {"x402_over_cap": "maybe"},
                    {"rpc": "http://example.com"}, {"chain_id": 1}, {"allowlist": {"Bob": A1}},
                    {"allowlist": {"a": A1, "b": A1}},
                    {"allowlist": {"a": A1}, "subscriptions": {"s": {"payee": A1, "amount": "1"}}},
                    {"subscriptions": {"s": {"payee": A1, "amount": "1", "period_days": 0}}}):
            with self.assertRaises(conf.ConfError, msg=bad):
                conf.parse(bad)

    def test_roundtrip(self):
        import tomllib
        c = conf.parse({"chain_id": 84532, "allowlist": {"bob": A1}, "x402_over_cap": "refuse",
                        "subscriptions": {"host": {"payee": A2, "amount": "12.5", "first_due": "2027-01-01"}}})
        self.assertEqual(conf.parse(tomllib.loads(conf.dumps(c))), c)

    def test_allowlist_lookup(self):
        c = conf.parse({"allowlist": {"bob": A1}})
        self.assertEqual(c.address_for("bob"), A1)
        self.assertEqual(c.address_for(A1.lower()), A1)
        self.assertIsNone(c.address_for(A2))


class Conditions(unittest.TestCase):
    def check_bfs(self, flat):
        self.assertEqual(flat[0][0], 0)
        self.assertEqual(sum(1 for i, n in enumerate(flat) if n[0] == i), 1)
        self.assertEqual([n[0] for n in flat], sorted(n[0] for n in flat))

    def test_pocket_only(self):
        flat = S.roles_conditions([], 1, A2)
        self.check_bfs(flat)
        self.assertEqual(flat[0][1:3], (S.P_CALLDATA, S.OP_MATCHES))
        self.assertEqual(len(flat), 3)

    def test_all_rules(self):
        flat = S.roles_conditions([A1, A2], 5, "0x" + "33" * 20, [("host", "0x" + "44" * 20)])
        self.check_bfs(flat)
        self.assertEqual(flat[0][1:3], (S.P_NONE, S.OP_OR))
        self.assertEqual([n for n in flat if n[0] == 0][1:], [(0, S.P_CALLDATA, S.OP_MATCHES, b"")] * 3)
        less = [n for n in flat if n[2] == S.OP_LESS]
        self.assertEqual(less, [(less[0][0], S.P_STATIC, S.OP_LESS, (6).to_bytes(32, "big"))])
        keys = {n[3] for n in flat if n[2] == S.OP_ALLOWANCE}
        self.assertEqual(keys, {S.KEY_SEND, S.KEY_POCKET, S.sub_key("host")})

    def test_future_subscription_starts_empty(self):
        calls = S.roles_policy_calls(A1, A2, [], 1, 2, 3, A1, 1000, [("host", A2, 7, 100, 5000)])
        last = calls[-1][1]
        _, bal, maxr, refill, period, ts = evm.words(last[4:])
        self.assertEqual((bal, maxr, refill, period, ts), (0, 7, 7, 100, 4900))


class SafeTx(unittest.TestCase):
    def test_typed_data_roundtrip(self):
        tx = S.multisend([(A1, b"\x01\x02"), (A2, b"")])
        td = S.typed_data(8453, A2, tx, 7)
        json.dumps(td)
        self.assertEqual(S.from_typed_data(td), (8453, A2, tx, 7))
        td["message"]["gasPrice"] = "1"
        with self.assertRaises(ValueError):
            S.from_typed_data(td)

    def test_multisend_packing(self):
        tx = S.multisend([(A1, b"\xaa")])
        packed = evm.unhex(evm.tohex(tx["data"]))[4 + 64:]
        self.assertEqual(packed[:1 + 20 + 32 + 32 + 1], b"\x00" + bytes.fromhex("11" * 20) + b"\x00" * 32
                         + (1).to_bytes(32, "big") + b"\xaa")
        self.assertEqual(tx["operation"], 1)


class X402(unittest.TestCase):
    OFFER = {"scheme": "exact", "network": "eip155:84532", "amount": "10000",
             "asset": conf.USDC[84532], "payTo": A1, "maxTimeoutSeconds": 60, "extra": {"name": "USDC", "version": "2"}}

    def doc(self, **over):
        return {"x402Version": 2, "resource": {"url": "https://api.example.com/x"}, "accepts": [dict(self.OFFER, **over)]}

    def test_header_parse_and_pick(self):
        h = {"PAYMENT-REQUIRED": base64.b64encode(json.dumps(self.doc()).encode()).decode()}
        d = x402.required(h, b"")
        self.assertEqual(x402.pick(d, "eip155:84532", conf.USDC[84532])["amount"], "10000")
        for over in ({"network": "eip155:8453"}, {"scheme": "upto"}, {"asset": A2},
                     {"extra": {"name": "USDC", "version": "2", "assetTransferMethod": "permit2"}}, {"amount": "0"}):
            with self.assertRaises(x402.X402Error, msg=over):
                x402.pick(self.doc(**over), "eip155:84532", conf.USDC[84532])

    def test_payment_signs_the_offer(self):
        k = evm.Key.new()
        dom = evm.domain_separator("USDC", "2", 84532, conf.USDC[84532])
        value, auth = x402.payment(self.doc(), self.OFFER, k, 84532, 1_000_000, 600, dom)
        body = json.loads(base64.b64decode(value))
        self.assertEqual(body["accepted"], self.OFFER)
        self.assertEqual(int(auth["validBefore"]) - 1_000_000, 60)   # the offer's timeout is shorter than ours
        sig = evm.unhex(body["payload"]["signature"])
        self.assertEqual(evm.recover(x402.authorization_digest(dom, auth), sig), k.address)

    def test_payment_refuses_a_wrong_domain(self):
        dom = evm.domain_separator("USD Coin", "2", 84532, conf.USDC[84532])
        with self.assertRaises(x402.X402Error):
            x402.payment(self.doc(), self.OFFER, evm.Key.new(), 84532, 1, 600, dom)


class DoorFile(unittest.TestCase):
    def test_example_door(self):
        with open(os.path.join(FW, "examples", "wallet", "wallet.json")) as f:
            doc = json.load(f)
        d = doors.parse(doc)
        self.assertEqual(d.rows_for("POST", "/x402"), ["wallet-pay"])
        self.assertEqual(d.rows_for("GET", "/status"), ["wallet-read"])

    def test_money_only_for_loopback(self):
        with open(os.path.join(FW, "examples", "wallet", "wallet.json")) as f:
            doc = json.load(f)
        for over in ({"money": False}, {"upstream": "https://api.example.com"}, {"money": "yes"}):
            with self.assertRaises(doors.DoorError, msg=over):
                doors.parse(dict(doc, **over))


class SignerDoorCheck(unittest.TestCase):
    def test_refuses_without_the_door_secret(self):
        with tempfile.TemporaryDirectory() as d:
            w = Wallet(conf.parse({}), evm.Key.new(), d, rpc=evm.Rpc("http://127.0.0.1:9"))
            srv = server.make_server(w, 0, "s3cret")
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                url = f"http://127.0.0.1:{srv.server_address[1]}/subs"
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(url, timeout=5)
                self.assertEqual(e.exception.code, 401)
                req = urllib.request.Request(url, headers={"Authorization": "Bearer s3cret"})
                with urllib.request.urlopen(req, timeout=5) as r:
                    self.assertEqual(json.loads(r.read()), {"subscriptions": {}, "due": [],
                                                            "chain_id": 8453, "token": conf.USDC[8453]})
            finally:
                srv.shutdown()
                srv.server_close()


class SubsRoute(unittest.TestCase):
    """Route wallet-subs (the wallet-subs job class): two fixed calls, nothing the job sends reaches the signer."""

    def site(self, port: bool = True):
        with open(os.path.join(FW, "examples", "site.toml"), encoding="utf-8") as f:
            text = f.read()
        if port:
            text = text.replace("fetch_shim = 15130\n", "fetch_shim = 15130\nwallet = 15140\n", 1)
        text += '\n[telegram.targets]\nwallet-subs = { chat_id = "-1001234567890", topic = 107 }\n'
        return config.loads(text, "wallet-site.toml")

    def test_the_gate_builds_only_the_two_calls(self):
        def req(path, method="POST", body=b"{}"):
            return Request(method, path, "HTTP/1.1", [("content-type", "application/json")], body)

        up = verbs.wallet_subs(req("/wallet-subs/pay-due", body=b'{"to": "0xabc"}'), {})
        self.assertEqual((up.method, up.path, up.body, up.headers), ("POST", "/wallet-subs/pay-due", b"", []))
        self.assertEqual(verbs.wallet_subs(req("/wallet-subs/list"), {}).method, "GET")
        for r, status in ((req("/wallet-subs/send"), 404), (req("/wallet-subs/pay-due", "GET"), 404),
                          (req("/wallet-subs/pay-due?x=1"), 404), (req("/wallet-subs/list", body=b"x" * 65), 413)):
            with self.assertRaises(verbs.Reject) as cm:
                verbs.wallet_subs(r, {})
            self.assertEqual(cm.exception.status, status)
        self.assertEqual(verbs.route_for("/wallet-subs/pay-due"), "wallet-subs")

    def test_only_the_wallet_subs_identity_can_authorize_either_call(self):
        signer = tokens.Signer(tokens.generate_key())
        gate = Gate(signer.keyset)
        for cls in ("wallet-subs", "another-job", doors.session_class()):
            token = signer.sign(tokens.build_claims(tokens.MintRequest(
                cls, "test.service", 20080, ["wallet-subs"], {"wallet-subs": {}})))
            for verb, method in (("list", "GET"), ("pay-due", "POST")):
                with self.subTest(cls=cls, verb=verb):
                    path = f"/wallet-subs/{verb}"
                    req = Request("POST", path, "HTTP/1.1", [(paths.TOKEN_HEADER, token)], b"{}")
                    if cls == "wallet-subs":
                        self.assertEqual(gate.authorize(req, 20080)[1].method, method)
                    else:
                        with self.assertRaises(verbs.Reject) as cm:
                            gate.authorize(req, 20080)
                        self.assertEqual(cm.exception.status, 403)

    def test_another_class_cannot_declare_the_signer_route(self):
        with config.using(self.site()):
            src = Path(FW) / "examples/classes/wallet-subs/job.toml"
            doc = tomllib.loads(render.fill(src.read_text(), config.site(), str(src)))
            with self.assertRaisesRegex(ManifestError, "only the wallet-subs job"):
                parse(dict(doc, **{"class": "another-job"}))

    def test_gateway_routes_carry_the_door_secret_to_the_signer(self):
        with config.using(self.site()):
            src = Path(FW) / "examples/classes/wallet-subs/job.toml"
            m = parse(tomllib.loads(render.fill(src.read_text(), config.site(), str(src))), source=str(src))
            routes = {r["name"]: r for r in gen.generate({m.job_class: m}, creds_dir="/run/c")["routes"]}
            expected_sub = m.sub
            self.assertEqual(gen.required_credentials({m.job_class: m})["wallet"]["routes"], ["wallet-subs"])
        for name, method, path in (("wallet-subs-list", "GET", "/subs"),
                                   ("wallet-subs-pay-due", "POST", "/subs/pay-due")):
            r = routes[name]
            self.assertEqual(r["matches"], [{"path": {"exact": "/" + name.replace("wallet-subs-", "wallet-subs/")},
                                             "method": method}])
            self.assertEqual(r["policies"]["urlRewrite"], {"path": {"full": path}})
            self.assertIn(f'(jwt.sub in ["{expected_sub}"])', r["policies"]["authorization"]["rules"][0]["require"])
            b = r["backends"][0]
            self.assertEqual(b["host"], "127.0.0.1:15140")
            self.assertEqual(b["policies"]["backendAuth"]["key"]["value"]["file"], "/run/c/wallet")
        with config.using(self.site(port=False)), self.assertRaises(ValueError):
            gen.generate({m.job_class: m}, creds_dir="/run/c")


class SubsJob(unittest.TestCase):
    def setUp(self):
        self.listing = {"subscriptions": {}, "due": [], "chain_id": 84532, "token": conf.USDC[84532]}
        self.send = self.enterContext(patch.object(pay.gw, "telegram_send"))
        self.wallet = self.enterContext(patch.object(pay.gw, "wallet_subs"))
        self.enterContext(patch("sys.stderr"))

    def run_batch(self, results):
        self.wallet.side_effect = [self.listing, {"results": results}]
        status = pay.main([])
        self.assertEqual([c.args for c in self.wallet.call_args_list], [("list",), ("pay-due",)])
        return status

    def test_each_payment_gets_its_own_receipt(self):
        tx1, tx2 = "0x" + "12" * 32, "0x" + "34" * 32
        self.assertEqual(self.run_batch([{"ok": True, "paid": "hosting", "amount": "4.25", "tx": tx1},
                                         {"ok": True, "paid": "backup", "amount": "3", "tx": tx2}]), 0)
        self.assertEqual(self.send.call_args_list, [
            call(f"Paid subscription hosting: 4.25 USDC\nhttps://sepolia.basescan.org/tx/{tx1}"),
            call(f"Paid subscription backup: 3 USDC\nhttps://sepolia.basescan.org/tx/{tx2}"),
        ])

    def test_empty_batch_is_silent(self):
        self.assertEqual(self.run_batch([]), 0)
        self.send.assert_not_called()

    def test_failed_batch_sends_one_alert_alongside_successful_receipts(self):
        self.assertEqual(self.run_batch([
            {"ok": False, "name": "hosting", "error": "allowance not available"},
            {"ok": True, "paid": "backup", "amount": "3", "tx": "0x" + "34" * 32},
            {"ok": False, "name": "domain", "error": "insufficient gas"},
        ]), 1)
        self.assertEqual(self.send.call_count, 2)
        self.assertIn("Paid subscription backup:", self.send.call_args_list[0].args[0])
        msg = self.send.call_args_list[1].args[0]
        self.assertIn("hosting: allowance not available", msg)
        self.assertIn("domain: insufficient gas", msg)

    def test_uncertain_payment_response_is_not_retried(self):
        self.wallet.side_effect = [self.listing, TimeoutError("response lost")]
        self.assertEqual(pay.main([]), 1)
        self.assertEqual([c.args for c in self.wallet.call_args_list], [("list",), ("pay-due",)])
        self.send.assert_called_once()
        msg = self.send.call_args.args[0]
        self.assertIn("response lost", msg)
        self.assertIn("check the signer", msg)

    def test_list_failure_does_not_pay(self):
        self.wallet.side_effect = pay.gw.AdapterError(502, "signer unavailable")
        self.assertEqual(pay.main([]), 1)
        self.wallet.assert_called_once_with("list")
        self.send.assert_called_once()
        self.assertIn("signer unavailable", self.send.call_args.args[0])

    def test_install_helper_does_not_pay(self):
        self.wallet.return_value = self.listing
        with patch("sys.stdout"):
            self.assertEqual(pay.main(["--test"]), 0)
        self.wallet.assert_called_once_with("list")
        self.send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
