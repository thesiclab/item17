"""The wallet door, offline (docs/wallet.md): the EVM primitives against vectors from Foundry's `cast`, the config,
the Roles condition tree, the Safe typed data, x402 signing, the door file and the signer's door check."""

import base64
import http.client
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import call, patch
from pathlib import Path
from types import SimpleNamespace

from jobs.wallet_subs import pay
from tools import wallet as wallet_cli
from wallet import conf, evm, safe as S, server, x402
from wallet.core import Refused, Wallet

A1 = "0x1111111111111111111111111111111111111111"
A2 = "0x2222222222222222222222222222222222222222"
FAKE_PATH = "/v2/FAKE-PATH-KEY?token=FAKE-QUERY-KEY"
FAKE_RPC = "https://rpc.example" + FAKE_PATH


def rpc_error_answer(*_a, **_kw):
    """The HTTP answer of an RPC whose JSON-RPC error repeats the request address."""
    error = {"code": -32000, "message": f"RPC says no for {FAKE_RPC} : {FAKE_PATH} on rpc.example",
             "data": f"details {FAKE_PATH} on rpc.example"}
    return io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 1, "error": error}).encode())


def rpc_answers(sent=None, **results):
    """An RPC over a faked HTTP answer: `results` by method, over answers with which a transaction succeeds. A bytes
    result is the whole HTTP body. `sent` collects the raw transactions."""
    results = {"eth_chainId": "0x1", "eth_estimateGas": "0x5208", "eth_getTransactionCount": "0x0",
               "eth_getBlockByNumber": {"timestamp": "0x1", "baseFeePerGas": "0x1"}, "eth_maxPriorityFeePerGas": "0x1",
               "eth_sendRawTransaction": FAKE_RPC, "eth_call": "0x" + "00" * 31 + "05",
               "eth_getTransactionReceipt": {"status": "0x1", "transactionHash": FAKE_RPC}, **results}

    def urlopen(req, timeout=None):
        q = json.loads(req.data)
        if q["method"] == "eth_sendRawTransaction" and sent is not None:
            sent.append(evm.unhex(q["params"][0]))
        r = results[q["method"]]
        return io.BytesIO(r if isinstance(r, bytes) else json.dumps({"id": q["id"], "result": r}).encode())

    return patch.object(urllib.request, "urlopen", side_effect=urlopen)


def root_owned_fixture(directory):
    fstat = os.fstat
    directory = os.path.realpath(directory)

    def checked(fd):
        st = fstat(fd)
        path = os.readlink(f"/proc/self/fd/{fd}")
        if path == directory or path.startswith(directory + "/"):
            return os.stat_result((*st[:4], 0, *st[5:]))
        if directory.startswith(path.rstrip("/") + "/"):
            return os.stat_result((st.st_mode & ~0o022, *st[1:4], 0, *st[5:]))
        return st

    return patch("common.root_files.os.fstat", side_effect=checked)


class ConfigBoundary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.path = self.directory / "wallet.toml"
        self.path.write_text('chain_id = 84532\n')
        self.path.chmod(0o644)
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

    def test_setup_says_why_the_rehearsal_fork_did_not_start(self):
        error = wallet_cli.setup.ForkError("anvil fork did not start (exit code 1):\nblock not found")
        with patch.object(wallet_cli, "_key"), patch.object(evm, "Rpc") as rpc, \
                patch.object(wallet_cli.setup, "choose_module", side_effect=error), \
                patch.object(wallet_cli.setup, "deploy") as deploy, \
                patch("sys.stderr", new_callable=io.StringIO) as stderr, self.assertRaises(SystemExit) as stop:
            rpc.return_value.chain_id.return_value = 84532
            rpc.return_value.balance.return_value = 10**18
            wallet_cli.main(["--conf", str(self.path), "--key-file", "unused", "setup", "--owner", A1])
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("block not found", stderr.getvalue())
        deploy.assert_not_called()

    def test_setup_uses_the_same_error_text_for_every_rehearsal_failure(self):
        path = "/v2/FAKE-PATH-KEY?token=FAKE-QUERY-KEY"
        url = "https://rpc.example" + path
        c = conf.parse({"rpc": url})
        said = []
        with patch.object(wallet_cli.setup, "anvil", return_value="anvil"), \
                patch.object(wallet_cli.setup, "ForkNode") as node:
            node.return_value.rpc.call.side_effect = evm.RpcError(f"HTTP error 403 for {url} : no access to {path}")
            self.assertEqual(wallet_cli.setup.choose_module(c, said.append), "allowance")
        out = "\n".join(said)
        self.assertIn("HTTP error 403", out)
        for part in ("rpc.example", "FAKE-PATH-KEY", "FAKE-QUERY-KEY"):
            self.assertNotIn(part, out)

    def test_setup_ends_with_one_error_line_when_the_rpc_answers_with_an_error(self):
        self.path.write_text(f'chain_id = 84532\nrpc = "{FAKE_RPC}"\n')
        with patch.object(wallet_cli, "_key"), patch.object(urllib.request, "urlopen", side_effect=rpc_error_answer), \
                patch("sys.stderr", new_callable=io.StringIO) as stderr, self.assertRaises(SystemExit) as stop:
            wallet_cli.main(["--conf", str(self.path), "--key-file", "unused", "setup", "--owner", A1])
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("error: RPC says no", stderr.getvalue())
        for part in ("rpc.example", "FAKE-PATH-KEY", "FAKE-QUERY-KEY"):
            self.assertNotIn(part, stderr.getvalue())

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


class RpcErrors(unittest.TestCase):
    def assert_same_text(self, error, reason):
        self.assertIn(reason, str(error))
        for part in ("rpc.example", "FAKE-PATH-KEY", "FAKE-QUERY-KEY"):
            self.assertNotIn(part, str(error))

    def test_an_error_answer_uses_the_same_error_text(self):
        rpc = evm.Rpc(FAKE_RPC)
        with patch.object(urllib.request, "urlopen", side_effect=rpc_error_answer):
            with self.assertRaises(evm.RpcError) as call_failed:
                rpc.chain_id()
            with self.assertRaises(evm.TxFailed) as tx_failed:
                evm.send_tx(rpc, evm.Key.new(), A1, chain_id=1)
        self.assert_same_text(call_failed.exception, "RPC says no")
        self.assert_same_text(tx_failed.exception, "details")

    def test_a_connection_failure_uses_the_same_error_text_and_stays_an_oserror(self):
        for error in (urllib.error.HTTPError(FAKE_RPC, 403, f"refused {FAKE_PATH} on rpc.example", {}, None),
                      http.client.BadStatusLine(f"refused {FAKE_PATH} on rpc.example")):
            with self.subTest(error=type(error).__name__), \
                    patch.object(urllib.request, "urlopen", side_effect=error), self.assertRaises(OSError) as e:
                evm.Rpc(FAKE_RPC).chain_id()
            self.assert_same_text(e.exception, "refused")

    def test_an_invalid_rpc_address_has_one_error_text(self):
        for url in ("https://[FAKE-HOST/FAKE-KEY", "https://user:FAKE-PASS@rpc\u2100.example/FAKE-KEY",
                    "http://127.0.0.1:FAKE-PORT/FAKE-KEY", "http://127.0.0.1:1/FAKE\nKEY"):
            with self.subTest(url=url), self.assertRaises(OSError) as e:
                evm.Rpc(url).chain_id()
            self.assertIn("not a valid URL", str(e.exception))
            self.assertNotIn("FAKE", str(e.exception))

    def test_an_answer_that_is_not_a_number_has_a_fixed_error_text(self):
        rpc, key = evm.Rpc(FAKE_RPC), evm.Key.new()
        send = lambda: evm.send_tx(rpc, key, A1)  # noqa: E731
        for name, ask, answer in (
                ("chain id", rpc.chain_id, {"eth_chainId": FAKE_RPC}),
                ("balance", lambda: rpc.balance(A1), {"eth_getBalance": FAKE_RPC}),
                ("block time", rpc.block_time, {"eth_getBlockByNumber": {"timestamp": FAKE_RPC}}),
                ("no block", rpc.block_time, {"eth_getBlockByNumber": None}),
                ("gas", send, {"eth_estimateGas": FAKE_RPC}),
                ("nonce", send, {"eth_getTransactionCount": FAKE_RPC}),
                ("base fee", send, {"eth_getBlockByNumber": {"baseFeePerGas": FAKE_RPC}}),
                ("status", send, {"eth_getTransactionReceipt": {"status": FAKE_RPC}})):
            with self.subTest(name), rpc_answers(**answer), self.assertRaises(evm.RpcError) as e:
                ask()
            self.assertEqual(str(e.exception), "the RPC's answer is not a number")

    def test_a_tip_that_is_not_a_number_does_not_stop_a_transaction(self):
        sent = []
        with rpc_answers(sent, eth_maxPriorityFeePerGas=FAKE_RPC):
            evm.send_tx(evm.Rpc(FAKE_RPC), evm.Key.new(), A1)
        self.assertEqual(len(sent), 1)

    def test_a_transaction_is_named_by_the_hash_of_what_was_sent(self):
        sent = []
        with rpc_answers(sent):
            rc = evm.send_tx(evm.Rpc(FAKE_RPC), evm.Key.new(), A1)
        self.assertEqual(rc["transactionHash"], evm.tohex(evm.keccak(sent[0])))
        with rpc_answers(sent, eth_getTransactionReceipt={"status": "0x0"}), self.assertRaises(evm.TxFailed) as e:
            evm.send_tx(evm.Rpc(FAKE_RPC), evm.Key.new(), A1)
        self.assertEqual(str(e.exception), f"transaction {evm.tohex(evm.keccak(sent[1]))} reverted")

    def test_the_lock_up_watcher_sweeps_after_an_answer_it_cannot_read(self):
        c = conf.parse({"rpc": FAKE_RPC, "safe": A1})
        for bad in (b"not JSON", b"[]", b'{"id": 1}', b'{"error": "busy"}', FAKE_RPC, None, "0x"):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as d, patch("builtins.print") as said:
                lockup = Path(d, "lockup.json")
                lockup.write_text("{}")
                w = Wallet(c, evm.Key.new(), d)
                checks = iter([rpc_answers(eth_call=bad), rpc_answers()])

                def wait(_every):
                    """Two checks, the first with the bad answer; then the watcher is told to stop."""
                    patch.stopall()
                    answers = next(checks, None)
                    if answers:
                        answers.start()
                    return answers is None

                self.addCleanup(patch.stopall)
                server.lockup_watch(w, str(lockup), SimpleNamespace(wait=wait))
                lines = [x.args[0] for x in said.call_args_list]
                self.assertEqual(len(lines), 2)
                self.assert_same_text(lines[0], "lock up sweep failed: ")
                self.assertEqual(lines[1], "lock up: swept 0.000005")

    def test_the_lock_up_watcher_sweeps_after_an_error_text_with_unusual_characters(self):
        class Wallet:
            """The first check fails with the RPC's error, the second one sweeps."""
            answers = [b'{"error": {"message": "busy \\ud800 \\u00e9"}}', b'{"result": "0x5"}']

            def lockup_check(self, _path):
                with patch.object(urllib.request, "urlopen", return_value=io.BytesIO(self.answers.pop(0))):
                    return {"swept": evm.Rpc(FAKE_RPC).chain_id()}

        w = Wallet()
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")   # strict, like the signer's own output
        with patch("sys.stdout", out):
            server.lockup_watch(w, "unused", SimpleNamespace(wait=lambda _every: not w.answers))
        self.assertEqual(out.buffer.getvalue().decode().splitlines(),
                         [r"lock up sweep failed: busy \ud800 \xe9", "lock up: swept 5"])

    def test_a_long_error_text_is_ready_quickly(self):
        start = time.monotonic()
        self.assertEqual(evm.without_address("0x" + "ab" * 20_000, FAKE_RPC), "0x" + "ab" * 20_000)
        self.assertLess(time.monotonic() - start, 0.5)

    def test_error_text_is_the_same_for_an_address_inside_other_text(self):
        for text, want in (("seehttps://other.example/K2 now", "<address> now"),
                           ("_https://other.example/K2", "<address>"),
                           ("rpc.examplehttps://other.example/K2 now", "<address> now"),
                           ("FAKE-PATH-KEYwss://other.example/K2", "<address>"),
                           ("xrpc.exampley", "x<hidden>y"),
                           ("https://a.example,https://b.example/K2", "<address>")):
            with self.subTest(text):
                self.assertEqual(evm.without_address(text, FAKE_RPC), want)

    def test_error_text_is_the_same_for_capitals_and_has_single_markers(self):
        rpc = evm.Rpc("https://RPC.Example/v2/FAKE-PATH-KEY?hidden=FAKE-QUERY-KEY")
        error = {"message": "no RPC.Example or rpc.example/v2/fake-path-key?hidden=FAKE-QUERY-KEY"}
        with patch.object(urllib.request, "urlopen", return_value=io.BytesIO(json.dumps({"error": error}).encode())), \
                self.assertRaises(evm.RpcError) as e:
            rpc.chain_id()
        self.assertEqual(str(e.exception), "no <hidden> or <hidden>/<hidden>/<hidden>?<hidden>=<hidden>")

    def test_an_error_answer_can_be_plain_text(self):
        body = json.dumps({"error": f"RPC says no for {FAKE_PATH}"}).encode()
        with patch.object(urllib.request, "urlopen", return_value=io.BytesIO(body)), \
                self.assertRaises(evm.RpcError) as e:
            evm.Rpc(FAKE_RPC).chain_id()
        self.assert_same_text(e.exception, "RPC says no")


class X402Addresses(unittest.TestCase):
    def test_loopback_and_private_hosts_are_refused(self):
        from wallet import core
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254", "::1"):
            with self.assertRaises(core.Refused):
                core._public_only(host, 80)

    def test_only_an_address_of_this_machine_is_its_own(self):
        from wallet import core
        self.assertTrue(core._own("127.0.0.1"))
        self.assertFalse(core._own(PUBLIC4))
        self.assertFalse(core._own(PUBLIC6))


PUBLIC4, PUBLIC6 = "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"


def web_server(test, body, tls=None):
    """A loopback server that answers every GET with `body` (or redirects) and records the Host headers it got."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.server.hosts.append(self.headers["host"])
            self.send_response(302 if self.path == "/redirect" else 200)
            if self.path == "/redirect":
                self.send_header("location", "http://local.example.com/")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.hosts = []
    srv.handle_error = lambda *a: None   # a client that refuses the certificate hangs up
    if tls:
        srv.socket = tls.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    worker = threading.Thread(target=srv.serve_forever)
    worker.start()
    test.addCleanup(worker.join)
    test.addCleanup(srv.server_close)
    test.addCleanup(srv.shutdown)
    return srv


class X402Connections(unittest.TestCase):
    """x402 requests with a fake resolver. The two public addresses lead to `public`, loopback leads to `local`."""

    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory())
        self.wallet = Wallet(conf.parse({}), evm.Key.new(), self.dir, rpc=evm.Rpc("http://127.0.0.1:9"))
        self.public, self.local = web_server(self, b"public"), web_server(self, b"local")
        self.dns, self.down, self.connected = {}, set(), []
        lookup, connect = socket.getaddrinfo, socket.socket.connect

        def fake_lookup(host, port, *args, **kw):
            answers = self.dns.get(host)
            if answers is None:
                return lookup(host, port, *args, **kw)
            now = answers.pop(0) if len(answers) > 1 else answers[0]
            return [found for ip in now for found in lookup(ip, port, *args, **kw)]

        def fake_connect(sock, address):
            self.connected.append(address[0])
            if address[0] in self.down:
                raise ConnectionRefusedError
            srv = self.public if address[0] in (PUBLIC4, PUBLIC6) else self.local
            loopback = "::ffff:127.0.0.1" if sock.family == socket.AF_INET6 else "127.0.0.1"
            return connect(sock, (loopback, srv.server_address[1]))

        self.enterContext(patch.object(socket, "getaddrinfo", fake_lookup))
        self.enterContext(patch.object(socket.socket, "connect", fake_connect))

    def get(self, url):
        return self.wallet.pay_x402(url)

    def test_connects_to_the_address_it_looked_up(self):
        for ip, other in ((PUBLIC4, PUBLIC6), (PUBLIC6, PUBLIC4), (f"::ffff:{PUBLIC4}", PUBLIC4)):
            with self.subTest(ip=ip):
                self.connected.clear()
                self.dns["api.example.com"] = [[ip], [other]]
                self.get("http://api.example.com/x")
                self.assertEqual(self.connected, [ip])

    def test_one_address_that_is_not_public_refuses_the_host(self):
        for ip in ("127.0.0.1", "::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:6440:1"):
            with self.subTest(ip=ip), self.assertRaises(Refused):
                self.dns["api.example.com"] = [[PUBLIC4, ip]]
                self.get("http://api.example.com/x")
        self.assertEqual(self.connected, [])

    def test_a_public_address_of_this_machine_refuses_the_host(self):
        self.dns["api.example.com"] = [[PUBLIC4, PUBLIC6]]
        with patch("wallet.core._own", lambda addr: addr == PUBLIC6), self.assertRaises(Refused):
            self.get("http://api.example.com/x")
        self.assertEqual(self.connected, [])

    def test_an_ipv6_address_in_the_url(self):
        self.assertEqual(self.get(f"http://[{PUBLIC6}]/x")["body"], b"public")
        self.assertEqual(self.public.hosts, [f"[{PUBLIC6}]"])

    def test_the_next_address_is_tried_when_one_is_down(self):
        self.dns["api.example.com"] = [[PUBLIC6, PUBLIC4]]
        self.down.add(PUBLIC6)
        self.assertEqual(self.get("http://api.example.com/x")["body"], b"public")
        self.assertEqual(self.connected, [PUBLIC6, PUBLIC4])

    def test_a_redirect_is_returned_not_followed(self):
        self.dns.update({"api.example.com": [[PUBLIC4]], "local.example.com": [["127.0.0.1"]]})
        r = self.get("http://api.example.com/redirect")
        self.assertEqual(r["status"], 302)
        with self.assertRaises(Refused):
            self.get({k.lower(): v for k, v in r["headers"].items()}["location"])
        self.assertEqual(self.local.hosts, [])

    def test_tls_and_host_header_use_the_name(self):
        cert = os.path.join(self.dir, "cert.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", cert + ".key", "-out", cert, "-days", "2", "-subj", "/CN=test",
                        "-addext", "subjectAltName=DNS:api.example.com"], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cert, cert + ".key")
        self.public = web_server(self, b"secure", tls)
        self.dns.update({"api.example.com": [[PUBLIC4]], "other.example.com": [[PUBLIC4]]})
        with patch.dict(os.environ, {"SSL_CERT_FILE": cert}):
            self.assertEqual(self.get("https://api.example.com/x")["body"], b"secure")
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.get("https://other.example.com/x")
        self.assertEqual(self.public.hosts, ["api.example.com"])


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


class SignerDoorCheck(unittest.TestCase):
    def test_unix_signer_requires_the_gateway_bearer(self):
        with tempfile.TemporaryDirectory() as d, socket.socket(socket.AF_UNIX) as listener:
            path = f"{d}/signer.sock"
            listener.bind(path)
            listener.listen()
            w = Wallet(conf.parse({}), evm.Key.new(), d, rpc=evm.Rpc("http://127.0.0.1:9"))
            with server.make_server(w, 0, "fixture", socket_fd=listener.detach()) as srv:
                worker = threading.Thread(target=srv.serve_forever)
                worker.start()
                try:
                    for auth, expected in (("wrong", 401), ("fixture", 200)):
                        with socket.socket(socket.AF_UNIX) as conn:
                            conn.settimeout(5)
                            conn.connect(path)
                            conn.sendall(f"GET /subs HTTP/1.0\r\nAuthorization: Bearer {auth}\r\n\r\n".encode())
                            with conn.makefile("rb") as answer:
                                self.assertEqual(int(answer.readline().split()[1]), expected)
                finally:
                    srv.shutdown()
                    worker.join()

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


class Installer(unittest.TestCase):
    """A scratch copy of install.sh: every real path lies in a temp folder, and PATH holds only stand-ins for the
    commands that change a system, plus the file tools named here."""
    ADDON = Path(__file__).resolve().parents[1]
    REAL = re.compile(r"/usr/local/lib/|/etc/|/var/lib/|/root\b|/dev/tty|/usr/bin/python3")
    TOOLS = ("chmod", "cp", "dirname", "install", "mktemp", "mv", "rm", "rmdir", "sed")

    def scratch(self, name):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        bin_, fw, src = root / "bin", root / f"usr/local/lib/{name}-fw", root / "release/addons/wallet"
        for d in (bin_, fw / "tools", root / f"etc/{name}/doors", root / f"etc/{name}/jobs", root / f"etc/{name}-wallet",
                  root / "etc/systemd/system", root / f"etc/credstore.encrypted/{name}-wallet", root / "var/lib",
                  root / "dev"):
            d.mkdir(parents=True)
        skip = shutil.ignore_patterns("__pycache__", "vendor", "tests")
        shutil.copytree(self.ADDON, src, ignore=skip)
        for core in (fw, src.parents[1]):
            for package in ("cli", "common", "manifest"):
                shutil.copytree(self.ADDON.parents[1] / package, core / package, ignore=skip)
        with (fw / "common/root_files.py").open("a") as f:
            f.write("\n_check_owner = lambda *_: None\n")   # the scratch files are not root's
        for seal in ("wallet-key", "wallet-door-secret"):
            (root / f"etc/credstore.encrypted/{name}-wallet" / seal).write_text("fixture")
        (root / f"etc/{name}-wallet/wallet.toml").write_text(f'safe = "{A1}"\nmodule_address = "{A2}"\n')
        (root / "dev/tty").write_text("y\n")

        for tool in self.TOOLS:
            (bin_ / tool).symlink_to(shutil.which(tool))
        log = f'echo "${{0##*/}} $*" >>"{root}/log"\n'
        stand_ins = {"stat": "echo 0:0:755\n", "find": "", "chown": "", "getent": "exit 2\n", "userdel": log,
                     "groupdel": log, "systemctl": log, "systemd-sysusers": log, "systemd-creds": "echo fixture\n"}
        native = log + f'''case "$1 $2" in
    "door add") cp "$3" "{root}/etc/{name}/doors/wallet.json" ;;
    "klass add") cp "$3" "{root}/etc/{name}/jobs/wallet-subs.toml" ;;
    "door remove") rm "{root}/etc/{name}/doors/$3.json" ;;
    "klass remove") rm "{root}/etc/{name}/jobs/$3.toml" ;;
esac
'''
        for path, body in [*((bin_ / k, v) for k, v in stand_ins.items()), (fw / "tools/item17-native", native)]:
            path.write_text("#!/bin/bash\n" + body)
            path.chmod(0o755)

        script = src / "install.sh"
        text = script.read_text().replace("#!/usr/bin/env bash\n", "")
        for old, new in (("PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={bin_}"), ("[[ $EUID == 0 ]]", "true"),
                         ("-o root -g root ", "")):
            self.assertIn(old, text)
            text = text.replace(old, new)
        text = self.REAL.sub(lambda m: sys.executable if m[0].endswith("python3") else f"{root}{m[0]}", text)
        left = text.replace(str(root), "ROOT").replace(sys.executable, "PYTHON").replace("/dev/null", "NULL")
        self.assertNotRegex(left, r"(?<![\w}])/(usr|etc|var|root|run|dev|bin|sbin)\b")
        script.write_text(text)
        return root, script

    def run_script(self, script, *args):
        return subprocess.run(["/bin/bash", str(script), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=30, cwd="/")

    def test_installs_and_uninstalls_under_the_name_of_the_item17_install(self):
        for name, option in (("trailcam", []), ("example", ["--prefix", "example"])):
            with self.subTest(name):
                root, script = self.scratch(name)
                units, addon = root / "etc/systemd/system", root / f"usr/local/lib/{name}-wallet"
                p = self.run_script(script, "install", "--operator", "someone", *option, "--subscriptions")
                self.assertEqual(p.returncode, 0, p.stdout)
                service = (units / f"{name}-wallet.service").read_text()
                self.assertIn(f"\nUser={name}-wallet\n", service)
                self.assertIn(f" /usr/local/lib/{name}-wallet/tools/wallet.py serve "
                              f"--lockup /var/lib/{name}-approve/gate/lockup.json\n", service)
                self.assertIn(f"\nSocketGroup={name}-agw\n", (units / f"{name}-wallet.socket").read_text())
                self.assertIn(f"\nu {name}-wallet ", (root / f"etc/sysusers.d/{name}-wallet.conf").read_text())
                door = json.loads((root / f"etc/{name}/doors/wallet.json").read_text())
                self.assertEqual(door["upstream"], f"unix:/run/{name}-wallet/signer.sock")
                job = tomllib.loads((root / f"etc/{name}/jobs/wallet-subs.toml").read_text())
                self.assertEqual(job["command"][-1], f"/usr/local/lib/{name}-wallet/jobs/wallet_subs/pay.py")
                self.assertNotIn("@PREFIX@", "".join(f.read_text() for f in (*units.iterdir(), addon / "wallet.json")))

                p = self.run_script(addon / "install.sh", "uninstall", "--operator", "someone", *option)
                self.assertEqual(p.returncode, 0, p.stdout)
                self.assertEqual([*units.iterdir(), *(root / "etc/sysusers.d").iterdir()], [])
                self.assertFalse(addon.exists())
                self.assertTrue((root / f"etc/{name}-wallet/wallet.toml").exists())
                self.assertTrue((root / f"etc/credstore.encrypted/{name}-wallet/wallet-key").exists())
                who = " ".join(["--operator someone", *option])
                self.assertEqual((root / "log").read_text().replace(str(root), "").splitlines(), [
                    f"systemd-sysusers /etc/sysusers.d/{name}-wallet.conf",
                    "systemctl daemon-reload",
                    f"systemctl start {name}-wallet.service",
                    f"item17-native door add /usr/local/lib/{name}-wallet/wallet.json --secret-fd 3 {who}",
                    f"systemctl enable {name}-wallet.socket {name}-wallet.service",
                    f"item17-native klass add /usr/local/lib/{name}-wallet/examples/classes/wallet-subs/job.toml {who}",
                    f"item17-native klass remove wallet-subs {who}",
                    f"item17-native door remove wallet {who}",
                    f"systemctl disable --now {name}-wallet.service {name}-wallet.socket",
                    "systemctl daemon-reload"])

    def test_refuses_a_name_item17_cannot_have(self):
        root, script = self.scratch("example")
        for name in ("Example", "../example", "job", ""):
            with self.subTest(name):
                p = self.run_script(script, "uninstall", "--operator", "someone", "--prefix", name)
                self.assertEqual(p.returncode, 2, p.stdout)
                self.assertIn("wallet: --prefix: the name must be", p.stdout)
        self.assertFalse((root / "log").exists())

    def test_installed_programs_find_item17_and_their_files_by_name(self):
        for name in ("trailcam", "example"):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                lib = Path(d).resolve()
                skip = shutil.ignore_patterns("__pycache__", "vendor", "tests")
                shutil.copytree(self.ADDON, lib / f"{name}-wallet", ignore=skip)
                for package in ("client", "common"):
                    shutil.copytree(self.ADDON.parents[1] / package, lib / f"{name}-fw" / package, ignore=skip)
                program = ("import runpy, sys; m = runpy.run_path(sys.argv[1]); print(m['CORE']); "
                           "print(m.get('NAME'))")
                for path, told in (("tools/wallet.py", f"{name}-wallet"), ("jobs/wallet_subs/pay.py", "None")):
                    p = subprocess.run([sys.executable, "-IB", "-c", program, str(lib / f"{name}-wallet" / path)],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
                    self.assertEqual(p.stdout.split(), [str(lib / f"{name}-fw"), told], p.stdout)


class SubsJob(unittest.TestCase):
    def setUp(self):
        self.listing = {"subscriptions": {}, "due": ["hosting"], "chain_id": 84532, "token": conf.USDC[84532]}
        self.wallet = self.enterContext(patch.object(pay.gw, "request"))
        self.out = self.enterContext(patch("sys.stdout"))
        self.err = self.enterContext(patch("sys.stderr"))

    @staticmethod
    def answer(body):
        return 200, {}, json.dumps(body).encode()

    def test_payment_uses_wallet_door_and_logs_receipt(self):
        tx = "0x" + "12" * 32
        self.wallet.side_effect = [self.answer(self.listing), self.answer({"results": [
            {"ok": True, "paid": "hosting", "amount": "4.25", "tx": tx},
        ]})]
        self.assertEqual(pay.main([]), 0)
        self.assertEqual(self.wallet.call_args_list, [
            call("wallet", "GET", "/subs"), call("wallet", "POST", "/subs/pay-due", timeout=540),
        ])
        self.out.write.assert_any_call(f"Paid subscription hosting: 4.25 USDC\nhttps://sepolia.basescan.org/tx/{tx}")

    def test_uncertain_payment_response_is_not_retried(self):
        self.wallet.side_effect = [self.answer(self.listing), TimeoutError("response lost")]
        self.assertEqual(pay.main([]), 1)
        self.assertEqual(self.wallet.call_count, 2)
        self.assertIn("check the signer", self.err.write.call_args_list[0].args[0])

    def test_list_failure_does_not_pay(self):
        self.wallet.return_value = 502, {}, b"signer unavailable"
        self.assertEqual(pay.main([]), 1)
        self.wallet.assert_called_once_with("wallet", "GET", "/subs")

    def test_install_helper_does_not_pay_even_if_due(self):
        self.wallet.return_value = self.answer(self.listing)
        self.assertEqual(pay.main(["--test"]), 0)
        self.wallet.assert_called_once_with("wallet", "GET", "/subs")
        self.out.write.assert_any_call("TEST: 0 subscriptions, 1 due; nothing paid")


if __name__ == "__main__":
    unittest.main()
