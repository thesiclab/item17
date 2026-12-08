"""jobctl (command generation) and gw doctor (against local fakes: mint, gate, agentgateway readiness)."""

import contextlib
import io
import json
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from common import tokens
from common.peer import PeerInspector
from gate.server import Caps, Gate, serve as gate_serve
from manifest.schema import load_dir
from mint.server import Mint, serve as mint_serve
from tests.fakes import FakeUpstream, wait_for
from tests.helpers import EXAMPLES, FakeInspector, TmpDir, addr, example_index, quiet_log, signer
from tools import gw, jobctl


class TestJobctl(unittest.TestCase):
    def test_shell_command_has_unit_properties(self):
        m = load_dir(EXAMPLES)["digest"]
        cmd = jobctl.shell_command(m)
        self.assertEqual(cmd[:2], ["systemd-run", "--pty"])
        self.assertIn("--unit=tbx-job-digest-shell.service", cmd)
        props = [cmd[i + 1] for i, x in enumerate(cmd) if x == "-p"]
        for p in ["User=job-digest", "PrivateNetwork=yes", "ProtectSystem=strict", "ProtectHome=tmpfs",
                  "LoadCredential=run-token:/run/tbx-mint/mint.sock", "TemporaryFileSystem=/run:ro",
                  "SystemCallFilter=@system-service", "NoNewPrivileges=yes", "SupplementaryGroups=pub-operator"]:
            self.assertIn(p, props)
        # the shell sees the same hidden /run as the job: only the framework's folders come back
        binds = next(p for p in props if p.startswith("BindReadOnlyPaths=")).split("=", 1)[1].split()
        for b in ["/srv/pub/operator/notes.md", "/run/tbx-mint", "/run/tbx-gate"]:
            self.assertIn(b, binds)
        self.assertFalse(any(p.startswith(("ExecStart=", "Type=")) for p in props))
        self.assertEqual(cmd[-3:], ["/usr/local/lib/tbx-fw/bridge/bridge.py", "--", "/bin/bash"])

    def test_mint_accepts_shell_unit(self):
        self.assertIsNotNone(example_index().for_unit("tbx-job-digest-shell.service"))
        self.assertIsNone(example_index().for_unit("tbx-job-digest-other.service"))

    def test_cli_prints_not_runs(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(jobctl.main(["shell", "scores", "--manifests", EXAMPLES]), 0)
            self.assertEqual(jobctl.main(["run", "scores", "--manifests", EXAMPLES]), 0)
        out = buf.getvalue()
        self.assertIn("sudo systemd-run --pty", out)
        self.assertIn("sudo systemctl start --no-block tbx-job-scores.service", out)

    def test_last_refusal(self):
        lines = ['{"ev":"pass","uid":20010}', '{"ev":"refuse","uid":20030,"reason":"x"}',
                 '{"ev":"refuse","uid":20010,"reason":"route anthropic not in scope"}', "not json"]
        self.assertEqual(jobctl.last_refusal(lines, 20010)["reason"], "route anthropic not in scope")
        self.assertIsNone(jobctl.last_refusal(lines, 1))


class ReadyServer:
    def __init__(self, path, status=200):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(status if self.path == "/healthz/ready" else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class UHTTP(HTTPServer):
            address_family = socket.AF_UNIX

            def server_bind(self):
                self.socket.bind(self.server_address)

            def get_request(self):
                c, _ = self.socket.accept()
                return c, ("local", 0)

        self.srv = UHTTP(path, H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class TestWaitFor(unittest.TestCase):
    """The helper the chain tests use must not return between a server's bind() and its listen(): a connect there
    is refused (test_doctor_chain failed that way in CI)."""

    def test_bound_but_not_listening_is_not_ready(self):
        with TmpDir() as d:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.bind(f"{d}/x.sock")
                if os.path.exists("/proc/net/unix"):
                    self.assertFalse(wait_for(f"{d}/x.sock", timeout=0.2))
                s.listen(1)
                self.assertTrue(wait_for(f"{d}/x.sock", timeout=1.0))
            finally:
                s.close()

    def test_plain_file_and_missing_path(self):
        with TmpDir() as d:
            open(f"{d}/f", "w").close()
            self.assertTrue(wait_for(f"{d}/f", timeout=0.2))
            self.assertFalse(wait_for(f"{d}/missing", timeout=0.1))


class TestDoctor(unittest.TestCase):
    def run_doctor(self, d, *extra):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = gw.main(["doctor", "--refresh-socket", f"{d}/r.sock", "--jwks", f"{d}/jwks.json",
                          "--gate-socket", f"{d}/api.sock", "--agw-ready", f"unix:{d}/ready.sock",
                          "--creds-dir", f"{d}/creds", *extra])
        return rc, buf.getvalue()

    def test_doctor_chain(self):
        with TmpDir() as d, FakeUpstream() as up:
            s = signer()
            tokens.write_jwks(f"{d}/jwks.json", [s.key.public_key()])
            idx = example_index()
            idx.by_class["scores"].uid = os.getuid()
            mint = Mint(s, idx, inspector=FakeInspector(uid=0), invocation_id=lambda u: None,
                        uid_of=lambda u: os.getuid(), log=quiet_log())
            tok = mint.handle_credential(None, addr())
            with open(f"{d}/run-token", "w") as f:
                f.write(tok)
            mint.inspector = PeerInspector()
            stops = [threading.Event() for _ in range(2)]
            threading.Thread(target=mint_serve, args=(mint, f"{d}/m.sock", f"{d}/r.sock", stops[0]), daemon=True).start()
            # fake resolver: the fetch route's DNS check must not need the network (review: this test
            # failed in a sandbox without DNS)
            gate = Gate(s.keyset, ("127.0.0.1", up.port), log=quiet_log(), caps=Caps(8, 100),
                        resolver=lambda host: ["93.184.216.34"])
            threading.Thread(target=gate_serve, args=(gate, f"{d}/api.sock", stops[1]), daemon=True).start()
            rs = ReadyServer(f"{d}/ready.sock")
            os.makedirs(f"{d}/creds")
            open(f"{d}/creds/upstream-a", "w").close()
            self.assertTrue(wait_for(f"{d}/api.sock") and wait_for(f"{d}/r.sock"))
            rc, out = self.run_doctor(d, "--token-file", f"{d}/run-token", "--send-telegram", "scores score 1")
            self.assertEqual(rc, 0, out)
            for line in ["PASS  mint", "PASS  jwks", "PASS  gate", "PASS  agentgateway", "PASS  route fetch",
                         "PASS  route telegram", "PASS  credential upstream-a"]:
                self.assertIn(line, out)
            self.assertEqual(up.seen[-1]["path"], "/telegram/sendMessage")
            # agentgateway readiness down -> FAIL at that hop
            rs.close()
            os.unlink(f"{d}/ready.sock")
            rc, out = self.run_doctor(d)
            self.assertEqual(rc, 1)
            self.assertIn("FAIL  agentgateway", out)
            # readiness socket behind a directory the caller cannot enter (agentgateway's 0750 runtime dir seen by
            # the operator) -> SKIP with the sudo hint, not a FAIL of a healthy hop
            if os.geteuid() != 0:
                os.makedirs(f"{d}/agw-run")
                rs2 = ReadyServer(f"{d}/agw-run/ready.sock")
                os.chmod(f"{d}/agw-run", 0)
                try:
                    rc, out = self.run_doctor(d, "--agw-ready", f"unix:{d}/agw-run/ready.sock")
                finally:
                    os.chmod(f"{d}/agw-run", 0o700)
                    rs2.close()
                self.assertIn("SKIP  agentgateway", out)
                self.assertIn("run doctor with sudo", out)
                self.assertNotIn("FAIL  agentgateway", out)
            # gate down -> FAIL at gate
            stops[1].set()
            import time
            time.sleep(0.7)
            rc, out = self.run_doctor(d)
            self.assertIn("FAIL  gate", out)
            stops[0].set()


if __name__ == "__main__":
    unittest.main()
