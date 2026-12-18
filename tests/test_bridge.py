import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

from bridge.bridge import TokenHolder, rewrite_head, serve, serve_unix
from common import config, paths, tokens
from common.httpmini import HttpError
from gate.server import Gate, serve as gate_serve
from manifest.schema import ManifestIndex
from mint.server import Mint
from tests.fakes import FakeUpstream, parse_response, unix_http, wait_for
from tests.helpers import ROOT, TmpDir, quiet_log, signer
from tests.test_mint import reporter, reports_door, running_mint


@contextmanager
def running(target, *args, ready=False):
    stop = threading.Event()
    started = threading.Event() if ready else None
    worker = threading.Thread(target=target, args=(*args, stop, *((started,) if ready else ())), daemon=True)
    worker.start()
    try:
        if started and not started.wait(2):
            raise AssertionError("bridge did not listen")
        yield started
    finally:
        stop.set()
        worker.join(2)


class TestBridge(unittest.TestCase):
    def test_cannot_spoof_token_or_forward_connection_nominated_header(self):
        head = (f"POST /reports/publish HTTP/1.1\r\nHost: local\r\n{paths.TOKEN_HEADER_NAME}: forged\r\n"
                "Connection: x-hidden\r\nX-Hidden: remove-this\r\nContent-Length: 4").encode()
        out = rewrite_head(head, "a.b.c")
        self.assertNotIn(b"forged", out)
        self.assertNotIn(b"remove-this", out)
        self.assertIn(b"content-length: 4", out)
        self.assertIn((paths.TOKEN_HEADER_NAME + ": a.b.c\r\n").encode(), out)
        with self.assertRaises(HttpError):
            rewrite_head(head + b"\r\nConnection: Content-Length", "a.b.c")

    @unittest.skipIf(os.getuid() == 0, "requires an unprivileged kernel peer")
    def test_tcp_bridge_uses_run_pass_and_refreshes_as_kernel_peer(self):
        with TmpDir() as directory, FakeUpstream() as upstream:
            key = signer()
            job = reporter()
            job.uid = os.getuid()
            idx = ManifestIndex({job.job_class: job})
            catalog = {"reports": reports_door()}
            mint = Mint(key, lambda: idx, invocation_id=lambda _: None,
                        uid_of=lambda _: job.uid, catalog=lambda: catalog, log=quiet_log())
            token = mint.mint_for(job, job.unit)
            gate_path = f"{directory}/gate.sock"
            gate = Gate(key.keyset, ("127.0.0.1", upstream.port), index=lambda: idx,
                        catalog=lambda: catalog, log=quiet_log())
            with running_mint(mint, directory) as (_, refresh_path), running(gate_serve, gate, gate_path):
                self.assertTrue(wait_for(gate_path))
                holder = TokenHolder(token, refresh_path, quiet_log())
                with running(serve, ("127.0.0.1", 0), gate_path, holder, quiet_log(), ready=True) as ready:
                    self.assertTrue(holder.refresh_once(), holder.log.events)
                    fresh = holder.get()
                    self.assertNotEqual(token, fresh)
                    self.assertEqual(tokens.verify(token, key.keyset())["txn"], tokens.verify(fresh, key.keyset())["txn"])
                    with socket.create_connection(("127.0.0.1", ready.port), timeout=3) as client:
                        client.sendall(b"POST /reports/publish HTTP/1.1\r\nHost: loopback\r\nContent-Length: 4\r\n\r\ndata")
                        client.shutdown(socket.SHUT_WR)
                        with client.makefile("rb") as stream:
                            status, _, body = parse_response(stream.read())
                self.assertEqual(status, 200, body)
                self.assertEqual(upstream.seen[0]["body"], b"data")
                self.assertEqual(upstream.seen[0]["headers"][paths.TOKEN_HEADER], fresh)

    def test_unix_bridge_reports_gate_unavailable(self):
        with TmpDir() as directory:
            no_gate = f"{directory}/absent.sock"
            sock = f"{directory}/bridge.sock"
            log = quiet_log()
            holder = TokenHolder("a.b.c", None, log)
            with running(serve_unix, sock, no_gate, holder, log, ready=True):
                self.assertEqual(os.stat(sock).st_mode & 0o777, 0o600)
                status, _, body = unix_http(sock, "GET", "/reports/reports")
                self.assertEqual(status, 502, body)
                self.assertIn(b"gate unreachable", body)

    def test_bridge_sets_generic_child_endpoint_and_returns_child_status(self):
        with TmpDir() as directory:
            file = Path(directory, "run-token")
            file.write_text(signer().sign({"exp": int(time.time()) + 60}))
            env_name = f"{config.site().env_prefix}_GW"
            result = subprocess.run([sys.executable, "-I", f"{ROOT}/bridge/bridge.py", "--listen", "127.0.0.1:0",
                                     "--token-file", str(file), "--", "/bin/sh", "-c", f'echo "${env_name}"; exit 7'],
                                    capture_output=True, text=True, timeout=4)
            self.assertEqual(result.returncode, 7, result.stderr)
            self.assertRegex(result.stdout, r"^http://127\.0\.0\.1:\d+\n$")
