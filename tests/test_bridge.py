"""Bridge with real sockets in tmp: TCP 127.0.0.1 -> unix gate socket, token injection, refresh."""

import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest

from bridge.bridge import TokenHolder, rewrite_head, serve, token_exp, load_token
from common import tokens
from gate.server import Caps, Gate, serve as gate_serve
from mint.server import Mint, serve as mint_serve
from tests.fakes import FakeUpstream, parse_response, wait_for
from tests.helpers import FakeInspector, TmpDir, addr, example_index, quiet_log, signer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def tcp_http(port, raw: bytes) -> tuple[int, dict, bytes]:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(raw)
    buf = b""
    while True:
        b = s.recv(65536)
        if not b:
            break
        buf += b
    s.close()
    return parse_response(buf)


class RecordingGate:
    """Unix server that records the raw request and answers 200 with a body."""

    def __init__(self, path):
        self.path = path
        self.raw = []
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(path)
        self.s.listen(8)
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            buf = b""
            c.settimeout(2)
            try:
                while True:
                    b = c.recv(65536)
                    if not b:
                        break
                    buf += b
            except socket.timeout:
                pass
            self.raw.append(buf)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            c.close()

    def close(self):
        self.s.close()


class TestBridgeUnit(unittest.TestCase):
    def test_rewrite_head_drops_client_token(self):
        h = b"POST /x HTTP/1.1\r\nHost: a\r\nX-Tbx-Token: forged\r\nconnection: keep-alive\r\nProxy-Authorization: x"
        out = rewrite_head(h, "real.tok.en")
        self.assertNotIn(b"forged", out)
        self.assertNotIn(b"keep-alive", out)
        self.assertNotIn(b"Proxy-Authorization", out)
        self.assertIn(b"X-Tbx-Token: real.tok.en\r\n", out)
        self.assertTrue(out.endswith(b"Connection: close\r\n\r\n"))

    def test_load_token_empty_refused(self):
        with TmpDir() as d:
            p = f"{d}/run-token"
            open(p, "w").close()
            self.assertIsNone(load_token(p))
            self.assertIsNone(load_token(f"{d}/missing"))


class TestBridgeSockets(unittest.TestCase):
    def test_forwards_to_gate_socket_with_token(self):
        with TmpDir() as d:
            g = RecordingGate(f"{d}/gate.sock")
            holder = TokenHolder("aaa.bbb.ccc", None, quiet_log())
            stop, ready = threading.Event(), threading.Event()
            threading.Thread(target=serve, args=(("127.0.0.1", 0), g.path, holder, quiet_log(), stop, ready),
                             daemon=True).start()
            self.assertTrue(ready.wait(3))
            body = b'{"text":"x"}'
            st, _, b = tcp_http(ready.port, b"POST /telegram/send HTTP/1.1\r\nHost: x\r\nX-Tbx-Token: evil\r\n"
                                            b"Content-Length: 12\r\n\r\n" + body)
            stop.set()
            g.close()
            self.assertEqual((st, b), (200, b"hello"))
            raw = g.raw[0]
            self.assertIn(b"X-Tbx-Token: aaa.bbb.ccc", raw)
            self.assertNotIn(b"evil", raw)
            self.assertTrue(raw.endswith(body))

    def test_gate_unreachable(self):
        holder = TokenHolder("a.b.c", None, quiet_log())
        stop, ready = threading.Event(), threading.Event()
        threading.Thread(target=serve, args=(("127.0.0.1", 0), "/nonexistent/gate.sock", holder, quiet_log(), stop,
                                             ready), daemon=True).start()
        self.assertTrue(ready.wait(3))
        st, _, b = tcp_http(ready.port, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        stop.set()
        self.assertEqual(st, 502)
        self.assertEqual(json.loads(b)["hop"], "bridge")

    def test_full_chain_mint_bridge_gate_upstream(self):
        """mint (faked root peer) -> token file -> bridge (real TCP) -> gate (real unix, real kernel uid)
        -> fake agentgateway. Token uid is set to this process's uid so the binding passes."""
        with TmpDir() as d, FakeUpstream() as up:
            s = signer()
            idx = example_index()
            idx.by_class["scores"].uid = os.getuid()
            mint = Mint(s, idx, inspector=FakeInspector(uid=0), invocation_id=lambda u: None,
                        uid_of=lambda user: os.getuid(), log=quiet_log())
            tok = mint.handle_credential(None, addr())
            self.assertIsNotNone(tok)
            from common.peer import PeerInspector
            mint.inspector = PeerInspector()  # refresh socket: real kernel uid
            mstop = threading.Event()
            threading.Thread(target=mint_serve, args=(mint, f"{d}/m.sock", f"{d}/r.sock", mstop), daemon=True).start()
            self.assertTrue(wait_for(f"{d}/r.sock"))
            gate = Gate(s.keyset, ("127.0.0.1", up.port), log=quiet_log(), caps=Caps(8, 100))
            gstop = threading.Event()
            threading.Thread(target=gate_serve, args=(gate, f"{d}/api.sock", gstop), daemon=True).start()
            self.assertTrue(wait_for(f"{d}/api.sock"))
            holder = TokenHolder(tok, f"{d}/r.sock", quiet_log())
            bstop, ready = threading.Event(), threading.Event()
            threading.Thread(target=serve, args=(("127.0.0.1", 0), f"{d}/api.sock", holder, quiet_log(), bstop, ready),
                             daemon=True).start()
            self.assertTrue(ready.wait(3))
            body = json.dumps({"text": "scores score 10"}).encode()
            st, h, b = tcp_http(ready.port, b"POST /telegram/send HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                                            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            self.assertEqual(st, 200, b)
            self.assertEqual(up.seen[-1]["path"], "/telegram/sendMessage")
            # refresh through the real refresh socket (kernel uid == token uid here)
            old = holder.get()
            ok = holder.refresh_once()
            self.assertTrue(ok, (holder.log.events, mint.log.events[-2:]))
            self.assertNotEqual(holder.get(), old)
            c_old = tokens.verify(old, s.keyset())
            c_new = tokens.verify(holder.get(), s.keyset())
            self.assertEqual(c_old["txn"], c_new["txn"])
            st, _, _ = tcp_http(ready.port, b"POST /telegram/send HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                                            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            self.assertEqual(st, 200)
            self.assertEqual(up.seen[-1]["headers"]["x-tbx-token"], holder.get())
            for e in (mstop, gstop, bstop):
                e.set()

    def test_refresh_schedule(self):
        now = [1000.0]
        tok_payload = {"exp": 1900}
        import base64
        p = base64.urlsafe_b64encode(json.dumps(tok_payload).encode()).rstrip(b"=").decode()
        h = TokenHolder(f"x.{p}.y", None, quiet_log(), clock=lambda: now[0])
        self.assertAlmostEqual(h.next_refresh_in(), 600.0)
        self.assertEqual(token_exp(f"x.{p}.y"), 1900)

    def test_main_exec_mode(self):
        """Run the bridge as a process with a child command; child sees TBX_GW; exit code propagates.
        Without a token it refuses to start (exit 78)."""
        with TmpDir() as d:
            script = os.path.join(ROOT, "bridge", "bridge.py")
            r = subprocess.run([sys.executable, "-I", script, "--listen", "127.0.0.1:0", "--token-file", f"{d}/none",
                                "--", "/bin/true"], capture_output=True, timeout=20)
            self.assertEqual(r.returncode, 78)
            tf = f"{d}/run-token"
            with open(tf, "w") as f:
                f.write(signer().sign({"exp": int(time.time()) + 900, "iat": int(time.time())}))
            r = subprocess.run([sys.executable, "-I", script, "--listen", "127.0.0.1:0", "--token-file", tf,
                                "--refresh", f"{d}/no.sock", "--gate", f"{d}/no-gate.sock", "--",
                                "/bin/sh", "-c", 'echo "$TBX_GW $ANTHROPIC_BASE_URL"; exit 7'],
                               capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 7)
            self.assertRegex(r.stdout, r"^http://127\.0\.0\.1:\d+ http://127\.0\.0\.1:\d+/anthropic")


if __name__ == "__main__":
    unittest.main()
