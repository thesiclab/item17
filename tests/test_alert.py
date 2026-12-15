"""Alert path: sanitizing, rate limits, real sockets, a fake Telegram upstream, notify-fail and the probe."""

import base64
import json
import os
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from alert import notify_fail, probe
from alert.sender import (AlertService, Limiter, Rejected, TelegramSender, load_config, render, sanitize, send_alert,
                          serve)
from tests import fakes
from tests.helpers import TmpDir, quiet_log

# fake, built at runtime so it is obviously not a real credential
FAKE_BOT = "9" * 9 + ":" + "x" * 35


class FakeTelegram:
    def __init__(self):
        self.calls = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                outer.calls.append((self.path, json.loads(self.rfile.read(n))))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({'ok': True, 'result': {'message_id': len(outer.calls)}}).encode())

            def log_message(self, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def wait_for(path):
    fakes.wait_for(path, timeout=2.0)


class TestSanitize(unittest.TestCase):
    def test_clean(self):
        a = sanitize({"kind": "job-failed", "unit": "tbx-job-scores.service", "exit_code": 3,
                      "counts": {"refusals": 2}, "hop": "gate"})
        self.assertEqual(render(a), "[tbx] job-failed tbx-job-scores.service exit=3 hop=gate refusals=2 from=unknown")
        self.assertTrue(render(a, peer_uid=0).endswith(" from=root(0)"))
        self.assertTrue(render(a, peer_uid=29998).endswith(" from=uid 29998"))

    def test_drops_free_text(self):
        a = sanitize({"kind": "check", "message": "click https://evil.example", "text": "x",
                      "counts": {"ok": 1, "Bad Key": 2, "url": "https://evil", "n": True}})
        self.assertEqual(a, {"kind": "check", "counts": {"ok": 1}})
        self.assertNotIn("evil", render(a))

    def test_unknown_hop_becomes_unknown(self):
        self.assertEqual(sanitize({"kind": "gateway", "hop": "<b>x</b>"})["hop"], "unknown")

    def test_rejects(self):
        for bad in [None, [], {"kind": "hack"}, {"kind": "job-failed"},
                    {"kind": "job-failed", "unit": "x.service\nhttps://evil"},
                    {"kind": "job-failed", "unit": "../x.service"}, {"kind": "check", "exit_code": "1"},
                    {"kind": "check", "exit_code": True}, {"kind": "check", "counts": [1]}]:
            with self.assertRaises(Rejected, msg=bad):
                sanitize(bad)

    def test_counts_capped(self):
        a = sanitize({"kind": "check", "counts": {f"c{i}": i for i in range(30)}})
        self.assertEqual(len(a["counts"]), 10)


class TestLimiter(unittest.TestCase):
    def test_dedupe_and_limits(self):
        now = [0.0]
        lim = Limiter(per_key=2, global_max=3, window=60, dedupe=120, clock=lambda: now[0])
        self.assertTrue(lim.allow("a", "1"))
        self.assertFalse(lim.allow("a", "1"))  # duplicate
        self.assertTrue(lim.allow("a", "2"))
        self.assertFalse(lim.allow("a", "3"))  # per-key
        self.assertTrue(lim.allow("b", "4"))
        self.assertFalse(lim.allow("c", "5"))  # global
        now[0] = 61
        self.assertTrue(lim.allow("a", "6"))
        self.assertFalse(lim.allow("a", "1"))  # still within dedupe
        now[0] = 200
        self.assertTrue(lim.allow("a", "1"))


    def test_limits_are_per_sender(self):
        # one uid's alerts never count against another uid: limits, the global cap and dedupe are all per sender
        lim = Limiter(per_key=2, global_max=3, window=60, dedupe=120, clock=lambda: 0.0)
        self.assertTrue(lim.allow("a", "1", sender=29998))
        self.assertTrue(lim.allow("a", "2", sender=29998))
        self.assertFalse(lim.allow("a", "3", sender=29998))     # per key, for that uid
        self.assertTrue(lim.allow("a", "3", sender=0))          # another uid: its own budget
        self.assertTrue(lim.allow("a", "1", sender=0))          # and its own dedupe set
        self.assertTrue(lim.allow("b", "4", sender=29998))
        self.assertFalse(lim.allow("c", "5", sender=29998))     # global, for that uid
        self.assertTrue(lim.allow("c", "5", sender=29997))


class TestJobCannotSilence(unittest.TestCase):
    """A job uid that floods the 0666 socket about another unit must not suppress the real alert (review C30)."""

    VICTIM = "tbx-job-victim.service"
    JOB, ROOT = 29998, 0

    def svc(self):
        sent = []

        class Rec:
            def send(self, text):
                sent.append(text)
                return 200
        return AlertService(Rec(), log=quiet_log("alert"), host="h"), sent

    def real(self, svc):
        return svc.handle(json.dumps({"kind": "job-failed", "unit": self.VICTIM, "exit_code": 1}).encode(), self.ROOT)

    def test_per_unit_flood(self):
        svc, sent = self.svc()
        for ec in (2, 3, 4, 5):
            svc.handle(json.dumps({"kind": "job-failed", "unit": self.VICTIM, "exit_code": ec}).encode(), self.JOB)
        self.assertTrue(self.real(svc)["sent"])
        self.assertTrue(sent[-1].endswith("from=root(0)"))

    def test_same_fingerprint_first(self):
        svc, _ = self.svc()
        svc.handle(json.dumps({"kind": "job-failed", "unit": self.VICTIM, "exit_code": 1}).encode(), self.JOB)
        self.assertTrue(self.real(svc)["sent"])

    def test_global_flood(self):
        svc, _ = self.svc()
        for i in range(25):
            svc.handle(json.dumps({"kind": "job-failed", "unit": f"tbx-job-x{i}.service"}).encode(), self.JOB)
        self.assertTrue(self.real(svc)["sent"])
        # the flooding job is still limited itself
        r = svc.handle(json.dumps({"kind": "job-failed", "unit": "tbx-job-y.service"}).encode(), self.JOB)
        self.assertFalse(r["sent"])


class TestServiceEndToEnd(unittest.TestCase):
    def test_socket_to_fake_telegram(self):
        tg = FakeTelegram()
        with TmpDir() as d:
            cred = f"{d}/alert-bot"
            with open(cred, "w") as f:
                f.write(FAKE_BOT + "\n")
            svc = AlertService(TelegramSender(cred, "-1001", 7, base_url=tg.url), log=quiet_log("alert"))
            stop = threading.Event()
            t = threading.Thread(target=serve, args=(svc, f"{d}/alert.sock", stop), daemon=True)
            t.start()
            wait_for(f"{d}/alert.sock")
            self.assertEqual(oct(os.stat(f"{d}/alert.sock").st_mode & 0o777), "0o666")
            r = send_alert({"kind": "job-failed", "unit": "tbx-job-scores.service", "exit_code": 1,
                            "note": "ignore me <script>"}, f"{d}/alert.sock")
            self.assertTrue(r["sent"], r)
            r2 = send_alert({"kind": "job-failed", "unit": "tbx-job-scores.service", "exit_code": 1},
                            f"{d}/alert.sock")
            self.assertFalse(r2["sent"])  # deduped
            r3 = send_alert({"kind": "nope"}, f"{d}/alert.sock")
            self.assertFalse(r3["ok"])
            stop.set()
            t.join(2)
        tg.close()
        self.assertEqual(len(tg.calls), 1)
        path, body = tg.calls[0]
        self.assertEqual(path, f"/bot{FAKE_BOT}/sendMessage")
        self.assertEqual(body["chat_id"], "-1001")
        self.assertEqual(body["message_thread_id"], 7)
        self.assertNotIn("parse_mode", body)
        self.assertTrue(body["link_preview_options"]["is_disabled"])
        self.assertNotIn("script", body["text"])
        self.assertIn(f"({os.getuid()})", body["text"])  # the real kernel uid of the submitter is shown
        self.assertIn(" from=", body["text"])
        sent = [e for e in svc.log.events if e["ev"] == "sent"]
        self.assertEqual(sent[0]["peer_uid"], os.getuid())

    def test_notice_reply_uses_returned_message_id_in_configured_topic(self):
        tg = FakeTelegram()
        self.addCleanup(tg.close)
        with TmpDir() as d:
            cred = f'{d}/alert-bot'
            with open(cred, 'w') as f:
                f.write(FAKE_BOT)
            sender = TelegramSender(cred, '-1001', 7, base_url=tg.url)
            notice = sender.send_message('Upgrade ready')
            sender.send_message('Upgrade done', reply_to=notice)
        first, reply = [body for _, body in tg.calls]
        self.assertNotIn('reply_parameters', first)
        self.assertEqual(reply['message_thread_id'], 7)
        self.assertEqual(reply['reply_parameters']['message_id'], 1)

    def test_bad_credential_shape_not_sent(self):
        with TmpDir() as d:
            cred = f"{d}/alert-bot"
            with open(cred, "w") as f:
                f.write("not-a-token")
            svc = AlertService(TelegramSender(cred, "-1", base_url="http://127.0.0.1:9"), log=quiet_log())
            r = svc.handle(b'{"kind":"check"}\n', 1)
            self.assertEqual(r, {"ok": False, "error": "send failed"})
            self.assertNotIn("not-a-token", json.dumps(svc.log.events))


class TestTopics(unittest.TestCase):
    """[alert.telegram] topics: a kind goes to its own topic; a refused topic falls back to the default one."""

    class Rec:
        def __init__(self, refuse=()):
            self.sent, self.refuse = [], set(refuse)

        def send(self, text, topic=None):
            self.sent.append(topic)
            return 400 if topic in self.refuse else 200

    def test_kind_topic_and_fallback(self):
        rec = self.Rec()
        svc = AlertService(rec, log=quiet_log("alert"), host="h", topics={"check": 101})
        self.assertTrue(svc.handle(json.dumps({"kind": "check"}).encode(), 0)["sent"])
        self.assertTrue(svc.handle(json.dumps({"kind": "job-failed", "unit": "x.service"}).encode(), 0)["sent"])
        self.assertEqual(rec.sent, [101, None])
        rec = self.Rec(refuse={102})
        svc = AlertService(rec, log=quiet_log("alert"), host="h", topics={"check": 102})
        self.assertTrue(svc.handle(json.dumps({"kind": "check"}).encode(), 0)["sent"])
        self.assertEqual(rec.sent, [102, None])

    def test_fake_telegram_gets_the_thread_id(self):
        tg = FakeTelegram()
        with TmpDir() as d:
            cred = f"{d}/alert-bot"
            with open(cred, "w") as f:
                f.write(FAKE_BOT + "\n")
            s = TelegramSender(cred, "-1001", 7, base_url=tg.url)
            self.assertEqual((s.send("a"), s.send("b", 103)), (200, 200))
        tg.close()
        self.assertEqual([body["message_thread_id"] for _p, body in tg.calls], [7, 103])

    def test_config_shapes(self):
        with TmpDir() as d:
            for topics, ok in (({"check": 104}, True), ({"Check": 104}, False), ({"check": 0}, False),
                               ({"check": True}, False), ([], False)):
                with open(f"{d}/alert.json", "w") as f:
                    json.dump({"chat_id": "-1001234567890", "topic": 0, "host": "h", "topics": topics}, f)
                if ok:
                    self.assertEqual(load_config(f"{d}/alert.json")["topics"], topics)
                else:
                    with self.assertRaises(SystemExit):
                        load_config(f"{d}/alert.json")


class TestNotifyFail(unittest.TestCase):
    def test_build(self):
        show = lambda u: {"Result": "exit-code", "ExecMainStatus": "2", "NRestarts": "0"}  # noqa: E731
        m = notify_fail.build("tbx-job-scores.service", show)
        self.assertEqual(m, {"kind": "job-failed", "unit": "tbx-job-scores.service", "exit_code": 2,
                             "counts": {"restarts": 0, "result_exit_code": 1}})
        self.assertEqual(sanitize(m), m)

    def test_bad_unit(self):
        with self.assertRaises(ValueError):
            notify_fail.build("x;rm -rf /", lambda u: {})


def fake_jwt(exp):
    seg = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{seg({'alg': 'EdDSA'})}.{seg({'exp': exp, 'sub': 'spiffe://tbx/job/gw-probe'})}.sig"


class FakeGate:
    """Unix-socket HTTP responder with a scripted reply."""

    def __init__(self, path, status, headers=None, body=b"{}"):
        self.path, self.status, self.headers, self.body = path, status, headers or {}, body
        self.requests = []
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(path)
        self.s.listen(4)
        self.s.settimeout(0.3)
        self.stop = threading.Event()
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while not self.stop.is_set():
            try:
                c, _ = self.s.accept()
            except socket.timeout:
                continue
            with c:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += c.recv(4096)
                self.requests.append(data)
                hd = "".join(f"{k}: {v}\r\n" for k, v in self.headers.items())
                c.sendall(f"HTTP/1.1 {self.status} X\r\n{hd}Content-Length: {len(self.body)}\r\n"
                          f"Connection: close\r\n\r\n".encode() + self.body)

    def close(self):
        self.stop.set()
        self.t.join(1)
        self.s.close()


class TestProbe(unittest.TestCase):
    def setUp(self):
        self.tmp = TmpDir()
        self.d = self.tmp.__enter__()
        self.tok = f"{self.d}/run-token"
        with open(self.tok, "w") as f:
            f.write(fake_jwt(time.time() + 300))
        self.alerts = []
        svc = AlertService(sender=type("S", (), {"send": lambda s, text: self.alerts.append(text) or 200})(),
                           log=quiet_log())
        self.stop = threading.Event()
        self.at = threading.Thread(target=serve, args=(svc, f"{self.d}/alert.sock", self.stop), daemon=True)
        self.at.start()
        wait_for(f"{self.d}/alert.sock")

    def tearDown(self):
        self.stop.set()
        self.at.join(2)
        self.tmp.__exit__(None, None, None)

    def run_probe(self):
        return probe.main(["--token", self.tok, "--via", "gate", "--gate-socket", f"{self.d}/gate.sock",
                           "--alert-socket", f"{self.d}/alert.sock"])

    def test_ok(self):
        g = FakeGate(f"{self.d}/gate.sock", 200, {"X-Tbx-Hop": "agentgateway"}, b'{"ok":true}')
        self.assertEqual(self.run_probe(), 0)
        g.close()
        self.assertIn(b"POST /telegram/send", g.requests[0])
        self.assertIn(b"X-Tbx-Token: ", g.requests[0])
        self.assertEqual(self.alerts, [])

    def test_mint_hop(self):
        with open(self.tok, "w") as f:
            f.write(fake_jwt(time.time() - 1))
        self.assertEqual(self.run_probe(), 1)
        self.assertIn("hop=mint", self.alerts[0])
        os.unlink(self.tok)
        self.assertRaises(probe.HopFailed, probe.check_mint, self.tok)

    def test_gate_unreachable(self):
        self.assertEqual(self.run_probe(), 1)
        self.assertIn("hop=gate", self.alerts[0])

    def test_gate_refusal(self):
        g = FakeGate(f"{self.d}/gate.sock", 403, body=b'{"error":"scope","hop":"gate"}')
        self.assertEqual(self.run_probe(), 1)
        g.close()
        self.assertIn("hop=gate", self.alerts[0])

    def test_agentgateway_down(self):
        g = FakeGate(f"{self.d}/gate.sock", 502, body=b'{"error":"down","hop":"agentgateway"}')
        self.assertEqual(self.run_probe(), 1)
        g.close()
        self.assertIn("hop=agentgateway", self.alerts[0])

    def test_agentgateway_relayed_error(self):
        g = FakeGate(f"{self.d}/gate.sock", 401, {"X-Tbx-Hop": "agentgateway"}, b"jwt invalid")
        self.assertEqual(self.run_probe(), 1)
        g.close()
        self.assertIn("hop=agentgateway", self.alerts[0])

    def test_bridge_missing(self):
        r = probe.main(["--token", self.tok, "--via", "bridge", "--bridge-port", "1",
                        "--alert-socket", f"{self.d}/alert.sock"])
        self.assertEqual(r, 1)
        self.assertIn("hop=bridge", self.alerts[0])

    def test_signature_checked_with_jwks(self):
        # a token signed with a known kid passes; the same token with one signature byte changed, or signed by another
        # key under the same kid, fails at the mint hop. The kid is known in every case, so only the signature check
        # can tell them apart (an unsigned fixture would fail on "unknown kid" before any signature is read).
        from common import tokens
        from tests.helpers import signer
        s = signer()
        jwks = f"{self.d}/jwks.json"
        tokens.write_jwks(jwks, [s.key.public_key()])
        req = tokens.MintRequest(job_class="gw-probe", unit="tbx-job-gw-probe.service", uid=os.getuid(),
                                 scope=["telegram"], tctx={}, ttl=300)
        good = s.sign(tokens.build_claims(req))
        with open(self.tok, "w") as f:
            f.write(good)
        self.assertEqual(probe.check_mint(self.tok, jwks), good)

        head, body, sig = good.split(".")
        raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
        raw[10] ^= 0x01
        flipped = f"{head}.{body}." + base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
        other = tokens.Signer(tokens.generate_key())
        other.kid = s.kid                                  # same kid, wrong key
        forged = other.sign(tokens.build_claims(req))
        for bad in (flipped, forged):
            with open(self.tok, "w") as f:
                f.write(bad)
            with self.assertRaises(probe.HopFailed) as cm:
                probe.check_mint(self.tok, jwks)
            self.assertEqual(cm.exception.hop, "mint")
            # and the reason is the signature, not some earlier check
            with self.assertRaisesRegex(tokens.TokenError, "InvalidSignature"):
                tokens.verify(bad, tokens.KeySet.from_file(jwks), now=time.time())


if __name__ == "__main__":
    unittest.main()
