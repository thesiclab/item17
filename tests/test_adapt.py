"""Telegram shim (fake upstream) and the login-adapter stub."""

import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from adapt import adapters, telegram_shim
from tests.helpers import quiet_log

TOKEN = "123456:FAKEtokenFAKEtoken"


class FakeTelegram(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        FakeTelegram.seen.append({"path": self.path, "body": body.decode(),
                                  "headers": {k.lower(): v for k, v in self.headers.items()}})
        out = json.dumps({"ok": True, "result": {"message_id": 7}}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


class TestTelegramShim(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = ThreadingHTTPServer(("127.0.0.1", 0), FakeTelegram)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.log = quiet_log("shim")
        cls.shim = telegram_shim.serve(0, f"http://127.0.0.1:{cls.up.server_address[1]}", cls.log)
        threading.Thread(target=cls.shim.serve_forever, daemon=True).start()
        cls.port = cls.shim.server_address[1]

    @classmethod
    def tearDownClass(cls):
        for s in (cls.shim, cls.up):
            s.shutdown()
            s.server_close()

    def setUp(self):
        FakeTelegram.seen.clear()

    def post(self, path, headers=None, body=b'{"chat_id":"-100","text":"ok"}', method="POST"):
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, method=method,
                                   headers={"content-type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_forwards_with_token_in_path(self):
        st, body = self.post("/telegram/sendMessage", {"x-telegram-bot-token": TOKEN})
        self.assertEqual((st, body["ok"]), (200, True))
        seen = FakeTelegram.seen[0]
        self.assertEqual(seen["path"], f"/bot{TOKEN}/sendMessage")
        self.assertNotIn("x-telegram-bot-token", seen["headers"])
        self.assertEqual(seen["body"], '{"chat_id":"-100","text":"ok"}')

    def test_no_token_refused(self):
        self.assertEqual(self.post("/telegram/sendMessage")[0], 401)
        self.assertEqual(self.post("/telegram/sendMessage", {"x-telegram-bot-token": "bad/../x"})[0], 401)
        self.assertEqual(FakeTelegram.seen, [])

    def test_other_verbs_refused(self):
        for p in ("/telegram/setWebhook", "/telegram/getUpdates", "/bot123/sendMessage", "/telegram/sendMessage/../x"):
            self.assertEqual(self.post(p, {"x-telegram-bot-token": TOKEN})[0], 404, p)
        self.assertEqual(FakeTelegram.seen, [])

    def test_token_never_logged(self):
        self.post("/telegram/sendMessage", {"x-telegram-bot-token": TOKEN})
        self.post("/telegram/setWebhook", {"x-telegram-bot-token": TOKEN})
        self.assertNotIn(TOKEN.split(":")[1], json.dumps(self.log.events))
        self.assertNotIn(TOKEN.split(":")[1], self.log.stream.getvalue())

    def test_upstream_down(self):
        log = quiet_log("shim2")
        s = telegram_shim.serve(0, "http://127.0.0.1:1", log)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            r = urllib.request.Request(f"http://127.0.0.1:{s.server_address[1]}/telegram/sendMessage", data=b"{}",
                                       method="POST", headers={"x-telegram-bot-token": TOKEN})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(r, timeout=5)
            self.assertEqual(cm.exception.code, 502)
            cm.exception.close()
        finally:
            s.shutdown()
            s.server_close()


class TestShimSocketActivation(unittest.TestCase):
    """The shim serves on the listening socket systemd passes (fd 3), so the port stays held while it restarts and no
    other local process can bind it to receive the bot token (review C7)."""

    def test_serves_on_the_inherited_socket_and_the_port_stays_held(self):
        import os
        import socket
        import subprocess
        import sys
        lst = socket.socket()
        lst.bind(("127.0.0.1", 0))
        lst.listen(8)
        port = lst.getsockname()[1]
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from adapt import telegram_shim as t; "
                "s = t.inherited_listener(); assert s is not None; "
                "t.serve(upstream='http://127.0.0.1:1', sock=s).serve_forever()")
        env = {k: v for k, v in os.environ.items() if not k.startswith("LISTEN_")}
        env["LISTEN_FDS"] = "1"
        # sh sets LISTEN_PID to its own pid, which exec keeps for python, as systemd does after its fork
        child = subprocess.Popen(["sh", "-c", 'LISTEN_PID=$$ exec "$0" -I -c "$1" "$2"', sys.executable, code, root],
                                 env=env, pass_fds=(lst.fileno(),), preexec_fn=lambda: os.dup2(lst.fileno(), 3),
                                 stderr=subprocess.PIPE)
        try:
            r = urllib.request.Request(f"http://127.0.0.1:{port}/telegram/sendMessage", data=b"{}", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(r, timeout=10)
            self.assertEqual(cm.exception.code, 401)           # the shim answered: no token header
            cm.exception.close()
        finally:
            child.kill()
            child.wait(5)
            child.stderr.close()
        # the shim is gone, the holder (here this test, in production systemd) still has the port
        squat = socket.socket()
        with self.assertRaises(OSError):
            squat.bind(("127.0.0.1", port))
        squat.close()
        lst.close()

    def test_no_systemd_socket_means_none(self):
        import os
        self.assertIsNone(telegram_shim.inherited_listener({}))
        self.assertIsNone(telegram_shim.inherited_listener({"LISTEN_PID": "1", "LISTEN_FDS": "1"}))
        with self.assertRaises(SystemExit):
            telegram_shim.inherited_listener({"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2"})


class TestAdapterStub(unittest.TestCase):
    def test_every_route_501(self):
        reg = adapters.Registry({"stubbed": adapters.StubAdapter("stubbed")})
        self.assertEqual(adapters.Registry().adapters, {})     # a site without a site package has no stubs
        for r in reg.adapters:
            res = reg.dispatch(r, "anything", {}, "net-watch")
            self.assertEqual(res.status, 501, r)
            self.assertEqual(res.body["hop"], "adapter")

    def test_unknown_route_and_bad_args(self):
        reg = adapters.Registry({"stubbed": adapters.StubAdapter("stubbed")})
        self.assertEqual(reg.dispatch("ssh", "x", {}, "c").status, 404)
        self.assertEqual(reg.dispatch("stubbed", "x", ["a"], "c").status, 400)

    def test_interface_is_abstract(self):
        with self.assertRaises(TypeError):
            adapters.LoginAdapter()
        s = adapters.StubAdapter("stubbed")
        self.assertFalse(s.session_valid())
        with self.assertRaises(NotImplementedError):
            s.login()


if __name__ == "__main__":
    unittest.main()
