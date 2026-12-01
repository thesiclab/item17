"""The job-side client (client/item17_client) against fakes: a fake bridge on loopback, fake
Unix sockets for the alert service, the journal reader and a forwarder, a fake systemctl. No network, no live box.
The last class runs the real chain (mint -> bridge -> gate -> fake agentgateway) with the client as the job."""

import ast
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from tests.helpers import ROOT

CLIENT = os.path.join(ROOT, "client")
if CLIENT not in sys.path:
    sys.path.insert(0, CLIENT)

from item17_client import _stamp, alert, claude, claude_gw, forward, gw, gwhttp, heartbeat, journal, scrub, site_gw, units  # noqa: E402,E501

# an unstamped tree: prefix i17
GW_ENV, HOP, FINAL = "I17_GW", "X-I17-Hop", "X-I17-Final-Url"
UP = {HOP: "agentgateway"}


class FakeBridge:
    def __init__(self):
        self.seen = []
        self.reply = lambda path, obj: (200, dict(UP), b"hello")
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                obj = json.loads(self.rfile.read(n))
                outer.seen.append((self.path, obj, self.headers.get("content-type")))
                st, hdrs, body = outer.reply(self.path, obj)
                self.send_response(st)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class BridgeCase(unittest.TestCase):
    def setUp(self):
        self.b = FakeBridge()
        self.env = mock.patch.dict(os.environ, {GW_ENV: self.b.url})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.b.close()


class Names(unittest.TestCase):
    def test_unstamped_names(self):
        self.assertEqual((gw.ENV, gw.HOP_HEADER, gw.FINAL_URL_HEADER), (GW_ENV, HOP, FINAL))
        self.assertEqual(units.SYSTEM_PREFIX, "i17-job-")
        self.assertEqual(heartbeat.ENV, "I17_HEARTBEAT")
        self.assertEqual(claude.BIN_ENV, "I17_CLAUDE_BIN")
        self.assertTrue(alert.SOCKET.startswith("/run/i17-alert/") or "I17_ALERT_SOCKET" in os.environ)
        self.assertEqual(gw.ADAPTER_ROUTES, ())


class Gw(BridgeCase):
    def test_inactive_without_env(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(gw.active())
        self.assertTrue(gw.active())

    def test_fetch_builds_the_verb(self):
        self.assertEqual(gw.fetch("https://example.com/api?x=1"), (200, b"hello"))
        self.assertEqual(self.b.seen[-1], ("/fetch", {"url": "https://example.com/api?x=1", "method": "GET"},
                                           "application/json"))

    def test_upstream_status_is_an_answer(self):
        self.b.reply = lambda p, o: (429, dict(UP), b"slow down")
        self.assertEqual(gw.fetch("https://example.com/x")[0], 429)

    def test_gate_refusal_raises(self):
        self.b.reply = lambda p, o: (403, {}, b'{"error": "fetch: host \'x\' is not listed", "hop": "gate"}')
        with self.assertRaises(gw.Refused) as cm:
            gw.fetch("https://x.example/")
        self.assertEqual((cm.exception.status, cm.exception.hop), (403, "gate"))

    def test_an_answer_with_another_prefix_hop_is_a_refusal(self):
        self.b.reply = lambda p, o: (200, {"X-Other-Hop": "agentgateway"}, b"{}")
        with self.assertRaises(gw.Refused):
            gw.fetch("https://example.com/x")

    def test_fetch_waits_for_a_free_gate_slot(self):
        busy = {"n": 2}

        def reply(p, o):
            if busy["n"]:
                busy["n"] -= 1
                return 429, {}, b'{"error": "too many connections for this uid", "hop": "gate"}'
            return 200, dict(UP), b"hello"

        self.b.reply = reply
        with mock.patch("time.sleep") as sl:
            self.assertEqual(gw.fetch("https://example.com/x"), (200, b"hello"))
        self.assertEqual((len(self.b.seen), sl.call_count), (3, 2))

    def test_busy_wait_has_an_end_and_other_refusals_do_not_wait(self):
        self.b.reply = lambda p, o: (429, {}, b'{"error": "too many connections for this uid", "hop": "gate"}')
        with mock.patch.object(gw, "FETCH_BUSY_WAIT", 0.0), mock.patch("time.sleep"):
            with self.assertRaises(gw.Refused):
                gw.fetch("https://example.com/x")
        for body in (b'{"error": "rate limit for this uid", "hop": "gate"}',
                     b'{"error": "fetch: host \'x\' is not listed", "hop": "gate"}'):
            self.b.seen.clear()
            self.b.reply = lambda p, o, body=body: (429, {}, body)
            with mock.patch("time.sleep") as sl, self.assertRaises(gw.Refused):
                gw.fetch("https://example.com/x")
            self.assertEqual((len(self.b.seen), sl.call_count), (1, 0))
        self.b.seen.clear()
        self.b.reply = lambda p, o: (429, {}, b'{"error": "too many connections for this uid", "hop": "gate"}')
        with mock.patch("time.sleep") as sl, self.assertRaises(gw.Refused):
            gw.telegram_send("hi")
        self.assertEqual((len(self.b.seen), sl.call_count), (1, 0))

    def test_bridge_down_and_non_loopback(self):
        url = self.b.url
        self.b.close()
        with mock.patch.dict(os.environ, {GW_ENV: url}), self.assertRaises(gw.Refused):
            gw.fetch("https://example.com/x")
        self.b = FakeBridge()
        with mock.patch.dict(os.environ, {GW_ENV: "http://192.0.2.1:8088"}), self.assertRaises(gw.Refused):
            gw.fetch("https://example.com/x")
        with mock.patch.dict(os.environ, {GW_ENV: "unix:/run/../etc/x"}), self.assertRaises(gw.Refused):
            gw.fetch("https://example.com/x")

    def test_max_bytes_and_open_url(self):
        with self.assertRaises(ValueError):
            gw.fetch("https://example.com/x", max_bytes=3)
        with gw.open_url("https://example.com/big.pdf") as r:
            self.assertEqual((r.status, r.read(2), r.read(100)), (200, b"he", b"llo"))
        self.b.reply = lambda p, o: (404, dict(UP), b"")
        with self.assertRaises(gw.HTTPStatus):
            gw.open_url("https://example.com/x")

    def test_fetch_page_final_url(self):
        self.b.reply = lambda p, o: (200, dict(UP, **{FINAL: "https://www.example.com/new",
                                                      "Content-Type": "text/html"}), b"<p>")
        self.assertEqual(gw.fetch_page("https://example.com/old"),
                         (200, "text/html", "https://www.example.com/new", b"<p>"))
        self.b.reply = lambda p, o: (200, dict(UP), b"<p>")
        self.assertEqual(gw.fetch_page("https://example.com/old")[2], "https://example.com/old")

    def test_telegram_send_chunks_topic_reply(self):
        n = [0]

        def reply(p, o):
            n[0] += 1
            return 200, dict(UP), json.dumps({"ok": True, "result": {"message_id": n[0]}}).encode()

        self.b.reply = reply
        self.assertEqual(gw.telegram_send("hi"), [1])
        self.assertEqual(self.b.seen[-1][:2], ("/telegram/send", {"text": "hi"}))
        self.assertEqual(gw.telegram_send("a" * 5000, topic=104, reply_to=4), [2, 3])
        self.assertEqual({k: v for k, v in self.b.seen[-2][1].items() if k != "text"}, {"topic": 104, "reply_to": 4})
        self.assertNotIn("reply_to", self.b.seen[-1][1])
        parts = gw._chunks("·" * 5000)
        self.assertTrue(all(len(p.encode()) <= gw.TG_CHUNK_BYTES for p in parts))
        self.assertEqual("".join(parts), "·" * 5000)

    def test_telegram_refused_and_react(self):
        self.b.reply = lambda p, o: (400, dict(UP), b'{"ok": false, "description": "no"}')
        with self.assertRaises(RuntimeError):
            gw.telegram_send("hi")
        self.b.reply = lambda p, o: (200, dict(UP), b'{"ok": true, "result": true}')
        self.assertTrue(gw.telegram_react(5, "\U0001f44d"))
        self.assertEqual(self.b.seen[-1][:2], ("/telegram/react", {"message_id": 5, "emoji": "\U0001f44d"}))

    def test_call_routes_come_from_the_stamp(self):
        with self.assertRaises(ValueError):
            gw.call("zabbix", "problems")        # unstamped: no adapter routes
        self.b.reply = lambda p, o: (200, dict(UP), b'{"items": []}')
        with mock.patch.object(gw, "ADAPTER_ROUTES", ("zabbix",)):
            self.assertEqual(gw.call("zabbix", "problems", {"severity": 3}), {"items": []})
            self.assertEqual(self.b.seen[-1][:2], ("/zabbix/problems", {"severity": 3}))
            self.b.reply = lambda p, o: (503, dict(UP), b'{"error": "backing off", "hop": "adapter"}')
            with self.assertRaises(gw.AdapterError) as cm:
                gw.call("zabbix", "problems")
            self.assertEqual(cm.exception.status, 503)
            self.b.reply = lambda p, o: (403, {}, b'{"error": "not allowed", "hop": "gate"}')
            with self.assertRaises(gw.Refused):
                gw.call("zabbix", "history_push", {"items": []})
            for route, verb in (("telegram", "send"), ("zabbix", "../x")):
                with self.assertRaises(ValueError):
                    gw.call(route, verb)


class UnixBridge(unittest.TestCase):
    def test_post_over_a_unix_socket(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "gw.sock")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.listen(1)
        seen = []

        def serve():
            c, _ = s.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = c.recv(65536)
                if not chunk:
                    break
                data += chunk
            head, _, body_in = data.partition(b"\r\n\r\n")
            m = re.search(rb"(?i)content-length:\s*(\d+)", head)
            while m and len(body_in) < int(m.group(1)):
                chunk = c.recv(65536)
                if not chunk:
                    break
                body_in += chunk
            seen.append(head)
            body = b'{"ok": true, "result": {"message_id": 5}}'
            c.sendall(b"HTTP/1.1 200 OK\r\n" + HOP.encode() + b": agentgateway\r\nContent-Length: "
                      + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            c.close()

        threading.Thread(target=serve, daemon=True).start()
        try:
            with mock.patch.dict(os.environ, {GW_ENV: "unix:" + path}):
                self.assertEqual(gw.telegram_send("hi"), [5])
            self.assertTrue(seen[0].startswith(b"POST /telegram/send HTTP/1.1"))
            with mock.patch.dict(os.environ, {GW_ENV: "unix:" + os.path.join(d, "missing.sock")}):
                with self.assertRaises(gw.Refused):
                    gw.telegram_send("hi")
        finally:
            s.close()
            shutil.rmtree(d, ignore_errors=True)


class GwHttp(BridgeCase):
    def tearDown(self):
        gwhttp.uninstall()
        super().tearDown()

    def test_install_only_under_a_class(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(gwhttp.install())
            self.assertIs(urllib.request.urlopen, gwhttp._ORIGINAL)
        self.assertTrue(gwhttp.install())
        self.assertIs(urllib.request.urlopen, gwhttp.urlopen)

    def test_get_head_https_and_body_refused(self):
        gwhttp.install()
        req = urllib.request.Request("https://example.org/x?y=1", headers={"User-Agent": "mine"})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual((r.status, r.read()), (200, b"hello"))
        self.assertEqual(self.b.seen[-1][:2], ("/fetch", {"url": "https://example.org/x?y=1", "method": "GET"}))
        urllib.request.urlopen(urllib.request.Request("https://example.org/", method="HEAD"), timeout=5).close()
        self.assertEqual(self.b.seen[-1][1]["method"], "HEAD")
        gwhttp.urlopen("http://example.org/feed", timeout=5).close()
        self.assertEqual(self.b.seen[-1][1]["url"], "https://example.org/feed")
        n = len(self.b.seen)
        for bad in (lambda: gwhttp.urlopen(urllib.request.Request("https://example.org/", data=b"a=1")),
                    lambda: gwhttp.urlopen("https://example.org/", data=b"a=1")):
            with self.assertRaises(urllib.error.URLError):
                bad()
        self.assertEqual(len(self.b.seen), n)

    def test_geturl_errors_and_refusals(self):
        self.b.reply = lambda p, o: (200, dict(UP, **{FINAL: "https://www.example.org/new"}), b"x")
        with gwhttp.urlopen("https://example.org/old", timeout=5) as r:
            self.assertEqual(r.geturl(), "https://www.example.org/new")
        self.b.reply = lambda p, o: (404, dict(UP), b"nope")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            gwhttp.urlopen("https://example.org/x", timeout=5)
        self.assertEqual(cm.exception.code, 404)
        self.b.reply = lambda p, o: (403, {}, b'{"error": "fetch: host \'evil.example\' is not listed", "hop": "gate"}')
        with self.assertRaises(urllib.error.URLError) as cm:
            gwhttp.urlopen("https://evil.example/", timeout=5)
        self.assertNotIsInstance(cm.exception, urllib.error.HTTPError)


class UnixServer:
    """One-shot-per-connection Unix server: reads until EOF or a newline, answers `reply(data)`."""

    def __init__(self, path, reply, until_eof=False):
        self.path, self.reply, self.got = path, reply, []
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(path)
        self.s.listen(4)
        self.until_eof = until_eof
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            data = b""
            while True:
                b = c.recv(65536)
                if not b:
                    break
                data += b
                if not self.until_eof and data.endswith(b"\n"):
                    break
            self.got.append(data)
            c.sendall(self.reply(data))
            c.close()

    def close(self):
        self.s.close()


class Alert(unittest.TestCase):
    def test_message_checks(self):
        self.assertEqual(alert.message("job-failed", "x.service", 1, {"n_items": 2}),
                         {"kind": "job-failed", "unit": "x.service", "exit_code": 1, "counts": {"n_items": 2}})
        for args in (("chat",), ("job-failed",), ("job-failed", "x"), ("job-failed", "x.service; rm"),
                     ("check", None, True), ("check", None, 70000), ("check", None, None, {"Bad": 1}),
                     ("check", None, None, {f"c{i}": i for i in range(11)})):
            with self.assertRaises(ValueError, msg=args):
                alert.message(*args)

    def test_send_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "alert.sock")
            srv = UnixServer(path, lambda data: b'{"ok": true, "sent": true}\n')
            try:
                self.assertEqual(alert.send("check", "t.service", 0, sock=path), {"ok": True, "sent": True})
                self.assertEqual(json.loads(srv.got[-1]), {"kind": "check", "unit": "t.service", "exit_code": 0})
                env = dict(os.environ, I17_ALERT_SOCKET=path)
                r = subprocess.run([sys.executable, "-I", os.path.join(CLIENT, "item17_client", "alert.py"), "check",
                                    "t.service", "--count", "n=1"], env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(json.loads(srv.got[-1])["counts"], {"n": 1})
                r = subprocess.run([sys.executable, "-I", os.path.join(CLIENT, "item17_client", "alert.py"), "chat"],
                                   env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(r.returncode, 2)
            finally:
                srv.close()
            with self.assertRaises(alert.Unavailable):
                alert.send("check", sock=os.path.join(d, "missing.sock"))


class Claude(unittest.TestCase):
    def test_outside_a_class_nothing_changes(self):
        with claude.child(environ={}) as c:
            self.assertEqual((c.bin, c.extra, c.env), ("claude", [], None))
            self.assertEqual(c.mcp({"mcpServers": {"a": {"headers": {"k": "v"}}}}),
                             {"mcpServers": {"a": {"headers": {"k": "v"}}}})

    def test_under_a_class(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "claude-token"), "w") as f:
                f.write("tok-123\n")
            e = {GW_ENV: "http://127.0.0.1:8088", "I17_CLAUDE_BIN": "/opt/claude", "I17_CLAUDE_SETTINGS": "/s.json",
                 "CREDENTIALS_DIRECTORY": d, "HOME": "/home/x", "SECRET": "no"}
            with claude.child(environ=e) as c:
                self.assertEqual((c.bin, c.extra), ("/opt/claude", ["--settings", "/s.json"]))
                self.assertEqual(c.env["CLAUDE_CODE_OAUTH_TOKEN"], "tok-123")
                self.assertEqual(c.env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8088/anthropic")
                self.assertNotIn("SECRET", c.env)
                tmp = c.env["HOME"]
                self.assertTrue(os.path.isdir(tmp))
                cfg = {"mcpServers": {"board": {"headersHelper": "x"}, "notes": {"url": "http://lan/mcp"}}}
                self.assertEqual(c.mcp(cfg), {"mcpServers": {
                    "board": {"type": "http", "url": "http://127.0.0.1:8088/mcp/board"},
                    "notes": {"type": "http", "url": "http://127.0.0.1:8088/mcp/notes"}}})
                # a server the site reaches through a gateway route of its own (site_gw.mcp_path)
                with mock.patch.object(site_gw, "mcp_path", lambda n: "/board/mcp" if n == "board" else None,
                                       create=True):   # claude.py looks it up on the module at call time
                    self.assertEqual(c.mcp(cfg)["mcpServers"]["board"]["url"], "http://127.0.0.1:8088/board/mcp")
                    self.assertEqual(c.mcp(cfg)["mcpServers"]["notes"]["url"], "http://127.0.0.1:8088/mcp/notes")
            self.assertFalse(os.path.exists(tmp))
            os.unlink(os.path.join(d, "claude-token"))
            with self.assertRaises(claude.TokenMissing):
                claude.child(environ=e).__enter__()

    def test_claude_gw_and_token_scripts(self):
        self.assertEqual(claude_gw.argv(["-p"]), [_stamp.CLAUDE_BIN, "-p", "--settings",
                                                  "/usr/local/lib/i17-fw/install/claude/job-settings.json"])
        e = claude_gw.env({"ANTHROPIC_API_KEY": "k", "HOME": "/x"})
        self.assertEqual(e["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8088/anthropic")
        self.assertNotIn("ANTHROPIC_API_KEY", e)
        script = os.path.join(CLIENT, "item17_client", "claude_token.py")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "claude-token"), "w") as f:
                f.write("tok-9\n")
            r = subprocess.run([sys.executable, "-I", script], env={"CREDENTIALS_DIRECTORY": d},
                               capture_output=True, text=True, timeout=20)
            self.assertEqual((r.returncode, r.stdout), (0, "tok-9\n"))
        r = subprocess.run([sys.executable, "-I", script], env={}, capture_output=True, text=True, timeout=20)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        r = subprocess.run([sys.executable, "-I", os.path.join(CLIENT, "item17_client", "claude_gw.py"), "-p"],
                           env={}, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 78)     # the pinned binary is missing here: refused, never another claude


class HeartbeatForwardJournal(unittest.TestCase):
    def test_heartbeat(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertFalse(heartbeat.beat())
            p = os.path.join(d, "heartbeat")
            with mock.patch.dict(os.environ, {"I17_HEARTBEAT": p}):
                self.assertTrue(heartbeat.beat(now=1234))
                with open(p) as f:
                    self.assertEqual(f.read(), "1234\n")
            for bad in ("relative/x", os.path.join(d, "no", "dir")):
                with mock.patch.dict(os.environ, {"I17_HEARTBEAT": bad}):
                    self.assertFalse(heartbeat.beat())

    def test_forward(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f.sock")
            srv = UnixServer(path, lambda data: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            srv.until_eof = False
            try:
                with mock.patch.dict(os.environ, {"I17_FORWARD_MEDIA": path}):
                    self.assertTrue(forward.active("media"))
                    c = forward.http("media", "media.example.com")
                    c.request("GET", "/health")
                    self.assertEqual(c.getresponse().read(), b"ok")
            finally:
                srv.close()
        self.assertFalse(forward.active("telegram"))
        with self.assertRaises(OSError):
            forward.https("telegram", "api.telegram.org")
        with self.assertRaises(ValueError):
            forward.socket_path("../x")

    def test_journal(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "read.sock")

            def reply(data):
                req = json.loads(data)
                if "lifecycle" in req:
                    return b'OK\n{"units": {"a.service": {"last": "ok", "at": 1}}}'
                if req["units"] == ["denied.service"]:
                    return b"ERR unit not allowed"
                return b"OK\n" + json.dumps({"MESSAGE": "hi", "_SYSTEMD_UNIT": req["units"][0]}).encode() + b"\nnot json\n"

            srv = UnixServer(path, reply, until_eof=True)
            try:
                self.assertEqual(journal.read_json(["x.service"], "-1h", sock_path=path),
                                 [{"MESSAGE": "hi", "_SYSTEMD_UNIT": "x.service"}])
                self.assertEqual(json.loads(srv.got[-1]), {"units": ["x.service"], "since": "-1h", "output": "json"})
                self.assertEqual(journal.lifecycle("operator", sock_path=path), {"a.service": {"last": "ok", "at": 1}})
                with self.assertRaisesRegex(journal.JournalError, "not allowed"):
                    journal.read(["denied.service"], "-1h", sock_path=path)
            finally:
                srv.close()
            with self.assertRaisesRegex(journal.JournalError, "not reachable"):
                journal.read(["x.service"], "-1h", sock_path=os.path.join(d, "missing"))
            with self.assertRaises(journal.JournalError):
                journal.read([], "-1h", sock_path=path)


class Units(unittest.TestCase):
    def test_class_mode_reads_the_unit_export_never_systemctl(self):
        # the job unit's /run is empty (no system bus): the system scope comes from the site's export, if any
        import tempfile, time as _t
        d = tempfile.mkdtemp()
        p = os.path.join(d, "u.json")

        def no_systemctl(args, timeout=4):
            if "--user" in args:
                return False, ""
            raise AssertionError(f"systemctl inside the class: {args}")
        data = {"v": 1, "at": int(_t.time()), "failed": ["i17-job-x.service", "other.service"],
                "units": {"i17-job-backup.service": {"Id": "i17-job-backup.service", "LoadState": "loaded",
                                                     "ActiveState": "active"}},
                "timers": [{"unit": "i17-job-backup.timer", "activates": "i17-job-backup.service", "next": 3}]}
        with open(p, "w") as f:
            json.dump(data, f)
        env = {units.env_name("GW"): "http://127.0.0.1:8088", units.EXPORT_ENV: p}
        with mock.patch.dict(os.environ, env):
            got = units.show(["backup.service"], ["ActiveState"], runner=no_systemctl)
            self.assertEqual(got["backup.service"]["ActiveState"], "active")
            ok, out = units.export_runner(["systemctl", "list-units", "--state=failed", "i17-*"])
            self.assertEqual(out, "i17-job-x.service\n")
            data["at"] = int(_t.time()) - 600
            with open(p, "w") as f:
                json.dump(data, f)
            self.assertEqual(units.show(["backup.service"], ["ActiveState"], runner=no_systemctl), {})
        with mock.patch.dict(os.environ, {units.env_name("GW"): "x"}):
            os.environ.pop(units.EXPORT_ENV, None)
            self.assertEqual(units.show(["backup.service"], ["ActiveState"], runner=no_systemctl), {})

    def test_names_and_pick(self):
        self.assertEqual(units.system_name("backup.service"), "i17-job-backup.service")
        self.assertEqual(units.logical_name("i17-job-backup.service"), "backup.service")
        u = {"LoadState": "loaded", "ActiveState": "inactive", "ExecMainStartTimestamp": "@100"}
        s = {"LoadState": "loaded", "ActiveState": "inactive", "ExecMainStartTimestamp": "@200"}
        self.assertEqual(units.pick(u, s)["Scope"], "system")
        self.assertEqual(units.pick(dict(u, ActiveState="active"), s)["Scope"], "user")
        self.assertEqual(units.pick(u, dict(s, LoadState="not-found"))["Scope"], "user")
        self.assertIsNone(units.pick(None, None))

    def test_show_and_timers_with_a_fake_systemctl(self):
        calls = []

        def runner(args, timeout):
            calls.append(args)
            if "show" in args and "--user" in args:
                return True, "Id=backup.service\nLoadState=loaded\nActiveState=inactive\nExecMainStartTimestamp=@1\n"
            if "show" in args:
                return True, ("Id=i17-job-backup.service\nLoadState=loaded\nActiveState=active\n"
                              "ExecMainStartTimestamp=@2\n")
            if "--user" in args:
                return True, json.dumps([{"unit": "backup.timer", "activates": "backup.service", "next": 0}])
            return True, json.dumps([{"unit": "i17-job-backup.timer", "activates": "i17-job-backup.service",
                                      "next": 99}])

        self.assertEqual(units.show(["backup.service"], ["Result"], runner=runner)["backup.service"]["Scope"],
                         "system")
        self.assertIn("i17-job-backup.service", calls[1])
        self.assertEqual(units.timers(runner=runner),
                         [{"timer": "backup.timer", "service": "backup.service", "scope": "system", "next": 99}])


class Scrub(unittest.TestCase):
    def test_scrub(self):
        out = scrub.scrub("db=postgres://u:p@h/db token=abc Bearer xyz ghp_" + "a" * 20 + " keep", secrets=["keep"])
        for word in ("postgres://", "abc", "xyz", "ghp_", "keep"):
            self.assertNotIn(word, out)

    def test_scrub_site_shapes(self):
        # the site's shapes come from the stamp (_stamp.SECRET_SHAPES); an unstamped tree has none
        self.assertEqual(scrub._SITE_SHAPES, ())
        self.assertEqual(scrub.scrub("id exk_" + "Ab1" * 3), "id exk_" + "Ab1" * 3)
        import re as _re
        old = scrub._SITE_SHAPES
        try:
            scrub._SITE_SHAPES = (_re.compile(r"\bexk_[A-Za-z0-9]{8,}"),)
            self.assertEqual(scrub.scrub("id exk_" + "Ab1" * 3), "id <removed>")
        finally:
            scrub._SITE_SHAPES = old


class Stamp(unittest.TestCase):
    """install/client_stamp.py: the site's values, deterministic; a stamped copy uses them."""

    def test_render_generic_and_example_package(self):
        from common import config
        from install import client_stamp
        from tests import GENERIC_SITE
        from tests.test_registry import private_copy, purge, site_with
        with config.using(GENERIC_SITE) as s:
            text = client_stamp.render(s)
            self.assertEqual(text, client_stamp.render(s))
            self.assertIn("PREFIX = 'i17'\n", text)
            self.assertIn("ADAPTER_ROUTES = ()\n", text)
        purge()
        tmp = private_copy()
        try:
            s = site_with(os.path.join(tmp, "pkg"))
            with config.using(s):
                text = client_stamp.render(s)
            self.assertIn("ADAPTER_ROUTES = ('zabbix',)\n", text)
            self.assertIn("SECRET_SHAPES = ('\\\\bexk_[A-Za-z0-9]{24,}',)\n", text)
            ns = {}
            exec(compile(text, "_stamp.py", "exec"), ns)
            self.assertEqual(set(k for k in ns if k.isupper()), set(k for k in vars(_stamp) if k.isupper()))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            purge()

    def test_a_stamped_copy_uses_the_site_prefix(self):
        from common import config
        from install import client_stamp
        from tests import GENERIC_SITE
        with open(GENERIC_SITE, encoding="utf-8") as f:
            text = f.read().replace('prefix = "i17"', 'prefix = "lab"')
        s = config.loads(text, "test")
        with tempfile.TemporaryDirectory() as d:
            copy = client_stamp.build(d, s)
            with self.assertRaises(FileExistsError):
                client_stamp.build(d, s)
            code = ("import sys; sys.path.insert(0, sys.argv[1]); from item17_client import gw, units, claude_gw; "
                    "print(gw.ENV, gw.HOP_HEADER, units.SYSTEM_PREFIX, claude_gw.SETTINGS)")
            r = subprocess.run([sys.executable, "-I", "-c", code, copy], capture_output=True, text=True, timeout=20)
            self.assertEqual(r.stdout.split(), ["LAB_GW", "X-Lab-Hop", "lab-job-",
                                                "/usr/local/lib/lab-fw/install/claude/job-settings.json"], r.stderr)
            # the source tree's stamp is untouched
            with open(os.path.join(CLIENT, "item17_client", "_stamp.py"), encoding="utf-8") as f:
                self.assertIn('PREFIX = "i17"', f.read())

    def test_install_core_writes_the_stamp(self):
        from cli import core
        from common import config
        from tests import GENERIC_SITE
        with config.using(GENERIC_SITE) as s:
            b = core.build_install_core(s, ROOT, GENERIC_SITE, "/bin/true", None)
        script = b.script()
        self.assertIn('base64 -d >"$ROOT$FW_DIR.new/client/item17_client/_stamp.py"', script)
        import base64
        val = dict(b.vars)["CLIENT_STAMP_B64"]
        self.assertIn("PREFIX = 'i17'", base64.b64decode(val).decode())


class ClientImports(unittest.TestCase):
    """A job imports only the client: every import in client/ is the standard library or item17_client itself."""

    def test_stdlib_only(self):
        stdlib = set(sys.stdlib_module_names)
        bad = []
        for dirpath, dirnames, filenames in os.walk(CLIENT):
            dirnames[:] = [x for x in dirnames if x != "__pycache__"]
            for n in filenames:
                if not n.endswith(".py"):
                    continue
                p = os.path.join(dirpath, n)
                with open(p, encoding="utf-8") as f:
                    tree = ast.parse(f.read(), p)
                for node in ast.walk(tree):
                    names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                        [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module else []
                    for name in names:
                        top = name.split(".")[0]
                        if top not in stdlib and top not in ("__future__", "item17_client"):
                            bad.append(f"{os.path.relpath(p, ROOT)}: {name}")
        self.assertEqual(bad, [])


class Chain(unittest.TestCase):
    """The chain probe's path with the client as the job: mint (faked root peer) -> run token -> bridge (real TCP) ->
    gate (real Unix socket, real kernel uid) -> fake agentgateway, under the generic site (prefix i17)."""

    def test_client_through_the_real_chain(self):
        from bridge.bridge import TokenHolder, serve
        from common import config
        from gate.server import Caps, Gate, serve as gate_serve
        from mint.server import Mint
        from tests import TESTBOX_SITE
        from tests.fakes import FakeUpstream, wait_for
        from tests.helpers import FakeInspector, TmpDir, addr, example_index, quiet_log, signer
        tg_ok = (200, {"Content-Type": "application/json"}, b'{"ok": true, "result": {"message_id": 41}}')
        # the legacy test site (the example manifests' uid range) with the client's unstamped prefix
        with open(TESTBOX_SITE, encoding="utf-8") as f:
            site = config.loads(re.sub(r'(?m)^prefix = ".*"$', 'prefix = "i17"', f.read()), "test")
        with config.using(site), TmpDir() as d, FakeUpstream({"/telegram/": tg_ok}) as up:
            s = signer()
            idx = example_index()
            idx.by_class["scores"].uid = os.getuid()
            mint = Mint(s, idx, inspector=FakeInspector(uid=0, cgroup="0::/system.slice/i17-job-scores.service\n"),
                        invocation_id=lambda u: None, uid_of=lambda user: os.getuid(), log=quiet_log())
            tok = mint.handle_credential(None, addr(unit="i17-job-scores.service"))
            self.assertIsNotNone(tok)
            gate = Gate(s.keyset, ("127.0.0.1", up.port), log=quiet_log(), caps=Caps(8, 100))
            gstop = threading.Event()
            threading.Thread(target=gate_serve, args=(gate, f"{d}/api.sock", gstop), daemon=True).start()
            self.assertTrue(wait_for(f"{d}/api.sock"))
            holder = TokenHolder(tok, None, quiet_log())
            bstop, ready = threading.Event(), threading.Event()
            threading.Thread(target=serve, args=(("127.0.0.1", 0), f"{d}/api.sock", holder, quiet_log(), bstop, ready),
                             daemon=True).start()
            self.assertTrue(ready.wait(3))
            try:
                with mock.patch.dict(os.environ, {GW_ENV: f"http://127.0.0.1:{ready.port}"}):
                    self.assertEqual(gw.telegram_send("scores score 10"), [41])
                    self.assertEqual(up.seen[-1]["path"], "/telegram/sendMessage")
                    self.assertEqual(up.seen[-1]["headers"]["x-i17-token"], tok)
                    n = len(up.seen)
                    with self.assertRaises(gw.Refused) as cm:       # a host outside the class's list: the gate's own
                        gw.fetch("https://not-listed.example/")
                    self.assertEqual(cm.exception.hop, "gate")
                    self.assertEqual(len(up.seen), n)               # nothing went upstream
            finally:
                for e in (gstop, bstop):
                    e.set()


if __name__ == "__main__":
    unittest.main()
