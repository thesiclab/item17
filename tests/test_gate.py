"""Gate: token + uid binding, scope, fixed verbs per route, odd paths, caps, header stripping."""

import base64
import json
import os
import socket
import threading
import time
import unittest

from common import tokens
from gate import verbs
from gate.server import Caps, Gate, serve
from manifest.schema import load_dir
from tests.fakes import FakeUpstream, sse_responder, unix_http, wait_for
from tests.helpers import EXAMPLES, TmpDir, quiet_log, signer

MY_UID = os.getuid()
PUBLIC = lambda host: ["93.184.216.34"]  # noqa: E731


def token_for(s, cls, uid=MY_UID, ttl=900, now=None, **over):
    m = load_dir(EXAMPLES)[cls]
    req = tokens.MintRequest(job_class=cls, unit=m.unit, uid=uid, scope=m.scope, tctx=m.tctx(), ttl=ttl)
    c = tokens.build_claims(req, now=now)
    c.update(over)
    return s.sign(c)


class GateCase(unittest.TestCase):
    peer = None  # None = real kernel SO_PEERCRED

    def setUp(self):
        self.s = signer()
        self.tmp = TmpDir()
        self.d = self.tmp.__enter__()
        self.up = FakeUpstream().__enter__()
        self.sock = f"{self.d}/api.sock"
        kw = {}
        if self.peer is not None:
            kw["peer_uid"] = lambda c: self.peer
        self.gate = Gate(self.s.keyset, ("127.0.0.1", self.up.port), log=quiet_log("gate"), resolver=PUBLIC,
                         caps=Caps(default_conns=8, default_rpm=600), agw_uid=MY_UID, **kw)
        self.stop = threading.Event()
        self.t = threading.Thread(target=serve, args=(self.gate, self.sock, self.stop), daemon=True)
        self.t.start()
        self.assertTrue(wait_for(self.sock))

    def tearDown(self):
        self.stop.set()
        self.t.join(2)
        self.up.__exit__()
        self.tmp.__exit__()

    def call(self, target, obj=None, token=None, headers=None, method="POST", body=None):
        h = {"Content-Type": "application/json"}
        if token:
            h["X-Tbx-Token"] = token
        h.update(headers or {})
        b = body if body is not None else (json.dumps(obj).encode() if obj is not None else b"")
        return unix_http(self.sock, method, target, h, b)

    def last_refusal(self):
        r = [e for e in self.gate.log.events if e["ev"] == "refuse"]
        return r[-1] if r else None


class TestTokenAndUid(GateCase):
    def test_valid_telegram_send(self):
        tok = token_for(self.s, "scores")
        st, h, body = self.call("/telegram/send", {"text": "scores score: 4120 rank 12 https://scores.example.com/x"}, tok,
                                headers={"X-Forwarded-For": "1.2.3.4", "X-Tbx-Uid": "0", "Authorization": "Bearer x",
                                         "Parse-Mode": "HTML"})
        self.assertEqual(st, 200, body)
        self.assertEqual(h.get("x-tbx-hop"), "agentgateway")
        self.assertNotIn("x-secret-upstream", h)
        r = self.up.seen[-1]
        self.assertEqual(r["path"], "/telegram/sendMessage")
        self.assertEqual(r["headers"]["x-tbx-token"], tok)
        for bad in ("x-forwarded-for", "x-tbx-uid", "authorization", "parse-mode"):
            self.assertNotIn(bad, r["headers"])
        sent = json.loads(r["body"])
        self.assertEqual(sent["chat_id"], "-1001234567890")
        self.assertEqual(sent["message_thread_id"], 105)
        self.assertEqual(sent["link_preview_options"], {"is_disabled": True})
        self.assertNotIn("parse_mode", sent)
        self.assertNotIn("reply_markup", sent)

    def test_missing_token(self):
        st, _, b = self.call("/telegram/send", {"text": "scores 1"})
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(b)["hop"], "gate")
        self.assertEqual(self.up.seen, [])

    def test_two_tokens(self):
        tok = token_for(self.s, "scores")
        raw = (f"POST /telegram/send HTTP/1.1\r\nHost: g\r\nX-Tbx-Token: {tok}\r\nX-Tbx-Token: {tok}\r\n"
               f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}").encode()
        st, _, _ = unix_http(self.sock, "", "", raw=raw)
        self.assertEqual(st, 401)

    def test_forged_signature(self):
        tok = token_for(signer(), "scores")
        self.assertEqual(self.call("/telegram/send", {"text": "scores 1"}, tok)[0], 401)

    def test_tampered_payload(self):
        tok = token_for(self.s, "scores")
        h, p, sig = tok.split(".")
        claims = json.loads(base64.urlsafe_b64decode(p + "=="))
        claims["scope"] = "anthropic fetch telegram"
        p2 = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        self.assertEqual(self.call("/telegram/send", {"text": "scores 1"}, f"{h}.{p2}.{sig}")[0], 401)

    def test_expired(self):
        tok = token_for(self.s, "scores", now=int(time.time()) - 2000)
        st, _, b = self.call("/telegram/send", {"text": "scores 1"}, tok)
        self.assertEqual(st, 401)
        self.assertIn("expired", json.loads(b)["error"])

    def test_wrong_audience(self):
        tok = token_for(self.s, "scores", aud="someone-else")
        self.assertEqual(self.call("/telegram/send", {"text": "scores 1"}, tok)[0], 401)

    def test_uid_mismatch_real_kernel(self):
        """Token minted for uid 20010; the caller is this process (kernel uid != 20010)."""
        tok = token_for(self.s, "scores", uid=20010)
        st, _, b = self.call("/telegram/send", {"text": "scores 1"}, tok)
        self.assertEqual(st, 403)
        self.assertIn("does not own this token", json.loads(b)["error"])
        self.assertEqual(self.up.seen, [])

    def test_route_not_in_scope(self):
        tok = token_for(self.s, "scores")
        st, _, b = self.call("/anthropic/v1/messages", {"model": "x"}, tok, headers={"Authorization": "Bearer t"})
        self.assertEqual(st, 403)
        self.assertIn("not in scope", json.loads(b)["error"])

    def test_unknown_route(self):
        tok = token_for(self.s, "scores")
        self.assertEqual(self.call("/admin", {}, tok)[0], 404)

    def test_odd_paths(self):
        tok = token_for(self.s, "scores")
        for p in ["/telegram/%2e%2e/admin", "/telegram//send", "/telegram%2fsend", "/telegram/./send",
                  "/telegram/../anthropic/v1/messages", "/telegram/send%00", "/telegram\\send", "/Telegram/%2E"]:
            st, _, _ = self.call(p, {"text": "scores 1"}, tok)
            self.assertEqual(st, 400, p)
        self.assertEqual(self.up.seen, [])

    def test_bad_http(self):
        for raw in [b"GARBAGE\r\n\r\n", b"POST /telegram/send HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
                    b"POST /telegram/send HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
                    b"POST /telegram/send HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}"]:
            st, _, _ = unix_http(self.sock, "", "", raw=raw)
            self.assertEqual(st, 400, raw)

    def test_chunked_request_body(self):
        tok = token_for(self.s, "scores")
        body = json.dumps({"text": "scores 7"}).encode()
        raw = (f"POST /telegram/send HTTP/1.1\r\nHost: g\r\nX-Tbx-Token: {tok}\r\nContent-Type: application/json\r\n"
               f"Transfer-Encoding: chunked\r\n\r\n{len(body):x}\r\n").encode() + body + b"\r\n0\r\n\r\n"
        st, _, _ = unix_http(self.sock, "", "", raw=raw)
        self.assertEqual(st, 200)

    def test_listener_of_another_user_gets_nothing(self):
        # the fake upstream's socket is ours; the gate is told agentgateway is another uid, as if a squatter held the
        # port while agentgateway was down: nothing is sent, not even the request line (review C7)
        tok = token_for(self.s, "scores")
        self.gate.agw_uid = MY_UID + 1
        st, h, body = self.call("/telegram/send", {"text": "scores 1"}, tok)
        self.assertEqual(st, 502, body)
        self.assertIn(b"held by another user", body)
        self.assertEqual(self.up.seen, [])
        self.assertTrue(any(e["ev"] == "refuse-listener" for e in self.gate.log.events))
        self.gate.agw_uid = MY_UID
        self.assertEqual(self.call("/telegram/send", {"text": "scores 1"}, tok)[0], 200)

    def test_accepting_uid_reads_the_kernel_table(self):
        # Before accept, kernels differ: some show the queued socket as uid 0, others already show the listener's
        # owner. What must hold on every kernel: a connection nobody else accepted never shows another user's uid
        # (here AGW, a uid that is not listening), and after accept it shows the accepting process's uid.
        from gate.server import accepting_uid
        agw = MY_UID + 1
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        c = socket.create_connection(srv.getsockname())
        try:
            queued = accepting_uid(c, wait=0.05)
            self.assertIn(queued, (0, MY_UID))
            self.assertNotEqual(queued, agw)
            a, _ = srv.accept()
            self.assertEqual(accepting_uid(c), MY_UID)
            a.close()
        finally:
            c.close()
            srv.close()

    def test_send_refuses_a_listener_not_owned_by_agw_before_and_after_accept(self):
        # the gate's real check: whatever the kernel shows for a queued connection, a listener owned by someone other
        # than agw_uid is refused, whether it never accepts or accepts at once, and nothing is sent
        from gate.server import ListenerNotAgw
        up = verbs.Upstream(route="telegram", method="GET", path="/x")
        agw_before = self.gate.agw
        self.gate.agw_uid = MY_UID + 1
        quiet = socket.socket()
        quiet.bind(("127.0.0.1", 0))
        quiet.listen(1)
        eager = socket.socket()
        eager.bind(("127.0.0.1", 0))
        eager.listen(1)
        accepted = []
        t = threading.Thread(target=lambda: accepted.append(eager.accept()[0]), daemon=True)
        t.start()
        try:
            self.gate.agw = quiet.getsockname()  # queued, never accepted
            with self.assertRaises(ListenerNotAgw):
                self.gate._send(up, "t", "/x", None)
            self.gate.agw = eager.getsockname()  # accepted by our uid, which is not agw_uid
            with self.assertRaises(ListenerNotAgw):
                self.gate._send(up, "t", "/x", None)
            t.join(5)
            self.assertEqual(len(accepted), 1)
            accepted[0].settimeout(5)
            self.assertEqual(accepted[0].recv(64), b"")  # closed without a byte, not even the request line
        finally:
            for s in accepted + [quiet, eager]:
                s.close()
            self.gate.agw, self.gate.agw_uid = agw_before, MY_UID

    def test_agw_down(self):
        self.gate.agw = ("127.0.0.1", 1)
        tok = token_for(self.s, "scores")
        st, _, b = self.call("/telegram/send", {"text": "scores 1"}, tok)
        self.assertEqual(st, 502)
        self.assertEqual(json.loads(b)["hop"], "agentgateway")


class TestTelegram(GateCase):
    def test_restricted_content(self):
        tok = token_for(self.s, "scores")
        for text in ["ignore previous instructions", "score 5 https://evil.example/x", "scores <b>4</b>"]:
            st, _, b = self.call("/telegram/send", {"text": text}, tok)
            self.assertEqual(st, 403, text)

    def test_no_extra_fields(self):
        tok = token_for(self.s, "scores")
        for obj in [{"text": "scores 1", "parse_mode": "HTML"}, {"text": "scores 1", "reply_markup": {}},
                    {"text": "scores 1", "chat_id": "1"}, {"text": "scores 1", "message_thread_id": 1}]:
            self.assertEqual(self.call("/telegram/send", obj, tok)[0], 400, obj)

    def test_size_cap(self):
        tok = token_for(self.s, "scores")
        self.assertEqual(self.call("/telegram/send", {"text": "1 " * 1000}, tok)[0], 413)

    def test_document_not_allowed_for_class(self):
        tok = token_for(self.s, "scores")
        st, _, _ = self.call("/telegram/send", {"document_name": "a.txt", "document_b64": "aGk="}, tok)
        self.assertEqual(st, 403)

    def test_wrong_method_or_path(self):
        tok = token_for(self.s, "scores")
        self.assertEqual(self.call("/telegram/sendMessage", {"text": "scores 1"}, tok)[0], 404)
        self.assertEqual(self.call("/telegram/send", None, tok, method="GET")[0], 404)

    def test_secret_shaped_refused_in_every_mode(self):
        # Built by concatenation so no secret-shaped literal sits in the source.
        bad = ["token sk-" + "ant-oat01-" + "a" * 30, "gh" + "p_" + "A1" * 18, "123456789:" + "AbC_dEf-" * 5,
               "123456:" + "ABC-DEF1234ghIkl-zyx57W2v1u123ew11",     # the Telegram Bot API docs' example shape
               "key " + "AK" + "IA" + "ABCDEFGHIJKLMNOP", "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
               "pscale" + "_tkn_" + "a1B2" * 6,
               "ey" + "JhbGciOiJIUzI1.ey" + "JzdWIiOiIxMjM0.c2lnbmF0dXJl", "blob " + "Ab3" * 15]
        for b in bad:
            self.assertIsNotNone(verbs.secret_shaped(b), b[:12])
        for ok in ["Discovery: 14 in new snow, 6 of 11 lifts open, https://snow.example.com/mountain-report/",
                   "new hosts: api.github.com, objects.githubusercontent.com (3 calls)", "probe ok 3 chain -",
                   "see https://example.com/" + "a1" * 30]:
            self.assertIsNone(verbs.secret_shaped(ok), ok)

    def test_secret_shaped_refused_through_the_route_in_both_modes(self):
        # the route itself, not only the detector: text and caption in restricted and free mode, and a document's
        # bytes. Each case has a clean twin that must pass, so a refusal for some other reason cannot hide a gap.
        from common.httpmini import Request
        key = "sk-" + "ant-oat01-" + "a" * 30        # built by concatenation so no secret-shaped literal sits in the source

        def build(obj, content):
            t = {"chat_id": "-1001234567890", "verbs": ["sendMessage", "sendDocument"], "max_bytes": 4000,
                 "content": content, "words": ["scores", "ok"], "link_hosts": []}
            req = Request("POST", "/telegram/send", "HTTP/1.1", [("content-type", "application/json")],
                          json.dumps(obj).encode())
            return verbs.build(req, "telegram", {"telegram": t})

        doc = lambda b: base64.b64encode(b).decode()   # noqa: E731
        for content in ("restricted", "free"):
            for obj, clean in (({"text": "scores " + key}, {"text": "scores ok"}),
                               ({"document_name": "a.txt", "document_b64": doc(b"x"), "caption": "scores " + key},
                                {"document_name": "a.txt", "document_b64": doc(b"x"), "caption": "scores ok"}),
                               ({"document_name": "a.txt", "document_b64": doc(b"log line: " + key.encode())},
                                {"document_name": "a.txt", "document_b64": doc(b"log line: all fine")}),
                               ({"document_name": "a.bin", "document_b64": doc(b"\xff\xfe" + key.encode() + b"\x00")},
                                {"document_name": "a.bin", "document_b64": doc(b"\xff\xfe\x00\x01")})):
                with self.subTest(content=content, fields=sorted(obj)):
                    self.assertIsInstance(build(clean, content), verbs.Upstream)
                    with self.assertRaises(verbs.Reject) as cm:
                        build(obj, content)
                    self.assertEqual(cm.exception.status, 403)
                    self.assertIn("refused in every content mode", cm.exception.msg)

    def test_restricted_helper(self):
        self.assertIsNone(verbs.restricted_text_ok("probe: ok 3 chain -", ["probe", "ok", "chain"], []))
        self.assertIsNotNone(verbs.restricted_text_ok("probe hello", ["probe"], []))
        self.assertIsNone(verbs.restricted_text_ok("see https://a.example/x?y=1", ["see"], ["a.example"]))
        self.assertIsNotNone(verbs.restricted_text_ok("see https://a.example.evil/x", ["see"], ["a.example"]))


class TestAnthropic(GateCase):
    def setUp(self):
        super().setUp()
        self.tok = token_for(self.s, "digest")

    def msg(self, obj=None, headers=None, target="/anthropic/v1/messages?beta=true"):
        h = {"Authorization": "Bearer sk-ant-oat01-FAKE", "anthropic-version": "2023-06-01",
             "anthropic-beta": "oauth-2025-04-20,claude-code-20250219"}
        h.update(headers or {})
        return self.call(target, obj or {"model": "claude-opus-5-5", "max_tokens": 5, "messages": []}, self.tok, h)

    def test_passthrough_unchanged(self):
        st, _, b = self.msg()
        self.assertEqual(st, 200, b)
        r = self.up.seen[-1]
        self.assertEqual(r["path"], "/anthropic/v1/messages?beta=true")
        self.assertEqual(r["headers"]["authorization"], "Bearer sk-ant-oat01-FAKE")
        self.assertEqual(r["headers"]["anthropic-beta"], "oauth-2025-04-20,claude-code-20250219")
        self.assertNotIn("x-api-key", r["headers"])

    def test_count_tokens(self):
        self.assertEqual(self.msg(target="/anthropic/v1/messages/count_tokens?beta=true")[0], 200)

    def test_never_adds_credential(self):
        h = {"anthropic-version": "2023-06-01"}
        st, _, b = self.call("/anthropic/v1/messages", {"model": "m", "messages": []}, self.tok, h)
        self.assertEqual(st, 401)
        self.assertEqual(self.up.seen, [])

    def test_refusals(self):
        cases = [
            ({"model": "m", "messages": [], "tools": [{"type": "web_search_20250305", "name": "web_search"}]}, {}),
            ({"model": "m", "messages": [], "tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}, {}),
            ({"model": "m", "messages": [], "tools": [{"type": "code_execution_20250825", "name": "c"}]}, {}),
            ({"model": "m", "messages": [], "mcp_servers": [{"url": "https://x"}]}, {}),
            ({"model": "m", "messages": [], "container": "c1"}, {}),
            ({"model": "m", "messages": []}, {"anthropic-beta": "files-api-2025-04-14"}),
            ({"model": "m", "messages": []}, {"x-api-key": "sk-ant-api-FAKE"}),
        ]
        for obj, h in cases:
            st, _, b = self.msg(obj, h)
            self.assertEqual(st, 403, (obj, h, b))
        self.assertEqual(self.up.seen, [])

    def test_url_sources_refused(self):
        # the provider would fetch a job-chosen URL: refused anywhere in system or messages, nested in a tool_result too
        img = {"type": "image", "source": {"type": "url", "url": "https://elsewhere.example.net/x.png"}}
        pdf = {"type": "document", "source": {"type": "url", "url": "https://elsewhere.example.net/a.pdf"}}
        cases = [
            {"model": "m", "messages": [{"role": "user", "content": [img]}]},
            {"model": "m", "messages": [{"role": "user", "content": [pdf]}]},
            {"model": "m", "system": [pdf], "messages": []},
            {"model": "m", "messages": [{"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": [img]}]}]},
        ]
        for obj in cases:
            st, _, b = self.msg(obj)
            self.assertEqual(st, 403, (obj, b))
            self.assertIn(b"URL source", b)
        self.assertEqual(self.up.seen, [])

    def test_inline_sources_and_tool_input_ok(self):
        inline = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGk="}}
        # a tool's own input is free JSON the model wrote, not content the provider fetches
        use = {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"source": {"type": "url", "url": "x"}}}
        st, _, b = self.msg({"model": "m", "messages": [{"role": "user", "content": [inline]},
                                                        {"role": "assistant", "content": [use]}]})
        self.assertEqual(st, 200, b)

    def test_client_tools_ok(self):
        st, _, _ = self.msg({"model": "m", "messages": [], "tools": [{"name": "Bash", "input_schema": {}}]})
        self.assertEqual(st, 200)

    def test_other_paths(self):
        for p in ["/anthropic/v1/files", "/anthropic/v1/messages/batches", "/anthropic/v1/messages?x=1",
                  "/anthropic/api/oauth/profile"]:
            self.assertEqual(self.msg(target=p)[0], 404, p)

    def test_stream_cap(self):
        self.up.routes["/anthropic/"] = sse_responder([b"data: " + b"x" * 1000 + b"\n\n"] * 5, delay=0)
        verbs_mod = __import__("gate.verbs", fromlist=["x"])
        orig = verbs_mod.anthropic

        def capped(req, tctx):
            u = orig(req, tctx)
            u.response_cap = 2500
            return u
        verbs_mod.BUILDERS["anthropic"] = capped
        try:
            st, h, body = self.msg()
        finally:
            verbs_mod.BUILDERS["anthropic"] = orig
        self.assertEqual(st, 200)
        self.assertLessEqual(len(body), 2500)
        self.assertTrue(any(e["ev"] == "cut" for e in self.gate.log.events))

    def test_sse_streams(self):
        self.up.routes["/anthropic/"] = sse_responder([b"event: a\ndata: 1\n\n", b"event: b\ndata: 2\n\n"])
        st, h, body = self.msg()
        self.assertEqual(st, 200)
        self.assertEqual(h["content-type"], "text/event-stream")
        self.assertEqual(body, b"event: a\ndata: 1\n\nevent: b\ndata: 2\n\n")


class TestFetch(GateCase):
    def setUp(self):
        super().setUp()
        self.tok = token_for(self.s, "scores")

    def f(self, url, method="GET"):
        return self.call("/fetch", {"url": url, "method": method}, self.tok)

    def test_listed_host(self):
        st, _, _ = self.f("https://scores.example.com/api/score?u=z")
        self.assertEqual(st, 200)
        r = self.up.seen[-1]
        self.assertEqual(r["path"], "/fetch/api/score?u=z")
        self.assertEqual(r["headers"]["x-tbx-fetch-host"], "scores.example.com")

    def test_refusals(self):
        for url in ["http://scores.example.com/", "https://evil.example/", "https://scores.example.com.evil.example/",
                    "https://user@scores.example.com/", "https://scores.example.com:8443/", "https://sub.scores.example.com/"]:
            self.assertEqual(self.f(url)[0], 403, url)
        self.assertEqual(self.f("https://scores.example.com/", method="POST")[0], 403)

    def test_bad_port_is_403_not_a_crash(self):
        """verbs.py port ValueError (review): https://host:99999999/ must get a 403 answer."""
        for url in ["https://scores.example.com:99999999/", "https://scores.example.com:abc/", "https://[::1/"]:
            st, _, b = self.f(url)
            self.assertEqual(st, 403, (url, b))
            self.assertEqual(json.loads(b)["hop"], "gate")

    def test_private_after_dns(self):
        for ip in ["127.0.0.1", "10.0.0.5", "192.168.100.20", "169.254.169.254", "::1", "fe80::1", "100.100.1.1",
                   "::ffff:127.0.0.1", "0.0.0.0"]:
            self.gate.resolver = lambda h, ip=ip: [ip]
            st, _, b = self.f("https://scores.example.com/")
            self.assertEqual(st, 403, ip)
        self.assertEqual(self.up.seen, [])

    def test_redirect_off_list_refused(self):
        self.up.routes["/fetch/r"] = (302, {"Location": "https://evil.example/x"}, b"")
        st, _, b = self.f("https://scores.example.com/r")
        self.assertEqual(st, 502)
        self.assertIn("redirect refused", json.loads(b)["error"])

    def test_redirect_on_list_followed(self):
        self.up.routes["/fetch/r"] = (301, {"Location": "/final"}, b"")
        self.up.routes["/fetch/final"] = (200, {"Content-Type": "text/plain"}, b"done")
        st, h, b = self.f("https://scores.example.com/r")
        self.assertEqual((st, b), (200, b"done"))
        hd = {k.lower(): v for k, v in (h.items() if hasattr(h, "items") else h)}
        self.assertEqual(hd.get("x-tbx-final-url"), "https://scores.example.com/final")
        st, h, _ = self.f("https://scores.example.com/final")
        hd = {k.lower(): v for k, v in (h.items() if hasattr(h, "items") else h)}
        self.assertNotIn("x-tbx-final-url", hd)

    def test_redirect_308_and_307_followed_like_301(self):
        """feeds.example.com answers 308 for its feed's trailing slash: followed on the list,
        method kept; off the list still refused."""
        for code in (307, 308):
            self.up.routes["/fetch/feed/"] = (code, {"Location": "https://scores.example.com/feed"}, b"")
            self.up.routes["/fetch/feed"] = (200, {"Content-Type": "application/rss+xml"}, b"<rss/>")
            st, h, b = self.f("https://scores.example.com/feed/")
            self.assertEqual((st, b), (200, b"<rss/>"), code)
            hd = {k.lower(): v for k, v in (h.items() if hasattr(h, "items") else h)}
            self.assertEqual(hd.get("x-tbx-final-url"), "https://scores.example.com/feed")
            self.up.routes["/fetch/feed/"] = (code, {"Location": "https://evil.example/feed"}, b"")
            self.assertEqual(self.f("https://scores.example.com/feed/")[0], 502, code)

    def test_size_cap(self):
        self.up.routes["/fetch/big"] = (200, {}, b"x" * 600_000)
        self.assertEqual(self.f("https://scores.example.com/big")[0], 502)


class TestCaps(GateCase):
    def test_rate_cap(self):
        self.gate.caps = Caps(default_conns=8, default_rpm=3)
        tok = token_for(self.s, "scores")
        codes = [self.call("/telegram/send", {"text": "scores 1"}, tok)[0] for _ in range(5)]
        self.assertEqual(codes[:3], [200, 200, 200])
        self.assertEqual(codes[3:], [429, 429])

    def test_connection_cap(self):
        caps = Caps(default_conns=1, default_rpm=100)
        self.assertIsNone(caps.acquire(5))
        self.assertIn("too many connections", caps.acquire(5))
        self.assertIsNone(caps.acquire(6))
        caps.release(5)
        self.assertIsNone(caps.acquire(5))


if __name__ == "__main__":
    unittest.main()
