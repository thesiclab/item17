# SPDX-License-Identifier: Apache-2.0
"""The approval page service (adapt/approve_web.py) without TLS: routing, the checks on every POST, the relay to the
approval socket's web role, operator-device cancel and the first-key enrol hand-off; and the socket ops the page adds
(a new key from the page, approved by another enrolled key)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from adapt import approve_gate as ag
from adapt import approve_web as web
from common import approve_canon as canon
from common import approve_enroll as enroll
from common import approve_verify as av
from common import config
from tests.test_approve_enroll import authdata, cbor
from tests.test_approve_gate import Base
from tests.test_approve_verify import ORIGIN, RP_ID, SoftAuthenticator, b64u

ME = os.geteuid()
WEB = 20004
POST = {"host": RP_ID, "origin": "https://" + RP_ID, "content-type": "application/json"}


def assertion():
    return {"credential_id": "A" * 22, "authenticator_data": "A" * 50, "client_data_json": "e30",
            "signature": "AAAA", "user_handle": None}


class FakeSocket:
    """The approval socket: records each line, answers with `answer` (one JSON line)."""

    def __init__(self, path):
        self.lines, self.answer = [], {"v": 1, "ok": True}
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(4)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c, c.makefile("rb") as f:
                self.lines.append(json.loads(f.readline()))
                c.sendall(json.dumps(self.answer).encode() + b"\n")


class Page(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        static = self.root / "static"
        static.mkdir()
        (static / "approve.html").write_bytes(b'<meta name="item17-host" content="@HOST@">')
        (static / "approve.js").write_bytes(b"// page")
        (static / "sw.js").write_bytes(b"// worker")
        self.approvers = self.root / "approvers.json"
        self.approvers.write_bytes(canon.canonical({"v": 1, "rp_id": RP_ID, "credentials": [
            {"id": "B" * 22, "label": "phone", "kind": "platform"}]}))
        self.sock = FakeSocket(str(self.root / "approve.sock"))
        self.addCleanup(self.sock.srv.close)
        self.cfg = web.site_config(config.loads(f'''schema = 1
[site]
name = "host1"
[approve]
rp_id = "{RP_ID}"
listen = "100.64.0.1"
operator_devices = {{ phone = "100.64.0.7" }}
'''))
        self.svc = web.Service(self.cfg, static_dir=str(static), static_owner=ME, approvers_path=str(self.approvers),
                               approvers_owner=ME, approve_sock=str(self.root / "approve.sock"), approve_owner=ME,
                               enroll_dir=str(self.root / "enroll"),
                               log_stream=io.StringIO())

    def post(self, path, body, peer=None, **headers):
        return self.svc.handle("POST", path, dict(POST, **headers), json.dumps(body).encode(), peer)

    def test_routes_and_host(self):
        self.assertEqual(self.svc.handle("GET", "/", {"host": "other.example.com"}, b"").status, 421)
        page = self.svc.handle("GET", "/r/q20300102120000-0123abcd", {"host": RP_ID}, b"")
        self.assertEqual((page.status, page.body), (200, b'<meta name="item17-host" content="host1">'))
        self.assertEqual(self.svc.handle("GET", "/sw.js", {"host": RP_ID}, b"").status, 200)
        self.assertEqual(self.svc.handle("GET", "/manifest.webmanifest", {"host": RP_ID}, b"").status, 404)
        icon = self.svc.handle("GET", "/static/icon-512.png", {"host": RP_ID}, b"")
        self.assertEqual((icon.status, icon.ctype, icon.body[:8], icon.body[16:24]),
                         (200, "image/png", b"\x89PNG\r\n\x1a\n", (512).to_bytes(4, "big") * 2))
        self.assertEqual(self.svc.handle("GET", "/e/" + "A" * 22, {"host": RP_ID}, b"").status, 404)   # not open

    def test_every_post_is_checked_before_it_is_relayed(self):
        self.assertEqual(self.post("/api/pending", {}, origin="https://evil.example.com").status, 403)
        self.assertEqual(self.post("/api/pending", {}, **{"content-type": "text/plain"}).status, 415)
        self.assertEqual(self.post("/api/pending", {"x": 1}).status, 400)
        self.assertEqual(self.post("/api/finish", {"request": "q20300102120000-0123abcd", "master": "words"}).status,
                         400)                                       # the recovery phrase never travels to the page
        self.assertEqual(self.post("/api/upgrade/decline", {"request": "q20300102120000-0123abcd"}).status, 404)
        self.assertEqual(self.sock.lines, [])
        self.assertEqual(self.post("/api/window/begin", {}).status, 200)
        self.assertEqual(self.post("/api/deny", {"request": "q20300102120000-0123abcd", "assertion": assertion()})
                         .status, 200)
        self.assertEqual([(x["op"], x["v"]) for x in self.sock.lines], [("window/begin", 1), ("deny", 1)])

    def test_begin_gets_the_approvers_from_the_file_never_the_service(self):
        self.sock.answer = {"v": 1, "ok": True, "record_b64u": "e30"}
        a = json.loads(self.post("/api/begin", {"request": "q20300102120000-0123abcd"}).body)
        self.assertEqual(a["approvers"]["credentials"][0]["label"], "phone")
        self.sock.answer = {"v": 1, "ok": True, "record_b64u": "e30", "approvers": {}}
        self.assertEqual(self.post("/api/begin", {"request": "q20300102120000-0123abcd"}).status, 502)

    def test_begin_passes_on_the_largest_text(self):
        text = '"' * ag.DOC_MAX                                     # every character is two bytes as JSON
        self.sock.answer = {"v": 1, "ok": True, "record_b64u": "A" * 16384, "text": text}
        a = self.post("/api/begin", {"request": "q20300102120000-0123abcd"})
        self.assertEqual((a.status, json.loads(a.body)["text"]), (200, text))

    def test_cancel_only_from_a_listed_operator_device(self):
        body = {"request": "q20300102120000-0123abcd"}
        for peer in (None, "100.64.0.1", "100.64.0.9", "::ffff:100.64.0.9"):
            self.assertEqual(self.post("/api/cancel", body, peer).status, 403, peer)
        self.assertEqual(self.post("/api/cancel", body, "::ffff:100.64.0.7").status, 200)
        self.assertEqual(self.post("/api/cancel/all", {"requests": [body["request"]]}, "100.64.0.7").status, 200)
        self.assertEqual([x["op"] for x in self.sock.lines], ["cancel", "cancel/all"])

    def test_phone_alert_routes(self):
        self.assertEqual(self.svc.handle("GET", "/api/push/key", {"host": RP_ID}, b"").status, 503)      # not set up
        (self.root / "push.json").write_text('{"v":1,"vapid_public":"KEY"}')
        a = self.svc.handle("GET", "/api/push/key", {"host": RP_ID}, b"")
        self.assertEqual((a.status, json.loads(a.body)["vapid_public"]), (200, "KEY"))
        for path, body in (("state", {}), ("begin", {"endpoint": "https://push.example.com/x"}),
                           ("off/begin", {"id": "0123abcd"}),
                           ("off/finish", {"token": "A" * 22, "assertion": assertion()})):
            self.assertEqual(self.post("/api/push/" + path, body, "100.64.0.9").status, 403, path)
            self.assertEqual(self.post("/api/push/" + path, body, "100.64.0.7").status, 200, path)
        for path in ("poll", "off"):                            # the sender's operations
            self.assertEqual(self.post("/api/push/" + path, {"id": "0123abcd"}, "100.64.0.7").status, 404, path)

    def test_operator_device_lists_fail_closed(self):
        listen = web.ipaddress.IPv4Address("100.64.0.1")
        self.assertEqual(len(web.operator_devices({"a": "100.64.0.7", "b": "192.168.1.7"}, listen)), 2)
        for bad in ({"a": "203.0.113.7"}, {"a": "100.64.0.1"}, {"A": "100.64.0.7"}, {"a": "nope"}, []):
            self.assertEqual(web.operator_devices(bad, listen), frozenset(), bad)
        self.assertEqual(web.operator_devices({"a": "100.64.0.7"}, None), frozenset())

    def test_enrol_hand_off_once_while_open(self):
        body = {"token": "C" * 22, "credential_id": "D" * 22, "attestation_object": "AAAA", "client_data_json": "e30"}
        self.assertEqual(self.post("/api/enroll/finish", body).status, 404)
        (self.root / "enroll").mkdir()
        self.assertEqual(self.post("/api/enroll/finish", body).status, 200)
        self.assertEqual(json.loads((self.root / "enroll" / ("C" * 22 + ".json")).read_text())["token"], "C" * 22)
        self.assertEqual(self.post("/api/enroll/finish", body).status, 403)
        self.assertEqual(self.sock.lines, [])

    def test_limits_match_the_service(self):
        self.assertEqual((web.CANCEL_ALL_MAX, web.BATCH_MAX), (ag.CANCEL_ALL_MAX, av.BATCH_MAX))
        self.assertTrue(set(web.POST_OPS.values()) - {"enroll_finish"} <=
                        set(ag.WEB_OPS))


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class PageScript(unittest.TestCase):
    """The page script computes the same challenges as the Python verifier (CI runs node too)."""

    def test_challenges_match_the_verifier(self):
        rec = {"v": 2, "kind": "window-open", "request": "q20300102120000-0123abcd", "host": "h", "subject":
               {"window_s": 28800}, "target_credential": None, "issued": 1, "not_after": 2, "nonce": "00" * 16,
               "rp_id": RP_ID, "origin": ORIGIN}
        raw = canon.b64u_encode(canon.canonical(rec))
        js = ("const p=require(%s);const h=(b)=>Buffer.from(b).toString('hex');(async()=>{"
              "const a=await p.recordChallenge(%r),d=await p.denyChallenge(%r),b=await p.batchChallenge([a,a]),"
              "e=await p.enrollChallenge('A'.repeat(22)),u=await p.pushChallenge('https://push/x','T'),"
              "o=await p.pushOffChallenge('0123abcd','T');"
              "console.log([h(a),h(d),h(b),h(e),h(u),h(o)].join(' '))})()"
              % (json.dumps(str(Path(web.__file__).parent / "static" / "approve.js")), raw, raw))
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30, check=True).stdout.split()
        ch = av.challenge_of(rec)
        self.assertEqual(out, [ch.hex(), hashlib.sha256(ag.DENY_PREFIX + canon.canonical(rec)).hexdigest(),
                               av.batch_challenge([ch, ch]).hex(), av.enroll_challenge("A" * 22).hex(),
                               ag.push_challenge("https://push/x", "T").hex(),
                               ag.push_off_challenge("0123abcd", "T").hex()])


class PageUnits(unittest.TestCase):
    def test_the_listener_renders_only_with_a_listen_address(self):
        from cli import layout
        from common import config
        from install import render
        from tests.helpers import ROOT
        text = layout.site_text(Path(ROOT), "nobody", layout.DEFAULT_PROFILE)
        self.assertNotIn("approve/trailcam-approve-web.socket", render.render(config.loads(text)))
        out = render.render(config.loads(text.replace('rp_id = ""', 'rp_id = "approve.example.com"\nlisten = "100.64.0.1"')))
        self.assertIn("ListenStream=100.64.0.1:443", out["approve/trailcam-approve-web.socket"])
        unit = out["approve/trailcam-approve-web.service"]
        self.assertIn("User=trailcam-approve-web", unit)
        self.assertIn("ReadWritePaths=-/run/trailcam-approve-enroll", unit)
        self.assertIsNone(render.PLACEHOLDER_RE.search("".join(out.values())))


class PageKeys(Base):
    """A new passkey created on the page becomes a key-add request that another enrolled key approves."""

    def gate(self):
        g = super().gate()
        g.web_uid = WEB
        return g

    def registration(self, key, token):
        cd = {"type": "webauthn.create", "challenge": b64u(av.enroll_challenge(token)), "origin": ORIGIN}
        obj = {"fmt": "none", "attStmt": {}, "authData": authdata(key)}
        return {"token": token, "credential_id": key.id, "attestation_object": b64u(cbor(obj)),
                "client_data_json": b64u(canon.canonical(cd))}

    def test_add_then_remove_a_key_from_the_page(self):
        # the executor's own file writes are the enrolment module's (tests/test_approve_enroll.py): recorded here
        for name in ("add_credential", "remove_credential"):
            self.enterContext(mock.patch.object(enroll, name, getattr(self.fe, name)))
        new = SoftAuthenticator(self.w.root, av.ALG_ES256, "phone2", kind="security-key")
        tok = self.ok(self.op("key/add/start", {"label": "phone2"}, WEB))["token"]
        add = self.ok(self.op("key/add/attest", self.registration(new, tok), WEB))
        self.assertEqual(add["fp8"], canon.sha256_hex(new.spki_der)[:8])
        self.refused("not_eligible", self.op("key/add/attest", self.registration(new, tok), WEB))   # one use
        self.ok(self.approve(add["request"]))
        self.assertEqual(self.state(add["request"]), "done")
        self.assertIn(("add", self.w.paths.approvers, new.id, "phone2", "page"), self.fe.calls)
        rem = self.ok(self.op("key/remove/begin", {"credential_id": self.w.key.id}, WEB))
        self.refused("last_credential", self.approve(rem["request"]))      # a key never approves its own removal
        self.refused("unknown_credential", self.op("key/remove/begin", {"credential_id": new.id}, WEB))

if __name__ == "__main__":
    unittest.main()
