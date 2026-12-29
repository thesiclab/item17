# SPDX-License-Identifier: Apache-2.0
"""Phone alerts end to end: the opt-in through the approval service, and the sender (adapt/approve_push.py) over the
real approval socket. Only the push service itself is played by the test."""

import os
import threading
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from adapt import approve_gate as ag, approve_push as push, approve_touch as touch
from common import approve_canon as canon, approve_verify as av
from tests import test_approve_gate as gate_tests
from tests.helpers import quiet_log
from tests.test_approve_verify import RP_ID, SoftAuthenticator

ME, WEB = os.geteuid(), 20004


def endpoint(name):
    return "https://fcm.googleapis.com/fcm/send/" + name * 20


class PushService:
    """Records each push; `answers` maps an endpoint to a status or, when the answer is lost, an exception (default
    201). While `down`, no connection comes up."""

    def __init__(self):
        self.sent, self.answers, self.down = [], {}, False

    def __call__(self, host, timeout):
        self.host = host
        return self

    def connect(self):
        if self.down:
            raise ConnectionRefusedError

    def request(self, method, path, body=None, headers=None):
        self.url = f"https://{self.host}{path}"
        self.sent.append({"method": method, "url": self.url, "body": body, "headers": headers})

    def getresponse(self):
        self.status = self.answers.get(self.url, 201)
        if isinstance(self.status, Exception):
            raise self.status
        return self

    def close(self):
        pass

    def urls(self):
        return [p["url"] for p in self.sent]


class PhoneAlerts(gate_tests.Base):
    def setUp(self):
        super().setUp()
        self.g.web_uid, self.g.push_uid = WEB, ME
        Path(self.g.push_key_path).write_text("{}")            # phone alerts are set up
        server = ag.serve(self.g, os.path.join(self.w.root, "approve.sock"))
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        self.client = touch.Client(server.server_address, owner=ME)
        self.service = PushService()
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.sender = self.start()

    def start(self):
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        return push.Sender(self.client, pem, os.path.join(self.w.root, "told.json"), quiet_log("push"),
                           clock=lambda: self.w.now, connect=self.service)

    def opt_in(self, name, key=None, signs=None):
        token = self.ok(self.op("push/begin", {"endpoint": endpoint(name)}, WEB))["token"]
        challenge = ag.push_challenge(signs or endpoint(name), token)
        return self.op("push/finish", {"token": token, "assertion": (key or self.w.key).assert_record(
            {}, challenge=challenge)}, WEB)

    def opt_out(self, sid, challenge=None):
        """Signs the opt-out's own challenge, or what challenge(token) gives instead."""
        token = self.ok(self.op("push/off/begin", {"id": sid}, WEB))["token"]
        signed = challenge(token) if challenge else ag.push_off_challenge(sid, token)
        return self.op("push/off/finish", {"token": token, "assertion": self.w.key.assert_record(
            {}, challenge=signed)}, WEB)

    def park(self, h="ab" * 32):
        return self.door(gate_tests.decide_msg("reports-create", h=h))["request"]

    def turns(self, seconds):
        for _ in range(seconds):
            self.w.now += 1
            self.sender.step()

    def phones(self):
        return [s["id"] for s in self.ok(self.op("push/state", uid=WEB))["subscriptions"]]

    def test_a_waiting_request_rings_each_phone_once_and_says_nothing_about_it(self):
        self.ok(self.opt_in("a"))
        self.ok(self.opt_in("b"))
        self.turns(5)
        self.assertEqual(self.service.sent, [])                 # nothing waits
        rid = self.park()
        self.turns(60)
        self.assertEqual(sorted(self.service.urls()), [endpoint("a"), endpoint("b")])
        for p in self.service.sent:
            self.assertEqual((p["method"], p["body"], p["headers"]["Content-Length"]), ("POST", None, "0"))
            self.assertEqual(set(p["headers"]), {"Authorization", "TTL", "Urgency", "Topic", "Content-Length"})
            token, public = p["headers"]["Authorization"].removeprefix("vapid t=").split(", k=")
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), canon.b64u_decode(public))
            claims = jwt.decode(token, key, algorithms=["ES256"], audience="https://fcm.googleapis.com",
                                options={"verify_exp": False})
            self.assertEqual(set(claims), {"aud", "exp", "sub"})
            for text in (rid, "reports", "session:operator"):
                self.assertNotIn(text, str((p, claims)))

    def test_a_burst_rings_once_and_a_later_request_rings_again(self):
        self.ok(self.opt_in("a"))
        self.park()
        self.turns(1)
        self.park(h="cd" * 32)
        self.turns(30)
        self.assertEqual(len(self.service.sent), 1)
        self.sender = self.start()                              # a restart does not ring again
        self.turns(30)
        self.assertEqual(len(self.service.sent), 1)
        self.park(h="ef" * 32)
        self.turns(30)
        self.assertEqual(len(self.service.sent), 2)

    def test_a_window_item_rings_only_while_the_window_is_closed(self):
        def rings(seconds=30):
            before = len(self.service.sent)
            self.turns(seconds)
            return self.service.urls()[before:]

        def ask_root(digest):
            return self.ok(self.op("root/ask", {"action": "example-run", "args_sha256": digest * 32,
                                                "summary": ["run it"]}, 0))

        a, b = endpoint("a"), endpoint("b")
        self.ok(self.opt_in("a"))
        self.door(gate_tests.decide_msg("reports-window"))
        self.assertEqual(rings(), [a])
        self.ok(self.approve(self.ok(self.op("window/begin"))["request"]))
        self.ok(self.opt_in("b"))                               # a phone that was never told about the item
        self.assertEqual(rings(), [])
        self.park()
        self.assertEqual(rings(), [a, b])
        ask_root("cd")
        self.assertEqual(rings(), [a, b])
        self.ok(self.op("lock_up"))                             # the item needs an approval again: one more ring
        self.assertEqual(rings(), [a, b])
        self.assertEqual(rings(), [])
        self.park(h="ef" * 32)
        self.assertEqual(rings(), [a, b])
        ask_root("12")
        self.assertEqual(rings(), [a, b])

    def test_a_gone_or_refused_phone_does_not_stop_the_others(self):
        for name in "abcd":
            self.ok(self.opt_in(name))
        gone = self.phones()[0]
        self.service.answers = {endpoint("a"): 410, endpoint("b"): 500, endpoint("c"): 503}
        self.park()
        self.turns(5)
        self.assertEqual(self.service.urls(), [endpoint(n) for n in "abcd"])
        self.assertNotIn(gone, self.phones())                   # gone for good; the others stay
        self.assertEqual(len(self.phones()), 3)
        self.service.answers = {}
        self.turns(push.RETRY_S + 5)                            # the two that failed get theirs, the last not twice
        self.assertEqual(self.service.urls()[4:], [endpoint("b"), endpoint("c")])

    def test_a_push_without_an_answer_is_not_sent_again_but_one_that_never_left_is(self):
        self.ok(self.opt_in("a"))
        self.service.answers = {endpoint("a"): TimeoutError()}
        self.park()
        self.turns(10 * push.RETRY_S)
        self.assertEqual(len(self.service.sent), 1)
        self.service.down = True
        self.park(h="cd" * 32)
        self.turns(10)
        self.assertEqual(len(self.service.sent), 1)
        self.service.down = False
        self.turns(push.RETRY_S)
        self.assertEqual(len(self.service.sent), 2)

    def test_a_failed_removal_does_not_ring_another_phone_twice(self):
        self.ok(self.opt_in("a"))
        self.ok(self.opt_in("b"))
        self.service.answers = {endpoint("a"): 410}
        call = self.client.call

        def no_removal(op, **body):
            if op == "push/off":
                raise OSError("no answer")
            return call(op, **body)
        self.client.call = no_removal
        self.park()
        for _ in range(40):
            self.w.now += 1
            try:
                self.sender.step()
            except OSError:
                pass
        self.assertEqual(self.service.urls().count(endpoint("b")), 1)

    def test_only_a_phones_own_signature_over_this_opt_in_adds_it(self):
        self.refused("record_replaced", self.opt_in("a", signs=endpoint("b")))
        stranger = SoftAuthenticator(self.w.root, av.ALG_ES256, "stranger")
        self.refused("unknown_credential", self.opt_in("a", key=stranger))
        desk = SoftAuthenticator(self.w.root, av.ALG_ES256, "desk", kind="desk")
        Path(self.w.paths.approvers).write_bytes(canon.canonical({
            "v": 1, "rp_id": RP_ID, "credentials": [self.w.key.entry(), desk.entry()]}))
        self.refused("desk_only", self.opt_in("a", key=desk))
        self.refused("not_eligible", self.op("push/finish", {"token": "A" * 22, "assertion": {}}, WEB))
        self.refused("bad_shape", self.op("push/begin", {"endpoint": "https://push.example.com/" + "a" * 30}, WEB))
        self.assertEqual(self.phones(), [])
        sid = self.ok(self.opt_in("a"))["id"]
        self.assertEqual(self.phones(), [sid])
        self.ok(self.opt_out(sid))
        self.assertEqual(self.phones(), [])

    def test_only_a_signature_over_this_opt_out_drops_a_phone(self):
        a, b = self.ok(self.opt_in("a"))["id"], self.ok(self.opt_in("b"))["id"]
        self.refused("not_eligible", self.op("push/off", {"id": a}, WEB))             # the sender's own operation
        rid = self.park()
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, WEB))["record_b64u"]))
        for other in (lambda t: ag.push_off_challenge(b, t), lambda t: ag.push_challenge(endpoint("a"), t),
                      lambda t: ag.push_challenge(a, t), lambda t: av.challenge_of(rec)):
            self.refused("record_replaced", self.opt_out(a, other))
        # and the reverse: an opt-out's signature or token neither opts a phone in nor approves
        token = self.ok(self.op("push/begin", {"endpoint": endpoint("c")}, WEB))["token"]
        off = self.w.key.assert_record({}, challenge=ag.push_off_challenge(endpoint("c"), token))
        self.refused("record_replaced", self.op("push/finish", {"token": token, "assertion": off}, WEB))
        self.refused("record_replaced", self.op("finish", {"request": rid, "assertion": off}, WEB))
        token = self.ok(self.op("push/off/begin", {"id": a}, WEB))["token"]
        off = {"token": token, "assertion": self.w.key.assert_record({}, challenge=ag.push_off_challenge(a, token))}
        self.refused("not_eligible", self.op("push/finish", off, WEB))
        self.assertEqual(self.phones(), [a, b])
        self.ok(self.opt_out(a))
        self.refused("not_eligible", self.op("push/off/finish", off, WEB))            # a token works once
        self.assertEqual(self.phones(), [b])

    def test_the_sender_can_only_list_and_drop(self):
        rid = self.park()
        for op, body in (("begin", {"request": rid}), ("finish", {"request": rid, "assertion": {}}),
                         ("cancel", {"request": rid}), ("window/begin", {}), ("reviews", {}), ("lock_up", {}),
                         ("push/begin", {"endpoint": endpoint("a")}), ("sas/begin", {})):
            self.assertEqual(self.client.call(op, **body)["reason"], "not_eligible", op)
        self.assertEqual(self.state(rid), "posted")
        self.assertEqual(set(self.client.call("push/poll")), {"v", "ok", "waiting", "subscriptions"})
        self.refused("not_eligible", self.op("push/poll", uid=WEB))       # endpoints never reach the page
