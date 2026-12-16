# SPDX-License-Identifier: Apache-2.0
"""Phone alerts for approvals (docs/approve.md, Phone alerts): the opt-in on the approval socket, the push class's
decision who gets a push, the gate's webpush codec and the generated gateway routes."""

from __future__ import annotations

import copy
import dataclasses
import json
import os
import tempfile
import unittest
from pathlib import Path

from adapt import approve_gate as ag
from agentgateway import gen
from alert import sender
from common.httpmini import Request
from gate import verbs
from jobs.approve_push import push
from tests.helpers import example_index, quiet_log
from tests.test_approve_gate import Base
from tests.test_approve_verify import NOW

WEB = 20004
ENDPOINT = "https://fcm.googleapis.com/fcm/send/" + "a" * 40
KEYS = {"p256dh": "B" * 87, "auth": "C" * 22}
RID1, RID2 = "q20300102120000-0123abcd", "q20300102120001-4567abcd"


class OptIn(Base):
    def gate(self):
        self.sent = []
        g = super().gate()
        g.web_uid = WEB
        g.notify = lambda msg: self.sent.append(msg) or {"ok": True}
        folder = os.path.join(self.w.root, "push")
        os.mkdir(folder, 0o750)
        g.push_path = os.path.join(folder, "subscriptions.json")
        return g

    def opt_in(self, keys=KEYS, key=None):
        tok = self.ok(self.op("push/begin", dict({"endpoint": ENDPOINT}, **keys), WEB))["token"]
        chal = ag.push_challenge(ENDPOINT, tok, keys)
        return self.op("push/finish", {"token": tok, "assertion": (key or self.w.key).assert_record({}, challenge=chal)},
                       WEB)

    def test_a_phone_opts_in_with_its_own_passkey_and_off_is_free(self):
        a = self.ok(self.opt_in())
        st = os.stat(self.g.push_path)
        self.assertEqual(st.st_mode & 0o777, 0o640)
        sub, = json.loads(Path(self.g.push_path).read_text())["subscriptions"]
        self.assertEqual((sub["id"], sub["endpoint"], sub["label"], sub["p256dh"]), (a["id"], ENDPOINT,
                                                                                    self.w.key.label, KEYS["p256dh"]))
        self.assertEqual(self.ok(self.op("push/state", uid=WEB))["subscriptions"][0]["id"], a["id"])
        self.ok(self.op("push/off", {"id": a["id"]}, WEB))
        self.assertEqual(json.loads(Path(self.g.push_path).read_text())["subscriptions"], [])
        self.assertEqual(self.sent, [{"kind": "approve-push", "on": True, "id": a["id"]},
                                     {"kind": "approve-push", "on": False, "id": a["id"]}])
        for msg in self.sent:                         # what the alert service takes, from root
            self.assertEqual(sender.sanitize(msg), msg)

    def test_refusals(self):
        self.refused("bad_shape", self.op("push/begin", {"endpoint": "https://push.example.com/x" * 3}, WEB))
        tok = self.ok(self.op("push/begin", {"endpoint": ENDPOINT}, WEB))["token"]
        wrong = ag.push_challenge(ENDPOINT, tok, KEYS)            # signs other keys than were begun
        self.refused("record_replaced", self.op("push/finish", {"token": tok, "assertion":
                                                                self.w.key.assert_record({}, challenge=wrong)}, WEB))
        self.refused("not_eligible", self.op("push/finish", {"token": tok, "assertion": {}}, WEB))   # one use
        self.refused("not_eligible", self.op("push/off", {"id": "0" * 8}, WEB))
        self.refused("not_eligible", self.op("push/begin", {"endpoint": ENDPOINT}))           # not the terminal's op
        self.g.push_path = None
        self.refused("not_eligible", self.op("push/begin", {"endpoint": ENDPOINT}, WEB))

    def test_the_sender_takes_the_notice_from_root_only(self):
        svc = sender.AlertService(type("S", (), {"send": lambda self, text, topic=None: 200})(),
                                  log=quiet_log("alert"), host="h")
        msg = json.dumps({"kind": "approve-push", "on": True, "id": "0123abcd"}).encode()
        self.assertFalse(svc.handle(msg, 1000)["ok"])
        self.assertTrue(svc.handle(msg, 0)["sent"])
        self.assertEqual(sender.render(sender.sanitize(json.loads(msg)), "h", 0),
                         "[h] approval: phone alerts on for phone 0123abcd")


class Pusher(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now, self.calls, self.status = 1000.0, [], 201
        self.p = push.Pusher(tmp.name, self.send, quiet_log("push"), clock=lambda: self.now)
        self.subs = [{"id": "0123abcd", "path": "/fcm/send/" + "a" * 40, "label": "phone"}]

    def send(self, path):
        self.calls.append(path)
        return self.status

    def red(self, *ids):
        return {"state": "red", "waiting": set(ids)}

    def test_a_burst_gives_one_push_and_new_items_wait_for_the_slot(self):
        self.assertEqual(self.p.step(self.red(RID1), self.subs), 0)          # first seen: coalesce
        self.now += push.COALESCE_S
        self.assertEqual(self.p.step(self.red(RID1), self.subs), 1)
        self.now += 1
        self.assertEqual(self.p.step(self.red(RID1, RID2), self.subs), 0)    # announced / inside the slot
        self.now += push.SLOT_S
        self.assertEqual(self.p.step(self.red(RID1, RID2), self.subs), 1)
        self.assertEqual(self.p.step(self.red(RID1, RID2), self.subs), 0)

    def test_a_gone_phone_is_never_pushed_again_and_a_stale_circle_never_pushes(self):
        self.assertEqual(self.p.step(None, self.subs), 0)
        self.assertEqual(self.p.step({"state": "grey", "waiting": {RID1}}, self.subs), 0)
        self.status = 410
        self.p.step(self.red(RID1), self.subs)
        self.now += push.COALESCE_S
        self.p.step(self.red(RID1), self.subs)
        self.now += push.SLOT_S
        self.assertEqual(self.p.step(self.red(RID1, RID2), self.subs), 0)
        self.assertEqual(len(self.calls), 1)

    def test_the_circle_file_must_be_fresh_and_well_formed(self):
        doc = {"v": 1, "state": "red", "text": "x", "more": 0, "request": RID1, "since": 1, "window_until": None,
               "touch": "desk", "at": 1000, "waiting": [RID1]}
        self.assertEqual(push.parse_indicator(json.dumps(doc).encode(), 1000)["waiting"], {RID1})
        self.assertIsNone(push.parse_indicator(json.dumps(doc).encode(), 1000 + push.FRESH_S + 1))
        self.assertIsNone(push.parse_indicator(json.dumps(dict(doc, extra=1)).encode(), 1000))
        subs = push.parse_subscriptions(json.dumps({"v": 1, "subscriptions": [
            {"id": "0123abcd", "endpoint": ENDPOINT, "label": "phone", "added": 1, **KEYS},
            {"id": "0123abcd", "endpoint": ENDPOINT, "label": "phone", "added": 1},
            {"id": "4567abcd", "endpoint": "https://push.example.com/" + "a" * 40, "label": "p", "added": 1}]}).encode())
        self.assertEqual([s["id"] for s in subs], ["0123abcd"])


def req(path="/webpush/fcm/send/" + "a" * 40, method="POST", body=b"", **headers):
    h = {"authorization": "vapid t=aa.bb.cc, k=" + "K" * 87, "ttl": "900", "urgency": "high", "topic": "i17-approve"}
    h.update(headers)
    return Request(method, path, "HTTP/1.1", [(k, v) for k, v in h.items() if v is not None], body)


class Codec(unittest.TestCase):
    def test_the_gate_passes_only_an_empty_vapid_push(self):
        up = verbs.webpush(req(), {})
        self.assertEqual((up.route, up.method, up.body, dict(up.headers)["ttl"]), ("webpush", "POST", b"", "900"))
        for r, status in ((req(method="GET"), 404), (req("/webpush/other/" + "a" * 40), 404),
                          (req(body=b"x"), 413), (req(authorization=None), 401),
                          (req(authorization="Bearer x"), 403), (req(ttl=None), 400), (req(ttl="99999"), 400),
                          (req(urgency="now"), 400), (req(topic="a" * 33), 400)):
            with self.assertRaises(verbs.Reject) as cm:
                verbs.webpush(r, {})
            self.assertEqual(cm.exception.status, status)
        self.assertEqual(verbs.route_for("/webpush/wp/" + "a" * 40), "webpush")

    def test_routes_only_for_the_class_that_names_it(self):
        ms = example_index().by_class
        self.assertFalse([r for r in gen.generate(ms, creds_dir="/run/c")["routes"] if r["name"].startswith("webpush")])
        first = next(iter(ms.values()))
        pusher = dataclasses.replace(first, job_class="pusher", uid=first.uid + 99, routes={"webpush": {}})
        routes = {r["name"]: r for r in gen.generate(dict(ms, pusher=pusher), creds_dir="/run/c")["routes"]}
        for name in ("webpush-fcm", "webpush-wp"):
            r = routes[name]
            self.assertIn("job/pusher", r["policies"]["authorization"]["rules"][0]["require"])
            self.assertNotIn("backendAuth", json.dumps(r["backends"]))
            self.assertEqual(r["matches"][0]["method"], "POST")


if __name__ == "__main__":
    unittest.main()
