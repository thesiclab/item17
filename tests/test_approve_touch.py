# SPDX-License-Identifier: Apache-2.0
"""The desk touch service through the approval socket, with a software FIDO credential: the circle file, one touch
for a batch, a touch of its own for the rest, and the away reminder."""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import threading
from unittest import mock

from adapt import approve_gate as gate, approve_touch as touch
from alert import sender
from common import approve_canon as canon, approve_desk as desk, approve_verify as av
from tests.helpers import quiet_log
from tests.test_approve_gate import Base, park_msg
from tests.test_approve_verify import NOW, RP_ID, SoftAuthenticator


class DeskBase(Base):
    """The approval socket served, an enrolled desk key and a touch service (no tests of its own)."""

    def setUp(self):
        super().setUp()
        self.key = SoftAuthenticator(self.w.root, av.ALG_ES256, "desk", kind="desk")
        self.signer = SoftAuthenticator(self.w.root, av.ALG_EDDSA, "touch service")
        Path(self.w.paths.approvers).write_bytes(canon.canonical({
            "v": 1, "rp_id": RP_ID, "credentials": [self.w.key.entry(), self.key.entry()],
        }))
        Path(self.w.paths.desk_pub).write_text(self.signer.entry()["spki_pem"])
        self.g.signer_uids |= {os.geteuid()}
        server = gate.serve(self.g, str(Path(self.w.root) / "approve.sock"))
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        self.client = touch.Client(server.server_address, owner=os.geteuid())
        self.log = quiet_log("desk")
        self.calls = []
        self.on_touch = lambda: None
        self.plugged = True
        self.indicator = str(Path(self.w.root) / "indicator.json")
        self.t = touch.Touch(self.client, RP_ID, self.signer.key, self.log, self.indicator,
                             clock=lambda: self.w.now, run=self.fake_run)

    def fake_run(self, argv, **kwargs):
        self.calls.append(argv[0])
        if argv[0] == desk.FIDO_TOKEN:
            return subprocess.CompletedProcess(argv, 0, b"/dev/hidraw0: YubiKey\n" if self.plugged else b"", b"")
        if argv[0] != desk.FIDO_ASSERT:
            return subprocess.run(argv, **kwargs)
        self.assertEqual(argv[1:], ["-G", "-t", "up=true", "/dev/hidraw0"])
        digest, rp, cid = kwargs["input"].splitlines()
        self.assertEqual((rp, base64.b64decode(cid)), (RP_ID.encode(), self.key.raw_id))
        self.on_touch()
        self.key.count += 1
        ad = hashlib.sha256(rp).digest() + bytes([av.FLAG_UP]) + self.key.count.to_bytes(4, "big")
        sig = self.key.raw_sign(ad + base64.b64decode(digest))
        out = b"\n".join((digest, rp, base64.b64encode(b"\x58\x25" + ad), base64.b64encode(sig))) + b"\n"
        return subprocess.CompletedProcess(argv, 0, out, b"")

    def step(self, on_touch=lambda: None):
        self.on_touch = on_touch
        self.t.step()

    def circle(self):
        return json.loads(Path(self.indicator).read_text())

    def park(self, action="github-issue", h="ab" * 32):
        return self.door(park_msg([action], h=h))["request"]

    def status(self, rid):
        return self.client.call("status", request=rid)


class DeskTouch(DeskBase):
    def test_one_touch_approves_every_batchable_waiting_item(self):
        older = self.park()
        self.w.now += 1
        newer = self.park(h="cd" * 32)
        self.step()
        self.assertEqual((self.status(older)["state"], self.status(newer)["state"]), ("ok", "ok"))
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)
        self.assertEqual(self.door({"v": 1, "op": "status", "request": newer}), {"v": 1, "state": "granted"})

    def test_a_fixed_row_gets_a_touch_of_its_own_first(self):
        fixed = self.park("github-pr-merge")
        self.w.now += 1
        batchable = self.park(h="cd" * 32)
        self.step()
        self.assertEqual((self.status(fixed)["state"], self.status(batchable)["state"]), ("ok", "posted"))
        self.step()
        self.assertEqual(self.status(batchable)["state"], "ok")
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 2)

    def test_the_circle_file(self):
        self.step()
        doc = self.circle()
        self.assertEqual((doc["state"], doc["touch"], doc["waiting"], doc["at"]), ("green", "page", [], NOW))
        self.assertEqual(os.stat(self.indicator).st_mode & 0o777, 0o644)
        self.plugged = False
        a, b = self.park(), self.park(h="cd" * 32)
        self.step()
        doc = self.circle()
        self.assertEqual((doc["state"], doc["touch"], doc["more"], doc["request"]), ("red", "page", 1, min(a, b)))
        self.assertTrue(doc["text"].startswith("One touch approves 2: "), doc["text"])
        self.assertEqual(doc["waiting"], sorted([a, b]))
        self.assertNotIn(desk.FIDO_ASSERT, self.calls)
        self.t.client = touch.Client(str(Path(self.w.root) / "gone.sock"))
        self.t.step()
        self.assertEqual(self.circle()["state"], "grey")

    def test_browser_only_sas_stays_first_in_the_public_circle(self):
        oldest = 'q20261204101010-01234567'
        newer = 'q20261204101011-01234567'
        entries = [dict(request=oldest, since=NOW, text='Browser approval', batch=False,
                        sas_device={'policy': 'platform-uv'}),
                   dict(request=newer, since=NOW + 1, text='Ordinary approval', batch=True)]
        with (mock.patch.object(self.t, 'call', return_value=dict(ok=True, entries=entries, waiting=[oldest, newer])),
              mock.patch.object(self.t, 'desk_ready', side_effect=lambda: [('key', 'Desk')] if self.plugged else []),
              mock.patch.object(self.t, 'touch_one') as touch_one):
            for plugged in (False, True):
                with self.subTest(plugged=plugged):
                    self.plugged = plugged
                    self.step()
                    doc = self.circle()
                    self.assertEqual((doc['request'], doc['touch'], doc['more']), (oldest, 'page', 1))
        touch_one.assert_not_called()

    def test_closed_window_items_fold_into_one_entry_that_one_touch_opens(self):
        w1 = self.park("headless-claude")
        self.park("headless-claude", h="cd" * 32)
        q = self.client.call("desk_queue")
        self.assertEqual(len(q["entries"]), 1)
        entry = q["entries"][0]
        self.assertEqual((entry["kind"], entry["batch"]), ("window", True))
        self.assertTrue(entry["text"].startswith("Open the 8-hour window: ") and entry["text"].endswith("(+1 more)"))
        self.assertEqual(sorted(q["waiting"]), sorted(r for r in self.g.requests))
        self.step()
        self.assertTrue(self.ok(self.op("state"))["window"])
        self.assertEqual(self.door({"v": 1, "op": "status", "request": w1}), {"v": 1, "state": "window"})
        self.assertEqual(self.client.call("desk_queue")["entries"], [])

    def test_sas_asks_with_its_own_signal_and_accepts_a_desk_proof(self):
        def asking():
            self.assertTrue(any(e["ev"] == "asking" and e.get("request") == rid and e.get("reason") == "sas_on"
                                for e in self.log.events))

        with mock.patch("sasmode.status.operator_status", return_value={"on": False, "until": None}), \
                mock.patch("sasmode.service.start") as start:
            rid = self.op("sas/begin", {"minutes": 35})["request"]
            self.step(asking)
            start.assert_called_once_with(minutes=35)
        self.assertEqual(self.status(rid)["state"], "ok")

    def test_empty_queue_never_arms_the_key(self):
        self.step()
        self.assertEqual(self.calls, [])

    def test_cancellation_while_key_is_armed_refuses_the_whole_batch(self):
        cancelled = self.park()
        self.w.now += 1
        newer = self.park(h="cd" * 32)
        self.step(lambda: self.assertTrue(self.op("cancel", {"request": cancelled})["ok"]))
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)
        self.assertIn("not_eligible", [e.get("reason") for e in self.log.events])
        self.assertEqual(self.status(cancelled)["reason"], gate.CANCELLED)
        self.assertEqual(self.status(newer)["state"], "begun")
        self.assertEqual(self.door({"v": 1, "op": "status", "request": cancelled})["state"], "refused")

    def test_a_record_the_page_replaced_is_left_to_the_page(self):
        rid = self.park("github-pr-merge")
        self.step(lambda: self.op("begin", {"request": rid}, 0))      # the page begins it while the key waits
        self.assertEqual(self.t.hold.get(rid), NOW + touch.REPLACED_BACKOFF_S)
        self.step()
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)

    def test_window_waiter_does_not_block_its_window_record(self):
        self.park("headless-claude")
        window = self.client.call("window/begin")["request"]
        self.step()
        self.assertEqual(self.status(window)["state"], "ok")
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)
        self.step()
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)


class AwayReminder(Base):
    def gate(self):
        self.sent = []
        self.answer = {"ok": True}
        g = super().gate()
        g.acfg["away_reminder_s"] = 900
        g.notify = lambda msg: self.sent.append(msg) or self.answer
        return g

    def test_once_per_red_spell_and_again_after_a_failed_send(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.g.tick()
        self.assertEqual(self.sent, [])
        self.w.now = NOW + 900
        self.answer = {"ok": False}
        self.g.tick()
        self.answer = {"ok": True}
        self.g.tick()
        self.g.tick()
        self.assertEqual(self.sent, [{"kind": "approve-away", "request": rid, "since": NOW, "more": 0}] * 2)
        self.ok(self.op("cancel", {"request": rid}))
        self.g.tick()                                     # the spell ends: the next one is reminded again
        rid2 = self.door(park_msg(["github-issue"], h="cd" * 32))["request"]
        self.w.now += 900
        self.g.tick()
        self.assertEqual(self.sent[-1]["request"], rid2)
        for msg in self.sent:                             # what the sender accepts, from root only
            self.assertEqual(sender.sanitize(msg), msg)

    def test_the_sender_takes_it_from_root_only_and_never_with_text(self):
        svc = sender.AlertService(mock.Mock(send=mock.Mock(return_value=200)), log=quiet_log("alert"), host="h")
        msg = {"kind": "approve-away", "request": "q20300102120000-0123abcd", "since": NOW, "more": 2}
        self.assertFalse(svc.handle(json.dumps(msg).encode(), 1000)["ok"])
        self.assertFalse(svc.handle(json.dumps(dict(msg, text="hi")).encode(), 0)["ok"])
        self.assertFalse(svc.handle(json.dumps(dict(msg, request="x")).encode(), 0)["ok"])
        self.assertTrue(svc.handle(json.dumps(msg).encode(), 0)["sent"])
        line = sender.render(sender.sanitize(msg), "h", 0, page="approve.example.com")
        self.assertTrue(line.startswith("[h] approval: a touch has waited since "), line)
        self.assertTrue(line.endswith("(+2 more). Open: https://approve.example.com/r/q20300102120000-0123abcd"), line)
        self.assertNotIn("Open", sender.render(sender.sanitize(dict(msg, request=None, more=0)), "h", 0, page=""))
