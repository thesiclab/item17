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
from tests.test_approve_gate import Base, decide_msg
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

    def park(self, action="reports-create", h="ab" * 32):
        return self.door(decide_msg(action, h=h))["request"]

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
        self.assertEqual(self.door(decide_msg("reports-create", h="cd" * 32, approval=newer))["verdict"], "allow")

    def test_a_fixed_row_gets_a_touch_of_its_own_first(self):
        fixed = self.park("reports-archive")
        self.rows.pop("reports-archive")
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

    def test_closed_window_items_fold_into_one_entry_that_one_touch_opens(self):
        w1 = self.park("reports-window")
        self.park("reports-window", h="cd" * 32)
        q = self.client.call("desk_queue")
        self.assertEqual(len(q["entries"]), 1)
        entry = q["entries"][0]
        self.assertEqual((entry["kind"], entry["batch"]), ("window", True))
        self.assertTrue(entry["text"].startswith("Open the 8-hour window: ") and entry["text"].endswith("(+1 more)"))
        self.assertEqual(sorted(q["waiting"]), sorted(r for r in self.g.requests))
        self.step()
        self.assertTrue(self.ok(self.op("state"))["window"])
        self.assertEqual(self.door(decide_msg("reports-window", approval=w1))["verdict"], "allow")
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
        self.assertEqual(self.status(cancelled)["state"], "refused")

    def test_a_record_the_page_replaced_is_left_to_the_page(self):
        rid = self.park("reports-archive")
        self.step(lambda: self.op("begin", {"request": rid}, 0))      # the page begins it while the key waits
        self.assertEqual(self.t.hold.get(rid), NOW + touch.REPLACED_BACKOFF_S)
        self.step()
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)

    def test_window_waiter_does_not_block_its_window_record(self):
        self.park("reports-window")
        window = self.client.call("window/begin")["request"]
        self.step()
        self.assertEqual(self.status(window)["state"], "ok")
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)
        self.step()
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)


