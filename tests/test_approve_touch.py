# SPDX-License-Identifier: Apache-2.0
"""The desk service through F4's Unix socket, with a software FIDO credential."""

import base64
import hashlib
import os
from pathlib import Path
import subprocess
import threading
from unittest import mock

from adapt import approve_gate as gate, approve_touch as touch
from common import approve_canon as canon, approve_desk as desk, approve_verify as av
from tests.helpers import quiet_log
from tests.test_approve_gate import Base, park_msg
from tests.test_approve_verify import RP_ID, SoftAuthenticator


class DeskTouch(Base):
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

    def step(self, on_touch=lambda: None):
        def run(argv, **kwargs):
            self.calls.append(argv[0])
            if argv[0] == desk.FIDO_TOKEN:
                return subprocess.CompletedProcess(argv, 0, b"/dev/hidraw0: YubiKey\n", b"")
            if argv[0] != desk.FIDO_ASSERT:
                return subprocess.run(argv, **kwargs)
            self.assertEqual(argv[1:], ["-G", "-t", "up=true", "/dev/hidraw0"])
            digest, rp, cid = kwargs["input"].splitlines()
            self.assertEqual((rp, base64.b64decode(cid)), (RP_ID.encode(), self.key.raw_id))
            on_touch()
            self.key.count += 1
            ad = hashlib.sha256(rp).digest() + bytes([av.FLAG_UP]) + self.key.count.to_bytes(4, "big")
            sig = self.key.raw_sign(ad + base64.b64decode(digest))
            out = b"\n".join((digest, rp, base64.b64encode(b"\x58\x25" + ad), base64.b64encode(sig))) + b"\n"
            return subprocess.CompletedProcess(argv, 0, out, b"")

        touch.touch_once(self.client, RP_ID, self.signer.key, self.log, run=run)

    def park(self, action="github-issue", h="ab" * 32):
        return self.door(park_msg([action], h=h))["request"]

    def status(self, rid):
        return self.client.call("status", request=rid)

    def test_one_touch_signs_only_the_oldest_waiting_record(self):
        older = self.park()
        self.w.now += 1
        newer = self.park(h="cd" * 32)
        self.step()
        self.assertEqual(self.status(older)["state"], "ok")
        self.assertEqual(self.status(newer)["state"], "posted")
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)

    def test_sas_asks_with_its_own_signal_and_accepts_a_desk_proof(self):
        def asking():
            self.assertTrue(any(e["ev"] == "asking" and e.get("request") == rid and e.get("reason") == "sas_on"
                                for e in self.log.events))

        with mock.patch("sasmode.status.operator_status", return_value={"on": False, "until": None}), \
                mock.patch("sasmode.service.start") as start:
            rid = self.op("sas/begin")["request"]
            self.step(asking)
            start.assert_called_once_with()
        self.assertEqual(self.status(rid)["state"], "ok")

    def test_empty_queue_never_arms_the_key(self):
        self.step()
        self.assertEqual(self.calls, [])

    def test_cancellation_while_key_is_armed_refuses_the_proof(self):
        cancelled = self.park()
        self.w.now += 1
        newer = self.park(h="cd" * 32)
        self.step(lambda: self.assertTrue(self.op("cancel", {"request": cancelled})["ok"]))
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)
        self.assertIn("not_eligible", [e.get("reason") for e in self.log.events])
        self.assertEqual(self.status(cancelled)["reason"], gate.CANCELLED)
        self.assertEqual(self.status(newer)["state"], "posted")
        self.assertEqual(self.door({"v": 1, "op": "status", "request": cancelled})["state"], "refused")

    def test_window_waiter_does_not_block_its_window_record(self):
        self.park("headless-claude")
        window = self.client.call("window/begin")["request"]
        self.step()
        self.assertEqual(self.status(window)["state"], "ok")
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)
        self.step()
        self.assertEqual(self.calls.count(desk.FIDO_ASSERT), 1)
