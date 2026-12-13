# SPDX-License-Identifier: Apache-2.0
"""The YubiKey connector: the relay (adapt/approve_connector.py) in the approval service, the touch service's side
(adapt/approve_touch.Connector) and the connector itself (connector/trailcam_connector.py), end to end through the
approval socket into the root executor. Offline: software keys."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import time
import unittest

from adapt import approve_connector as ac
from adapt import approve_touch as touch
from common import approve_canon as canon, approve_desk as desk, approve_verify as av
from tests.test_approve_touch import DeskBase
from tests.test_approve_verify import ORIGIN, RP_ID, SoftAuthenticator

_spec = importlib.util.spec_from_file_location(
    "trailcam_connector", Path(__file__).resolve().parents[1] / "connector" / "trailcam_connector.py")
tc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tc)


class World:
    """One enrolled connector (a real Ed25519 key, real signatures) in front of a relay, and the software YubiKey
    plugged into the connector's computer."""

    def __init__(self, relay_dir: str, key: SoftAuthenticator, name="laptop", clock=time.time):
        cdir = Path(relay_dir) / "connector"
        cdir.mkdir(mode=0o700)
        (cdir / "config.json").write_text(json.dumps({"v": 1, "origin": ORIGIN, "name": name}))
        self.cfg = tc.load_config(str(cdir))
        tc.keygen(self.cfg["key"])
        self.path = Path(relay_dir) / "connectors.json"
        self.path.write_bytes(canon.canonical({"v": 1, "connectors": [
            {"name": name, "spki": canon.b64u_encode(tc.public_spki(self.cfg["key"])), "added": 1}]}))
        self.path.chmod(0o644)
        self.relay = None
        self.key, self.present, self.touched, self.clock = key, True, 0, clock

    def env(self, op, payload, clock=None):
        return tc.envelope(self.cfg, op, payload, clock=clock or self.clock)

    def poll(self):
        return self.relay.poll(self.env("connector_poll", {"key": self.present}))

    def step(self, _seconds=0):
        """One connector loop: poll, and when a job came, the key signs its client data hash."""
        job = self.poll().get("job")
        if not job:
            return None
        self.touched += 1
        self.key.count += 1
        ad = hashlib.sha256(RP_ID.encode()).digest() + bytes([av.FLAG_UP]) + self.key.count.to_bytes(4, "big")
        sig = self.key.raw_sign(ad + canon.b64u_decode(job["client_data_hash"]))
        return self.relay.answer_op(self.env("connector_answer", {
            "job": job["job"], "credential_id": self.key.id, "authenticator_data": canon.b64u_encode(ad),
            "signature": canon.b64u_encode(sig), "hmac": None}))


class ConnectorTouch(DeskBase):
    """The desk key is on the operator's computer, not plugged into the approval host."""

    def setUp(self):
        super().setUp()
        self.plugged = False
        self.world = World(os.path.dirname(self.w.paths.approvers), self.key, clock=lambda: self.w.now)
        self.world.relay = self.g.connector
        self.t.connector = touch.Connector(self.client, clock=lambda: self.w.now, sleep=self.world.step)
        self.t.approvers_path = self.w.paths.approvers
        self.world.poll()                      # the connector says its key is plugged in

    def test_a_touch_on_the_connector_key_approves_through_the_executor(self):
        rid = self.park()
        self.step()
        self.assertEqual(self.status(rid)["state"], "ok")
        self.assertEqual(self.world.touched, 1)
        self.assertNotIn(desk.FIDO_ASSERT, self.calls)
        self.assertEqual(self.circle()["touch"], "desk")

    def test_one_connector_touch_approves_a_batch(self):
        older = self.park()
        self.w.now += 1
        newer = self.park(h="cd" * 32)
        self.step()
        self.assertEqual((self.status(older)["state"], self.status(newer)["state"]), ("ok", "ok"))
        self.assertEqual(self.world.touched, 1)

    def test_an_assertion_by_another_key_is_never_co_signed(self):
        other = SoftAuthenticator(self.w.root, av.ALG_ES256, "not enrolled", kind="desk")
        other.id = self.key.id                 # claims the enrolled id, signs with its own key
        self.world.key = other
        rid = self.park()
        self.step()
        self.assertEqual(self.status(rid)["state"], "begun")       # begun, never finished: nothing was co-signed
        self.assertGreater(self.t.off_until, self.w.now)
        self.assertEqual(self.world.touched, 1)

    def test_no_connector_key_and_none_here_leaves_the_page(self):
        self.world.present = False
        self.world.poll()
        rid = self.park()
        self.step()
        self.assertEqual(self.status(rid)["state"], "posted")
        self.assertEqual((self.world.touched, self.circle()["touch"]), (0, "page"))

    def test_the_page_may_relay_the_connector_but_never_the_touch_side(self):
        uid = 30042
        self.g.web_uid = uid

        def line(op, body):
            return self.g.handle_line(canon.canonical({"v": 1, "op": op, "body": body}) + b"\n", uid)

        self.assertTrue(line("connector/poll", self.world.env("connector_poll", {"key": True}))["ok"])
        self.assertEqual(line("connector/sync", {"offer": None})["reason"], "not_eligible")


class RelayRefusals(DeskBase):
    def setUp(self):
        super().setUp()
        self.world = World(os.path.dirname(self.w.paths.approvers), self.key)
        self.world.relay = ac.Relay(str(self.world.path), owner_uid=os.geteuid)

    def test_signature_nonce_clock_and_enrolment(self):
        w = self.world
        env = w.env("connector_poll", {"key": True})
        self.assertTrue(w.relay.poll(env)["ok"])
        self.assertEqual(w.relay.poll(env)["reason"], "replay")
        forged = dict(w.env("connector_poll", {"key": True}), payload={"key": False})
        self.assertEqual(w.relay.poll(forged)["reason"], "bad_signature")
        self.assertEqual(w.relay.poll(w.env("connector_answer", {"key": True}))["reason"], "bad_signature")
        old = w.env("connector_poll", {"key": True}, clock=lambda: time.time() - 600)
        self.assertEqual(w.relay.poll(old)["reason"], "expired")
        stranger = dict(w.cfg, name="other")
        self.assertEqual(w.relay.poll(tc.envelope(stranger, "connector_poll", {"key": True}))["reason"],
                         "unknown_credential")

    def test_the_answer_belongs_to_its_offer_only(self):
        w = self.world
        offer = {"job": "a" * 32, "client_data_hash": canon.b64u_encode(b"h" * 32), "credentials": [self.key.id],
                 "hmac_salt": None, "until": int(time.time()) + 30}
        w.relay.sync({"offer": offer})
        w.present = False
        self.assertIsNone(w.poll()["job"])            # no key there: no job
        w.present = True
        w.step()                                      # takes the job and answers
        w.relay.sync({"offer": dict(offer, job="b" * 32)})
        late = w.relay.answer_op(w.env("connector_answer", {
            "job": "a" * 32, "credential_id": self.key.id, "authenticator_data": canon.b64u_encode(b"x" * 37),
            "signature": canon.b64u_encode(b"s" * 70), "hmac": None}))
        self.assertEqual(late["reason"], "record_replaced")

    def test_connector_and_relay_sign_the_same_bytes(self):
        self.assertEqual(tc.SIG_PREFIX, ac.SIG_PREFIX)
        self.assertEqual(tc.ENROL_TAG, ac.ENROL_TAG)
        payload = {"key": True, "x": "é"}
        self.assertEqual(tc.signed_message("connector_poll", "laptop", 5, "n" * 22, payload),
                         ac.signed_message("connector_poll", "laptop", 5, "n" * 22, payload))


if __name__ == "__main__":
    unittest.main()
