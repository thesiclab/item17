# SPDX-License-Identifier: Apache-2.0
"""The YubiKey connector end to end: the connector program (connector/trailcam_connector.py) through the approval page
and the approval service to the touch service and the root executor. Offline: software keys, no HTTPS."""

import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from adapt import approve_connector as ac, approve_touch as touch, approve_web as web
from common import approve_canon as canon, approve_desk as desk, approve_verify as av
from tests.test_approve_gate import decide_msg
from tests.test_approve_touch import DeskBase
from tests.test_approve_verify import ORIGIN, RP_ID, SoftAuthenticator

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("trailcam_connector", REPO / "connector/trailcam_connector.py")
tc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tc)

LAPTOP, WEB_UID = "100.64.0.7", 30042


def connector_config(folder: Path, name="laptop") -> dict:
    folder.mkdir(mode=0o700)
    (folder / "config.json").write_text(json.dumps({"v": 1, "origin": ORIGIN, "name": name}))
    cfg = tc.load_config(str(folder))
    tc.keygen(cfg["key"])
    return cfg


def enrolled(path: Path, *configs) -> None:
    path.write_bytes(canon.canonical({"v": 1, "connectors": [
        {"name": c["name"], "spki": canon.b64u_encode(tc.public_spki(c["key"])), "added": 1} for c in configs]}))
    path.chmod(0o644)


class ConnectorBase(DeskBase):
    """The desk key is plugged into the operator's computer, not into the approval host."""

    def setUp(self):
        super().setUp()
        self.g.web_uid = WEB_UID
        etc = Path(self.w.paths.approvers).parent
        self.cfg = connector_config(etc / "laptop")
        self.connectors = etc / "connectors.json"
        enrolled(self.connectors, self.cfg)
        self.page = web.Service(
            web.Config(RP_ID, web.ipaddress.IPv4Address("100.64.0.1"),
                       frozenset({web.ipaddress.IPv4Address(LAPTOP)}), "host1"),
            static_dir=str(REPO / "adapt/static"), static_owner=(REPO / "adapt/static/approve.js").stat().st_uid,
            approvers_path=self.w.paths.approvers, approvers_owner=os.geteuid(), approve_sock="", approve_owner=0,
            enroll_dir=str(etc / "enroll"), log_stream=io.StringIO())
        # The page's own user cannot be played over the socket by this one process: its lines go in with its uid.
        self.page._exchange = lambda line, timeout: canon.canonical(self.g.handle_line(line, WEB_UID))
        self.api = tc.Api(self.cfg, clock=lambda: self.w.now, conn=lambda: PageConn(self.page))
        self.touches = 0
        self.here = False                      # a key plugged into the approval host
        self.there = True                      # a key plugged into the operator's computer
        self.touch_s = 0                       # how long the operator takes to touch
        self.key_error = b""                   # what fido2-assert there prints when it ends without a touch
        self.t.connector = touch.Connector(self.client, clock=lambda: self.w.now, sleep=self.sleep)
        self.t.approvers_path = self.w.paths.approvers
        self.connector_turn()

    def fake_run(self, argv, **kwargs):
        self.plugged = self.here
        return super().fake_run(argv, **kwargs)

    def laptop_run(self, argv, data=b"", timeout=10):
        """The connector's own tools: its YubiKey is simulated, its openssl is real."""
        if argv[0] == tc.FIDO_ASSERT:
            self.touches += 1
            self.w.now += self.touch_s
            offer = {k: v for k, v in self.g.connector.offer.items() if k != "at"}
            self.key_while_touching = self.g.connector.sync({"offer": offer})["key"]
            if self.key_error:
                return 1, b"", self.key_error
        elif argv[0] != tc.FIDO_TOKEN:
            return tc.run(argv, data, timeout)
        self.plugged = self.there
        p = DeskBase.fake_run(self, argv, input=data)
        return p.returncode, p.stdout, p.stderr

    def connector_turn(self):
        wait = tc.once(self.cfg, self.api, self.laptop_run)
        self.next_poll = self.w.now + wait

    def sleep(self, seconds):
        self.w.now += int(seconds)
        if self.w.now >= self.next_poll:       # every 2 s, as the connector's own loop does
            with mock.patch.object(tc, "log"):
                self.connector_turn()


class PageConn:
    """The connector's HTTPS connection, answered by the page service as a listed operator device."""

    def __init__(self, page, peer=LAPTOP):
        self.page, self.peer = page, peer

    def request(self, method, path, body, headers):
        a = self.page.handle(method, path, {"host": RP_ID, **{k.lower(): v for k, v in headers.items()}}, body,
                             self.peer)
        self.status, self.body = a.status, a.body

    def getresponse(self):
        return self

    def read(self, _n):
        return self.body

    def close(self):
        pass


class ConnectorTouch(ConnectorBase):
    def test_a_connector_touch_approves_a_waiting_request(self):
        rid = self.park()
        self.step()
        self.assertEqual(self.status(rid)["state"], "ok")
        self.assertEqual((self.touches, self.circle()["touch"]), (1, "desk"))
        self.assertEqual(self.door(decide_msg("reports-create", approval=rid))["verdict"], "allow")

    def test_one_connector_touch_approves_a_batch(self):
        older = self.park()
        self.w.now += 1
        newer = self.park(h="cd" * 32)
        self.step()
        self.assertEqual((self.status(older)["state"], self.status(newer)["state"]), ("ok", "ok"))
        self.assertEqual(self.touches, 1)

    def test_a_slow_touch_still_counts(self):
        # the connector cannot poll while its key blinks: that silence is not an unplugged key
        self.touch_s = 25
        rid = self.park()
        self.step()
        self.assertEqual(self.key_while_touching, "laptop")
        self.assertEqual(self.status(rid)["state"], "ok")

    def test_after_an_unanswered_wait_the_key_is_asked_only_for_the_next_offer(self):
        rid = self.park()
        self.touch_s, self.key_error = 30, b"FIDO_ERR_ACTION_TIMEOUT"
        self.step()
        self.assertEqual(self.touches, 1)      # not again for the seconds the offer had left
        self.assertEqual(self.g.connector.sync({"offer": None})["key"], "laptop")
        self.w.now += ac.FRESH_S               # a held-back offer does not stretch the last key report
        self.assertIsNone(self.g.connector.sync({"offer": None})["key"])
        self.connector_turn()
        self.touch_s, self.key_error = 25, b""
        self.step()
        self.assertEqual((self.status(rid)["state"], self.touches), ("ok", 2))

    def test_a_key_here_gets_the_turn_after_a_connector_ask_without_a_proof(self):
        for n, (wait, error) in enumerate(((30, b"FIDO_ERR_ACTION_TIMEOUT"), (0, b"FIDO_ERR_NO_CREDENTIALS"))):
            with self.subTest(error=error):
                self.here, self.touches = False, 0
                self.touch_s, self.key_error = wait, error
                rid = self.park(h=f"{n}a" * 32)
                self.step()
                self.step()
                self.assertEqual(self.touches, 2)              # no key here: the connector is asked again
                self.here = True
                self.step()
                self.assertEqual((self.status(rid)["state"], self.touches), ("ok", 2))
                self.touch_s, self.key_error = 0, b""
                rid = self.park(h=f"{n}b" * 32)
                self.step()                                    # the connector goes first again
                self.assertEqual((self.status(rid)["state"], self.touches), ("ok", 3))

    def test_a_key_that_is_not_enrolled_is_never_co_signed(self):
        other = SoftAuthenticator(self.w.root, av.ALG_ES256, "not enrolled", kind="desk")
        other.id, other.raw_id = self.key.id, self.key.raw_id      # claims the enrolled id, signs with its own key
        self.key = other
        rid = self.park()
        with mock.patch.object(desk, "desk_sign", wraps=desk.desk_sign) as co_sign:
            self.step()
        self.assertEqual(self.touches, 1)
        co_sign.assert_not_called()
        self.assertEqual(self.status(rid)["state"], "begun")
        self.assertIn("bad_signature", [e.get("reason") for e in self.log.events])

    def test_another_enrolled_kind_or_an_unknown_id_is_never_co_signed(self):
        self.park()
        ask = self.t.connector.ask
        for cid in (self.w.key.id, "Z" * 22):                      # the phone's passkey, a key nobody enrolled
            self.t.off_until = 0
            with self.subTest(cid=cid), mock.patch.object(desk, "desk_sign") as co_sign, \
                    mock.patch.object(self.t.connector, "ask", lambda *a: (cid, *ask(*a)[1:])):
                self.step()
                co_sign.assert_not_called()

    def test_with_no_key_there_a_key_here_still_works(self):
        self.there = False
        self.connector_turn()
        rid = self.park()
        self.step()
        self.assertEqual((self.status(rid)["state"], self.circle()["touch"]), ("posted", "page"))
        self.here = True
        self.step()
        self.assertEqual((self.status(rid)["state"], self.touches), ("ok", 0))

    def test_a_second_connector_without_a_key_does_not_hide_the_first(self):
        spare = connector_config(self.connectors.parent / "spare", "spare")
        enrolled(self.connectors, self.cfg, spare)
        tc.Api(spare, clock=lambda: self.w.now, conn=lambda: PageConn(self.page)).poll(False)
        rid = self.park()
        self.step()
        self.assertEqual(self.status(rid)["state"], "ok")


class Relay(ConnectorBase):
    def poll(self, cfg=None, op="connector_poll", clock=None, **changes):
        env = dict(tc.envelope(cfg or self.cfg, op, {"key": True}, clock=clock or (lambda: self.w.now)), **changes)
        return env, self.g.connector.poll(env)

    def test_only_an_enrolled_connectors_fresh_signature_counts(self):
        env, a = self.poll()
        self.assertTrue(a["ok"])
        self.assertEqual(self.g.connector.poll(env)["reason"], "replay")
        self.assertEqual(self.poll(payload={"key": False})[1]["reason"], "bad_signature")
        self.assertEqual(self.poll(op="connector_answer")[1]["reason"], "bad_signature")
        self.assertEqual(self.poll(clock=lambda: self.w.now - 600)[1]["reason"], "expired")
        self.assertEqual(self.poll(dict(self.cfg, name="other"))[1]["reason"], "unknown_credential")
        self.connectors.unlink()               # removed: it counts for nothing from the next call on
        self.assertEqual(self.poll()[1]["reason"], "unknown_credential")

    def test_the_answer_belongs_to_its_offer_only(self):
        offer = {"job": "a" * 32, "client_data_hash": canon.b64u_encode(b"h" * 32), "credentials": [self.key.id],
                 "until": self.w.now + 30}
        self.g.connector.sync({"offer": offer})
        self.g.connector.sync({"offer": dict(offer, job="b" * 32)})
        late = tc.envelope(self.cfg, "connector_answer", {
            "job": "a" * 32, "credential_id": self.key.id, "authenticator_data": canon.b64u_encode(b"x" * 38),
            "signature": canon.b64u_encode(b"s" * 70)}, clock=lambda: self.w.now)
        self.assertEqual(self.g.connector.answer_op(late)["reason"], "record_replaced")

    def test_only_an_operator_device_reaches_it_and_the_page_never_offers_a_job(self):
        for peer in ("100.64.0.1", "100.64.0.9"):
            conn = PageConn(self.page, peer)
            self.assertEqual(tc.Api(self.cfg, conn=lambda c=conn: c).poll(True)["error"], "operator_device_only")
        line = canon.canonical({"v": 1, "op": "connector/sync", "body": {"offer": None}}) + b"\n"
        self.assertEqual(self.g.handle_line(line, WEB_UID)["reason"], "not_eligible")
        self.assertEqual(web.CONNECTOR_NAME_RE, ac.NAME_RE)


class Enrolment(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "connectors.json"
        self.enterContext(mock.patch.object(ac.os, "geteuid", return_value=0))
        read = av.read_checked
        self.enterContext(mock.patch.object(av, "read_checked", lambda p, _root, n: read(p, os.getuid(), n)))
        self.enterContext(mock.patch("builtins.print"))

    def enrol(self, *argv, answer="y"):
        return ac.enrol(list(argv), path=str(self.path), confirm=lambda _q: answer, now=time.time)

    def test_the_line_the_connector_prints_enrols_it_and_remove_takes_it_away(self):
        cfg = connector_config(self.root / "laptop")
        line = tc.enrolment_line(cfg["name"], tc.public_spki(cfg["key"])).split()
        self.assertEqual(self.enrol("--enrol", *line, answer="n"), 1)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.enrol("--enrol", *line), 0)
        self.assertEqual(ac.load_connectors(self.path.read_bytes()), {"laptop": tc.public_spki(cfg["key"])})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.enrol("--remove", "other"), 2)
        self.assertEqual(self.enrol("--remove", "laptop"), 0)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
