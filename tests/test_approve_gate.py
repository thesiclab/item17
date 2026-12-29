"""The approval service's request half (adapt/approve_gate.py): parking, the window, tiers, begin and finish, one
touch for a batch, cancel, and the strict state file. The real executor, the real verifier and real software keys;
deliveries run inline. The socket itself is tests/test_approve_socket.py.
"""

from __future__ import annotations

import hashlib
import os
import unittest
from unittest import mock
from types import SimpleNamespace

from adapt import approve_gate as ag
from adapt import approve_gate_exec as gx
from common import approve_canon as canon
from common import approve_enroll as enroll
from common import approve_verify as av
from common import doors
from tests.helpers import quiet_log
from tests.test_approve_gate_exec import PHRASE, FakeEnroll, World
from tests.test_approve_verify import NOW, b64u, envelope, master_envelope

DOOR, OTHER_DOOR, OPERATOR = 20001, 20002, 20003


ROW_TIERS = {"reports-read": "free", "reports-window": "window", "reports-create": "touch",
             "reports-archive": "touch", "reports-change": "touch"}


def decide_msg(row, h="ab" * 32, *, approval=None, caller="session:operator", summary="POST /reports"):
    return {"v": 1, "op": "decide", "row": row, "tier": ROW_TIERS[row], "args_sha256": h,
            "caller": caller, "approval": approval, "summary": summary}


class Base(unittest.TestCase):
    def setUp(self):
        self.w = World(self)
        self.enterContext(mock.patch.object(gx.operator_wire, "lock_up"))
        self.fe = FakeEnroll()
        for name in ("master_check", "master_spend", "master_status"):
            self.enterContext(mock.patch.object(enroll, name, getattr(self.fe, name)))
        self.state_path = os.path.join(self.w.root, "state.json")
        self.rows = dict(ROW_TIERS)
        self.rules = {}
        self.exact = "/reports"
        self.g = self.gate()

    def catalog(self):
        rows = [SimpleNamespace(id=name, tier=tier, methods=("POST",), path="/reports", exact=self.exact,
                                rules=self.rules.get(name))
                for name, tier in self.rows.items()]
        return {"reports": SimpleNamespace(rows=rows, tier_rows=lambda: [
            {"id": r.id, "area": "door reports", "action": r.id, "what": "POST /reports", "tier": r.tier,
             "fixed": False, "set_by": "operator", "count_14d": None, "history": []} for r in rows])}

    def gate(self):
        return ag.Gate(self.w.ex, {"rp_id": self.w.ex.cfg["rp_id"], "window_s": 28800, "request_life_s": 7200,
                                   "max_pending": 50},
                       state_path=self.state_path, door_uids={DOOR, OTHER_DOOR}, operator_uid=OPERATOR,
                       clock=lambda: self.w.now, spawn=lambda fn, *a: fn(*a), log=quiet_log("approve"),
                       catalog=self.catalog)

    def op(self, op, body=None, uid=OPERATOR):
        line = canon.canonical({"v": 1, "op": op, "body": {} if body is None else body}) + b"\n"
        return self.g.handle_line(line, uid)

    def door(self, msg, uid=DOOR):
        return self.g.handle_line(canon.canonical(msg) + b"\n", uid)

    def ok(self, a):
        self.assertIsNot(a.get("ok"), False, a)
        return a

    def refused(self, reason, a):
        self.assertEqual((a.get("ok"), a.get("reason")), (False, reason), a)

    def approve(self, rid, key=None, uid=0):
        """A signer begins the request and finishes it with a touch of `key` over the record it was given."""
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, uid))["record_b64u"]))
        return self.op("finish", {"request": rid, "assertion": (key or self.w.key).assert_record(rec)}, uid)

    def state(self, rid):
        return self.g.requests[rid]["state"]


class WindowAndLockUp(Base):
    def test_open_the_window_then_lock_up(self):
        a = self.ok(self.op("window/begin"))
        self.assertEqual(self.ok(self.op("window/begin"))["request"], a["request"])     # one at a time
        self.assertEqual(self.ok(self.approve(a["request"]))["state"], "sending")
        self.assertEqual(self.state(a["request"]), "done")
        st = self.ok(self.op("state"))
        self.assertEqual(st["window"]["not_after"], NOW + 28800)
        self.ok(self.op("lock_up"))
        self.assertIsNone(self.ok(self.op("state"))["window"])

    def test_the_signer_socket_takes_no_recovery_phrase(self):
        # the phrase only enrols a key, at the terminal: a signer cannot open the window or loosen a row with it
        rid = self.ok(self.op("window/begin"))["request"]
        self.ok(self.op("begin", {"request": rid}, 0))
        self.refused("bad_shape", self.op("finish", {"request": rid, "master": PHRASE}, 0))
        self.assertEqual(self.state(rid), "begun")
        self.assertFalse(any(c[0] == "master_check" for c in self.fe.calls))
        self.assertIsNone(self.ok(self.op("state"))["window"])

    def test_no_renewal_is_queued_while_the_window_is_open(self):
        self.ok(self.approve(self.ok(self.op("window/begin"))["request"]))
        a = self.ok(self.op("window/begin"))
        self.assertEqual((a.get("request"), a["window_until"]), (None, NOW + 28800))
        self.assertFalse([r for r in self.g.requests.values() if r["state"] in ag.LIVE])
        # one left from before the window opened is never in a touch's batch while the window is open
        done_rid, done = next(iter(self.g.requests.items()))
        self.g.requests["q20300102120001-" + done_rid[-8:]] = dict(done, state="posted", record=None)
        self.assertEqual(self.ok(self.op("pending"))["batch"], [])

    def test_a_window_item_waits_only_while_the_window_is_closed(self):
        def waiting():
            pending = [r["request"] for r in self.ok(self.op("pending"))["pending"]]
            self.assertEqual(pending, [c["id"] for c in self.ok(self.op("reviews"))["reviews"]])
            return set(pending)

        item = self.door(decide_msg("reports-window"))["request"]
        touch = self.door(decide_msg("reports-create"))["request"]
        root = self.ok(self.op("root/ask", {"action": "example-run", "args_sha256": "ab" * 32,
                                            "summary": ["run it"]}, 0))["request"]
        opener = self.ok(self.op("window/begin"))["request"]
        self.assertEqual(waiting(), {item, touch, root, opener})
        self.ok(self.approve(opener))
        self.assertEqual(waiting(), {touch, root})       # what still needs an approval stays
        self.ok(self.op("lock_up"))
        self.assertEqual(waiting(), {item, touch, root})

    def test_a_request_begun_before_lock_up_cannot_finish_after_it(self):
        rid = self.ok(self.op("window/begin"))["request"]
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        self.ok(self.op("lock_up"))
        self.w.now = NOW + 5
        self.ok(self.op("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)}, 0))
        self.assertEqual((self.state(rid), self.g.requests[rid]["result"]), ("refused", "expired"))

    def test_requests_expire(self):
        rid = self.ok(self.op("window/begin"))["request"]
        self.w.now = NOW + 7200
        self.g.tick()
        self.assertEqual(self.state(rid), "expired")
        self.refused("not_eligible", self.op("begin", {"request": rid}, 0))
        self.w.now = NOW + 7200 + 7 * 86400 + 1
        self.g.tick()
        self.assertNotIn(rid, self.g.requests)


class SasMode(Base):
    def setUp(self):
        super().setUp()
        self.published = {"on": False, "until": None}
        self.enterContext(mock.patch.object(ag.sas_status, "operator_status", side_effect=self.active_status))
        self.enterContext(mock.patch.object(ag.sas_status, "read_status", side_effect=lambda:
                          mock.Mock(mode="sas", generation=11) if self.active_status()["on"] else None))

    def active_status(self):
        if self.published["on"] and self.w.now >= self.published["until"]:
            return {"on": False, "until": None}
        return self.published

    def test_window_and_sas_expire_independently(self):
        self.ok(self.approve(self.op("window/begin")["request"]))
        self.start(minutes=5)
        self.assertEqual(self.door(decide_msg("reports-create"))["verdict"], "needs_touch")
        self.w.now += 5 * 60
        self.assertFalse(self.op("sas/status")["on"])
        self.assertEqual(self.door(decide_msg("reports-window"))["verdict"], "allow")
        self.w.now = NOW + 28800 - 60
        self.start(minutes=5)
        self.w.now += 60
        self.assertTrue(self.op("sas/status")["on"])
        self.assertEqual(self.door(decide_msg("reports-window"))["verdict"], "needs_window")

    def start(self, *, minutes=60):
        self.published = {"on": True, "until": self.w.now + minutes * 60}

    def test_only_the_operator_can_queue_sas_on(self):
        signer = 20004
        self.g.signer_uids |= {signer}
        for uid in (signer, 0):
            with self.subTest(uid=uid):
                self.refused("not_eligible", self.op("sas/begin", uid=uid))
        self.assertEqual(self.op("pending", uid=signer)["pending"], [])
        rid = self.ok(self.op("sas/begin"))["request"]
        self.assertEqual(self.op("pending", uid=signer)["pending"][0]["request"], rid)
        self.assertIn("record_b64u", self.ok(self.op("begin", {"request": rid}, uid=signer)))

    def test_phone_approval_starts_sas_and_status_reports_the_lease(self):
        self.assertEqual(self.op("sas/status"), {"v": 1, "ok": True, "on": False, "until": None,
                                                "min_minutes": 5, "default_minutes": 60, "max_minutes": 240})
        begin = self.ok(self.op("sas/begin", {"minutes": 90}))
        rid = begin["request"]
        self.assertEqual(self.ok(self.op("pending"))["pending"][0]["kind"], "sas-on")
        rec = canon.parse_canonical(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        self.assertEqual(rec["kind"], "sas-on")
        self.assertEqual(rec["subject"]["terms"], {"purpose": "on", "minutes": 90, "generation": None})
        with mock.patch("sasmode.service.start", side_effect=self.start) as start:
            self.ok(self.op("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)}, 0))
            start.assert_called_once_with(minutes=90)
        self.assertEqual(self.state(rid), "done")
        self.assertEqual(self.op("sas/status")["until"], NOW + 90 * 60)
        self.w.now += 1
        self.refused("sas_on", self.op("sas/begin"))
        self.assertEqual(set(self.g.requests), {rid})

    def test_sas_renew_is_operator_only_signed_and_generation_bound(self):
        off = self.op("sas/renew")
        self.refused("sas_off", off)
        self.assertIsNone(off["until"])
        self.start()
        for minutes, reason in ((False, "length_invalid"), (4, "length_below_min"), (241, "length_over_max")):
            self.refused(reason, self.op("sas/renew", {"minutes": minutes}))
        self.refused("not_eligible", self.op("sas/renew", {"minutes": 20}, uid=0))
        already_on = self.op("sas/begin")
        self.refused("sas_on", already_on)
        self.assertEqual(already_on["until"], NOW + 3600)
        request = self.ok(self.op("sas/renew", {"minutes": 20}))["request"]
        rec = canon.parse_canonical(canon.b64u_decode(self.ok(self.op("begin", {"request": request}, 0))["record_b64u"]))
        self.assertEqual(rec["subject"]["terms"], {"purpose": "renew", "minutes": 20, "generation": "b"})
        self.assertIn("Renew Sas Mode for 20 minutes", rec["subject"]["text"])
        with mock.patch("sasmode.service.renew", return_value={"v": 1, "ok": True}) as renew:
            self.ok(self.op("finish", {"request": request, "assertion": self.w.key.assert_record(rec)}, 0))
            renew.assert_called_once_with(ag.sas_lease.Terms("renew", 20, 11))
        self.assertEqual(self.op("status", {"request": request})["line"], "SAS renewed")

    def test_sas_off_is_free_and_does_not_close_the_window(self):
        self.ok(self.approve(self.ok(self.op("window/begin"))["request"]))
        self.start()

        def off():
            self.published = {"on": False, "until": None}

        with mock.patch.object(gx.operator_wire, "off", side_effect=off) as call_off:
            self.assertEqual(self.op("sas/off"), {"v": 1, "ok": True})
            call_off.assert_called_once_with()
        self.assertFalse(self.op("sas/status")["on"])
        self.assertEqual(self.op("state")["window"]["not_after"], NOW + 28800)
        with mock.patch.object(gx.operator_wire, "off", side_effect=FileNotFoundError):
            self.assertEqual(self.op("sas/off"), {"v": 1, "ok": True})
        with mock.patch.object(gx.operator_wire, "off", side_effect=ConnectionRefusedError):
            self.refused("busy", self.op("sas/off"))

    def test_batch_and_recovery_phrase_refused_at_socket_and_executor(self):
        sas = self.ok(self.op("sas/begin"))["request"]
        action = self.door(decide_msg("reports-create"))["request"]
        self.assertEqual(self.op("pending")["batch"], [action])
        rids = [action, sas]
        recs = [canon.parse_canonical(canon.b64u_decode(self.op("begin", {"request": r}, 0)["record_b64u"]))
                for r in rids]
        chals = [av.challenge_of(r) for r in recs]
        assertion = self.w.key.assert_record(None, challenge=av.batch_challenge(chals))
        with mock.patch("sasmode.service.start") as start:
            self.refused("not_eligible", self.op("finish_batch", {"requests": rids, "batch": [b64u(c) for c in chals],
                                                                  "assertion": assertion}, 0))
            self.refused("bad_shape", self.op("finish", {"request": sas, "master": PHRASE}, 0))
            for env in (envelope(recs[1], assertion, batch=chals), master_envelope(recs[1], PHRASE)):
                a = self.w.call({"v": 1, "verb": "gate", "envelope_bytes": len(env)}, env)
                self.assertEqual((a.outcome, a.reason), ("refused", "not_eligible"), a.lines)
            start.assert_not_called()
        self.assertEqual([self.state(r) for r in rids], ["begun", "begun"])
        self.assertFalse(self.fe.calls)

    def test_cards_are_exact_count_new_requests_and_migrate_old_state(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        self.ok(self.approve(rid))
        self.ok(self.door(decide_msg("reports-create", approval=rid)))
        with open(self.state_path, "wb") as f:
            f.write(canon.canonical({"v": 1, "requests": self.g.requests}))  # schema before Sas
        self.g = self.gate()
        self.assertEqual(self.op("status", {"request": rid})["state"], "used")

        short = "Turn Sas Mode on for 60 minutes."
        for i in range(1, 22):
            with self.subTest(request_number=i):
                self.w.now += 1
                a = self.ok(self.op("sas/begin"))
                self.assertEqual(a["card"], "full" if i in (1, 5, 20) else "short")
                self.assertTrue(a["text"].startswith(short))
                if i == 2:
                    self.assertEqual(self.op("sas/begin"), a)  # same subject, same second, one request
                if i in (3, 19):
                    self.g = self.gate()
        with open(self.state_path, "rb") as f:
            self.assertEqual(canon.parse_canonical(f.read())["sas_cards"], {"asked": 21, "full": 3})

    def test_unsaved_request_does_not_consume_the_first_full_card(self):
        with mock.patch.object(self.g, "save", side_effect=OSError):
            self.refused("bad_shape", self.op("sas/begin"))
        self.assertEqual(self.g.requests, {})
        self.assertEqual(self.op("sas/begin")["card"], "full")


class Decisions(Base):
    def test_row_is_current_and_free_does_not_need_a_window(self):
        self.assertEqual(self.door(decide_msg("reports-read"))["verdict"], "allow")
        self.refused("not_eligible", self.door(dict(decide_msg("reports-create"), tier="free")))
        self.rows.pop("reports-create")
        self.refused("not_eligible", self.door(decide_msg("reports-create")))
        self.assertEqual(self.g.requests, {})

    def test_touch_is_bound_to_caller_row_digest_and_spent_once(self):
        msg = decide_msg("reports-create")
        result = self.door(msg)
        self.assertEqual(result["verdict"], "needs_touch")
        rid = result["request"]
        retry = dict(msg, approval=rid)
        self.refused("not_eligible", self.door(retry))
        self.ok(self.approve(rid))
        self.w.now += 1
        self.assertEqual(self.door(msg)["request"], rid)
        for changed in (dict(retry, caller="job:other"), dict(retry, args_sha256="cd" * 32),
                        dict(retry, row="reports-change")):
            self.refused("grant_mismatch", self.door(changed))
        self.refused("grant_mismatch", self.door(retry, uid=OTHER_DOOR))
        self.assertEqual(self.door(retry)["verdict"], "allow")
        self.g = self.gate()
        self.refused("grant_used", self.door(retry))

    def test_lock_up_refuses_granted_touch(self):
        msg = decide_msg("reports-create")
        rid = self.door(msg)["request"]
        self.ok(self.approve(rid))
        self.w.now += 1
        self.ok(self.op("lock_up"))
        self.refused("grant_expired", self.door(dict(msg, approval=rid)))

    def test_window_waits_on_signed_window_not_a_touch_grant(self):
        msg = decide_msg("reports-window")
        result = self.door(msg)
        self.assertEqual(result["verdict"], "needs_window")
        rid = result["request"]
        window = self.op("window/begin")["request"]
        self.assertEqual(result["link"], self.g.link(window))
        self.refused("not_eligible", self.op("begin", {"request": rid}, 0))
        self.ok(self.approve(window))
        self.assertEqual(self.door(msg)["verdict"], "allow")
        self.assertEqual(self.door(dict(msg, approval=rid))["verdict"], "allow")
        self.refused("grant_used", self.door(dict(msg, approval=rid)))
        self.w.now = NOW + 28800
        self.assertEqual(self.door(msg)["verdict"], "needs_window")

    def test_too_many_waiting(self):
        self.g.acfg["max_pending"] = 2
        for i in range(2):
            self.assertEqual(self.door(decide_msg("reports-create", h=f"{i:02x}" * 32))["verdict"], "needs_touch")
        self.refused("rate", self.door(decide_msg("reports-create", h="ff" * 32)))


class RootService(Base):
    DIGEST = "ab" * 32

    def ask(self, uid=0, **over):
        return self.op("root/ask", {"action": "run-script", "args_sha256": self.DIGEST,
                                    "summary": ["Run a script as root", "rotate logs"], **over}, uid)

    def use(self, rid, digest=DIGEST, uid=0):
        return self.op("root/use", {"request": rid, "args_sha256": digest}, uid)

    def test_one_touch_is_spent_once_for_its_digest_only(self):
        rid = self.ok(self.ask())["request"]
        self.refused("not_eligible", self.use(rid))
        self.ok(self.approve(rid))
        self.assertEqual(self.op("status", {"request": rid}, 0)["state"], "ok")
        self.refused("grant_mismatch", self.use(rid, "cd" * 32))
        self.ok(self.use(rid))
        self.refused("grant_used", self.use(rid))
        self.g = self.gate()
        self.refused("grant_used", self.use(rid))

    def test_expiry_and_lock_up_end_it(self):
        rid = self.ok(self.ask())["request"]
        self.ok(self.approve(rid))
        self.w.now += 7200
        self.refused("grant_expired", self.use(rid))
        rid = self.ok(self.ask())["request"]
        self.ok(self.approve(rid))
        self.w.now += 1
        self.ok(self.op("lock_up"))
        self.refused("grant_expired", self.use(rid))

    def test_only_uid_0_may_ask_or_use(self):
        rid = self.ok(self.ask())["request"]
        self.ok(self.approve(rid))
        self.g.signer_uids |= {20005}
        self.g.web_uid = 20006
        for uid in (OPERATOR, DOOR, 20005, 20006, 20007, None):
            with self.subTest(uid=uid):
                self.assertIs(self.ask(uid)["ok"], False)
                self.assertIs(self.use(rid, uid=uid)["ok"], False)
        self.assertEqual(set(self.g.requests), {rid})
        self.ok(self.use(rid))

    def test_a_door_request_is_not_a_root_services(self):
        self.assertIsNone(doors.NAME_RE.fullmatch(av.ROOT_DOOR))
        rid = self.door(decide_msg("reports-create"))["request"]
        self.ok(self.approve(rid))
        self.refused("grant_mismatch", self.use(rid))

    def test_an_open_window_does_not_cover_it_and_it_joins_no_batch(self):
        self.ok(self.approve(self.op("window/begin")["request"]))
        rid = self.ok(self.ask(action="reports-create"))["request"]      # even under the name of a batchable row
        self.refused("not_eligible", self.use(rid))
        self.assertEqual(self.op("pending")["batch"], [])
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        chal = av.challenge_of(rec)
        a = self.w.key.assert_record(None, challenge=av.batch_challenge([chal]))
        self.refused("not_eligible", self.op("finish_batch", {"requests": [rid], "batch": [b64u(chal)],
                                                              "assertion": a}, 0))

    def test_hidden_characters_in_the_summary_are_refused(self):
        self.refused("bad_shape", self.ask(summary=["Run \u202e a script"]))
        self.assertEqual(self.g.requests, {})

    def ask_text(self, text, uid=0, **over):
        return self.ask(uid, **{"text": text, "args_sha256": canon.sha256_hex(text.encode()), **over})

    def test_the_text_shown_is_the_text_signed(self):
        text = "#!/bin/sh\n\techo '<b>é</b>'\n"
        rid = self.ok(self.ask_text(text))["request"]
        self.g = self.gate()                                          # it survives a restart while it waits
        a = self.ok(self.op("begin", {"request": rid}, 0))
        rec = canon.parse(canon.b64u_decode(a["record_b64u"]))
        self.assertEqual(a["text"], text)
        self.assertEqual(rec["subject"]["args_sha256"], canon.sha256_hex(a["text"].encode()))
        self.ok(self.op("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)}, 0))
        self.ok(self.use(rid, canon.sha256_hex(text.encode())))
        plain = self.ok(self.ask())["request"]
        self.assertNotIn("text", self.ok(self.op("begin", {"request": plain}, 0)))

    def test_a_text_that_cannot_be_shown_exactly_is_refused(self):
        self.refused("bad_shape", self.ask_text("echo hi\n", args_sha256=self.DIGEST))
        for text in ("", "echo \u202e hi", "echo\u200b hi", "echo hi\r\n", "\x1b[2K"):
            with self.subTest(text=text):
                self.refused("bad_shape", self.ask_text(text))
        self.refused("bad_shape", self.ask(text=None))
        self.refused("too_big", self.ask_text("é" * (ag.DOC_MAX // 2) + "x"))
        self.assertEqual(self.g.requests, {})
        self.ok(self.ask_text("é" * (ag.DOC_MAX // 2)))

    def test_only_uid_0_may_send_a_long_line(self):
        self.g.signer_uids |= {20005}
        text = "x" * ag.REQUEST_LINE_MAX
        for uid in (OPERATOR, 20005):
            self.refused("too_big", self.ask_text(text, uid))
            self.refused("not_eligible", self.ask_text("short", uid))
        self.assertEqual(self.g.requests, {})
        self.ok(self.ask_text(text))

    def test_the_text_leaves_the_state_file_when_the_request_ends(self):
        def stored(rid):
            with open(self.state_path, "rb") as f:
                return "text" in canon.parse(f.read())["requests"][rid]

        def expire(_rid):
            self.w.now += 7200
            self.g.tick()

        def deny(rid):
            rec = canon.parse(canon.b64u_decode(self.op("begin", {"request": rid}, 0)["record_b64u"]))
            chal = hashlib.sha256(ag.DENY_PREFIX + canon.canonical(rec)).digest()
            self.g.web_uid = WEB
            self.ok(self.op("deny", {"request": rid, "assertion": self.w.key.assert_record(rec, challenge=chal)}, WEB))

        for name, end in (("approve", lambda rid: self.ok(self.approve(rid))), ("deny", deny), ("expiry", expire),
                          ("cancel", lambda rid: self.ok(self.op("cancel", {"request": rid})))):
            with self.subTest(name):
                rid = self.ok(self.ask_text(f"echo {name}\n"))["request"]
                self.assertTrue(stored(rid))
                end(rid)
                self.assertFalse(stored(rid))
                self.assertEqual(self.gate().requests, self.g.requests)

    def test_brackets_in_waiting_texts_never_stop_a_restart(self):
        for c in "[{":
            self.ok(self.ask_text(c * 60000))
        self.assertEqual(self.gate().requests, self.g.requests)


class Finish(Base):
    def test_a_finish_for_another_record_is_refused_before_the_executor(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        self.ok(self.op("begin", {"request": rid}, 0))                       # a new record replaces it
        self.refused("record_replaced", self.op("finish", {"request": rid,
                                                           "assertion": self.w.key.assert_record(rec)}, 0))
        self.assertEqual(self.state(rid), "begun")

    def test_unknown_key_and_unbegun_request(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        self.refused("not_eligible", self.op("finish", {"request": rid, "assertion": {}}, 0))
        self.ok(self.op("begin", {"request": rid}, 0))
        self.refused("bad_shape", self.op("finish", {"request": rid, "assertion": {}}, 0))

    def test_a_desk_proof_needs_a_desk_marker_and_a_desk_key(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        proof = {"kind": "desk", "assertion": self.w.key.assert_record(rec), "desk_sig": b64u(b"s" * 64)}
        self.refused("bad_shape", self.op("finish", {"request": rid, "desk": proof}, 0))
        proof["assertion"] = self.w.key.assert_record(rec, client_extra={"item17_desk": True})
        self.refused("unknown_credential", self.op("finish", {"request": rid, "desk": proof}, 0))

    def test_one_touch_for_the_batch(self):
        rids = [self.door(decide_msg("reports-create", h=f"{i:02x}" * 32))["request"] for i in range(2)]
        rids.append(self.ok(self.op("window/begin"))["request"])
        merge = self.door(decide_msg("reports-archive", h="ee" * 32))["request"]
        self.rows.pop("reports-archive")  # a stale row cannot join a batch
        batch = self.ok(self.op("pending"))["batch"]
        self.assertEqual(sorted(batch), sorted(rids))
        rids = batch
        recs = [canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": r}, 0))["record_b64u"]))
                for r in rids]
        chals = [av.challenge_of(r) for r in recs]
        a = self.w.key.assert_record(None, challenge=av.batch_challenge(chals))
        body = {"requests": rids, "batch": [b64u(c) for c in chals], "assertion": a}
        self.assertEqual(self.ok(self.op("finish_batch", body, 0))["n"], 3)
        self.assertEqual([self.state(r) for r in rids], ["done"] * 3)
        self.ok(self.op("begin", {"request": merge}, 0))
        mrec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": merge}, 0))["record_b64u"]))
        b = self.w.key.assert_record(None, challenge=av.batch_challenge([av.challenge_of(mrec)]))
        self.refused("not_eligible", self.op("finish_batch", {"requests": [merge], "batch": [
            b64u(av.challenge_of(mrec))], "assertion": b}, 0))


class Cancel(Base):
    def test_a_waiting_request_ends_once_and_the_door_sees_refused(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        self.assertEqual(self.ok(self.op("cancel", {"request": rid})),
                         {"v": 1, "ok": True, "request": rid, "state": "refused", "already": False})
        self.assertTrue(self.ok(self.op("cancel", {"request": rid}))["already"])
        self.assertEqual(self.op("status", {"request": rid})["state"], "refused")
        self.assertEqual(self.g.requests[rid]["result"], ag.CANCELLED)

    def test_cancel_after_begin_beats_a_later_approval(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        self.ok(self.op("cancel", {"request": rid}))
        self.refused("not_eligible", self.op("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)},
                                             0))

    def test_an_approval_in_flight_or_done_wins(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        self.ok(self.approve(rid))
        self.refused("not_eligible", self.op("cancel", {"request": rid}))
        self.g.requests[rid]["state"] = "sending"
        self.refused("busy", self.op("cancel", {"request": rid}))

    def test_cancel_all_ends_only_the_listed_waiting_requests(self):
        rids = [self.door(decide_msg("reports-create", h=f"{i:02x}" * 32))["request"] for i in range(3)]
        self.ok(self.approve(rids[2]))
        later = self.door(decide_msg("reports-create", h="ff" * 32))["request"]
        self.assertEqual(self.ok(self.op("cancel/all", {"requests": rids}))["cancelled"], rids[:2])
        self.assertEqual([self.state(r) for r in rids + [later]], ["refused", "refused", "done", "posted"])
        self.refused("bad_shape", self.op("cancel/all", {"requests": []}))


class Reviews(Base):
    def test_cards_come_from_recorded_facts(self):
        a = self.door(decide_msg("reports-create", summary="POST /reports/example?private=x"))
        w = self.ok(self.op("window/begin"))
        cards = self.ok(self.op("reviews"))["reviews"]
        self.assertEqual(cards, sorted([
            {"id": a["request"], "who": "session:operator", "operation": "reports-create: POST /reports",
             "tier": "touch"},
            {"id": w["request"], "who": "approval service", "operation": "Open the 8-hour window", "tier": "touch"}],
            key=lambda c: c["id"]))

    def test_secret_shaped_text_is_redacted_before_it_is_stored_listed_or_signed(self):
        secret = "ghp_" + "A1b2C3d4E5" * 4
        rid = self.door(decide_msg("reports-create", summary="POST /reports/" + secret))["request"]
        card, = self.ok(self.op("reviews"))["reviews"]
        self.assertEqual(card["operation"], "reports-create: POST /reports")
        pending = self.ok(self.op("pending"))
        begun = self.ok(self.op("begin", {"request": rid}, 0))
        rec = canon.parse(canon.b64u_decode(begun["record_b64u"]))
        self.assertEqual(rec["subject"]["summary"], ["POST /reports", "session:operator"])
        with open(self.state_path, "rb") as f:
            stored = f.read()
        for out in (canon.canonical(pending), canon.canonical(begun), canon.canonical(rec), stored):
            self.assertNotIn(secret.encode(), out)

    def summary(self, rid):
        begun = self.ok(self.op("begin", {"request": rid}, 0))
        return canon.parse(canon.b64u_decode(begun["record_b64u"]))["subject"]["summary"]

    def test_card_names_the_call_and_signs_the_shown_lines(self):
        self.rules["reports-create"] = {"body": {"mcp": {"tools": ["make", "drop"]}}, "show": ["n"]}
        rid = self.door({**decide_msg("reports-create"), "calls": ["make"], "shown": ['n = "Week 3"']})["request"]
        card, = self.ok(self.op("reviews"))["reviews"]
        self.assertEqual(card["operation"], "reports-create: POST /reports: make")
        self.assertEqual(self.summary(rid), ["POST /reports: make", "session:operator", 'n = "Week 3"'])

    def test_card_can_say_that_a_request_holds_an_answer(self):
        self.rules["reports-create"] = {"body": {"mcp": {"tools": ["make"], "answers": True}}}
        line = "answers to a question from the service, not shown"
        rid = self.door({**decide_msg("reports-create"), "calls": ["make"], "shown": [line]})["request"]
        self.assertEqual(self.summary(rid), ["POST /reports: make", "session:operator", line])

    def test_card_shows_the_requests_path_for_a_row_with_more_than_one(self):
        line = 'Path of this request: "/reports/7"'
        ask = {**decide_msg("reports-create"), "shown": [line]}
        self.refused("bad_shape", self.door(ask))
        self.exact = None
        self.assertEqual(self.summary(self.door(ask)["request"]), ["POST /reports", "session:operator", line])

    def test_card_refuses_words_the_row_does_not_allow(self):
        call = {"body": {"mcp": {"tools": ["make"]}}}
        for rules, extra in (
            (call, {"calls": ["other"]}), (call, {"calls": ["make", "other"]}), (call, {"calls": "make"}),
            (call, {"calls": [["make"]]}), (None, {"calls": ["make"]}), ({"body": "any"}, {"calls": ["make"]}),
            (call, {"shown": ["n = 1"]}), (None, {"shown": ["n = 1"]}),
            *(({**call, "show": ["n"]}, {"shown": shown}) for shown in (
                "n = 1", [1], [""], ["a\nb"], ["\u202e"], ["\u00e9"], ["x" * 301], ["x"] * 11)),
        ):
            self.rules["reports-create"] = rules
            with self.subTest(rules=rules, extra=extra):
                self.refused("bad_shape", self.door({**decide_msg("reports-create"), **extra}))
        self.assertEqual(self.ok(self.op("reviews"))["reviews"], [])

    def test_the_largest_card_can_be_approved(self):
        names = [f"tool-{i:03}" for i in range(200)]
        self.rules["reports-create"] = {"body": {"graphql": {"query": names}}, "show": ["n"]}
        rid = self.door({**decide_msg("reports-create"), "calls": names, "shown": ["\\" * 300] * 10})["request"]
        title, *_ = lines = self.summary(rid)
        self.assertEqual(len(lines), 12)
        self.assertTrue(title.endswith("... (200 in all)") and len(title) <= 300, title)
        self.ok(self.approve(rid))
        self.assertEqual(self.door(decide_msg("reports-create", approval=rid))["verdict"], "allow")

    def test_with_the_window_open_window_items_are_not_cards(self):
        self.door(decide_msg("reports-window"))
        self.ok(self.approve(self.ok(self.op("window/begin"))["request"]))
        self.assertEqual(self.ok(self.op("reviews"))["reviews"], [])

    def test_approvers_lists_labels_only(self):
        a = self.ok(self.op("approvers"))["approvers"]
        self.assertEqual({x["label"] for x in a}, {"phone", "yubikey"})
        self.assertEqual(set(a[0]), {"id", "label", "kind"})


class StateFile(Base):
    def test_requests_survive_a_restart_and_the_file_is_checked(self):
        rid = self.door(decide_msg("reports-create"))["request"]
        self.assertEqual(os.stat(self.state_path).st_mode & 0o777, 0o600)
        self.assertEqual(self.gate().requests[rid]["state"], "posted")
        with open(self.state_path, "rb") as f:
            doc = canon.parse(f.read())
        for bad in (dict(doc, extra=1), {"v": 1, "requests": {"q1": {}}},
                    {"v": 1, "requests": {rid: dict(doc["requests"][rid], state="perhaps")}}):
            with self.subTest(bad=bad):
                with open(self.state_path, "wb") as f:
                    f.write(canon.canonical(bad))
                with self.assertRaises(ValueError):
                    self.gate()
        os.chmod(self.state_path, 0o644)
        with self.assertRaises(ValueError):
            self.gate()

    def test_a_door_user_may_not_be_the_operator(self):
        with self.assertRaises(ValueError):
            ag.Gate(self.w.ex, self.g.acfg, state_path=self.state_path, door_uids={OPERATOR}, operator_uid=OPERATOR)

    def test_the_operator_may_not_be_a_signer(self):
        with self.assertRaises(ValueError):
            ag.Gate(self.w.ex, self.g.acfg, state_path=self.state_path, operator_uid=OPERATOR,
                    signer_uids={OPERATOR})
        ag.Gate(self.w.ex, self.g.acfg, state_path=self.state_path, operator_uid=0)    # root keeps both roles

    def test_the_file_never_grows_past_what_a_restart_reads(self):
        with mock.patch.object(ag, "STATE_MAX", 6000):
            for i in range(30):                         # ended history is forgotten oldest first to make room
                rid = self.door(decide_msg("reports-create", h=f"{i:02x}" * 32))["request"]
                self.ok(self.op("cancel", {"request": rid}))
                self.w.now += 1
            self.assertLessEqual(os.path.getsize(self.state_path), 6000)
            self.assertEqual(self.gate().requests, self.g.requests)
            live = 0
            for i in range(30, 90):                     # waiting ones alone: refused before the limit
                a = self.door(decide_msg("reports-create", h=f"{i:02x}" * 32))
                if a.get("ok") is False:
                    self.assertEqual(a["reason"], "rate")
                    break
                live += 1
            else:
                self.fail("never refused")
            self.assertLessEqual(os.path.getsize(self.state_path), 6000)
            self.assertEqual(len(self.gate().requests), len(self.g.requests))
            self.assertEqual(sum(r["state"] in ag.LIVE for r in self.g.requests.values()), live)


WEB = 20004


class Deny(Base):
    """A signed Deny from the approval page (the web role): the exact live record, a passkey, and it holds."""

    def gate(self):
        g = super().gate()
        g.web_uid = WEB
        return g

    def begun(self, rid):
        return canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, WEB))["record_b64u"]))

    def deny(self, rid, rec, key=None):
        chal = hashlib.sha256(ag.DENY_PREFIX + canon.canonical(rec)).digest()
        return self.op("deny", {"request": rid, "assertion": (key or self.w.key).assert_record(rec, challenge=chal)},
                       WEB)

    def test_signed_denial_applies_until_expiry(self):
        msg = decide_msg("reports-change")
        rid = self.door(msg)["request"]
        self.assertEqual(self.ok(self.deny(rid, self.begun(rid)))["state"], "refused")
        self.refused("not_eligible", self.door(msg))
        self.refused("not_eligible", self.door(dict(msg, approval=rid)))
        self.assertEqual(self.door(dict(msg, args_sha256="cd" * 32))["verdict"], "needs_touch")
        self.w.now = NOW + 7200
        self.assertEqual(self.door(msg)["verdict"], "needs_touch")

    def test_signed_denial_stops_an_approved_root_request_for_the_same_digest(self):
        ask = {"action": "run-script", "args_sha256": "ab" * 32, "summary": ["Run a script as root"]}
        approved = self.ok(self.op("root/ask", ask, 0))["request"]
        self.w.now += 1
        denied = self.ok(self.op("root/ask", ask, 0))["request"]
        self.assertNotEqual(approved, denied)
        self.ok(self.approve(approved))
        self.ok(self.deny(denied, self.begun(denied)))
        self.assertEqual(self.state(approved), "done")
        with mock.patch.object(self.g, "call", wraps=self.g.call) as call:
            a = self.op("root/use", {"request": approved, "args_sha256": "ab" * 32}, 0)
        self.refused("not_eligible", a)
        call.assert_not_called()

    def test_an_approval_assertion_is_not_a_deny_and_a_deny_needs_a_begun_record(self):
        rid = self.door(decide_msg("reports-change"))["request"]
        self.refused("not_eligible", self.deny(rid, {"v": 2}))
        rec = self.begun(rid)
        self.refused("record_replaced", self.op("deny", {"request": rid, "assertion": self.w.key.assert_record(rec)},
                                                WEB))
        self.assertEqual(self.state(rid), "begun")
        self.refused("not_eligible", self.op("deny", {"request": rid, "assertion": {}}))        # not the operator's op
        self.ok(self.deny(rid, rec))
        self.refused("not_eligible", self.deny(rid, rec))

    def test_the_page_role_has_its_own_ops_and_never_a_desk_proof(self):
        rid = self.door(decide_msg("reports-change"))["request"]
        self.ok(self.op("reviews", uid=WEB))
        self.refused("not_eligible", self.op("sas/begin", uid=WEB))
        self.refused("desk_only", self.op("finish", {"request": rid, "desk": {}}, WEB))
        with self.assertRaises(ValueError):
            ag.Gate(self.w.ex, {"rp_id": "x.example", "window_s": 1, "request_life_s": 1, "max_pending": 1},
                    state_path=self.state_path, door_uids={DOOR}, operator_uid=OPERATOR, web_uid=DOOR)

if __name__ == "__main__":
    unittest.main()
