"""The approval service's request half (adapt/approve_gate.py): parking, the window, tiers, begin and finish, one
touch for a batch, cancel, and the strict state file. The real executor, the real verifier and real software keys;
deliveries run inline. The socket itself is tests/test_approve_socket.py.
"""

from __future__ import annotations

import hashlib
import os
import unittest
from unittest import mock

from adapt import approve_gate as ag
from adapt import approve_gate_exec as gx
from common import approve_canon as canon
from common import approve_enroll as enroll
from common import approve_verify as av
from common import tiers
from tests.helpers import quiet_log
from tests.test_approve_gate_exec import PHRASE, FakeEnroll, World
from tests.test_approve_verify import NOW, b64u, envelope, master_envelope

DOOR, OTHER_DOOR, OPERATOR = 20001, 20002, 20003


def park_msg(actions, h="ab" * 32, door="github", summary=("open an issue on example/repo",)):
    return {"v": 1, "op": "park", "actions": list(actions), "args_sha256": h, "door": door, "summary": list(summary)}


class Base(unittest.TestCase):
    def setUp(self):
        self.w = World(self)
        self.enterContext(mock.patch.object(gx.operator_wire, "lock_up"))
        self.fe = FakeEnroll()
        for name in ("master_check", "master_spend", "master_status"):
            self.enterContext(mock.patch.object(enroll, name, getattr(self.fe, name)))
        self.state_path = os.path.join(self.w.root, "state.json")
        self.g = self.gate()

    def gate(self):
        return ag.Gate(self.w.ex, {"rp_id": self.w.ex.cfg["rp_id"], "window_s": 28800, "request_life_s": 7200,
                                   "max_pending": 50},
                       state_path=self.state_path, door_uids={DOOR, OTHER_DOOR}, operator_uid=OPERATOR,
                       clock=lambda: self.w.now, spawn=lambda fn, *a: fn(*a), log=quiet_log("approve"))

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
        rid2 = self.ok(self.op("tier/begin", {"v": 2, "row": "route-write", "from": "touch",
                                              "to": "window"}))["request"]
        for r in (rid, rid2):
            self.ok(self.op("begin", {"request": r}, 0))
            self.refused("bad_shape", self.op("finish", {"request": r, "master": PHRASE}, 0))
            self.assertEqual(self.state(r), "begun")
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
        self.enterContext(mock.patch.object(ag.sas_status, "operator_status", side_effect=lambda: self.published))
        self.enterContext(mock.patch.object(ag.sas_status, "read_status", side_effect=lambda:
                          mock.Mock(mode="sas", generation=11) if self.published["on"] else None))

    def start(self, *, minutes=60):
        self.published = {"on": True, "until": self.w.now + minutes * 60}

    def test_only_the_operator_can_queue_sas_on(self):
        signer = 20004
        self.g.signer_uids |= {signer}
        with mock.patch.object(ag.sas_ceremony, "enabled", return_value=False):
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

    def test_missing_sas_tier_refuses_without_creating_a_request(self):
        doc = tiers.read(self.w.paths.tiers, os.geteuid())
        with open(self.w.paths.tiers, "wb") as f:
            f.write(tiers.dumps(dict(doc, rows=[r for r in doc["rows"] if r["id"] != "sas-on"])))
        self.refused("not_eligible", self.op("sas/begin"))
        self.assertEqual(self.g.requests, {})

    def test_batch_and_recovery_phrase_refused_at_socket_and_executor(self):
        sas = self.ok(self.op("sas/begin"))["request"]
        action = self.door(park_msg(["github-issue"]))["request"]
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
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.ok(self.approve(rid))
        self.ok(self.door({"v": 1, "op": "use", "request": rid, "args_sha256": "ab" * 32}))
        with open(self.state_path, "wb") as f:
            f.write(canon.canonical({"v": 1, "requests": self.g.requests}))  # schema before Sas
        self.g = self.gate()
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid})["state"], "used")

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


class TierChanges(Base):
    def row(self, rid):
        return tiers.row(tiers.read(self.w.paths.tiers, os.getuid()), rid)

    def test_the_list_without_history(self):
        a = self.ok(self.op("tiers"))
        self.assertEqual(a["tier_edit"], 1)
        r = next(x for x in a["rows"] if x["id"] == "github-pr-merge")
        self.assertEqual((r["tier"], r["fixed"], r["last_change"]), ("touch", True, None))
        self.assertNotIn("history", r)

    def test_loosen_is_a_request_tighten_is_immediate(self):
        a = self.ok(self.op("tier/begin", {"v": 2, "row": "route-write", "from": "touch", "to": "window"}))
        self.assertEqual(self.row("route-write")["tier"], "touch")
        b = self.ok(self.op("begin", {"request": a["request"]}, 0))
        self.assertEqual(b["gate"]["row"]["id"], "route-write")
        self.ok(self.approve(a["request"]))
        self.assertEqual(self.row("route-write")["tier"], "window")
        self.assertEqual(self.ok(self.op("tier/begin", {"v": 2, "row": "route-write", "from": "window",
                                                        "to": "touch"}))["line"], "TIER route-write window -> touch")
        self.assertEqual(self.row("route-write")["set_by"], "tighten:terminal")

    def test_stale_selection_neither_changes_policy_nor_queues_a_request(self):
        self.refused("tier_moved", self.op("tier/begin", {"v": 2, "row": "route-write", "from": "free",
                                                          "to": "window"}))
        self.assertEqual(self.g.requests, {})
        self.assertEqual(self.row("route-write")["tier"], "touch")

    def test_fixed_rows_and_unknown_rows_are_refused_at_once(self):
        self.refused("fixed_row", self.op("tier/begin", {"v": 2, "row": "sas-on", "from": "touch", "to": "free"}))
        self.refused("not_eligible", self.op("tier/begin", {"v": 2, "row": "no-such", "from": "touch", "to": "free"}))
        self.refused("bad_shape", self.op("tier/begin", {"row": "route-write", "to": "free"}))


class Park(Base):
    def test_free_runs_window_parks_until_open_touch_needs_its_own(self):
        self.assertEqual(self.door(park_msg(["github-read"])), {"v": 1, "verdict": "run", "tier": "free"})
        a = self.door(park_msg(["headless-claude"]))
        self.assertEqual((a["verdict"], a["tier"], a["reason"]), ("park", "window", "window_closed"))
        self.assertEqual(self.door({"v": 1, "op": "status", "request": a["request"]}), {"v": 1, "state": "parked"})
        self.refused("window_closed", self.door({"v": 1, "op": "use", "request": a["request"],
                                                "args_sha256": "ab" * 32}))
        self.ok(self.approve(self.ok(self.op("window/begin"))["request"]))
        self.assertEqual(self.door({"v": 1, "op": "status", "request": a["request"]}), {"v": 1, "state": "window"})
        self.assertEqual(self.door({"v": 1, "op": "use", "request": a["request"], "args_sha256": "ab" * 32}),
                         {"v": 1, "ok": True})
        self.assertEqual(self.door(park_msg(["headless-claude"], h="cd" * 32)),
                         {"v": 1, "verdict": "run", "tier": "window"})
        t = self.door(park_msg(["github-issue"]))
        self.assertEqual((t["verdict"], t["tier"], t["reason"]), ("park", "touch", "touch"))

    def test_a_touch_writes_a_grant_the_door_spends_once(self):
        a = self.door(park_msg(["github-issue"]))
        rid = a["request"]
        self.assertEqual(a["link"], f"https://{self.w.ex.cfg['rp_id']}/r/{rid}")
        self.ok(self.approve(rid))
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid}), {"v": 1, "state": "granted"})
        self.refused("grant_mismatch", self.door({"v": 1, "op": "use", "request": rid, "args_sha256": "cd" * 32}))
        self.assertEqual(self.door({"v": 1, "op": "use", "request": rid, "args_sha256": "ab" * 32}),
                         {"v": 1, "ok": True})
        self.refused("grant_used", self.door({"v": 1, "op": "use", "request": rid, "args_sha256": "ab" * 32}))
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid}), {"v": 1, "state": "used"})

    def test_github_merge_retry_finds_and_spends_the_same_approval(self):
        msg = park_msg(["github-pr-merge"])
        rid = self.door(msg)["request"]
        self.w.now += 1
        self.assertEqual(self.door(msg)["request"], rid)
        other = self.door(park_msg(["github-pr-merge"], h="cd" * 32))["request"]
        self.assertNotEqual(other, rid)
        self.ok(self.approve(rid))
        self.w.now += 1
        self.assertEqual(self.door(msg)["request"], rid)
        use = {"v": 1, "op": "use", "request": rid, "args_sha256": msg["args_sha256"]}
        self.assertEqual(self.door(use), {"v": 1, "ok": True})
        self.refused("grant_used", self.door(use))

    def test_a_grant_is_bound_to_the_door_that_parked_it(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.ok(self.approve(rid))
        for msg in ({"v": 1, "op": "status", "request": rid}, {"v": 1, "op": "use", "request": rid,
                                                               "args_sha256": "ab" * 32}):
            self.refused("not_eligible", self.door(msg, uid=OTHER_DOOR))
        self.assertEqual(self.door({"v": 1, "op": "cancel", "request": rid}, uid=OTHER_DOOR),
                         {"v": 1, "ok": False, "reason": "not_eligible"})
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid}), {"v": 1, "state": "granted"})

    def test_lock_up_expires_a_granted_request(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.ok(self.approve(rid))
        self.w.now = NOW + 5
        self.ok(self.op("lock_up"))
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid}), {"v": 1, "state": "expired"})
        self.refused("grant_expired", self.door({"v": 1, "op": "use", "request": rid, "args_sha256": "ab" * 32}))

    def test_the_strictest_matched_row_wins_and_unknown_is_touch(self):
        a = self.door(park_msg(["github-read", "github-push"]))
        self.assertEqual((a["tier"], self.g.requests[a["request"]]["subject"]["action"]), ("touch", "github-push"))
        b = self.door(park_msg(["github-read", "no-such-row"], h="cd" * 32))
        self.assertEqual((b["tier"], b["reason"]), ("touch", "not_in_catalog"))

    def test_a_window_item_waits_on_the_window_request_not_a_touch_of_its_own(self):
        a = self.door(park_msg(["headless-claude"]))
        win = [rid for rid, r in self.g.requests.items() if r["kind"] == "window-open"]
        self.assertEqual(len(win), 1)
        self.assertEqual(a["link"], self.g.link(win[0]))
        self.refused("not_eligible", self.op("begin", {"request": a["request"]}, 0))
        self.assertNotIn(a["request"], self.ok(self.op("pending"))["batch"])
        self.ok(self.approve(win[0]))
        self.assertEqual(self.door({"v": 1, "op": "status", "request": a["request"]}), {"v": 1, "state": "window"})
        self.assertEqual(self.door({"v": 1, "op": "use", "request": a["request"], "args_sha256": "ab" * 32}),
                         {"v": 1, "ok": True})

    def test_a_call_that_matched_a_fixed_row_never_joins_a_batch(self):
        # the named row is the ordinary Touch row github-issue; the merge row is fixed
        a = self.door(park_msg(["github-issue", "github-pr-merge"]))
        subj = self.g.requests[a["request"]]["subject"]
        self.assertEqual((subj["action"], subj["actions"]), ("github-issue", ["github-issue", "github-pr-merge"]))
        plain = self.door(park_msg(["github-issue"], h="cd" * 32))["request"]
        self.assertEqual(self.ok(self.op("pending"))["batch"], [plain])
        rids = [a["request"], plain]
        recs = [canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": r}, 0))["record_b64u"]))
                for r in rids]
        self.assertEqual(recs[0]["subject"]["actions"], ["github-issue", "github-pr-merge"])
        chals = [av.challenge_of(r) for r in recs]
        b = self.w.key.assert_record(None, challenge=av.batch_challenge(chals))
        self.refused("not_eligible", self.op("finish_batch", {"requests": rids, "batch": [b64u(c) for c in chals],
                                                              "assertion": b}, 0))
        self.assertEqual([self.state(r) for r in rids], ["begun", "begun"])

    def test_window_recheck_covers_every_matched_row(self):
        a = self.door(park_msg(["headless-claude"]))
        self.ok(self.approve(self.ok(self.op("window/begin"))["request"]))
        self.g.requests[a["request"]]["actions"] = ["headless-claude", "github-push"]
        self.refused("window_closed", self.door({"v": 1, "op": "use", "request": a["request"],
                                                "args_sha256": "ab" * 32}))

    def test_a_door_cancels_its_own_parked_action(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.assertEqual(self.door({"v": 1, "op": "cancel", "request": rid}), {"v": 1, "ok": True})
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid}), {"v": 1, "state": "refused"})
        self.refused("not_eligible", self.op("begin", {"request": rid}, 0))

    def test_shapes(self):
        for msg in (dict(park_msg(["github-issue"]), extra=1), park_msg(["Bad Row"]), park_msg([]),
                    park_msg(["github-issue"], h="x"), park_msg(["github-issue"], door="Bad Door"),
                    park_msg(["github-issue"], summary=()), park_msg(["a"] * 9), {"v": 1, "op": "nope"},
                    {"v": 2, "op": "park"}):
            with self.subTest(msg=msg):
                self.refused("bad_shape", self.door(msg))
        self.assertEqual(self.g.requests, {})

    def test_too_many_waiting(self):
        self.g.acfg["max_pending"] = 2
        for i in range(2):
            self.assertEqual(self.door(park_msg(["github-issue"], h=f"{i:02x}" * 32))["verdict"], "park")
        self.refused("rate", self.door(park_msg(["github-issue"], h="ff" * 32)))


class Finish(Base):
    def test_a_finish_for_another_record_is_refused_before_the_executor(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        self.ok(self.op("begin", {"request": rid}, 0))                       # a new record replaces it
        self.refused("record_replaced", self.op("finish", {"request": rid,
                                                           "assertion": self.w.key.assert_record(rec)}, 0))
        self.assertEqual(self.state(rid), "begun")

    def test_unknown_key_and_unbegun_request(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.refused("not_eligible", self.op("finish", {"request": rid, "assertion": {}}, 0))
        self.ok(self.op("begin", {"request": rid}, 0))
        self.refused("bad_shape", self.op("finish", {"request": rid, "assertion": {}}, 0))

    def test_a_desk_proof_needs_a_desk_marker_and_a_desk_key(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        proof = {"kind": "desk", "assertion": self.w.key.assert_record(rec), "desk_sig": b64u(b"s" * 64)}
        self.refused("bad_shape", self.op("finish", {"request": rid, "desk": proof}, 0))
        proof["assertion"] = self.w.key.assert_record(rec, client_extra={"item17_desk": True})
        self.refused("unknown_credential", self.op("finish", {"request": rid, "desk": proof}, 0))

    def test_one_touch_for_the_batch(self):
        rids = [self.door(park_msg(["github-issue"], h=f"{i:02x}" * 32))["request"] for i in range(2)]
        rids.append(self.ok(self.op("window/begin"))["request"])
        merge = self.door(park_msg(["github-pr-merge"], h="ee" * 32))["request"]
        batch = self.ok(self.op("pending"))["batch"]
        self.assertEqual(sorted(batch), sorted(rids))                            # never the fixed merge row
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
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.assertEqual(self.ok(self.op("cancel", {"request": rid})),
                         {"v": 1, "ok": True, "request": rid, "state": "refused", "already": False})
        self.assertTrue(self.ok(self.op("cancel", {"request": rid}))["already"])
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid}), {"v": 1, "state": "refused"})
        self.assertEqual(self.g.requests[rid]["result"], ag.CANCELLED)

    def test_cancel_after_begin_beats_a_later_approval(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        rec = canon.parse(canon.b64u_decode(self.ok(self.op("begin", {"request": rid}, 0))["record_b64u"]))
        self.ok(self.op("cancel", {"request": rid}))
        self.refused("not_eligible", self.op("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)},
                                             0))

    def test_an_approval_in_flight_or_done_wins(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
        self.ok(self.approve(rid))
        self.refused("not_eligible", self.op("cancel", {"request": rid}))
        self.g.requests[rid]["state"] = "sending"
        self.refused("busy", self.op("cancel", {"request": rid}))

    def test_cancel_all_ends_only_the_listed_waiting_requests(self):
        rids = [self.door(park_msg(["github-issue"], h=f"{i:02x}" * 32))["request"] for i in range(3)]
        self.ok(self.approve(rids[2]))
        later = self.door(park_msg(["github-issue"], h="ff" * 32))["request"]
        self.assertEqual(self.ok(self.op("cancel/all", {"requests": rids}))["cancelled"], rids[:2])
        self.assertEqual([self.state(r) for r in rids + [later]], ["refused", "refused", "done", "posted"])
        self.refused("bad_shape", self.op("cancel/all", {"requests": []}))


class Reviews(Base):
    def test_cards_come_from_recorded_facts(self):
        a = self.door(park_msg(["github-issue"], summary=("open an issue on example/repo", "title: x")))
        w = self.ok(self.op("window/begin"))
        with mock.patch.object(ag.pwd, "getpwuid", lambda uid: mock.Mock(pw_name="gate")):
            cards = self.ok(self.op("reviews"))["reviews"]
        self.assertEqual(cards, sorted([
            {"id": a["request"], "who": "gate", "operation": "github-issue: open an issue on example/repo",
             "tier": "touch"},
            {"id": w["request"], "who": "approval service", "operation": "Open the 8-hour window", "tier": "touch"}],
            key=lambda c: c["id"]))

    def test_secret_shaped_text_is_redacted_before_it_is_stored_listed_or_signed(self):
        secret = "ghp_" + "A1b2C3d4E5" * 4
        rid = self.door(park_msg(["github-issue"], summary=("token " + secret, "open an issue")))["request"]
        card, = self.ok(self.op("reviews"))["reviews"]
        self.assertEqual(card["operation"], "github-issue: [redacted]")
        pending = self.ok(self.op("pending"))
        begun = self.ok(self.op("begin", {"request": rid}, 0))
        rec = canon.parse(canon.b64u_decode(begun["record_b64u"]))
        self.assertEqual(rec["subject"]["summary"], ["[redacted]", "open an issue"])
        with open(self.state_path, "rb") as f:
            stored = f.read()
        for out in (canon.canonical(pending), canon.canonical(begun), canon.canonical(rec), stored):
            self.assertNotIn(secret.encode(), out)

    def test_with_the_window_open_window_items_are_not_cards(self):
        self.door(park_msg(["headless-claude"]))
        self.ok(self.approve(self.ok(self.op("window/begin"))["request"]))
        self.assertEqual(self.ok(self.op("reviews"))["reviews"], [])

    def test_approvers_lists_labels_only(self):
        a = self.ok(self.op("approvers"))["approvers"]
        self.assertEqual({x["label"] for x in a}, {"phone", "yubikey"})
        self.assertEqual(set(a[0]), {"id", "label", "kind"})


class StateFile(Base):
    def test_requests_survive_a_restart_and_the_file_is_checked(self):
        rid = self.door(park_msg(["github-issue"]))["request"]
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
                rid = self.door(park_msg(["github-issue"], h=f"{i:02x}" * 32))["request"]
                self.ok(self.op("cancel", {"request": rid}))
                self.w.now += 1
            self.assertLessEqual(os.path.getsize(self.state_path), 6000)
            self.assertEqual(self.gate().requests, self.g.requests)
            live = 0
            for i in range(30, 90):                     # waiting ones alone: refused before the limit
                a = self.door(park_msg(["github-issue"], h=f"{i:02x}" * 32))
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

    def test_a_denied_call_stays_refused_even_after_its_row_moves_to_free(self):
        msg = park_msg(["route-write"])
        rid = self.door(msg)["request"]
        self.assertEqual(self.ok(self.deny(rid, self.begun(rid)))["state"], "refused")
        self.assertEqual((self.state(rid), self.g.requests[rid]["result"]), ("refused", ag.DENIED))
        self.assertEqual(self.door({"v": 1, "op": "status", "request": rid}), {"v": 1, "state": "refused"})
        self.refused("not_eligible", self.door({"v": 1, "op": "use", "request": rid, "args_sha256": "ab" * 32}))
        loosen = self.ok(self.op("tier/begin", {"v": 2, "row": "route-write", "from": "touch", "to": "free"}))
        self.ok(self.approve(loosen["request"]))
        self.assertEqual(self.door(msg), {"v": 1, "verdict": "refused", "reason": "operator_denied"})
        self.assertEqual(self.door(park_msg(["route-write"], h="cd" * 32)), {"v": 1, "verdict": "run", "tier": "free"})
        self.assertEqual(self.door(msg, uid=OTHER_DOOR), {"v": 1, "verdict": "run", "tier": "free"})
        self.w.now = NOW + 7200                      # only the denied request's life ends the veto
        self.assertEqual(self.door(msg), {"v": 1, "verdict": "run", "tier": "free"})

    def test_an_approval_assertion_is_not_a_deny_and_a_deny_needs_a_begun_record(self):
        rid = self.door(park_msg(["route-write"]))["request"]
        self.refused("not_eligible", self.deny(rid, {"v": 2}))
        rec = self.begun(rid)
        self.refused("record_replaced", self.op("deny", {"request": rid, "assertion": self.w.key.assert_record(rec)},
                                                WEB))
        self.assertEqual(self.state(rid), "begun")
        self.refused("not_eligible", self.op("deny", {"request": rid, "assertion": {}}))        # not the operator's op
        self.ok(self.deny(rid, rec))
        self.refused("not_eligible", self.deny(rid, rec))

    def test_the_page_role_has_its_own_ops_and_never_a_desk_proof(self):
        rid = self.door(park_msg(["route-write"]))["request"]
        self.ok(self.op("reviews", uid=WEB))
        self.refused("not_eligible", self.op("sas/begin", uid=WEB))
        self.refused("desk_only", self.op("finish", {"request": rid, "desk": {}}, WEB))
        with self.assertRaises(ValueError):
            ag.Gate(self.w.ex, {"rp_id": "x.example", "window_s": 1, "request_life_s": 1, "max_pending": 1},
                    state_path=self.state_path, door_uids={DOOR}, operator_uid=OPERATOR, web_uid=DOOR)

    def test_cards_never_name_a_repository(self):
        for path, want in (("POST /repos/some-owner/some-repo/pulls/12/merge?x=1#y", "POST /repos/*/*/pulls/*/merge"),
                           ("GET /orgs/an-org/users/a-user/commits/ABCDef0/checks/123",
                            "GET /orgs/*/users/*/commits/*/checks/*"),
                           ("open an issue", "open an issue")):
            self.assertEqual(ag.mask_path(path), want)
        self.door(park_msg(["route-write"], summary=("POST /repos/some-owner/some-repo/issues",)))
        card, = self.ok(self.op("reviews"))["reviews"]
        self.assertEqual(card["operation"], "route-write: POST /repos/*/*/issues")


if __name__ == "__main__":
    unittest.main()
