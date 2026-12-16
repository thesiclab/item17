"""The laptop executor and its gate half (adapt/approve_exec.py, adapt/approve_gate_exec.py): window, lock up,
grants, tier changes, keys and the recovery phrase.

Real WebAuthn assertions (the software authenticator of tests/test_approve_verify.py), the real verifier, the real
laptop tier list. The enrolment module is faked here (its own tests are tests/test_approve_enroll.py); these tests
pin what the executor does with its answers.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from adapt import approve_exec as ax
from adapt import approve_gate_exec as gx
from common import approve_canon as canon
from common import approve_enroll as enroll
from common import approve_verify as av
from common import tiers
from tests.test_approve_verify import (HOST, NOW, ORIGIN, RP_ID, SoftAuthenticator, b64u, envelope,
                                       master_envelope)
from tests.test_tiers import seeded

TS = "20300102120000"
PHRASE = "correct horse battery staple"


class Events:
    def __init__(self):
        self.events = []

    def event(self, kind, **fields):
        self.events.append(dict(fields, ev=kind))


class World:
    """One executor: its folders under a temporary root, two enrolled keys, the laptop tier list."""

    keys = None

    def __init__(self, tc: unittest.TestCase):
        if World.keys is None:
            work = tempfile.mkdtemp()
            World.keys = (SoftAuthenticator(work, av.ALG_ES256, "phone"),
                          SoftAuthenticator(work, av.ALG_EDDSA, "yubikey", kind="security-key"))
        self.key, self.key2 = World.keys
        self.root = tempfile.mkdtemp()
        tc.addCleanup(shutil.rmtree, self.root, True)
        self.paths = ax.Paths.site(self.root)
        for d, mode in ((os.path.dirname(self.paths.tiers), 0o755), (self.paths.state, 0o700)):
            os.makedirs(d, exist_ok=True)
            os.chmod(d, mode)
        os.makedirs(os.path.dirname(self.paths.gate_dir), exist_ok=True)
        with open(self.paths.approvers, "wb") as f:
            f.write(canon.canonical({"v": 1, "rp_id": RP_ID, "credentials": [self.key.entry(), self.key2.entry()]}))
        with open(self.paths.tiers, "wb") as f:
            f.write(tiers.dumps(seeded()[0]))
        os.chmod(self.paths.tiers, 0o644)
        self.now = NOW
        self.alerts = []
        self.log = Events()
        self.ex = ax.Executor(self.paths, {"host": HOST, "rp_id": RP_ID, "window_s": 28800, "grant_life_s": 7200},
                              owner=os.geteuid(), clock=lambda: self.now, log=self.log, alert=self.alerts.append)

    def call(self, header, payload=b""):
        return self.ex.call(header, payload)

    def state(self, name):
        return self.ex.state.read(name)


class FakeEnroll:
    def __init__(self):
        self.calls = []
        self.master_refuse = None
        self.new = None

    def parse_new_credential(self, cid, att, cdj, *, challenge, rp_id, origin):
        self.calls.append(("parse", cid, challenge, rp_id, origin))
        return self.new

    def add_credential(self, path, new, label, now, *, enrolled_by):
        self.calls.append(("add", path, new.id, label, enrolled_by))
        return {"id": new.id, "label": label}

    def remove_credential(self, path, target, *, allow_last):
        self.calls.append(("remove", path, target, allow_last))
        return {"id": target, "label": "yubikey"}

    def master_check(self, path, attempts, password, now):
        self.calls.append(("master_check", path, attempts))
        if self.master_refuse:
            raise enroll.EnrollRefused(self.master_refuse)
        if password != PHRASE:
            raise enroll.EnrollRefused("master_wrong")

    def master_spend(self, path, now, what):
        self.calls.append(("master_spend", what))

    def master_status(self, path, attempts, now):
        return enroll.MasterStatus(set=True, created=NOW - 86400, spent_at=None, locked_until=0)


class Base(unittest.TestCase):
    def setUp(self):
        self.w = World(self)
        self.enterContext(mock.patch.object(gx.operator_wire, "lock_up"))
        self.fe = FakeEnroll()
        for name in ("parse_new_credential", "add_credential", "remove_credential", "master_check", "master_spend",
                     "master_status"):
            self.enterContext(mock.patch.object(enroll, name, getattr(self.fe, name)))

    SUBJECTS = {
        "touch": {"action": "github-push", "actions": ["github-push"], "args_sha256": "ab" * 32, "door": "github",
                  "summary": ["push example/repo main", "2 commits"]},
        "window-open": {"window_s": 28800},
        "tier-change": {"row": "headless-claude", "from": "window", "to": "free"},
        "sas-on": {"action": "sas-on", "card": "short", "text": "Sas Mode on: touch YubiKey"},
    }

    def rec(self, kind, **over):
        r = {"v": 2, "kind": kind, "request": None, "host": HOST, "target_credential": None,
             "subject": json.loads(json.dumps(self.SUBJECTS.get(kind))) if kind in self.SUBJECTS else None,
             "issued": NOW - 10, "not_after": NOW + 290, "nonce": os.urandom(16).hex(), "rp_id": RP_ID,
             "origin": ORIGIN}
        r.update(over)
        if r["request"] is None:
            if kind == "key-remove":
                r["request"] = f"q{TS}-" + hashlib.sha256(canon.b64u_decode(r["target_credential"])).hexdigest()[:8]
            else:
                r["request"] = f"q{TS}-" + av.subject_id8(r["subject"])
        return r

    def gate(self, rec, key=None, master=None, new_key=None):
        env = master_envelope(rec, master) if master is not None else \
            envelope(rec, (key or self.w.key).assert_record(rec), new_key=new_key)
        return self.w.call({"v": 1, "verb": "gate", "envelope_bytes": len(env)}, env)

    def call(self, verb, **h):
        return self.w.call({"v": 1, "verb": verb, **h})

    def ok(self, a):
        self.assertEqual(a.outcome, "ok", a.lines)
        self.assertEqual(a.lines[-1], "RESULT - ok test=skip undo=none")
        return a.lines

    def refused(self, reason, a):
        self.assertEqual((a.outcome, a.reason), ("refused", reason), a.lines)
        self.assertTrue(a.lines[0].startswith(f"refused: {reason}"), a.lines)

    def gate_file(self, *names):
        p = os.path.join(self.w.paths.gate_dir, *names)
        if not os.path.exists(p):
            return None
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o644)
        with open(p, "rb") as f:
            return canon.parse_canonical(f.read())

    def state(self):
        return gx.parse_gate_state(self.ok(self.call("gate_state")))

    def nonces(self):
        return self.w.state("used_nonces.json")["nonces"]

    def new_key(self, spki="cd" * 32):
        cid = b64u(b"n" * 32)
        self.fe.new = enroll.NewCredential(id=cid, alg=-7, spki_der=b"x", spki_sha256=spki, aaguid="0" * 32,
                                           be=False, bs=False, kind="security-key")
        subj = {"credential_id": cid, "spki_sha256": "cd" * 32, "label": "spare-key", "enroll_token": "A" * 22}
        nk = {"credential_id": cid, "attestation_object": b64u(b"a" * 300), "client_data_json": b64u(b"{}")}
        return self.rec("key-add", subject=subj), nk


class Window(Base):
    def test_touch_opens_eight_hours_and_lock_up_closes_it_without_a_touch(self):
        lines = self.ok(self.gate(self.rec("window-open")))
        self.assertEqual(lines[0], f"WINDOW open until {NOW + 28800}")
        w = self.gate_file("window.json")
        self.assertEqual((w["opened"], w["not_after"], w["by"], w["proof"]),
                         (NOW, NOW + 28800, "touch:phone", "webauthn"))
        self.assertEqual(w["credential_id"], self.w.key.id)
        self.assertEqual(self.state()["window"]["not_after"], NOW + 28800)
        self.w.now = NOW + 3600
        lines = self.ok(self.call("lock_up", by="chat"))
        self.assertEqual(lines[0], "LOCKED window=closed-now left_s=25200")
        self.assertIsNone(self.gate_file("window.json"))
        self.assertIsNone(self.state()["window"])
        self.assertEqual(self.ok(self.call("lock_up", by="page"))[0], "LOCKED window=was-closed left_s=0")

    def test_reopening_starts_a_new_eight_hours(self):
        self.ok(self.gate(self.rec("window-open")))
        self.w.now = NOW + 100
        self.ok(self.gate(self.rec("window-open", issued=NOW + 90, not_after=NOW + 380)))
        self.assertEqual(self.gate_file("window.json")["not_after"], NOW + 100 + 28800)

    def test_the_window_closes_itself_and_says_so_once(self):
        self.ok(self.gate(self.rec("window-open")))
        self.w.now = NOW + 28800
        st = self.state()
        self.assertIsNone(st["window"])
        self.assertEqual([e["event"] for e in st["events"]], ["window_closed"])
        self.assertEqual(self.state()["events"], [])

    def test_a_longer_window_than_the_config_is_refused(self):
        self.refused("bad_shape", self.gate(self.rec("window-open", subject={"window_s": 12 * 3600})))
        self.assertIsNone(self.gate_file("window.json"))

    def test_a_replayed_open_is_refused(self):
        r = self.rec("window-open")
        env = envelope(r, self.w.key.assert_record(r))
        h = {"v": 1, "verb": "gate", "envelope_bytes": len(env)}
        self.ok(self.w.call(h, env))
        self.refused("nonce_used", self.w.call(h, env))
        self.ok(self.call("lock_up", by="page"))
        self.refused("expired", self.w.call(h, env))
        self.assertIsNone(self.gate_file("window.json"))

    def test_a_forged_gate_folder_is_refused(self):
        self.ok(self.call("gate_state"))
        os.chmod(self.w.paths.gate_dir, 0o777)
        self.addCleanup(os.chmod, self.w.paths.gate_dir, 0o755)
        self.refused("bad_shape", self.gate(self.rec("window-open")))


class SasLifecycle(Base):
    def setUp(self):
        super().setUp()
        self.live = False
        self.enterContext(mock.patch.object(ax.sas_status, "operator_status", side_effect=lambda: {
            "on": self.live, "until": NOW + 3600 if self.live else None,
        }))

    def signed(self, rec, key=None):
        env = envelope(rec, (key or self.w.key).assert_record(rec))
        return {"v": 1, "verb": "gate", "envelope_bytes": len(env)}, env

    def test_failed_start_reports_refusal_and_cannot_replay_the_same_proof(self):
        args = self.signed(self.rec("sas-on"))
        with mock.patch.object(ax.sas_service, "start", side_effect=OSError) as start:
            self.refused("busy", self.w.call(*args))
            self.refused("nonce_used", self.w.call(*args))
            start.assert_called_once_with(minutes=60)

    def test_sas_start_releases_approval_state_and_second_signed_request_cannot_renew(self):
        rec, rec2 = self.rec("sas-on"), self.rec("sas-on", issued=NOW - 9)
        first, second = self.signed(rec), self.signed(rec2, self.w.key2)
        starting, checked = threading.Event(), threading.Event()
        verify = self.w.ex._verify

        def verifying(env, *args):
            v = verify(env, *args)
            if v.record["nonce"] == rec2["nonce"]:
                checked.set()
            return v

        def start(*, minutes):
            # State writers other than the Sas transitions still run while systemd starts Sas.
            self.ok(self.call("gate_state"))
            starting.set()
            if not checked.wait(2):
                raise AssertionError("the second signer never reached verification")
            self.live = True

        with mock.patch.object(av, "LOCK_WAIT_S", 0), mock.patch.object(self.w.ex, "_verify", verifying), \
                mock.patch.object(ax.sas_service, "start", side_effect=start) as service, ThreadPoolExecutor(2) as pool:
            a = pool.submit(self.w.call, *first)
            self.assertTrue(starting.wait(2))
            b = pool.submit(self.w.call, *second)
            self.ok(a.result(timeout=3))
            self.refused("sas_on", b.result(timeout=3))
            service.assert_called_once_with(minutes=60)
        self.assertEqual(set(self.nonces()), {rec["nonce"]})

    def test_lock_up_revokes_an_in_flight_sas_approval_before_it_starts(self):
        args = self.signed(self.rec("sas-on"))
        verified, continue_to_commit = threading.Event(), threading.Event()
        verify = self.w.ex._verify

        def delayed(*args):
            v = verify(*args)
            verified.set()
            if not continue_to_commit.wait(2):
                raise AssertionError("Lock up did not finish")
            return v

        with mock.patch.object(self.w.ex, "_verify", delayed), mock.patch.object(ax.sas_service, "start") as start, \
                ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.w.call, *args)
            try:
                self.assertTrue(verified.wait(2))
                self.ok(self.call("lock_up", by="terminal"))
            finally:
                continue_to_commit.set()
            self.refused("expired", pending.result(timeout=2))
            start.assert_not_called()


class Grants(Base):
    def test_touch_writes_a_single_use_grant(self):
        r = self.rec("touch")
        self.assertEqual(self.ok(self.gate(r))[0], f"GRANT {r['request']} github-push")
        g = self.gate_file("grants", r["request"] + ".json")
        self.assertEqual((g["action"], g["args_sha256"], g["door"], g["used"], g["not_after"]),
                         ("github-push", "ab" * 32, "github", None, NOW + 7200))
        self.assertEqual(self.state()["grants_live"], 1)
        self.refused("grant_mismatch", self.call("grant_use", request=r["request"], args_sha256="cd" * 32))
        self.ok(self.call("grant_use", request=r["request"], args_sha256="ab" * 32))
        self.assertEqual(self.gate_file("grants", r["request"] + ".json")["used"], NOW)
        self.refused("grant_used", self.call("grant_use", request=r["request"], args_sha256="ab" * 32))
        self.assertEqual(self.state()["grants_live"], 0)

    def test_expired_and_unknown_grants(self):
        r = self.rec("touch")
        self.ok(self.gate(r))
        self.w.now = NOW + 7200
        self.refused("grant_expired", self.call("grant_use", request=r["request"], args_sha256="ab" * 32))
        self.refused("not_eligible", self.call("grant_use", request=f"q{TS}-00000000", args_sha256="ab" * 32))

    def test_a_touch_that_matched_a_fixed_or_unknown_row_never_shares_a_touch(self):
        # the named row is an ordinary Touch row; another row the call matched is fixed (or not in the list)
        for extra in ("github-pr-merge", "no-such-row"):
            with self.subTest(extra=extra):
                plain = self.rec("touch", subject=dict(self.SUBJECTS["touch"], summary=["plain push"]))
                mixed = self.rec("touch", subject=dict(self.SUBJECTS["touch"], actions=["github-push", extra],
                                                       summary=["push and merge"]))
                chals = [av.challenge_of(plain), av.challenge_of(mixed)]
                a = self.w.key.assert_record(None, challenge=av.batch_challenge(chals))
                env = envelope(mixed, a, batch=chals)
                self.refused("fixed_row", self.w.call({"v": 1, "verb": "gate", "envelope_bytes": len(env)}, env))
                self.assertIsNone(self.gate_file("grants", mixed["request"] + ".json"))
                env = envelope(plain, a, batch=chals)
                self.ok(self.w.call({"v": 1, "verb": "gate", "envelope_bytes": len(env)}, env))

    def test_grants_are_pruned_a_week_after(self):
        r = self.rec("touch")
        self.ok(self.gate(r))
        self.w.now = NOW + 7200 + 7 * 86400 + 1
        self.state()
        self.assertIsNone(self.gate_file("grants", r["request"] + ".json"))


class Lockup(Base):
    """Lock up ends every approval made before it: a grant at spend, the live count, every kind at commit, and a
    request begun before it and finished after."""

    def lock_up(self, by="chat"):
        self.ok(self.call("lock_up", by=by))
        return self.gate_file("lockup.json")["at"]

    def put_marker(self, doc=None, mode=0o644, raw=None):
        p = os.path.join(self.w.paths.gate_dir, "lockup.json")
        with open(p, "wb") as f:
            f.write(raw if raw is not None else canon.canonical(doc))
        os.chmod(p, mode)

    def test_no_sas_mode_installed_is_fine(self):
        self.ok(self.gate(self.rec("window-open")))
        with mock.patch.object(gx.operator_wire, "lock_up", side_effect=FileNotFoundError):
            self.assertEqual(self.lock_up(), NOW)
        self.assertIsNone(self.gate_file("window.json"))

    def test_sas_mode_that_does_not_answer_still_locks_up_and_says_so(self):
        g = self.rec("touch")
        self.ok(self.gate(g))
        self.ok(self.gate(self.rec("window-open")))
        with mock.patch.object(gx.operator_wire, "lock_up", side_effect=ConnectionRefusedError):
            self.refused("busy", self.call("lock_up", by="chat"))
        self.assertEqual(self.gate_file("lockup.json")["at"], NOW)
        self.assertIsNone(self.gate_file("window.json"))
        self.w.now = NOW + 5
        self.refused("grant_expired", self.call("grant_use", request=g["request"], args_sha256="ab" * 32))

    def test_marker_write_failure_still_closes_window_and_sas_mode(self):
        self.ok(self.gate(self.rec("window-open")))
        write = self.w.ex._pub_atomic

        def fail_marker(path, data):
            if os.path.basename(path) == "lockup.json":
                raise OSError("no space left")
            return write(path, data)

        with mock.patch.object(self.w.ex, "_pub_atomic", fail_marker), \
                mock.patch.object(gx.operator_wire, "lock_up") as sas_off:
            a = self.call("lock_up", by="chat")
        self.refused("bad_shape", a)
        self.assertIn("lock up could not write its marker", a.lines[0])
        self.assertIsNone(self.gate_file("window.json"))
        sas_off.assert_called_once_with()

    def test_backward_clock_does_not_lower_cutoff(self):
        self.assertEqual(self.lock_up(), NOW)
        self.w.now -= 10
        self.assertEqual(self.lock_up(), NOW)

    def test_a_grant_made_before_the_lock_up_is_refused_and_left_unspent(self):
        r = self.rec("touch")
        self.ok(self.gate(r))
        self.w.now = NOW + 5
        self.assertEqual(self.lock_up(), NOW + 5)
        self.w.now = NOW + 10
        self.refused("grant_expired", self.call("grant_use", request=r["request"], args_sha256="ab" * 32))
        self.assertIsNone(self.gate_file("grants", r["request"] + ".json")["used"])
        ev = [e for e in self.w.log.events if e["ev"] == "exec_grant_refused"]
        self.assertEqual([(e["request"], e["why"]) for e in ev], [(r["request"], "lockup")])

    def test_the_same_second_counts_as_before(self):
        r = self.rec("touch")
        self.ok(self.gate(r))                        # granted = NOW
        self.assertEqual(self.lock_up(), NOW)        # the same second: the order is unknown
        self.refused("grant_expired", self.call("grant_use", request=r["request"], args_sha256="ab" * 32))

    def test_a_touch_made_after_the_lock_up_still_works(self):
        self.lock_up()
        r = self.rec("touch", issued=NOW + 1, not_after=NOW + 300)
        self.w.now = NOW + 2
        self.ok(self.gate(r))
        self.w.now = NOW + 3
        self.ok(self.call("grant_use", request=r["request"], args_sha256="ab" * 32))

    def test_a_malformed_marker_refuses_the_spend_and_spends_nothing(self):
        r = self.rec("touch")
        self.ok(self.gate(r))
        for doc, mode, raw in ((None, 0o644, b'{"v":1,"at":'), ({"v": 1, "at": NOW, "by": "chat"}, 0o666, None),
                               ({"v": 1, "at": str(NOW), "by": "chat"}, 0o644, None),
                               ({"v": 1, "at": None, "by": "chat"}, 0o644, None),
                               ({"v": 1, "at": True, "by": "chat"}, 0o644, None),
                               (None, 0o644, b"null"), (None, 0o644, b"true")):
            with self.subTest(raw=raw, mode=oct(mode), doc=doc):
                self.put_marker(doc, mode, raw)
                self.refused("bad_shape", self.call("grant_use", request=r["request"], args_sha256="ab" * 32))
        p = os.path.join(self.w.paths.gate_dir, "lockup.json")
        os.unlink(p)
        os.symlink(os.path.join("grants", r["request"] + ".json"), p)
        self.refused("bad_shape", self.call("grant_use", request=r["request"], args_sha256="ab" * 32))
        self.assertIsNone(self.gate_file("grants", r["request"] + ".json")["used"])

    def test_the_live_count_does_not_count_grants_from_before_the_lock_up(self):
        r = self.rec("touch")
        self.ok(self.gate(r))
        self.assertEqual(self.state()["grants_live"], 1)
        self.w.now = NOW + 5
        self.lock_up()
        self.w.now = NOW + 10
        self.assertEqual(self.state()["grants_live"], 0)

    def test_every_kind_issued_at_or_before_the_lock_up_is_refused_at_commit(self):
        self.lock_up()
        ka, nk = self.new_key()
        for r, kw in ((self.rec("touch"), {}), (self.rec("window-open"), {}), (self.rec("tier-change"), {}),
                      (ka, {"new_key": nk}), (self.rec("key-remove", target_credential=self.w.key2.id), {})):
            with self.subTest(kind=r["kind"]):
                self.refused("expired", self.gate(r, **kw))
        self.assertEqual(self.nonces(), {})
        self.refused("expired", self.gate(ka, master=PHRASE))
        self.assertNotIn(("master_spend", "key-add"), self.fe.calls)

    def test_lock_up_revokes_before_it_waits_for_sas_mode(self):
        g = self.rec("touch")
        self.ok(self.gate(g))
        self.ok(self.gate(self.rec("window-open")))
        self.w.now = NOW + 5
        seen = {}

        def sas_off():
            # while Sas Mode is being turned off: the marker is down, the window gone, the state lock free
            seen["marker"] = self.gate_file("lockup.json")
            seen["window"] = self.gate_file("window.json")
            seen["spend"] = self.call("grant_use", request=g["request"], args_sha256="ab" * 32)

        with mock.patch.object(gx.operator_wire, "lock_up", side_effect=sas_off):
            self.ok(self.call("lock_up", by="chat"))
        self.assertEqual(seen["marker"]["at"], NOW + 5)
        self.assertIsNone(seen["window"])
        self.refused("grant_expired", seen["spend"])

    def test_state_shows_a_window_the_lock_up_ended_as_closed(self):
        # a lock up that stopped after its marker, before it removed window.json: the doors see it closed, so must
        # the operator
        self.ok(self.gate(self.rec("window-open")))
        self.w.now = NOW + 5
        self.put_marker({"v": 1, "at": NOW + 5, "by": "chat"})
        st = self.state()
        self.assertIsNone(st["window"])
        self.assertEqual([(e["event"], e["why"]) for e in st["events"]], [("window_closed", "lockup")])
        self.assertIsNone(self.gate_file("window.json"))


class TierChanges(Base):
    def row(self, rid):
        return tiers.row(tiers.read(self.w.paths.tiers, os.getuid()), rid)

    def test_status(self):
        self.assertEqual(self.ok(self.call("tier_status"))[0], "TIER_EDIT 1")

    def test_loosen_with_a_touch(self):
        r = self.rec("tier-change")
        self.assertEqual(self.ok(self.gate(r))[0], "TIER headless-claude window -> free")
        row = self.row("headless-claude")
        self.assertEqual((row["tier"], row["set_by"]), ("free", "touch:phone"))
        self.assertEqual(row["history"][-1]["record_sha256"], canon.sha256_hex(canon.canonical(r)))

    def test_a_fixed_row_is_refused_before_the_nonce(self):
        r = self.rec("tier-change", subject={"row": "github-pr-merge", "from": "touch", "to": "window"})
        self.refused("fixed_row", self.gate(r))
        self.assertEqual(self.nonces(), {})
        self.assertEqual(self.row("github-pr-merge")["tier"], "touch")

    def test_a_moved_row_and_an_unknown_row(self):
        self.refused("tier_moved", self.gate(self.rec("tier-change", subject={
            "row": "headless-claude", "from": "touch", "to": "free"})))
        self.refused("not_eligible", self.gate(self.rec("tier-change", subject={
            "row": "no-such-row", "from": "touch", "to": "free"})))
        self.assertEqual(self.nonces(), {})

    def test_compare_source_tier_before_committing_tighten(self):
        self.refused("tier_moved", self.call("tier_tighten", row="headless-claude", to="touch", by="page",
                                             **{"from": "free"}))
        self.assertEqual(self.row("headless-claude")["tier"], "window")

    def test_tighten_is_free_and_loosen_through_tighten_is_refused(self):
        self.assertEqual(self.ok(self.call("tier_tighten", row="headless-claude", to="touch", by="chat"))[0],
                         "TIER headless-claude window -> touch")
        self.assertEqual(self.row("headless-claude")["set_by"], "tighten:chat")
        self.refused("not_loosening", self.call("tier_tighten", row="headless-claude", to="free", by="chat"))
        self.refused("not_eligible", self.call("tier_tighten", row="headless-claude", to="touch", by="chat"))

    def test_a_tier_list_others_can_write_is_refused(self):
        os.chmod(self.w.paths.tiers, 0o666)
        self.refused("bad_shape", self.call("tier_tighten", row="headless-claude", to="touch", by="chat"))


class Keys(Base):
    def test_add_a_key_with_another_key(self):
        r, nk = self.new_key()
        self.assertEqual(self.ok(self.gate(r, new_key=nk))[0], "KEY_ADDED spare-key cdcdcdcd")
        parse = next(c for c in self.fe.calls if c[0] == "parse")
        self.assertEqual(parse[2:], (av.enroll_challenge("A" * 22), RP_ID, ORIGIN))
        self.assertIn(("add", self.w.paths.approvers, nk["credential_id"], "spare-key", "page"), self.fe.calls)
        self.assertIn({"approver_enrolled": 1}, self.w.alerts)

    def test_a_different_key_than_approved_spends_no_nonce(self):
        r, nk = self.new_key(spki="ee" * 32)
        self.refused("key_mismatch", self.gate(r, new_key=nk))
        self.assertEqual(self.nonces(), {})
        self.assertFalse(any(c[0] == "add" for c in self.fe.calls))

    def test_remove_a_key_with_another_key(self):
        r = self.rec("key-remove", target_credential=self.w.key2.id)
        self.assertEqual(self.ok(self.gate(r))[0], "KEY_REMOVED yubikey")
        self.assertIn(("remove", self.w.paths.approvers, self.w.key2.id, False), self.fe.calls)
        self.assertEqual([e["credential_id"] for e in self.w.state("revoked.json")["revoked"]], [self.w.key2.id])
        self.assertIn({"approver_revoked": 1}, self.w.alerts)

    def test_a_key_cannot_remove_itself(self):
        self.refused("last_credential", self.gate(self.rec("key-remove", target_credential=self.w.key.id)))

    def test_the_recovery_phrase_never_removes_a_key(self):
        self.refused("not_eligible", self.gate(self.rec("key-remove", target_credential=self.w.key.id),
                                               master=PHRASE))
        self.assertFalse(any(c[0] in ("remove", "master_check") for c in self.fe.calls))
        self.assertEqual(self.nonces(), {})


class RecoveryPhrase(Base):
    """The phrase is for enrolment only (spec section 4): it enrols a key and approves nothing else."""

    def test_a_right_phrase_enrols_a_key_once_and_alerts(self):
        r, _nk = self.new_key()
        self.assertEqual(self.ok(self.gate(r, master=PHRASE))[0], "KEY_ADDED spare-key cdcdcdcd")
        self.assertIn(("master_spend", "key-add"), self.fe.calls)
        self.assertIn({"master_used": 1}, self.w.alerts)
        self.assertEqual(self.w.state("counters.json")["credentials"], {})

    def test_every_other_kind_is_refused_before_the_phrase_is_tried(self):
        for r in (self.rec("window-open"), self.rec("touch"), self.rec("tier-change"),
                  self.rec("key-remove", target_credential=self.w.key2.id)):
            with self.subTest(kind=r["kind"]):
                self.refused("not_eligible", self.gate(r, master=PHRASE))
        self.assertFalse(any(c[0] in ("master_check", "master_spend") for c in self.fe.calls))
        self.assertEqual(self.nonces(), {})
        self.assertIsNone(self.gate_file("window.json"))
        self.assertEqual(self.state()["grants_live"], 0)

    def test_a_wrong_phrase_alerts_and_spends_nothing(self):
        r, _nk = self.new_key()
        self.refused("master_wrong", self.gate(r, master="wrong guess"))
        self.assertIn({"master_wrong": 1}, self.w.alerts)
        self.assertEqual(self.nonces(), {})
        self.assertFalse(any(c[0] == "add" for c in self.fe.calls))

    def test_a_record_the_commit_refuses_does_not_burn_the_phrase(self):
        r, _nk = self.new_key()
        with self.w.ex.state.locked() as lock:
            self.w.ex.state.write(lock, "used_nonces.json", {"v": 1, "nonces": {r["nonce"]: NOW + 290}})
        self.refused("nonce_used", self.gate(r, master=PHRASE))
        self.assertNotIn(("master_spend", "key-add"), self.fe.calls)
        self.assertFalse(any(c[0] == "add" for c in self.fe.calls))

    def test_a_spend_that_fails_refuses_and_does_nothing(self):
        r, _nk = self.new_key()
        with mock.patch.object(enroll, "master_spend", side_effect=OSError("disk")):
            self.refused("not_eligible", self.gate(r, master=PHRASE))
        self.assertFalse(any(c[0] == "add" for c in self.fe.calls))
        self.assertNotIn({"master_used": 1}, self.w.alerts)

    def test_locked_unset_spent(self):
        for reason in ("master_locked", "master_unset", "master_spent"):
            self.fe.master_refuse = reason
            r, _nk = self.new_key()
            self.refused(reason, self.gate(r, master=PHRASE))
        self.assertEqual(self.nonces(), {})

    def test_state_shows_the_phrase_status_or_null(self):
        self.assertEqual(self.state()["master"]["set"], True)
        with mock.patch.object(enroll, "master_status", side_effect=OSError):
            self.assertIsNone(self.state()["master"])


class Calls(Base):
    def test_header_shapes(self):
        for h in ({"v": 1, "verb": "lock_up", "by": "Not Ok"}, {"v": 1, "verb": "lock_up"},
                  {"v": 1, "verb": "tier_tighten", "row": "x", "to": "sometimes", "by": "chat"},
                  {"v": 1, "verb": "grant_use", "request": "q1", "args_sha256": "ab" * 32},
                  {"v": 2, "verb": "gate_state"}, {"v": 1, "verb": "apply"}, {"verb": "gate_state"}, None):
            with self.subTest(h=h):
                self.refused("bad_shape", self.w.call(h))

    def test_payload_length_and_stray_payload(self):
        r = self.rec("window-open")
        env = envelope(r, self.w.key.assert_record(r))
        self.refused("bad_shape", self.w.call({"v": 1, "verb": "gate", "envelope_bytes": len(env) - 1}, env))
        self.refused("bad_shape", self.w.call({"v": 1, "verb": "gate_state"}, b"x"))
        self.assertEqual(self.nonces(), {})

    def test_an_unexpected_error_approves_nothing(self):
        with mock.patch.object(self.w.ex, "v_gate_state", side_effect=RuntimeError("boom")):
            a = self.call("gate_state")
        self.assertEqual((a.outcome, a.reason, a.error), ("refused", "bad_shape", "RuntimeError"))

    def test_config_is_checked(self):
        cfg = {"host": HOST, "rp_id": RP_ID, "window_s": 28800, "grant_life_s": 7200}
        for over in ({"grant_life_s": 7201}, {"grant_life_s": 10}, {"window_s": 5}, {"host": "Bad Host"},
                     {"rp_id": ""}):
            with self.subTest(over=over), self.assertRaises((ValueError, av.Refused)):
                ax.Executor(self.w.paths, dict(cfg, **over))


class OperatorWire(unittest.TestCase):
    """Lock up's wire to the Sas Mode actor: one line each way, the actor must be the expected uid."""

    def actor(self, answer: bytes):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "approval.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(1)
        got = []

        def serve():
            conn, _ = srv.accept()
            with conn:
                got.append(conn.makefile("rb").readline())
                conn.sendall(answer)

        threading.Thread(target=serve, daemon=True).start()
        return path, got

    def test_off_is_sent_and_must_be_acknowledged(self):
        path, got = self.actor(b'{"v":1,"ok":true}\n')
        gx.operator_wire.lock_up(path, expected_uid=os.geteuid())
        self.assertEqual(json.loads(got[0]), {"v": 1, "op": "off", "body": {}})
        path, _ = self.actor(b'{"v":1,"ok":false}\n')
        with self.assertRaises(ValueError):
            gx.operator_wire.lock_up(path, expected_uid=os.geteuid())

    def test_another_uid_is_never_told_anything(self):
        path, got = self.actor(b'{"v":1,"ok":true}\n')
        with self.assertRaises(PermissionError):
            gx.operator_wire.lock_up(path, expected_uid=os.geteuid() + 1)
        self.assertIn(got, ([], [b""]))         # the server saw at most a closed connection, no request

    def test_no_actor_is_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            gx.operator_wire.lock_up(os.path.join(tempfile.gettempdir(), "no-such-dir-x", "approval.sock"))


if __name__ == "__main__":
    unittest.main()
