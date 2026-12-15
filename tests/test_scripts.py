"""Offline integration of the review queue, approval door, and executor client."""

import io
import os
import tempfile
import unittest
from pathlib import Path

from adapt import run_wire as wire, scripts
from common import approve_canon as canon, config, door, script_lint
from common.log import Log
from jobs.script_review import review

NOW = 1767225600
RECEIPT = "11111111-1111-4111-8111-111111111111"
REQUEST = "q20260101000000-01234567"
LINK = "https://example.com/review/" + REQUEST
VERDICT = {"verdict": "pass", "risk": "low", "what": ["No changes."], "findings": [],
           "root_exec": [], "plan_covers_installs": True, "undo_reviewed": True}


class ScriptsQueue(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.site = config.loads('schema = 1\n[site]\nname = "host1"\n[scripts]\nenabled = true\n')
        self.names = {key: str(self.root / leaf) for key, leaf in (
            ("RUN_REQUESTS", "requests"), ("RUN_INBOX", "commands"), ("RUN_REVIEW_PUB", "pub"))}
        self.names["RUN_REVIEW_USER"] = "job-script-review"
        self.now = NOW
        self.approval_state = "parked"
        self.approval_tier = "touch"
        self.park_error = self.use_error = self.lose_apply_reply = False
        self.keep_refused = False
        self.run_state = "done"
        self.blocked = False
        self.plan_lines = [wire.PLAN_BEGIN, "No changes.", wire.PLAN_END]
        self.checks = "CHECKS 1 0 0"
        self.calls = []
        self.notices = []
        for leaf in ("requests", "commands", "pub", "queue", "review-state", "adapter-state"):
            (self.root / leaf).mkdir()
        self.log = Log("scripts-test", stream=io.StringIO())
        self.cfg = review.Config(self.site, {}, str(self.root / "review-state"), str(self.root / "queue"),
                                 str(self.root / "pub"), str(self.root / "fw"), str(self.root / "job-diffs"),
                                 clock=lambda: self.now, log=self.log)
        self.worker = self.reopen()

    def reopen(self):
        return scripts.Scripts(self.site, self.root / "adapter-state", names=self.names, clock=lambda: self.now,
                               local=self, approval=self, notify=self.notices.append, operator_uid=os.geteuid(),
                               reviewer_uid=os.geteuid(), log=self.log)

    def submit(self, verdict=VERDICT):
        disk = review.noop_bundle(created=self.now, site=self.site)
        script_lint.bind_snapshot(disk, self.root / "queue" / RECEIPT)
        self.bid = canon.sha256_hex(disk["bundle.json"])
        self.assertEqual(review.run_claude(self.cfg, lambda *_: (verdict, "claude-test")), 0)
        self.att = self.root / "pub" / "reviews" / (self.bid + ".json")
        self.stamp = canon.sha256_hex(self.att.read_bytes())

    def call(self, verb, **header):
        self.calls.append((verb, header))
        run = header.get("run", "-")
        if verb in ("plan", "check"):
            sha = canon.sha256_hex(("\n".join(self.plan_lines) + "\n").encode())
            prefix = []
            if verb == "plan":
                facts = {"bundle": self.bid, "plan": sha, "reviews": [self.stamp], "fw_tar": None, "orig": None}
                prefix = ["BIND " + canon.canonical(facts).decode()]
            return wire.Reply(run, "ok", prefix + ["PLAN_SHA256 " + sha, *self.plan_lines, self.checks])
        if verb == "apply":
            if self.lose_apply_reply:
                raise wire.WireError("executor transport unavailable")
            return wire.Reply(run, "started", [])
        if verb == "keep":
            if self.keep_refused:
                return wire.Reply(run, "refused", ["refused: busy"])
            self.run_state = "kept"
            self.blocked = False
            return wire.Reply(run, "ok", [])
        if verb == "status":
            lines = [f"BLOCKED {run}"] if self.blocked else []
            return wire.Reply(run, "ok", lines + [f"STATE {run} {self.run_state} {header['offset']}"])
        self.fail(f"unexpected verb {verb}")

    def park(self, door_name, actions, digest, summary):
        self.calls.append(("park", (door_name, actions, digest, summary)))
        if self.park_error:
            raise door.ParkUnavailable("reply lost")
        if self.approval_tier == "free":
            return {"verdict": "run", "tier": "free"}
        return {"verdict": "park", "tier": self.approval_tier, "request": REQUEST, "link": LINK}

    def status(self, request):
        self.calls.append(("approval status", request))
        return {"state": self.approval_state}

    def use(self, request, digest):
        self.calls.append(("use", (request, digest)))
        if self.use_error:
            raise door.ParkRefused("grant_mismatch")
        return {"ok": True}

    def published(self):
        (p,) = (p for p in (self.root / "requests").glob("r*.json") if wire.RUN_RE.fullmatch(p.stem))
        return canon.parse_canonical(p.read_bytes())

    def verbs(self):
        return [verb for verb, _ in self.calls]

    def test_one_touch_is_bound_to_the_published_review_and_plan(self):
        self.submit()
        self.worker.tick()
        self.worker.tick()
        row = self.published()
        assert row["binding"] is not None
        want = wire.binding("apply", row["binding"] | {"run": row["run"]})
        self.assertEqual(row["link"], LINK)
        self.assertEqual(row["plan"], self.plan_lines)
        self.assertEqual(row["binding"]["reviews"], [self.stamp])
        _, (name, actions, digest, summary) = self.calls[1]
        self.assertEqual((name, actions, digest), ("scripts", ["root-script-run"], want))
        self.assertIn("No changes.", summary)
        self.assertEqual(self.verbs(), ["plan", "park"])
        self.approval_state = "granted"
        self.worker.tick()
        self.worker.tick()
        self.assertEqual(self.calls[3:5], [("use", (REQUEST, want)),
                                          ("apply", {"run": row["run"], "request": REQUEST})])
        self.assertEqual(self.published()["state"], "done")
        self.assertIn("script_approval_waiting", self.notices[0]["counts"])

    def test_edited_snapshot_does_not_consume_grant(self):
        self.submit()
        self.worker.tick()
        self.worker.tick()
        path = self.root / "pub" / "bundles" / self.bid / "script.sh"
        path.chmod(0o644)
        path.write_bytes(b"# edited\n")
        self.approval_state = "granted"
        self.worker.tick()
        self.assertEqual(self.published()["state"], "refused")
        self.assertEqual(self.verbs(), ["plan", "park", "approval status"])

    def test_failed_review_does_not_plan(self):
        self.submit(dict(VERDICT, verdict="fail"))
        self.worker.tick()
        self.assertEqual(self.calls, [])
        self.assertIn("script_not_eligible", self.notices[0]["counts"])

    def test_failed_checks_do_not_park(self):
        self.submit()
        self.checks = "CHECKS 0 1 0"
        self.worker.tick()
        self.worker.tick()
        self.assertEqual(self.verbs(), ["plan"])
        self.assertIn("script_not_eligible", self.notices[0]["counts"])

    def test_lower_tier_does_not_run(self):
        self.submit()
        self.approval_tier = "free"
        self.worker.tick()
        self.worker.tick()
        self.assertEqual(self.published()["reason"], "approval tier refused")
        self.assertEqual(self.verbs(), ["plan", "park"])

    def test_expired_plan_never_consumes_grant(self):
        self.submit()
        self.worker.tick()
        self.worker.tick()
        self.now += scripts.PLAN_AGE
        self.approval_state = "granted"
        self.worker.tick()
        self.assertEqual(self.published()["state"], "expired")
        self.assertEqual(self.verbs(), ["plan", "park"])

    def test_lost_park_reply_is_not_reparked_after_restart(self):
        self.submit()
        self.park_error = True
        self.worker.tick()
        self.worker.tick()
        self.reopen().tick()
        self.assertEqual(self.published()["state"], "unknown")
        self.assertEqual(self.verbs(), ["plan", "park"])

    def test_refused_grant_is_not_delivered(self):
        self.submit()
        self.worker.tick()
        self.worker.tick()
        self.approval_state = "granted"
        self.use_error = True
        self.worker.tick()
        self.assertEqual(self.published()["reason"], "grant_mismatch")
        self.assertEqual(self.verbs(), ["plan", "park", "approval status", "use"])

    def test_lost_apply_reply_recovers_by_status_after_restart(self):
        self.submit()
        self.worker.tick()
        self.worker.tick()
        self.approval_state = "granted"
        self.lose_apply_reply = True
        self.worker.tick()
        self.reopen().tick()
        self.assertEqual(self.verbs(), ["plan", "park", "approval status", "use", "apply", "status"])
        self.assertEqual(self.published()["state"], "done")

    def test_refused_keep_can_be_requested_again_without_auto_retry(self):
        self.submit()
        self.worker.tick()
        self.worker.tick()
        self.run_state, self.blocked, self.approval_state = "test_failed", True, "granted"
        self.worker.tick()
        self.worker.tick()
        run = self.published()["run"]
        self.assertEqual(self.published()["blocked"], run)
        self.approval_tier, self.keep_refused = "free", True
        self.worker.command(RECEIPT, "keep", run)
        self.worker.tick()
        self.keep_refused = False
        self.worker.tick()
        self.assertEqual(self.verbs().count("keep"), 1)
        self.assertEqual(self.published()["state"], "test_failed")
        self.worker.command("22222222-2222-4222-8222-222222222222", "keep", run)
        self.worker.tick()
        self.assertEqual(self.published()["state"], "kept")
        self.assertEqual(self.verbs().count("keep"), 2)

    def test_a_command_directory_does_not_stop_the_queue(self):
        self.submit(dict(VERDICT, verdict="fail"))
        inbox = self.root / "commands"
        bogus = [inbox / f"{i:08x}-0000-4000-8000-000000000000.json" for i in range(20)]
        for path in bogus:
            path.mkdir()
        next_receipt = "22222222-2222-4222-8222-222222222222"
        command = inbox / (next_receipt + ".json")
        scripts.write_json(command, {"verb": "check", "id": self.bid}, 0o640)
        self.worker.tick()
        self.worker.tick()
        report = lambda rid: canon.parse_canonical((self.root / "requests" / (rid + ".json")).read_bytes())
        self.assertEqual(report(bogus[0].stem)["state"], "refused")
        self.assertEqual(report(next_receipt)["state"], "checked")
        self.assertFalse(command.exists())
        self.assertTrue(bogus[0].is_dir())
