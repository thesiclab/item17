"""Heal cases (heal/cases.py) and the hands (heal/hands.py, heal/heal.py): scope, one case per failure, verdict
checks, notify-fail's hand-off, and what the scan does with verdicts.

A fake systemd and temp queues. Nothing touches the real systemd or queues.
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest

from unittest import mock

from alert import notify_fail
from common import config
from heal import cases, hands
from tests.test_heal import NOW, Env, FakeSystemd, base, failed, heal_site

JOB = "tbx-job-score.service"
INV = "inv-" + JOB


def jload(path):
    with open(path) as f:
        return json.load(f)


def fread(path):
    with open(path) as f:
        return f.read()


def oneshot_failed(name=JOB, ago=120, **kw):
    return failed(name, ago=ago, Type="oneshot", Restart="no", **kw)


class Scope(unittest.TestCase):
    def test_scope(self):
        with config.using(heal_site('scope = ["crew"]\nnever = ["tbx-job-house-*"]\n')):
            self.check_scope()

    def check_scope(self):
        for u in (JOB, "tbx-export-standup.service", "tbx-gate.service", "crew-model@1-2-3.service",
                  "tbx-heal-test-agent.service"):
            self.assertTrue(cases.in_scope(u), u)
        for u in ("tbx-sas-broker.service", "tbx-sas-elevate.service", "tbx-heal.service",
                  "tbx-heal-daily.service", "tbx-job-heal-agent.service", "tbx-job-heal-agent-test.service",
                  "tbx-notify-fail@x.service.service", "tbx-agw-negtest.service", "ssh.service",
                  "tbx-job-score.timer", "tbx-job-house-reach.service"):
            self.assertFalse(cases.in_scope(u), u)
        self.assertTrue(cases.may_rerun(JOB))
        self.assertFalse(cases.may_rerun("tbx-gate.service"))
        self.assertFalse(cases.may_rerun("crew-model@1-2-3.service"))

    def test_one_failure_is_one_case(self):
        with tempfile.TemporaryDirectory() as q:
            p = oneshot_failed()
            self.assertEqual(cases.write_case(JOB, p, "notify-fail", NOW, q), "queued")
            self.assertEqual(cases.write_case(JOB, p, "scan", NOW, q), "exists")
            self.assertEqual(os.listdir(q), [cases.case_id(JOB, INV) + ".json"])
            self.assertEqual(cases.write_case("tbx-sas-broker.service", p, "scan", NOW, q), "out-of-scope")

    def test_verdict_checks(self):
        with config.using(heal_site('repos = ["example-org/jobs"]\n')):
            self.check_verdicts()

    def check_verdicts(self):
        cid = cases.case_id(JOB, INV)
        good = {"v": 1, "case": cid, "unit": JOB, "invocation": INV, "action": "rerun", "cause": "502 from the gate"}
        self.assertEqual(cases.parse_verdict(json.dumps(good).encode())["action"], "rerun")
        bad = [dict(good, action="stop"), dict(good, unit="tbx-sas-broker.service"), dict(good, invocation="other"),
               dict(good, action="fixed"), dict(good, action="fixed", pr="https://github.com/evil/x/pull/1"),
               dict(good, extra=1), dict(good, v=2)]
        for b in bad:
            with self.assertRaises(ValueError, msg=b):
                cases.parse_verdict(json.dumps(b).encode())
        ok = dict(good, action="fixed", pr="https://github.com/example-org/jobs/pull/12")
        self.assertEqual(cases.parse_verdict(json.dumps(ok).encode())["pr"], ok["pr"])


class NotifyFail(unittest.TestCase):
    def run_main(self, unit, queue, sent):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with mock.patch.object(notify_fail, "send_alert",
                                   lambda m, p: sent.append(m) or {"ok": True, "sent": True}):
                rc = notify_fail.main([unit, "--socket", "/nonexistent"],
                                      show=lambda u: {"Result": "exit-code", "ExecMainStatus": "1"},
                                      case_show=lambda u: oneshot_failed(u), case_queue=queue)
        return rc, out.getvalue() + err.getvalue()

    def test_in_scope_failure_becomes_a_case_not_a_message(self):
        with tempfile.TemporaryDirectory() as q:
            sent = []
            rc, out = self.run_main(JOB, q, sent)
            self.assertEqual((rc, sent), (0, []))
            self.assertIn("queued", out)
            self.assertEqual(len(os.listdir(q)), 1)

    def test_sas_unit_and_a_broken_queue_still_report(self):
        with tempfile.TemporaryDirectory() as q:
            sent = []
            self.assertEqual(self.run_main("tbx-sas-broker.service", q, sent)[0], 0)
            self.assertEqual(len(sent), 1)
            self.assertEqual(os.listdir(q), [])
            os.chmod(q, 0o500)
            try:
                rc, out = self.run_main(JOB, q, sent)
            finally:
                os.chmod(q, 0o700)
            if os.geteuid() != 0:
                self.assertEqual(len(sent), 2, out)
                self.assertIn("reporting it instead", out)


class Hands(unittest.TestCase):
    def verdict(self, action, **kw):
        return {"case": cases.case_id(JOB, INV), "unit": JOB, "invocation": INV, "action": action,
                "cause": "upstream 502", "pr": None, "verdict": "transient", **kw}

    def test_rerun_resets_and_starts_once(self):
        sd = FakeSystemd([oneshot_failed()])
        act, res, _ = hands.carry_out(self.verdict("rerun"), sd.units[JOB], [], sd, NOW)
        self.assertEqual((act, res), ("rerun", "ok"))
        self.assertEqual(sd.calls, [f"reset-failed {JOB}", f"start --no-block {JOB}"])

    def test_rerun_of_a_service_is_only_a_clear(self):
        u = "tbx-gate.service"
        sd = FakeSystemd([failed(u)])
        v = dict(self.verdict("rerun"), unit=u, invocation="inv-" + u, case=cases.case_id(u, "inv-" + u))
        self.assertEqual(hands.carry_out(v, sd.units[u], [], sd, NOW)[:2], ("clear", "ok"))
        self.assertEqual(sd.calls, [f"reset-failed {u}"])

    def test_refail_within_an_hour_escalates(self):
        sd = FakeSystemd([oneshot_failed(ago=60)])
        recs = [{"t": NOW - 1200, "verb": "case-done", "unit": JOB, "action": "rerun", "result": "ok"}]
        act, res, cause = hands.carry_out(self.verdict("rerun"), sd.units[JOB], recs, sd, NOW)
        self.assertEqual((act, res, sd.calls), ("escalate", "refailed", []))
        self.assertTrue(cause.startswith("failed again within 1 h"))

    def test_superseded_and_escalate_touch_nothing(self):
        sd = FakeSystemd([oneshot_failed(InvocationID="newer")])
        self.assertEqual(hands.carry_out(self.verdict("clear"), sd.units[JOB], [], sd, NOW)[1], "superseded")
        sd = FakeSystemd([oneshot_failed()])
        self.assertEqual(hands.carry_out(self.verdict("escalate"), sd.units[JOB], [], sd, NOW)[:2],
                         ("escalate", "escalated"))
        self.assertEqual(sd.calls, [])

    def test_refused_by_polkit(self):
        sd = FakeSystemd([oneshot_failed()], refuse=("reset-failed",))
        self.assertEqual(hands.carry_out(self.verdict("clear"), sd.units[JOB], [], sd, NOW)[1], "refused")


class Scan(unittest.TestCase):
    def env(self):
        e = Env(self)
        os.mkdir(e.p.case_queue)
        os.mkdir(e.p.verdict_queue)
        e.p.agent_uid = os.getuid()
        return e

    def test_failure_goes_to_the_brain_then_is_healed_quietly(self):
        e = self.env()
        sd = FakeSystemd(base(oneshot_failed(ago=90)))
        rc, sent = e.scan(sd)
        self.assertEqual((rc, sent.msgs), (0, []))
        cid = cases.case_id(JOB, INV)
        self.assertEqual(os.listdir(e.p.case_queue), [cid + ".json"])
        st = jload(e.p.status)
        self.assertEqual((st["working"], st["escalated"]), ([JOB], []))
        cases.write_verdict({"case": cid, "unit": JOB, "invocation": INV, "action": "rerun", "cause": "502",
                             "pr": None, "verdict": "transient"}, e.p.verdict_queue)
        rc, sent = e.scan(sd, now=NOW + 120)
        self.assertEqual((rc, sent.msgs), (0, []))
        self.assertIn(f"start --no-block {JOB}", sd.calls)
        self.assertEqual(os.listdir(e.p.verdict_queue), [])
        st = jload(e.p.status)
        self.assertEqual((st["working"], st["escalated"], st["healed_24h"]), ([], [], 1))
        line = json.loads(fread(e.p.cases_log))
        self.assertEqual((line["unit"], line["action"], line["result"]), (JOB, "rerun", "ok"))

    def test_escalated_unit_is_red_with_the_brains_line(self):
        e = self.env()
        sd = FakeSystemd(base(oneshot_failed(ago=90)))
        e.scan(sd)
        cid = cases.case_id(JOB, INV)
        cases.write_verdict({"case": cid, "unit": JOB, "invocation": INV, "action": "escalate",
                             "cause": "the MapTap API changed its answer", "pr": None, "verdict": "unknown"},
                            e.p.verdict_queue)
        rc, sent = e.scan(sd, now=NOW + 120)
        self.assertEqual((sd.calls, sent.msgs), ([], []))
        st = jload(e.p.status)
        self.assertEqual(st["escalated"], [{"unit": JOB, "why": "the MapTap API changed its answer",
                                            "at": int(NOW + 120)}])
        e.scan(sd, now=NOW + 400)
        self.assertEqual(os.listdir(e.p.case_queue), [cid + ".json"])   # no second case for the same failure

    def test_a_silent_brain_alerts_after_an_hour(self):
        e = self.env()
        sd = FakeSystemd(base(oneshot_failed(ago=90)))
        e.scan(sd)
        _, sent = e.scan(sd, now=NOW + 3700)
        self.assertEqual([m["action"] for m in sent.msgs], ["healer-silent"])
        _, sent = e.scan(sd, now=NOW + 3900)
        self.assertEqual(sent.msgs, [])

    def test_foreign_verdict_file_is_refused(self):
        e = self.env()
        e.p.agent_uid = os.getuid() + 1
        sd = FakeSystemd(base(oneshot_failed(ago=90)))
        cases.write_verdict({"case": cases.case_id(JOB, INV), "unit": JOB, "invocation": INV, "action": "rerun",
                             "cause": "x", "pr": None, "verdict": ""}, e.p.verdict_queue)
        e.scan(sd)
        self.assertEqual(sd.calls, [])
        self.assertEqual([r["verb"] for r in e.recs("verdict-refused")], ["verdict-refused"])

    def test_package_run_defers_a_heal_but_not_an_escalation(self):
        st = {}
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "q")
            os.mkdir(q)
            sd = FakeSystemd([oneshot_failed()])
            cid = cases.case_id(JOB, INV)
            cases.write_verdict({"case": cid, "unit": JOB, "invocation": INV, "action": "clear", "cause": "x",
                                 "pr": None, "verdict": ""}, q)
            n = hands.process(q, lambda us: {u: sd.units[u] for u in us}, sd, os.path.join(d, "l"),
                              os.path.join(d, "c"), NOW, True, st, os.getuid())
            self.assertEqual((n, sd.calls, list(st["deferred"])), (0, [], [cid]))
            n = hands.process(q, lambda us: {u: sd.units[u] for u in us}, sd, os.path.join(d, "l"),
                              os.path.join(d, "c"), NOW + 60, False, st, os.getuid())
            self.assertEqual((n, sd.calls, st["deferred"]), (1, [f"reset-failed {JOB}"], {}))

    def test_case_budget_falls_back_to_alerts(self):
        e = self.env()
        units = [oneshot_failed(f"tbx-job-j{i}.service", ago=90) for i in range(hands.CASES_PER_HOUR + 2)]
        _, sent = e.scan(FakeSystemd(base(*units)))
        self.assertEqual(len(os.listdir(e.p.case_queue)), hands.CASES_PER_HOUR)
        self.assertEqual(len(sent.msgs), 2)


