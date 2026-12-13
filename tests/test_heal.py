"""The healer (heal/): decisions, gates, limits, the ledger, the alert kinds, the polkit rule.

A fake systemd (a dict of unit properties behind a fake `systemctl`), a temp ledger, a recording alert sender.
Nothing touches the real systemd or the alert service.
"""

import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from alert import notify_fail
from alert.sender import (HEAL_ACTIONS, HEAL_CAUSES, AlertService, Rejected, load_config, render, sanitize)
from common import config
from heal import heal, ledger, names, policy, state
from install import render as site_render
from tests import TESTBOX_SITE
from tests.helpers import ROOT, quiet_log

NOW = 1_796_420_000.0


def heal_site(extra: str = "") -> "config.Site":
    with open(TESTBOX_SITE, encoding="utf-8") as f:
        text = f.read()
    return config.loads(text + "\n[heal]\nenabled = true\n" + extra, "heal.toml")
MIN = 60.0
CFG = 'restart = ["tbx-job-slack-bot.service", "tbx-alert.service", "tbx-mint.service", "tbx-gate.service"]\n'


def unit(name, **kw):
    p = {"Id": name, "LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success",
         "Type": "simple", "Restart": "always", "ExecMainCode": "1", "ExecMainStatus": "0", "NRestarts": "0",
         "InvocationID": "inv-" + name, "StateChangeTimestamp": f"@{int(NOW - 3600)}",
         "ActiveEnterTimestamp": f"@{int(NOW - 3600)}", "InactiveEnterTimestamp": "", "InactiveExitTimestamp":
         f"@{int(NOW - 3600)}", "ExecMainStartTimestamp": f"@{int(NOW - 3600)}", "NeedDaemonReload": "no",
         "FragmentPath": f"/etc/systemd/system/{name}", "DropInPaths": "", "UnitFileState": "enabled"}
    p.update({k: (f"@{int(v)}" if k.endswith("Timestamp") and isinstance(v, (int, float)) else v)
              for k, v in kw.items()})
    return p


def failed(name, ago=3600, status="1", result="exit-code", **kw):
    return unit(name, ActiveState="failed", SubState="failed", Result=result, ExecMainStatus=status,
                StateChangeTimestamp=NOW - ago, **kw)


def oneshot_ok(name, started_ago=60):
    return unit(name, Type="oneshot", Restart="no", ActiveState="inactive", SubState="dead",
                InactiveExitTimestamp=NOW - started_ago, InactiveEnterTimestamp=NOW - started_ago + 2,
                StateChangeTimestamp=NOW - started_ago + 2, UnitFileState="static")


class FakeSystemd:
    """`systemctl` over a dict; records every repair verb; can refuse verbs (polkit)."""

    def __init__(self, units, refuse=()):
        self.units = {u["Id"]: u for u in units}
        self.calls = []
        self.refuse = set(refuse)

    def __call__(self, args):
        cmd = args[0]
        if cmd == "list-units":
            return "".join(f"{u} loaded failed failed x\n" for u, p in self.units.items()
                           if p["ActiveState"] == "failed")
        if cmd == "show":
            props = args[args.index("-p") + 1].split(",")
            names = list(self.units) if args[-1] == "*" else args[args.index("--") + 1:]
            blocks = []
            for n in names:
                p = self.units.get(n, {"Id": n, "LoadState": "not-found", "ActiveState": "inactive"})
                blocks.append("\n".join(f"{k}={p.get(k, '')}" for k in props))
            return "\n\n".join(blocks) + "\n"
        self.calls.append(" ".join(a for a in args if a != "--"))
        if cmd in self.refuse:
            raise RuntimeError(f"systemctl {cmd} exited 1")
        if cmd == "reset-failed":
            p = self.units[args[-1]]
            if p["ActiveState"] == "failed":
                p.update(ActiveState="inactive", Result="success")
        elif cmd == "start":
            self.units[args[-1]].update(ActiveState="active", InvocationID="new")
        elif cmd == "daemon-reload":
            for p in self.units.values():
                p["NeedDaemonReload"] = "no"
        return ""


class Sent:
    def __init__(self, fail=None):
        self.msgs, self.fail = [], fail

    def __call__(self, msg, path):
        if self.fail:
            raise self.fail
        sanitize(msg)   # every message the healer sends passes the alert path's own check
        self.msgs.append(msg)
        return {"ok": True, "sent": True}


class Env:
    def __init__(self, tc, cfg=CFG):
        self.d = tempfile.mkdtemp(prefix="heal-")
        tc.addCleanup(shutil.rmtree, self.d)
        os.makedirs(os.path.join(self.d, "pub"))
        self.p = heal.Paths(config=os.path.join(self.d, "units.toml"), ledger_path=os.path.join(self.d, "ledger.jsonl"),
                            state_path=os.path.join(self.d, "state.json"),
                            status=os.path.join(self.d, "pub", "status.json"), lock=os.path.join(self.d, ".lock"),
                            alert_socket="/nonexistent",
                            # self-healing part 3: no case queue unless a test makes one (tests/test_heal_agent.py)
                            case_queue=os.path.join(self.d, "q-cases"), verdict_queue=os.path.join(self.d, "q-verdicts"),
                            cases_log=os.path.join(self.d, "pub", "cases.jsonl"))
        with open(self.p.config, "w") as f:
            f.write(cfg)
        self.locks = ""
        self.stat_files = {}

    def stat(self, path):
        if path in self.stat_files:
            return self.stat_files[path]
        raise FileNotFoundError(path)

    def scan(self, sd, sent=None, now=NOW):
        sent = sent if sent is not None else Sent()
        rc = heal.scan(run=sd, now=now, p=self.p, sender=sent, locks_text=self.locks, stat=self.stat,
                       log=quiet_log("heal"))
        return rc, sent

    def recs(self, verb=None):
        return [r for r in ledger.read(self.p.ledger) if verb is None or r.get("verb") == verb]


def base(*extra):
    return [unit("tbx-alert.service"), unit("tbx-mint.service"), unit("tbx-gate.service"),
            unit("tbx-job-slack-bot.service"), *extra]


class FakeStat:
    def __init__(self, dev, ino, mtime=0.0):
        self.st_dev, self.st_ino, self.st_mtime = dev, ino, mtime


class ClearReport(unittest.TestCase):
    R = "tbx-notify-fail@tbx-job-reminders.service.service"

    def test_stale_reporter_of_a_healthy_oneshot_is_cleared(self):
        """2026-12-04 10:53: the reminders report failed after the connect; reminders ran fine since."""
        e = Env(self)
        sd = FakeSystemd(base(failed(self.R, ago=3 * 3600), oneshot_ok("tbx-job-reminders.service")))
        rc, sent = e.scan(sd)
        self.assertEqual(rc, 0)
        self.assertEqual(sd.calls, [f"reset-failed {self.R}"])
        self.assertEqual(sent.msgs, [])
        r = e.recs("clear-report")[0]
        self.assertEqual((r["unit"], r["target"], r["outcome"], r["lost"]), (self.R, "tbx-job-reminders.service", "ok", False))
        msg = heal.daily_message(e.p, NOW + 60)
        self.assertEqual(msg["items"][0]["unit"], "tbx-job-reminders.service")
        self.assertIn(": reminders (report cleared ", render(sanitize(msg), "tbx", 1))

    def test_reporter_failed_less_than_5_min_ago_is_left(self):
        e = Env(self)
        sd = FakeSystemd(base(failed(self.R, ago=4 * MIN), oneshot_ok("tbx-job-reminders.service", started_ago=30)))
        e.scan(sd)
        self.assertEqual(sd.calls, [])

    def test_target_not_run_since_the_report_is_not_healthy(self):
        e = Env(self)
        sd = FakeSystemd(base(failed(self.R, ago=10 * MIN), oneshot_ok("tbx-job-reminders.service", started_ago=20 * MIN)))
        e.scan(sd)
        self.assertEqual(sd.calls, [])

    def test_target_failed_is_not_healthy(self):
        e = Env(self)
        t = failed("tbx-job-reminders.service", ago=20 * MIN, Type="oneshot", Restart="no")
        sd = FakeSystemd(base(failed(self.R, ago=10 * MIN), t))
        e.scan(sd)
        self.assertNotIn(f"reset-failed {self.R}", sd.calls)

    def test_always_on_target_needs_two_minutes_active(self):
        e = Env(self)
        r = "tbx-notify-fail@tbx-job-slack-bot.service.service"
        units = base(failed(r, ago=10 * MIN))
        units[3] = unit("tbx-job-slack-bot.service", ActiveEnterTimestamp=NOW - 60)
        sd = FakeSystemd(units)
        e.scan(sd)
        self.assertEqual(sd.calls, [])
        units[3]["ActiveEnterTimestamp"] = f"@{int(NOW - 180)}"
        e.scan(FakeSystemd(units))
        self.assertEqual(len(e.recs("clear-report")), 1)

    def test_alert_service_down_waits(self):
        e = Env(self)
        units = base(failed(self.R, ago=3600), oneshot_ok("tbx-job-reminders.service"))
        units[0] = unit("tbx-alert.service", ActiveState="activating")
        sd = FakeSystemd(units)
        e.scan(sd)
        self.assertEqual(sd.calls, [])

    def test_lost_report_healthy_target_goes_into_the_daily_line(self):
        e = Env(self)
        sd = FakeSystemd(base(failed(self.R, ago=3600, status="69"), oneshot_ok("tbx-job-reminders.service")))
        e.scan(sd)
        msg = heal.daily_message(e.p, NOW + 60)
        self.assertEqual(msg["lost"], [{"unit": "tbx-job-reminders.service", "at": int(NOW - 3600)}])
        self.assertIn("lost reports (the alert service was down): reminders failed", render(sanitize(msg), "tbx", 1))

    def test_lost_report_failed_target_becomes_an_alert_at_once(self):
        e = Env(self)
        t = failed("tbx-job-backup.service", ago=6 * MIN, Type="oneshot", Restart="no")
        sd = FakeSystemd(base(failed("tbx-notify-fail@tbx-job-backup.service.service", ago=5 * MIN, status="69"), t))
        rc, sent = e.scan(sd)
        self.assertEqual(sd.calls, [])
        self.assertEqual([(m["unit"], m["action"]) for m in sent.msgs], [("tbx-job-backup.service", "lost-report")])
        # 30 min later the one-shot failure itself is not sent a second time (same invocation)
        _, sent2 = e.scan(sd, now=NOW + 40 * MIN)
        self.assertEqual(sent2.msgs, [])

    def test_crafted_reporter_names_are_never_cleared(self):
        for name in ("tbx-notify-fail@x;y.service", "tbx-notify-fail@../x.service.service",
                     "tbx-notify-fail@.service.service", "tbx-notify-fail@a b.service.service"):
            self.assertIsNone(names.get().reporter_re.fullmatch(name), name)

    def test_twenty_clears_a_day_then_an_alert(self):
        e = Env(self)
        for i in range(20):
            ledger.append({"verb": "clear-report", "unit": "x", "outcome": "ok"}, e.p.ledger)
        recs = ledger.read(e.p.ledger)
        for r in recs:
            r["t"] = NOW - 3600
        with open(e.p.ledger, "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in recs)
        sd = FakeSystemd(base(failed(self.R, ago=3600), oneshot_ok("tbx-job-reminders.service")))
        _, sent = e.scan(sd)
        self.assertEqual(sd.calls, [])
        self.assertEqual([m["action"] for m in sent.msgs], ["clear-limit"])


class Restart(unittest.TestCase):
    U = "tbx-job-slack-bot.service"

    def units(self, **kw):
        u = base()
        u[3] = failed(self.U, result=kw.pop("result", "start-limit-hit"), ago=kw.pop("ago", 10 * MIN), **kw)
        return u

    def test_failed_listed_always_on_unit_is_restarted(self):
        e = Env(self)
        sd = FakeSystemd(self.units())
        e.scan(sd)
        self.assertEqual(sd.calls, [f"reset-failed {self.U}", f"start {self.U}"])
        self.assertEqual(e.recs("restart")[0]["outcome"], "ok")

    def test_failed_for_less_than_3_minutes_waits(self):
        e = Env(self)
        sd = FakeSystemd(self.units(ago=2 * MIN))
        e.scan(sd)
        self.assertEqual(sd.calls, [])

    def test_unit_file_stale_waits_for_the_reload(self):
        e = Env(self)
        sd = FakeSystemd(self.units(NeedDaemonReload="yes"))
        e.stat_files[f"/etc/systemd/system/{self.U}"] = FakeStat(1, 1, NOW - 3600)
        e.scan(sd)
        self.assertEqual(sd.calls, ["daemon-reload"])
        e.scan(sd, now=NOW + 5 * MIN)
        self.assertEqual(sd.calls[1:], [f"reset-failed {self.U}", f"start {self.U}"])

    def test_mint_down_is_named_and_nothing_restarted(self):
        e = Env(self)
        u = self.units()
        u[1] = failed("tbx-mint.service", ago=MIN)
        sd = FakeSystemd(u)
        _, sent = e.scan(sd)
        self.assertNotIn(f"start {self.U}", sd.calls)
        self.assertIn(("tbx-job-slack-bot.service", "waiting-mint"), [(m.get("unit"), m["action"]) for m in sent.msgs])

    def test_one_per_30_minutes_three_per_day_then_hold_and_one_alert(self):
        e = Env(self)
        t = NOW
        for n in range(3):
            sd = FakeSystemd(self.units(ago=10 * MIN, InvocationID=f"i{n}"))
            e.scan(sd, now=t)
            self.assertEqual(sd.calls, [f"reset-failed {self.U}", f"start {self.U}"], n)
            if n < 2:
                sd = FakeSystemd(self.units(ago=5 * MIN, InvocationID=f"j{n}"))
                _, sent = e.scan(sd, now=t + 20 * MIN)   # inside the 30 min gap: waits, no alert
                self.assertEqual((sd.calls, sent.msgs), ([], []))
            t += 40 * MIN
        sd = FakeSystemd(self.units(ago=10 * MIN, InvocationID="i4"))
        _, sent = e.scan(sd, now=t)
        self.assertEqual(sd.calls, [])
        self.assertEqual([(m["action"], m["restarts"]) for m in sent.msgs], [("holding", 3)])
        self.assertIn(self.U, ledger.load_state(e.p.state)["holds"])
        _, sent = e.scan(FakeSystemd(self.units(ago=10 * MIN, InvocationID="i4")), now=t + 5 * MIN)
        self.assertEqual(sent.msgs, [])   # one alert per failure
        # held: even after the day's limit window has passed, no restart while it keeps failing (every scan that
        # sees it failed moves the 24 quiet hours on)
        for h in (12, 23, 25, 47):
            sd = FakeSystemd(self.units(ago=10 * MIN, InvocationID="i5"))
            e.scan(sd, now=t + h * 3600)
            self.assertEqual(sd.calls, [], h)

    def test_hold_ends_after_24_quiet_hours(self):
        e = Env(self)
        ledger.write_json(e.p.state, {"holds": {self.U: {"since": NOW - 30 * 3600, "last_failed": NOW - 25 * 3600}}})
        sd = FakeSystemd(self.units())
        e.scan(sd)
        self.assertEqual(sd.calls, [f"reset-failed {self.U}", f"start {self.U}"])
        self.assertNotIn(self.U, ledger.load_state(e.p.state)["holds"])

    def test_a_oneshot_job_is_never_started_even_if_listed(self):
        e = Env(self, cfg='restart = ["tbx-job-backup.service"]\n')
        sd = FakeSystemd(base(failed("tbx-job-backup.service", ago=2 * 3600, Type="oneshot", Restart="no")))
        _, sent = e.scan(sd)
        self.assertEqual(sd.calls, [])
        self.assertEqual([m["action"] for m in sent.msgs], ["none-one-shot"])

    def test_an_inactive_always_on_unit_is_never_started(self):
        e = Env(self)
        u = base()
        u[3] = unit(self.U, ActiveState="inactive", Result="success", InactiveEnterTimestamp=NOW - 10 * MIN)
        sd = FakeSystemd(u)
        _, sent = e.scan(sd)
        self.assertEqual((sd.calls, sent.msgs), ([], []))
        u[3]["InactiveEnterTimestamp"] = f"@{int(NOW - 31 * MIN)}"
        _, sent = e.scan(FakeSystemd(u))
        self.assertEqual([m["action"] for m in sent.msgs], ["inactive"])
        _, sent = e.scan(FakeSystemd(u), now=NOW + 5 * MIN)
        self.assertEqual(sent.msgs, [])

    def test_agentgateway_sas_and_the_healer_can_never_be_listed(self):
        for u in ("tbx-agw.service", "tbx-heal.service", "tbx-sas.service", "tbx-sas-elevate.service",
                  "ssh.service", "tbx-job-x@1.service"):
            with self.assertRaises(policy.ConfigError):
                policy.parse_config(f'restart = ["{u}"]\n', NOW)

    def test_agentgateway_stopped_by_negtest_is_never_started(self):
        e = Env(self)
        sd = FakeSystemd(base(failed("tbx-agw.service", ago=3600, Restart="on-failure")))
        _, sent = e.scan(sd)
        self.assertEqual(sd.calls, [])
        self.assertEqual([m["action"] for m in sent.msgs], ["not-listed"])

    def test_refused_start_is_one_alert(self):
        e = Env(self)
        sd = FakeSystemd(self.units(), refuse={"reset-failed"})
        _, sent = e.scan(sd)
        self.assertEqual(e.recs("restart")[0]["outcome"], "refused")
        self.assertEqual([m["action"] for m in sent.msgs], ["refused"])

    def test_a_job_log_line_that_looks_like_a_cause_changes_nothing(self):
        """Only systemd's fields are read: a unit's StatusText or output is not even asked for."""
        self.assertNotIn("StatusText", state.PROPS)
        p = failed(self.U, result="exit-code", status="1")
        p["StatusText"] = "cause=oom-kill"
        self.assertEqual(state.classify(p), "exit-code")


class Gates(unittest.TestCase):
    U = "tbx-job-slack-bot.service"

    def restart_case(self, e, extra=()):
        u = base(*extra)
        u[3] = failed(self.U, result="start-limit-hit", ago=10 * MIN)
        return FakeSystemd(u)

    def test_dpkg_lock_held(self):
        e = Env(self)
        e.stat_files["/var/lib/dpkg/lock-frontend"] = FakeStat(os.makedev(0xfc, 0), 23986177)
        e.locks = "1: FLOCK  ADVISORY  WRITE 804151 fc:00:23986177 0 EOF\n"
        sd = self.restart_case(e)
        e.scan(sd)
        self.assertEqual(sd.calls, [])
        with open(e.p.status) as f:
            self.assertEqual(json.load(f)["gated"], "dpkg lock held")

    def test_dpkg_lock_file_present_but_not_held(self):
        e = Env(self)
        e.stat_files["/var/lib/dpkg/lock-frontend"] = FakeStat(os.makedev(0xfc, 0), 23986177)
        e.locks = "1: FLOCK  ADVISORY  WRITE 804151 fc:00:1 0 EOF\n"
        sd = self.restart_case(e)
        e.scan(sd)
        self.assertEqual(len(sd.calls), 2)

    def test_apt_unit_active_or_ended_5_min_ago(self):
        for apt in (unit("apt-daily-upgrade.service", Type="oneshot", Restart="no", ActiveState="activating",
                         InactiveExitTimestamp=NOW - 60),
                    unit("apt-daily-upgrade.service", Type="oneshot", Restart="no", ActiveState="inactive",
                         InactiveExitTimestamp=NOW - 900, InactiveEnterTimestamp=NOW - 300)):
            e = Env(self)
            sd = self.restart_case(e, [apt])
            e.scan(sd)
            self.assertEqual(sd.calls, [], apt["ActiveState"])

    def test_apt_ended_11_min_ago_is_quiet(self):
        e = Env(self)
        apt = unit("apt-daily-upgrade.service", Type="oneshot", Restart="no", ActiveState="inactive",
                   InactiveExitTimestamp=NOW - 1500, InactiveEnterTimestamp=NOW - 660)
        sd = self.restart_case(e, [apt])
        e.scan(sd)
        self.assertEqual(len(sd.calls), 2)

    def test_house_lock_held(self):
        e = Env(self)
        e.stat_files["/run/tbx-lock/install.lock"] = FakeStat(os.makedev(0, 0xa7), 59)
        e.locks = "3: FLOCK  ADVISORY  WRITE 3781898 00:a7:59 0 EOF\n"
        sd = self.restart_case(e)
        e.scan(sd)
        self.assertEqual(sd.calls, [])

    def test_storm_at_six_repairs_pauses_six_hours_with_one_alert(self):
        e = Env(self)
        for i in range(6):
            ledger.append({"verb": "restart", "unit": f"tbx-x{i}.service", "outcome": "ok"}, e.p.ledger)
        recs = ledger.read(e.p.ledger)
        with open(e.p.ledger, "w") as f:
            f.writelines(json.dumps({**r, "t": NOW - 1800}) + "\n" for r in recs)
        sd = self.restart_case(e)
        _, sent = e.scan(sd)
        self.assertEqual(sd.calls, [])
        self.assertEqual([m["action"] for m in sent.msgs], ["storm"])
        st = ledger.load_state(e.p.state)
        self.assertEqual(st["storm_until"], NOW + policy.STORM_PAUSE)
        _, sent = e.scan(self.restart_case(e), now=NOW + 2 * 3600)
        self.assertEqual(sent.msgs, [])   # still paused, no second storm alert
        sd = self.restart_case(e)
        e.scan(sd, now=NOW + 7 * 3600)
        self.assertEqual(len(sd.calls), 2)

    def test_test_lines_do_not_count_toward_the_storm(self):
        recs = [{"t": NOW - 60, "verb": "restart", "unit": "tbx-heal-test.service", "outcome": "ok", "test": True}] * 7
        self.assertEqual(ledger.memory(recs, {}, NOW).repairs_1h, 0)

    def test_an_earlier_tests_lines_never_count_in_this_test(self):
        """A rerun after an undo: the first TEST's restart and hold of tbx-heal-test.service are in the ledger."""
        recs = [{"t": NOW - 600, "verb": "restart", "unit": "tbx-heal-test.service", "outcome": "ok", "test": "run1"},
                {"t": NOW - 500, "verb": "restart", "unit": "tbx-heal-test.service", "outcome": "ok", "test": "run2"},
                {"t": NOW - 400, "verb": "alert", "key": "k1", "test": "run1"}]
        mem = ledger.memory(recs, {}, NOW, "run2")
        self.assertEqual(mem.restarts, {"tbx-heal-test.service": [NOW - 500]})
        self.assertIn("k1", mem.alerted)
        self.assertEqual(ledger.memory(recs, {}, NOW).restarts, {})

    def test_held_locks_reads_proc_locks_format(self):
        files = {"/a": FakeStat(os.makedev(0xfc, 0), 5), "/b": FakeStat(os.makedev(0, 0xa7), 59)}
        text = "1: FLOCK  ADVISORY  WRITE 1 fc:00:5 0 EOF\n2: POSIX  ADVISORY  READ 2 00:a7:60 0 EOF\n"
        self.assertEqual(state.held_locks(("/a", "/b", "/c"), text, lambda p: files[p] if p in files else (_ for _ in ()).throw(FileNotFoundError())), ["/a"])


class Reload(unittest.TestCase):
    def setup(self, mtime_ago):
        e = Env(self)
        u = base(unit("open-iscsi.service", NeedDaemonReload="yes", FragmentPath="/usr/lib/systemd/system/open-iscsi.service",
                      DropInPaths="/etc/systemd/system/open-iscsi.service.d/x.conf"))
        e.stat_files["/usr/lib/systemd/system/open-iscsi.service"] = FakeStat(1, 1, NOW - 3600)
        e.stat_files["/etc/systemd/system/open-iscsi.service.d/x.conf"] = FakeStat(1, 2, NOW - mtime_ago)
        return e, FakeSystemd(u)

    def test_reload_after_ten_minutes(self):
        e, sd = self.setup(11 * MIN)
        e.scan(sd)
        self.assertEqual(sd.calls, ["daemon-reload"])
        self.assertEqual(e.recs("reload")[0]["units"], ["open-iscsi.service"])

    def test_no_reload_while_a_file_is_fresh(self):
        e, sd = self.setup(5 * MIN)
        e.scan(sd)
        self.assertEqual(sd.calls, [])

    def test_at_most_one_reload_in_six_hours(self):
        e, sd = self.setup(11 * MIN)
        e.scan(sd)
        sd.units["open-iscsi.service"]["NeedDaemonReload"] = "yes"
        e.scan(sd, now=NOW + 3600)
        self.assertEqual(sd.calls, ["daemon-reload"])
        e.scan(sd, now=NOW + 6 * 3600 + 60)
        self.assertEqual(sd.calls, ["daemon-reload", "daemon-reload"])


class Alerts(unittest.TestCase):
    def test_oneshot_failure_is_sent_after_30_minutes_once(self):
        e = Env(self)
        u = failed("tbx-job-backup.service", ago=20 * MIN, Type="oneshot", Restart="no")
        _, sent = e.scan(FakeSystemd(base(u)))
        self.assertEqual(sent.msgs, [])
        _, sent = e.scan(FakeSystemd(base(u)), now=NOW + 11 * MIN)
        self.assertEqual([(m["unit"], m["cause"], m["action"], m["exit_code"]) for m in sent.msgs],
                         [("tbx-job-backup.service", "exit-code", "none-one-shot", 1)])
        _, sent = e.scan(FakeSystemd(base(u)), now=NOW + 20 * MIN)
        self.assertEqual(sent.msgs, [])
        u2 = dict(u, InvocationID="second")   # a new failure of the same unit is a new alert
        _, sent = e.scan(FakeSystemd(base(u2)), now=NOW + 25 * MIN)
        self.assertEqual(len(sent.msgs), 1)

    def test_unreachable_alert_is_tried_again_next_scan(self):
        e = Env(self)
        u = failed("tbx-job-backup.service", ago=40 * MIN, Type="oneshot", Restart="no")
        _, sent = e.scan(FakeSystemd(base(u)), sent=Sent(fail=ConnectionRefusedError()))
        self.assertEqual(e.recs("alert"), [])
        _, sent = e.scan(FakeSystemd(base(u)), now=NOW + 5 * MIN)
        self.assertEqual(len(sent.msgs), 1)

    def test_unit_file_gone(self):
        """2026-12-04: tbx-job-script-review-glm-test.service, not-found + failed after an undo."""
        e = Env(self)
        u = failed("tbx-job-script-review-glm-test.service", ago=2 * 3600, LoadState="not-found")
        sd = FakeSystemd(base(u))
        _, sent = e.scan(sd)
        self.assertEqual(sd.calls, [])
        self.assertEqual([(m["cause"], m["action"]) for m in sent.msgs], [("unit-gone", "unit-gone")])

    def test_cause_classifier(self):
        cases = [
            ({"Result": "oom-kill"}, "oom-kill"), ({"Result": "start-limit-hit"}, "start-limit-hit"),
            ({"Result": "timeout"}, "timeout"), ({"Result": "watchdog"}, "watchdog"),
            ({"Result": "core-dump"}, "core-dump"), ({"Result": "signal"}, "signal"),
            ({"Result": "exit-code", "ExecMainStatus": "243"}, "credentials-failed"),
            ({"Result": "exit-code", "ExecMainStatus": "203"}, "exec-failed"),
            ({"Result": "exit-code", "ExecMainStatus": "78"}, "no-run-token"),
            ({"Result": "exit-code", "ExecMainStatus": "2"}, "exit-code"),
            ({"Result": "resources"}, "exec-failed"),
            ({"Result": "success", "NeedDaemonReload": "yes"}, "unit-file-stale"),
            ({"LoadState": "not-found", "Result": "exit-code"}, "unit-gone"),
            ({"Result": "success"}, "unknown"),
        ]
        for props, want in cases:
            self.assertEqual(state.classify({"LoadState": "loaded", **props}), want, props)
        p = {"LoadState": "loaded", "Result": "exit-code", "ExecMainStatus": "143",
             "StateChangeTimestamp": f"@{int(NOW)}"}
        self.assertEqual(state.classify(p, [(NOW - 60, NOW + 30)]), "stopped-during-package-run")
        self.assertEqual(state.classify(p, [(NOW - 600, NOW - 300)]), "exit-code")
        self.assertEqual(set(state.CAUSES), set(HEAL_CAUSES))


class Daily(unittest.TestCase):
    def test_zero_two_and_seven_items(self):
        e = Env(self)
        ledger.write_json(e.p.state, {"scans_since_daily": 288, "last_daily": NOW - 86400})
        m = heal.daily_message(e.p, NOW)
        line = render(sanitize(m), "tbx", 1)
        self.assertIn("[tbx] healed 0 things since", line)
        self.assertIn("; 288 scans from=", line)
        recs = [{"t": NOW - 3600 + i, "verb": "restart", "unit": f"tbx-job-a{i}.service", "outcome": "ok"}
                for i in range(7)]
        recs.append({"t": NOW - 60, "verb": "reload", "unit": "systemd", "outcome": "ok"})
        recs.append({"t": NOW - 60, "verb": "restart", "unit": "tbx-heal-test.service", "outcome": "ok", "test": True})
        recs.append({"t": NOW - 60, "verb": "restart", "unit": "tbx-job-z.service", "outcome": "failed"})
        with open(e.p.ledger, "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in recs)
        m = heal.daily_message(e.p, NOW)
        self.assertEqual((m["healed"], len(m["items"]), m["more"]), (8, 5, 3))
        line = render(sanitize(m), "tbx", 1)
        self.assertIn("a0 (restarted ", line)
        self.assertIn("and 3 more (/var/lib/tbx-heal/ledger.jsonl)", line)
        with open(e.p.ledger, "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in recs[:2])
        m = heal.daily_message(e.p, NOW)
        self.assertEqual(m["healed"], 2)
        self.assertIn("healed 2 things since", render(sanitize(m), "tbx", 1))

    def test_daily_send_resets_the_scan_count(self):
        e = Env(self)
        ledger.write_json(e.p.state, {"scans_since_daily": 5})
        sent = Sent()
        self.assertEqual(heal.daily(now=NOW, p=e.p, sender=sent, log=quiet_log()), 0)
        self.assertEqual(sent.msgs[0]["scans"], 5)
        st = ledger.load_state(e.p.state)
        self.assertEqual((st["scans_since_daily"], st["last_daily"]), (0, NOW))
        self.assertEqual(heal.daily(now=NOW, p=e.p, sender=Sent(fail=FileNotFoundError()), log=quiet_log()), 1)

    def test_preview_prints_without_sending(self):
        e = Env(self)
        out = io.StringIO()
        import contextlib
        with contextlib.redirect_stdout(out):
            self.assertEqual(heal.daily(preview=True, now=NOW, p=e.p, sender=Sent(fail=AssertionError())), 0)
        self.assertIn("healed 0 things", out.getvalue())


class Config(unittest.TestCase):
    def test_rendered_config_parses_and_matches_the_polkit_rule(self):
        out = site_render.render(heal_site())
        cfg = policy.parse_config(out["heal/units.toml"], NOW)
        self.assertEqual(cfg.restart, ("tbx-alert.service", "tbx-mint.service", "tbx-gate.service",
                                       "tbx-adapt.service", "tbx-fetch.service"))
        rule = out["install/polkit/50-tbx-heal.rules"]
        self.assertIn('var listed = ["tbx-alert.service", ', rule)
        self.assertIn('subject.user !== "tbx-heal"', rule)
        own = site_render.render(heal_site('restart = ["tbx-job-chat.service"]\n'))
        self.assertEqual(policy.parse_config(own["heal/units.toml"], NOW).restart, ("tbx-job-chat.service",))

    def test_off_renders_nothing(self):
        out = site_render.render(config.load(TESTBOX_SITE))
        self.assertEqual([n for n in out if "heal" in n], [])

    def test_a_site_never_pattern_cannot_be_listed(self):
        with config.using(heal_site('restart = []\nnever = ["tbx-job-house-*"]\n')):
            with self.assertRaises(policy.ConfigError):
                policy.parse_config('restart = ["tbx-job-house-screens.service"]\n', NOW)

    def test_test_table_counts_only_while_it_expires_within_an_hour(self):
        t = CFG + f'[test]\nexpires = {int(NOW + 900)}\nunits = ["tbx-heal-test.service"]\nmin_failed = 0\n' \
                  'ignore_install_lock = true\n'
        cfg = policy.parse_config(t, NOW)
        self.assertEqual(cfg.test_units, ("tbx-heal-test.service",))
        self.assertTrue(cfg.ignore_install_lock)
        self.assertEqual(cfg.knob("min_failed", 180), 0)
        for exp in (NOW - 1, NOW + 7200):
            cfg = policy.parse_config(t.replace(str(int(NOW + 900)), str(int(exp))), NOW)
            self.assertEqual((cfg.test_units, cfg.ignore_install_lock), ((), False))
        with self.assertRaises(policy.ConfigError):
            policy.parse_config(t.replace("tbx-heal-test.service", "tbx-job-x.service"), NOW)
        # a knob can only tighten toward the test, never loosen past the default
        cfg = policy.parse_config(t.replace("min_failed = 0", "min_failed = 99999"), NOW)
        self.assertEqual(cfg.knob("min_failed", 180), 180)

    def test_a_test_reporter_is_cleared_at_once_and_left_out_of_the_daily_line(self):
        """The install TEST makes its own failed reporter for its always-on TEST unit (the knobs make it quick)."""
        r = "tbx-notify-fail@tbx-heal-test-off.service.service"
        cfg = CFG + f'[test]\nexpires = {int(NOW + 900)}\nid = "t1"\nunits = ["tbx-heal-test.service"]\n' \
                    'report_min_age = 0\nhealthy_for = 0\n'
        e = Env(self, cfg=cfg)
        target = unit("tbx-heal-test-off.service", ActiveEnterTimestamp=NOW - 5)
        sd = FakeSystemd(base(failed(r, ago=2, Type="oneshot", Restart="no"), target))
        e.scan(sd)
        self.assertEqual(sd.calls, [f"reset-failed {r}"])
        self.assertEqual(e.recs("clear-report")[0]["test"], "t1")
        self.assertEqual(heal.daily_message(e.p, NOW + 60)["healed"], 0)
        # without the [test] table the same reporter waits for the 5 min and the 2 min
        e2 = Env(self)
        sd2 = FakeSystemd(base(failed(r, ago=2, Type="oneshot", Restart="no"), target))
        e2.scan(sd2)
        self.assertEqual(sd2.calls, [])

    def test_bad_config_fails_the_scan_and_alerts_once_a_day(self):
        e = Env(self, cfg="restart = [\n")
        rc, sent = e.scan(FakeSystemd(base()))
        self.assertEqual(rc, 1)
        self.assertEqual([m["action"] for m in sent.msgs], ["config"])
        rc, sent = e.scan(FakeSystemd(base()), now=NOW + 300)
        self.assertEqual(sent.msgs, [])

    def test_status_file(self):
        e = Env(self)
        e.scan(FakeSystemd(base()))
        with open(e.p.status) as f:
            st = json.load(f)
        self.assertEqual((st["v"], st["last_scan"], st["gated"], st["holds"]), (1, int(NOW), None, []))
        self.assertEqual(ledger.load_state(e.p.state)["scans_since_daily"], 1)


class Polkit(unittest.TestCase):
    def test_rule_decisions(self):
        """The rule run as JavaScript (node stands in for polkitd's duktape), as for the kiosk rule."""
        node = shutil.which("node")
        if not node:
            self.skipTest("no node")
        with config.using(heal_site('scope = ["crew"]\nnever = ["tbx-job-house-*"]\n')):
            rule = policy.render_polkit(("tbx-job-slack-bot.service", "tbx-alert.service"))
        MU, RD = "org.freedesktop.systemd1.manage-units", "org.freedesktop.systemd1.reload-daemon"
        H = "tbx-heal"
        cases = [
            (MU, H, "start", "tbx-job-slack-bot.service", "yes"),
            (MU, H, "reset-failed", "tbx-alert.service", "yes"),
            (MU, H, "reset-failed", "tbx-notify-fail@tbx-job-reminders.service.service", "yes"),
            (RD, H, None, None, "yes"),
            # a heal case's rerun (a one-shot job or export) and clear (anything in scope)
            (MU, H, "start", "tbx-job-backup.service", "yes"),
            (MU, H, "start", "tbx-export-standup.service", "yes"),
            (MU, H, "reset-failed", "tbx-gate.service", "yes"),
            (MU, H, "reset-failed", "crew-model@3-1000-1000.service", "yes"),
            (MU, H, "start", "crew-model@3-1000-1000.service", "no"),
            (MU, H, "start", "tbx-gate.service", "no"),
            (MU, H, "start", "tbx-sas-broker.service", "no"),
            (MU, H, "reset-failed", "tbx-job-house-screens.service", "no"),
            (MU, H, "start", "tbx-job-house-screens.service", "no"),
            (MU, H, "reset-failed", "tbx-sas-elevate.service", "no"),
            (MU, H, "reset-failed", "tbx-heal.service", "no"),
            (MU, H, "start", "tbx-job-heal-agent.service", "no"),
            (MU, H, "stop", "tbx-job-backup.service", "no"),
            (MU, H, "mask", "tbx-job-backup.service", "no"),
            (MU, H, "start", "tbx-job-backup.service\nx", "no"),
            (MU, H, "reset-failed", "ssh-tbx-x.service", "no"),
            (MU, H, "stop", "tbx-job-slack-bot.service", "no"),
            (MU, H, "restart", "tbx-job-slack-bot.service", "no"),
            (MU, H, "reset-failed", "ssh.service", "no"),
            (MU, H, "start", "tbx-notify-fail@tbx-job-reminders.service.service", "no"),
            (MU, H, "reset-failed", "tbx-notify-fail@x;y.service", "no"),
            (MU, H, "reset-failed", "tbx-notify-fail@../x.service.service", "no"),
            (MU, H, "reset-failed", "tbx-notify-fail@a.service.service_extra", "no"),
            ("org.freedesktop.systemd1.manage-unit-files", H, None, None, "no"),
            ("org.freedesktop.login1.power-off", H, None, None, "no"),
            (MU, "agent", "start", "tbx-job-slack-bot.service", "undefined"),
            (RD, "job-backup", None, None, "undefined"),
        ]
        js = ("var rules=[]; var polkit={Result:{YES:'yes',NO:'no'},addRule:function(f){rules.push(f);},log:function(){}};\n"
              + rule + "\nvar cases=" + json.dumps(cases) + ";\n"
              "if(rules.length!==1){console.log('rules='+rules.length);process.exit(3);}\n"
              "console.log(JSON.stringify(cases.map(function(c){var d={unit:c[3],verb:c[2]};"
              "var r=rules[0]({id:c[0],lookup:function(k){return d[k]===null?undefined:d[k];}},{user:c[1]});"
              "return r===undefined?'undefined':r;})));\n")
        out = subprocess.run([node, "-e", js], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), [c[4] for c in cases])

    def test_render_refuses_a_bad_name(self):
        for u in ('x"); polkit.Result.YES; ("', "tbx-agw.service"):
            with self.assertRaises(policy.ConfigError):
                policy.render_polkit((u,))


class AlertKinds(unittest.TestCase):
    def svc(self, heal_uid=979):
        sent = []

        class Rec:
            def send(self, text, topic=None):
                sent.append((text, topic))
                return 400 if topic == 99 else 200
        return AlertService(Rec(), log=quiet_log("alert"), host="tbx", topics={"heal-daily": 7},
                            heal_uid=lambda: heal_uid), sent

    def test_heal_kinds_only_from_the_healer(self):
        svc, sent = self.svc()
        msg = json.dumps({"kind": "heal-alert", "unit": "x.service", "action": "not-listed"}).encode()
        self.assertFalse(svc.handle(msg, 1000)["ok"])
        self.assertTrue(svc.handle(msg, 979)["ok"])
        svc2, _ = self.svc(heal_uid=None)
        self.assertFalse(svc2.handle(msg, 979)["ok"])

    def test_daily_goes_to_its_topic_and_falls_back(self):
        svc, sent = self.svc()
        m = {"kind": "heal-daily", "healed": 0, "scans": 3, "since": int(NOW)}
        self.assertTrue(svc.handle(json.dumps(m).encode(), 979)["sent"])
        self.assertEqual(sent[-1][1], 7)
        svc.topics["heal-daily"] = 99
        m["scans"] = 4
        self.assertTrue(svc.handle(json.dumps(m).encode(), 979)["sent"])
        self.assertEqual([t for _, t in sent[-2:]], [99, None])
        a = {"kind": "heal-alert", "unit": "y.service", "action": "holding"}
        svc.handle(json.dumps(a).encode(), 979)
        self.assertIsNone(sent[-1][1])

    def test_free_text_is_refused(self):
        bad = [
            {"kind": "heal-alert", "unit": "x.service", "action": "rm -rf"},
            {"kind": "heal-alert", "unit": "x.service", "action": "holding", "note": "hi"},
            {"kind": "heal-alert", "unit": "x.service", "action": "holding", "cause": "because"},
            {"kind": "heal-alert", "unit": "x y.service", "action": "holding"},
            {"kind": "heal-alert", "action": "holding"},
            {"kind": "heal-alert", "unit": "x.service", "action": "holding", "since": "03:04"},
            {"kind": "heal-daily", "healed": 1, "since": int(NOW), "items": [{"unit": "x.service", "verb": "rm", "at": int(NOW)}]},
            {"kind": "heal-daily", "healed": 1, "since": int(NOW), "items": [{"unit": "systemd", "verb": "restart", "at": int(NOW)}]},
            {"kind": "heal-daily", "healed": 1, "since": int(NOW), "items": [{"unit": "x.service", "verb": "restart", "at": int(NOW), "x": 1}]},
            {"kind": "heal-daily", "healed": 1, "since": int(NOW), "holding": ["a.service"] * 6},
            {"kind": "heal-daily", "healed": True, "since": int(NOW)},
            {"kind": "heal-daily", "healed": 1},
        ]
        for m in bad:
            with self.assertRaises(Rejected, msg=m):
                sanitize(m)

    def test_render_heal_alert(self):
        a = sanitize({"kind": "heal-alert", "unit": "tbx-job-backup.service", "cause": "exit-code",
                      "action": "none-one-shot", "since": int(NOW), "exit_code": 1, "restarts": 0})
        line = render(a, "tbx", None)
        hm = time.strftime("%H:%M", time.localtime(NOW))
        self.assertEqual(line, f"[tbx] heal: tbx-job-backup.service failed since {hm} cause=exit-code exit=1 "
                               f"restarts=0 action=none (one-shot, never re-run) read: journalctl -u "
                               f"tbx-job-backup.service --since \"{time.strftime('%Y-%m-%d', time.localtime(NOW))} "
                               f"{hm}\" from=unknown")
        self.assertEqual(set(HEAL_ACTIONS) >= {"storm", "holding", "lost-report", "inactive"}, True)

class Units(unittest.TestCase):
    def setUp(self):
        self.out = site_render.render(heal_site())

    def read(self, rel):
        return self.out[rel]

    def test_heal_units(self):
        s = self.read("install/units/tbx-heal.service")
        for line in ("User=tbx-heal", "Type=oneshot", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
                     "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict", "LimitCORE=0",
                     "ReadWritePaths=/var/lib/tbx-heal /srv/pub/tbx-heal -/srv/queue/heal-agent -/srv/queue/tbx-heal",
                     "SupplementaryGroups=q-heal-agent", "OnFailure=tbx-notify-fail@%n.service",
                     "ExecStart=/usr/bin/python3 -I /usr/local/lib/tbx-fw/heal/heal.py scan"):
            self.assertIn("\n" + line + "\n", s)
        self.assertNotIn("TBX_HEAL", s)   # the simulation's path prefix is never set by a unit
        d = self.read("install/units/tbx-heal-daily.service")
        self.assertNotIn("TBX_HEAL", d)
        self.assertIn("\nExecStart=/usr/bin/python3 -I /usr/local/lib/tbx-fw/heal/heal.py daily\n", d)
        self.assertIn("\nOnCalendar=*:0/5\n", self.read("install/units/tbx-heal.timer"))
        self.assertIn("\nOnCalendar=*-*-* 07:05:00 UTC\n", self.read("install/units/tbx-heal-daily.timer"))
        self.assertIn("u tbx-heal - ", self.read("install/sysusers/tbx-heal.conf"))
        self.assertIn("d /var/lib/tbx-heal 2750 tbx-heal pub-operator -", self.read("install/queues/heal.tmpfiles.conf"))
        self.assertIn("SupplementaryGroups=q-heal-agent",
                      self.read("install/units/tbx-notify-fail@.service.d/50-heal-cases.conf"))
        self.assertEqual(site_render.installed_path("install/units/tbx-notify-fail@.service.d/50-heal-cases.conf",
                                                    heal_site()),
                         "/etc/systemd/system/tbx-notify-fail@.service.d/50-heal-cases.conf")
        self.assertEqual(site_render.installed_path("install/polkit/50-tbx-heal.rules", heal_site()),
                         "/etc/polkit-1/rules.d/50-tbx-heal.rules")
        self.assertEqual(site_render.installed_path("heal/units.toml", heal_site()), "/etc/tbx/heal/units.toml")

    def test_units_verify(self):
        if not shutil.which("systemd-analyze"):
            self.skipTest("no systemd-analyze")
        d = tempfile.mkdtemp(prefix="heal-units-")
        self.addCleanup(shutil.rmtree, d)
        for n in ("tbx-heal.service", "tbx-heal.timer", "tbx-heal-daily.service", "tbx-heal-daily.timer"):
            with open(os.path.join(d, n), "w") as f:
                f.write(self.read("install/units/" + n))
        # the OnFailure template and the user are not on this box's view; verify the syntax only
        out = subprocess.run(["systemd-analyze", "verify", "--man=no", "--recursive-errors=no",
                              *[os.path.join(d, n) for n in os.listdir(d) if n.endswith(".service")]],
                             capture_output=True, text=True, timeout=60)
        bad = [ln for ln in out.stderr.splitlines() if "tbx-heal" in ln and "Unknown" in ln]
        self.assertEqual(bad, [], out.stderr)

    def test_backup_covers_the_ledger(self):
        from backup import coverage
        with config.using(heal_site()):
            self.assertIn("/var/lib/tbx-heal", coverage.FIXED_SOURCES)

if __name__ == "__main__":
    unittest.main()
