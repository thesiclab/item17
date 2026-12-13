"""<prefix>-heal: the healer (docs/heal.md). Runs as user <prefix>-heal from two timers; no socket, no input from any
user.

  heal.py scan              every 5 min (<prefix>-heal.timer): look, repair the fixed list, alert the rest
  heal.py daily [--preview] [heal] daily (<prefix>-heal-daily.timer): one summary line; --preview prints it only
  heal.py release UNIT      root only: end a hold before its 24 quiet hours
  heal.py render-polkit     print the polkit rule for /etc/<prefix>/heal/units.toml (the installer writes it as root)

The repairs run through `systemctl --no-ask-password` as <prefix>-heal; polkit (/etc/polkit-1/rules.d/50-<prefix>-heal.rules)
allows exactly: start and reset-failed of the listed units, reset-failed of reporters, daemon-reload.
"""

from __future__ import annotations

import argparse
import fcntl
import os
import sys
import time
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alert.sender import send_alert  # noqa: E402
from common import paths  # noqa: E402
from common.log import Log  # noqa: E402
from heal import cases, hands, ledger, names, policy, state  # noqa: E402

# Seconds to wait for the alert service's answer: longer than its own Telegram timeout (10 s). A 5 s wait once gave up
# at 5.1 s while the alert service sent the daily line at 6.4 s, and the healer
# counted "answered" and failed its unit although the line was delivered.
REPLY_TIMEOUT = 20.0
# a failed unit in the brain's scope becomes a case after a minute (systemd's own Restart= first)
CASE_AFTER = 60


def send_report(msg: dict, path: str) -> dict:
    return send_alert(msg, path, timeout=REPLY_TIMEOUT)
def _root() -> str:
    """A path prefix for the installer's simulation only (like common/paths: env overrides exist only for tests).
    The units set no such variable and take no environment from any user."""
    return os.environ.get(f"{names.get().prefix.upper()}_HEAL_ROOT", "")


class Paths:
    def __init__(self, config=None, ledger_path=None, state_path=None, status=None, lock=None, alert_socket=None,
                 case_queue=None, verdict_queue=None, cases_log=None):
        r, n = _root(), names.get()
        self.config = config or r + n.config
        self.ledger = ledger_path or r + n.ledger
        self.state = state_path or r + n.state
        self.status = status or r + n.status
        self.lock = lock or r + n.lock
        self.install_lock = r + n.install_lock
        self.alert_socket = alert_socket or paths.ALERT_SOCKET
        # the brain's case queue, its verdicts for the hands, the case log, the brain's user
        self.case_queue = case_queue or r + n.case_queue
        self.verdict_queue = verdict_queue or r + n.verdict_queue
        self.cases_log = cases_log or r + n.cases_log
        # a simulation (<PREFIX>_HEAL_ROOT) has no job-heal-agent user: its verdicts are the simulating user's files
        self.agent_uid = (int(os.environ.get(f"{n.prefix.upper()}_HEAL_AGENT_UID", os.getuid())) if r
                          else hands.agent_uid())


def load_config(path: str, now: float) -> policy.Config:
    try:
        with open(path) as f:
            text = f.read()
    except FileNotFoundError:
        return policy.Config(())
    return policy.parse_config(text, now)


def take_lock(path: str):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o640)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def package_run(props: dict, locks: list[str], now: float, quiet: int) -> str:
    """G1: why a package run is going on, or "" (dpkg locks held, an apt unit active or ended < quiet s ago)."""
    if any(_root() + p in locks for p in state.DPKG_LOCKS):
        return "dpkg lock held"
    for start, end in state.apt_windows(props):
        if end == float("inf"):
            return "apt unit active"
        if now - end < quiet:
            return "apt unit ended less than 10 min ago"
    return ""


def snapshot(run: state.Runner, cfg: policy.Config, now: float, locks_text: str | None = None,
             stat: Callable = os.stat) -> tuple[policy.Snapshot, list]:
    n = names.get()
    failed = state.failed_units(run)
    targets = [m.group(1) for u in failed if (m := n.reporter_re.fullmatch(u))]
    props = state.show(failed + targets + list(cfg.listed) + list(n.framework) + list(state.APT_UNITS), run)
    reload = state.need_reload(run)
    mt = [m for m in (state.newest_mtime(p, stat) for p in reload.values()) if m is not None]
    r = _root()
    install_lock = r + n.install_lock
    locks = state.held_locks(tuple(r + x for x in state.DPKG_LOCKS) + (install_lock,), locks_text, stat)
    quiet = cfg.knob("apt_quiet", policy.APT_QUIET)
    snap = policy.Snapshot(now=now, units=props, failed=failed, reload=reload, reload_newest=max(mt) if mt else None,
                           package_run=package_run(props, locks, now, quiet), install_run=install_lock in locks)
    return snap, state.apt_windows(props)


def send(msg: dict, path: str, sender: Callable = send_report) -> str:
    """'sent' | 'answered' (the alert service took it; rate-limited or refused) | 'unreachable' (try again next scan)."""
    try:
        resp = sender(msg, path)
    except (FileNotFoundError, ConnectionRefusedError, BlockingIOError):
        return "unreachable"
    except (OSError, ValueError):
        return "answered"   # after the connect: it may have been taken; never sent twice
    return "sent" if isinstance(resp, dict) and resp.get("sent") else "answered"


def queue_case(a: policy.Action, snap: policy.Snapshot, p: Paths, recs: list[dict], now: float, log: Log,
               test_mark) -> bool:
    """Hand a failure to the brain instead of alerting. False: alert as before (the hour's case budget is spent, or
    the queue cannot be written)."""
    if hands.queued_last_hour(recs, now) >= hands.CASES_PER_HOUR:
        log.event("case-limit", unit=a.unit)
        return False
    props = snap.units.get(a.unit, {})
    inv = hands.run_id(props)
    cid = cases.case_id(a.unit, inv)
    if cid in hands.book(recs)[1]:
        res = "done"        # the brain answered this failure already (notify-fail queued it): only remember the key
    else:
        try:
            res = cases.write_case(a.unit, props, "scan", now, p.case_queue)
        except OSError as e:
            log.event("case-error", unit=a.unit, error=type(e).__name__)
            return False
    rec = {"verb": "case", "key": a.key, "case": cid, "unit": a.unit, "invocation": inv, "result": res,
           **({"test": test_mark} if test_mark else {})}
    ledger.append(rec, p.ledger, now)
    if res != "done":
        recs.append({"t": now, **rec})
    log.event("case", unit=a.unit, result=res)
    return True


def silent_cases(snap: policy.Snapshot, mem: policy.Memory, p: Paths, now: float, apt: list, sender: Callable,
                 log: Log) -> None:
    """A case with no verdict after an hour, its unit still failed: the brain is down or stuck, so the operator
    gets the alert the case replaced (once per case)."""
    opened, done = hands.book(ledger.read(p.ledger))
    for cid, r in opened.items():
        key = "case-stale:" + cid
        u = r.get("unit", "")
        if cid in done or key in mem.alerted or now - r["t"] < hands.CASE_STALE or u not in snap.failed:
            continue
        mem.alerted.add(key)
        f = policy.alert_fields(u, snap.units.get(u, {}), "healer-silent", apt)
        res = send({"kind": "heal-alert", **f}, p.alert_socket, sender)
        log.event("alert", unit=u, action="healer-silent", result=res)
        if res != "unreachable":
            ledger.append({"verb": "alert", "key": key, "unit": u, "action": "healer-silent", "result": res},
                          p.ledger, now)


def scan(run: state.Runner = state.run_systemctl, now: float | None = None, p: Paths | None = None,
         sender: Callable = send_report, locks_text: str | None = None, stat: Callable = os.stat,
         log: Log | None = None) -> int:
    p, log = p or Paths(), log or Log(names.get().user)
    now = time.time() if now is None else now
    fd = take_lock(p.lock)
    if fd is None:
        log.event("busy")
        return 0
    try:
        st = ledger.load_state(p.state)
        try:
            cfg = load_config(p.config, now)
        except policy.ConfigError as e:
            log.event("config-error", error=str(e)[:200])
            if f"config:{int(now // 86400)}" not in ledger.memory(ledger.read(p.ledger), st, now).alerted:
                if send({"kind": "heal-alert", "action": "config"}, p.alert_socket, sender) != "unreachable":
                    ledger.append({"verb": "alert", "key": f"config:{int(now // 86400)}", "action": "config"},
                                  p.ledger, now)
            return 1
        snap, apt = snapshot(run, cfg, now, locks_text, stat)
        # carry out the brain's verdicts first, then look again at what is still failed
        gated_now = bool(snap.package_run) or (snap.install_run and not cfg.ignore_install_lock)
        if hands.pending(p.verdict_queue) or st.get("deferred"):
            if hands.process(p.verdict_queue, lambda us: state.show(us, run), run, p.ledger, p.cases_log, now,
                             gated_now, st, p.agent_uid, log):
                snap, apt = snapshot(run, cfg, now, locks_text, stat)
        cases_on = os.path.isdir(p.case_queue)
        if cases_on:
            snap.case_after = CASE_AFTER
        mem = ledger.memory(ledger.read(p.ledger), st, now, cfg.test_id)
        acts = policy.decide(snap, mem, cfg, apt)
        case_recs = ledger.read(p.ledger) if cases_on else []
        test_units = set(cfg.test_units)
        test_mark = cfg.test_id or True
        repairs = 0
        for a in acts:
            # an install TEST's own lines: its units, its reload, a reporter of a <prefix>-heal-test* unit
            test = (a.unit in test_units or (a.verb == "reload" and bool(cfg.test))
                    or (bool(cfg.test) and str(a.fields.get("target", "")).startswith(f"{names.get().prefix}-heal-test")))
            if a.verb in ("clear-report", "restart", "reload"):
                if a.verb == "clear-report":
                    steps = [["reset-failed", "--", a.unit]]
                elif a.verb == "restart":
                    steps = [["reset-failed", "--", a.unit], ["start", "--", a.unit]]
                else:
                    steps = [["daemon-reload"]]
                outcome = "ok"
                for s in steps:
                    try:
                        run(s)
                    except (RuntimeError, OSError) as e:
                        outcome = "refused" if s[0] == "reset-failed" or a.verb == "reload" else "failed"
                        log.event("repair-error", verb=a.verb, unit=a.unit, step=s[0], error=str(e)[:120])
                        break
                rec = {"verb": a.verb, "unit": a.unit, "outcome": outcome, **{k: v for k, v in a.fields.items()}}
                if test:
                    rec["test"] = test_mark
                ledger.append(rec, p.ledger, now)
                log.event("repair", verb=a.verb, unit=a.unit, outcome=outcome)
                repairs += outcome == "ok"
                if outcome != "ok":
                    up = snap.units.get(a.unit, {})
                    run_id = up.get("InvocationID", "") if a.verb != "reload" else str(int(now // 86400))
                    key = f"{outcome}:{a.verb}:{a.unit}:{run_id}"
                    if key not in mem.alerted:
                        mem.alerted.add(key)
                        f = policy.alert_fields(a.unit, up, "refused" if outcome == "refused" else "repair-failed", apt)
                        if a.verb == "reload":
                            f = {"action": f["action"]}
                        if send({"kind": "heal-alert", **f}, p.alert_socket, sender) != "unreachable":
                            ledger.append({"verb": "alert", "key": key, "unit": a.unit, "action": f["action"]},
                                          p.ledger, now)
            elif a.verb == "hold":
                mem.holds[a.unit] = {"since": now, "last_failed": now}
                ledger.append({"verb": "hold", "unit": a.unit, **({"test": test_mark} if test else {})}, p.ledger, now)
                log.event("hold", unit=a.unit)
            elif a.verb == "storm":
                if mem.storm_until <= now:
                    mem.storm_until = now + policy.STORM_PAUSE
                    ledger.append({"verb": "storm", "until": mem.storm_until}, p.ledger, now)
                    log.event("storm", until=mem.storm_until)
                    key = f"storm:{int(now)}"
                    if send({"kind": "heal-alert", "action": "storm"}, p.alert_socket, sender) != "unreachable":
                        ledger.append({"verb": "alert", "key": key, "action": "storm"}, p.ledger, now)
            elif a.verb == "alert":
                if (cases_on and cases.in_scope(a.unit) and a.fields.get("action") in hands.CONVERT
                        and queue_case(a, snap, p, case_recs, now, log, test_mark if test else None)):
                    continue
                res = send({"kind": "heal-alert", **a.fields}, p.alert_socket, sender)
                log.event("alert", unit=a.unit, action=a.fields.get("action"), cause=a.fields.get("cause"), result=res)
                if res != "unreachable":
                    ledger.append({"verb": "alert", "key": a.key, "unit": a.unit, "action": a.fields.get("action"),
                                   "cause": a.fields.get("cause"), "result": res,
                                   **({"test": test_mark} if test else {})}, p.ledger, now)
        if cases_on:
            silent_cases(snap, mem, p, now, apt, sender, log)
        st["holds"] = mem.holds
        st["storm_until"] = mem.storm_until
        st["scans_since_daily"] = int(st.get("scans_since_daily", 0)) + 1
        st["last_scan"] = now
        ledger.write_json(p.state, st)
        gate = snap.package_run or ("install run" if snap.install_run and not cfg.ignore_install_lock else "")
        recs = ledger.read(p.ledger)
        today = [r for r in recs if now - r["t"] < 86400 and not r.get("test")]
        failed_props = {u: snap.units.get(u, {}) for u in snap.failed}
        working, escalated = hands.status_view(recs, failed_props, now) if cases_on else ([], [])
        ledger.write_json(p.status, {
            "v": 1, "last_scan": int(now), "gated": gate or None, "failed": len(snap.failed),
            "need_reload": len(snap.reload), "repairs_24h": sum(1 for r in today if r.get("verb") in ledger.REPAIRS
                                                               and r.get("outcome") == "ok"),
            "alerts_24h": sum(1 for r in today if r.get("verb") == "alert"),
            "holds": sorted(mem.holds), "paused_until": int(mem.storm_until) if mem.storm_until > now else None,
            # cases the brain healed today, units whose case it is still working on, and the
            # units it could not heal (still failed, with its one line): only these are red on the kiosk
            "healed_24h": sum(1 for r in today if r.get("verb") == "case-done" and r.get("action") in hands.HEALS
                              and r.get("result") == "ok"),
            "working": working, "escalated": escalated,
        }, mode=0o644)
        log.event("scan", failed=len(snap.failed), actions=len(acts), repairs=repairs, gated=gate or None)
        return 0
    finally:
        os.close(fd)


def daily_message(p: Paths, now: float) -> dict:
    st = ledger.load_state(p.state)
    recs = ledger.read(p.ledger)
    sd = ledger.since_daily(recs, st, now)
    mem = ledger.memory(recs, st, now)
    healed = sd["healed"]
    return {"kind": "heal-daily", "healed": len(healed), "items": healed[:5], "more": max(0, len(healed) - 5),
            "lost": sd["lost"][:5], "holding": sorted(mem.holds)[:5], "paused": mem.storm_until > now,
            "scans": int(st.get("scans_since_daily", 0)), "since": int(sd["start"])}


def daily(preview: bool = False, now: float | None = None, p: Paths | None = None, sender: Callable = send_report,
          log: Log | None = None) -> int:
    p, log = p or Paths(), log or Log(names.get().user)
    now = time.time() if now is None else now
    if preview:
        from alert.sender import render, sanitize
        print(render(sanitize(daily_message(p, now)), None, os.getuid()))
        return 0
    fd = take_lock(p.lock)
    if fd is None:
        time.sleep(30)
        fd = take_lock(p.lock)
        if fd is None:
            log.event("busy")
            return 1
    try:
        msg = daily_message(p, now)
        res = send(msg, p.alert_socket, sender)
        log.event("daily", healed=msg["healed"], scans=msg["scans"], result=res)
        if res == "unreachable":
            return 1
        st = ledger.load_state(p.state)
        st["last_daily"] = now
        st["scans_since_daily"] = 0
        ledger.write_json(p.state, st)
        ledger.append({"verb": "daily", "healed": msg["healed"], "result": res}, p.ledger, now)
        ledger.prune(p.ledger, now)
        return 0 if res == "sent" else 1
    finally:
        os.close(fd)


def release(unit: str, p: Paths | None = None) -> int:
    p = p or Paths()
    if os.geteuid() != 0 and not _root():
        print("release: run as root (the healer itself has no release verb)", file=sys.stderr)
        return 2
    st = ledger.load_state(p.state)
    holds = st.get("holds", {})
    if not isinstance(holds, dict) or unit not in holds:
        print(f"release: {unit} is not held", file=sys.stderr)
        return 1
    del holds[unit]
    owner = os.stat(p.state)
    ledger.write_json(p.state, st)
    ledger.append({"verb": "release", "unit": unit}, p.ledger)
    for f in (p.state, p.ledger):
        os.chown(f, owner.st_uid, owner.st_gid)
    print(f"released {unit}: the healer may restart it again (limits from the ledger still apply)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{names.get().prefix}-heal")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan")
    d = sub.add_parser("daily")
    d.add_argument("--preview", action="store_true")
    r = sub.add_parser("release")
    r.add_argument("unit")
    rp = sub.add_parser("render-polkit")
    rp.add_argument("--config", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "scan":
        return scan()
    if a.cmd == "daily":
        return daily(a.preview)
    if a.cmd == "release":
        return release(a.unit)
    cfg = load_config(a.config or _root() + names.get().config, time.time())
    sys.stdout.write(policy.render_polkit(cfg.listed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
