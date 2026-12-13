"""The hands' side of a heal case (heal/cases.py): what <prefix>-heal does with cases and verdicts.

  queue    a failure the scan would have alerted about, in scope (cases.in_scope), becomes ONE case for the brain
           (job class heal-agent) instead; at most CASES_PER_HOUR an hour, the rest are alerts as before
  verdict  the brain's answer in /srv/queue/<prefix>-heal/<case>.json (owner job-heal-agent only) is checked and carried out:
             rerun     reset-failed + start, only a one-shot job or export (cases.may_rerun), once per case
             clear     reset-failed (a transient or expected failure, or one a fix PR now covers)
             fixed     reset-failed; the PR link goes to the case log
             escalate  nothing: the unit stays failed and the status file shows the brain's one line
           a unit that failed again within REFAIL_WINDOW of a heal is escalated, whatever the verdict says
  silent   a case with no verdict after CASE_STALE is an alert (the brain is down or stuck)
  log      /srv/pub/<prefix>-heal/cases.jsonl, one line per finished case: unit, cause, action, result, PR

Every systemd step goes through polkit's rule for user <prefix>-heal (heal/policy.py render_polkit); a verdict never
names a step, only one of the four words, so the brain cannot ask the hands for anything else.
"""

from __future__ import annotations

import json
import os
import pwd
import stat
from typing import Callable

from heal import cases, ledger

CASE_STALE = 3600          # no verdict after an hour: the brain is not answering, alert as before
REFAIL_WINDOW = 3600       # a unit that fails again within an hour of a heal escalates instead of looping
CASES_PER_HOUR = 12        # more failures than this in an hour are a storm: alerts, not cases
ESCALATED_DAYS = 7         # how far back the status file's escalated list looks (the unit must still be failed)
CONVERT = ("none-one-shot", "not-listed", "holding", "lost-report", "unit-gone")   # alert actions that become cases
HEALS = ("rerun", "clear", "fixed")


def agent_uid() -> int | None:
    try:
        return pwd.getpwnam(cases.AGENT_USER).pw_uid
    except KeyError:
        return None


def book(recs: list[dict]) -> tuple[dict, dict]:
    """(opened, done): case id -> its newest "case" / "case-done" ledger line."""
    opened, done = {}, {}
    for r in recs:
        cid = r.get("case")
        if not isinstance(cid, str):
            continue
        if r.get("verb") == "case":
            opened[cid] = r
        elif r.get("verb") == "case-done":
            done[cid] = r
    return opened, done


def queued_last_hour(recs: list[dict], now: float) -> int:
    return sum(1 for r in recs if r.get("verb") == "case" and now - r["t"] < 3600 and not r.get("test"))


def healed_recently(recs: list[dict], unit: str, before: float) -> bool:
    """A heal of `unit` (rerun, clear, fixed with result ok) in the REFAIL_WINDOW before `before` (the new failure)."""
    return any(r.get("verb") == "case-done" and r.get("unit") == unit and r.get("action") in HEALS
               and r.get("result") == "ok" and 0 <= before - r["t"] < REFAIL_WINDOW for r in recs)


def read_verdict_file(path: str, owner: int | None) -> dict:
    """One verdict, opened without following links; its owner must be the brain's user. Raises ValueError."""
    if owner is None:
        raise ValueError("the brain's user does not exist")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        raise ValueError(f"verdict unreadable ({type(e).__name__})") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner:
            raise ValueError("verdict is not a regular file of the brain's user")
        return cases.parse_verdict(f.read(cases.VERDICT_MAX + 1))


def pending(queue: str) -> list[str]:
    try:
        names = sorted(os.listdir(queue))
    except FileNotFoundError:
        return []
    return [os.path.join(queue, n) for n in names if n.endswith(".json") and not n.startswith(".")]


def carry_out(v: dict, props: dict, recs: list[dict], run: Callable, now: float) -> tuple[str, str, str]:
    """-> (action, result, cause). The only systemd steps: reset-failed, and start for a rerun."""
    unit, action, cause = v["unit"], v["action"], v["cause"]
    inv = run_id(props)
    if props.get("ActiveState") != "failed" or inv != v["invocation"]:
        return action, "superseded", cause            # it ran again since, or someone cleared it: nothing to do
    failed_at = _ts(props.get("StateChangeTimestamp")) or now
    if action in HEALS and healed_recently(recs, unit, failed_at):
        return "escalate", "refailed", cases.one_line("failed again within 1 h of a heal: " + cause)
    if action == "rerun" and not (cases.may_rerun(unit) and props.get("Type") == "oneshot"):
        action = "clear"                              # not a safe rerun: only cleared
    if action == "escalate":
        return action, "escalated", cause
    steps = [["reset-failed", "--", unit]]
    if action == "rerun":
        steps.append(["start", "--no-block", "--", unit])
    for s in steps:
        try:
            run(s)
        except (RuntimeError, OSError):
            return action, "refused" if s[0] == "reset-failed" else "start-failed", cause
    return action, "ok", cause


def _ts(v) -> float | None:
    v = str(v or "")
    if v.startswith("@"):
        try:
            return float(v[1:])
        except ValueError:
            return None
    return None


def log_case(path: str, rec: dict) -> None:
    """One line per finished case for status readers and the operator (0644 in the healer's pub folder)."""
    line = json.dumps({k: rec[k] for k in ("t", "unit", "cause", "action", "result", "pr", "verdict") if k in rec},
                      sort_keys=True) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)


def process(queue: str, show: Callable, run: Callable, ledger_path: str, log_path: str, now: float,
            gated: bool, st: dict, owner: int | None, log=None) -> int:
    """Carry out every waiting verdict (and the deferred ones). While a package or install run holds (gated), a heal
    waits in state.json "deferred" (the file is taken, so the .path unit does not fire again); an escalation never
    waits. Returns the number of verdicts finished."""
    deferred = st.get("deferred") if isinstance(st.get("deferred"), dict) else {}
    todo: list[dict] = [v for v in deferred.values() if isinstance(v, dict)]
    deferred = {}
    for path in pending(queue):
        try:
            todo.append(read_verdict_file(path, owner))
        except ValueError as e:
            ledger.append({"verb": "verdict-refused", "file": os.path.basename(path)[:80], "why": str(e)[:80]},
                          ledger_path, now)
            if log:
                log.event("verdict-refused", why=str(e)[:80])
        try:
            os.unlink(path)
        except OSError:
            pass
    done_n = 0
    recs = ledger.read(ledger_path)
    _, done = book(recs)
    for v in todo:
        if v["case"] in done:
            continue
        if gated and v["action"] != "escalate":
            deferred[v["case"]] = v
            continue
        props = show([v["unit"]]).get(v["unit"], {})
        action, result, cause = carry_out(v, props, recs, run, now)
        rec = {"verb": "case-done", "case": v["case"], "unit": v["unit"], "invocation": v["invocation"],
               "action": action, "result": result, "cause": cause, "verdict": v["verdict"],
               **({"pr": v["pr"]} if v["pr"] else {})}
        ledger.append(rec, ledger_path, now)
        recs.append({"t": now, **rec})
        done[v["case"]] = rec
        log_case(log_path, {"t": int(now), "pr": v["pr"], **{k: rec[k] for k in ("unit", "cause", "action", "result",
                                                                                   "verdict")}})
        if log:
            log.event("case-done", unit=v["unit"], action=action, result=result)
        done_n += 1
    st["deferred"] = deferred
    return done_n


def run_id(props: dict) -> str:
    return props.get("InvocationID", "") or str(props.get("StateChangeTimestamp", ""))[:64]


def status_view(recs: list[dict], failed: dict, now: float) -> tuple[list[str], list[dict]]:
    """(working, escalated) for status.json, over the failed units (name -> systemd properties). Working: a unit in
    the heal scope whose failure has no answer from the brain yet and is under CASE_STALE old (notify-fail queued it
    at once, or the scan will within a minute). Escalated: the brain could not heal it, same run, with its one line.
    Everything else failed (out of scope, a silent brain, a heal that did not take) status readers count as failed as before."""
    _, done = book(recs)
    working, esc = set(), {}
    for u, p in failed.items():
        if not cases.in_scope(u):
            continue
        cid = cases.case_id(u, run_id(p))
        r = done.get(cid)
        if r is None:
            since = _ts(p.get("StateChangeTimestamp"))
            if since is None or now - since < CASE_STALE:
                working.add(u)
        elif r.get("action") == "escalate" and now - r["t"] < ESCALATED_DAYS * 86400:
            esc[u] = {"unit": u, "why": cases.one_line(r.get("cause")), "at": int(r["t"])}
    return sorted(working), sorted(esc.values(), key=lambda e: e["at"])

