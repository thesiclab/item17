"""Heal cases: the hand-off between the hands (<prefix>-heal, polkit, no model) and the brain (job class heal-agent,
a model, no systemd).

  failure   <prefix>-notify-fail@<unit> (user <prefix>-alert) or the 5-minute scan (user <prefix>-heal) writes ONE
            case file /srv/queue/heal-agent/<case id>.json for a failed unit in scope, instead of an alert
  brain     job class heal-agent reads the case, the unit file, the job's code and the unit's journal (<prefix>-jread),
            asks the model, may open a fix pull request, and writes ONE verdict /srv/queue/<prefix>-heal/<case id>.json
  hands     <prefix>-heal (<prefix>-heal-act.path starts its scan while a verdict waits) checks the verdict against the
            rules below and does the one systemd step it allows: reset-failed, or reset-failed + start (a rerun)

Scope (heal/names.py): the site's own units (<prefix>-*.service, plus the [heal] scope prefixes). Never a case: Sas
Mode's units, the healer and its agent, the reporters, the negative test, and the site's [heal] never patterns.

The case id is a UUID derived from the unit and its systemd invocation, so both writers name the same failure the
same way and one failure is one case. Only systemd's own properties travel in a case; nothing a job wrote.
"""

from __future__ import annotations

import json
import os
import re
import uuid

from heal import names
from heal.names import AGENT_CLASS, AGENT_USER  # noqa: F401  (the agent's class and user, for callers)

ACTIONS = ("rerun", "clear", "escalate", "fixed")
CAUSES_MAX = 160          # one line of diagnosis, as the status file shows it
PROPS = ("Id", "Type", "Result", "ExecMainStatus", "ExecMainCode", "NRestarts", "InvocationID", "ActiveState",
         "StateChangeTimestamp", "FragmentPath", "Restart", "LoadState")
CASE_MAX = 16 * 1024
VERDICT_MAX = 8 * 1024
_NS = uuid.UUID("6d1c3f5e-5a1e-4b0b-9a5e-6865616c3131")   # fixed: the same failure always gets the same id
ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100})/pull/[0-9]{1,9}$")


def in_scope(unit: str) -> bool:
    n = names.get()
    return bool(n.scope_re.fullmatch(unit)) and not n.case_never_re.fullmatch(unit) and not n.site_excluded(unit)


def may_rerun(unit: str) -> bool:
    return in_scope(unit) and bool(names.get().rerun_re.fullmatch(unit))


def case_id(unit: str, invocation: str) -> str:
    return str(uuid.uuid5(_NS, f"{unit}\n{invocation}"))


def one_line(text, cap: int = CAUSES_MAX) -> str:
    s = " ".join(str(text or "").split())
    s = "".join(c for c in s if c.isprintable())
    return s if len(s) <= cap else s[:cap - 1] + "…"


def write_case(unit: str, props: dict, source: str, now: float, queue: str | None = None) -> str:
    """Queue one case. -> "queued" | "exists" (this failure is queued already) | "out-of-scope".
    Raises OSError when the queue cannot be written (the caller falls back to an alert)."""
    if not in_scope(unit):
        return "out-of-scope"
    inv = str(props.get("InvocationID") or "") or str(props.get("StateChangeTimestamp") or "")[:64]
    cid = case_id(unit, inv)
    queue = queue or names.get().case_queue
    final = os.path.join(queue, cid + ".json")
    if os.path.lexists(final):
        return "exists"
    doc = {"v": 1, "id": cid, "unit": unit, "invocation": inv, "source": source, "at": int(now),
           "props": {k: str(props[k])[:300] for k in PROPS if k in props}}
    # written under a dot name (the .path glob is *.json and a dot name never matches), then linked: link() refuses
    # an existing name, so the other writer's copy of the same failure is never replaced
    tmp = os.path.join(queue, f".{cid}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f, sort_keys=True)
        os.link(tmp, final)
    except FileExistsError:
        return "exists"
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return "queued"


def parse_verdict(data: bytes) -> dict:
    """A verdict file from the brain, checked field by field. Raises ValueError (fixed words) on anything else."""
    if len(data) > VERDICT_MAX:
        raise ValueError("verdict over the size cap")
    try:
        d = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        raise ValueError("verdict is not JSON") from None
    if not isinstance(d, dict) or d.get("v") != 1:
        raise ValueError("verdict has no version 1")
    if set(d) - {"v", "case", "unit", "invocation", "action", "cause", "pr", "verdict"}:
        raise ValueError("verdict has unknown keys")
    cid, unit, action = d.get("case"), d.get("unit"), d.get("action")
    if not isinstance(cid, str) or not ID_RE.fullmatch(cid):
        raise ValueError("verdict case id malformed")
    if not isinstance(unit, str) or not in_scope(unit):
        raise ValueError("verdict unit out of scope")
    inv = d.get("invocation")
    if not isinstance(inv, str) or len(inv) > 64 or case_id(unit, inv) != cid:
        raise ValueError("verdict case id does not match its unit")
    if action not in ACTIONS:
        raise ValueError("verdict action unknown")
    pr = d.get("pr")
    m = URL_RE.fullmatch(pr) if isinstance(pr, str) else None
    if pr is not None and not (m and m.group(1) in names.get().repos):
        raise ValueError("verdict PR link malformed or not in [heal] repos")
    if action == "fixed" and pr is None:
        raise ValueError("a fixed verdict needs its PR link")
    kind = d.get("verdict", "")
    if kind not in ("", "transient", "bug", "unknown"):
        raise ValueError("verdict kind unknown")
    return {"case": cid, "unit": unit, "invocation": inv, "action": action, "cause": one_line(d.get("cause")),
            "pr": pr, "verdict": kind}


def write_verdict(v: dict, queue: str | None = None) -> str:
    """The brain's side: one file <case id>.json, written under a dot name and renamed (the .path glob is *.json)."""
    queue = queue or names.get().verdict_queue
    path = os.path.join(queue, v["case"] + ".json")
    tmp = os.path.join(queue, "." + v["case"] + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump({"v": 1, **v}, f, sort_keys=True)
    os.rename(tmp, path)
    return path
