"""The healer's ledger and state (paths: heal/names.py).

  /var/lib/<prefix>-heal/ledger.jsonl  append-only: one line per repair, alert, hold, storm, daily line (0640)
  /var/lib/<prefix>-heal/state.json    holds, the storm pause, scans since the daily line, last daily (0640)
  /srv/pub/<prefix>-heal/status.json   last scan, repairs today, holds, paused: for status readers

The limits are computed from the ledger. Lines marked "test" (an install TEST's own unit) never count toward the
storm or the daily line.
"""

from __future__ import annotations

import json
import os
import tempfile
import time

from heal import policy

KEEP = 14 * 86400
REPAIRS = ("clear-report", "restart", "reload")


def read(path: str) -> list[dict]:
    out = []
    try:
        with open(path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and isinstance(rec.get("t"), (int, float)):
                    out.append(rec)
    except FileNotFoundError:
        pass
    return out


def append(rec: dict, path: str, now: float | None = None) -> None:
    rec = {"t": round(time.time() if now is None else now, 3), **rec}
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
    finally:
        os.close(fd)


def write_json(path: str, data: dict, mode: int = 0o640) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def load_state(path: str) -> dict:
    try:
        with open(path) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def memory(recs: list[dict], st: dict, now: float, test_id: str = "") -> policy.Memory:
    """Limits from the ledger. A line of an install TEST counts only inside that same TEST (its id), so a rerun
    after an undo starts its TEST unit's limits fresh; no TEST line counts toward the storm."""
    mem = policy.Memory()
    for r in recs:
        if r.get("test") and r["test"] != test_id and r.get("verb") not in ("alert", "case"):
            continue
        age = now - r["t"]
        verb = r.get("verb")
        if verb in ("alert", "case") and isinstance(r.get("key"), str):
            mem.alerted.add(r["key"])
        if age >= 86400:
            continue
        if verb == "clear-report" and r.get("outcome") == "ok":
            mem.clears_24h += 1
        if verb == "restart" and isinstance(r.get("unit"), str):
            mem.restarts.setdefault(r["unit"], []).append(r["t"])
        if verb == "reload":
            mem.last_reload = max(mem.last_reload, r["t"])
        if verb in ("restart", "reload") and age < policy.STORM_WINDOW and not r.get("test"):
            mem.repairs_1h += 1
    holds = st.get("holds", {})
    if isinstance(holds, dict):
        for u, h in holds.items():
            if isinstance(h, dict) and isinstance(h.get("last_failed"), (int, float)) \
                    and now - h["last_failed"] < policy.HOLD_QUIET:
                mem.holds[u] = dict(h)
    if isinstance(st.get("storm_until"), (int, float)):
        mem.storm_until = float(st["storm_until"])
    return mem


def since_daily(recs: list[dict], st: dict, now: float) -> dict:
    """What the daily line covers: repairs and lost reports since the last daily line (or 24 h)."""
    last = st.get("last_daily")
    start = last if isinstance(last, (int, float)) else now - 86400
    healed, lost = [], []
    for r in recs:
        if r["t"] <= start or r.get("test") or r.get("outcome") != "ok" or r.get("verb") not in REPAIRS:
            continue
        # a cleared report is named by the unit it reported, not by its <prefix>-notify-fail@ reporter
        unit = r.get("target", "") if r["verb"] == "clear-report" else r.get("unit", "")
        healed.append({"unit": unit, "verb": r["verb"], "at": int(r["t"])})
        if r["verb"] == "clear-report" and r.get("lost"):
            lost.append({"unit": r.get("target", ""), "at": int(r.get("failed_at") or r["t"])})
    return {"healed": healed, "lost": lost, "start": start}


def prune(path: str, now: float | None = None) -> int:
    """Drop lines older than KEEP (alert keys of older failures are not needed: those invocations are long gone)."""
    now = time.time() if now is None else now
    recs = read(path)
    keep = [r for r in recs if now - r["t"] < KEEP]
    if len(keep) == len(recs):
        return 0
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    with os.fdopen(fd, "w") as f:
        for r in keep:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)
    return len(recs) - len(keep)
