"""Pure door decisions. The caller supplies a checked catalog, gate state and clock."""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from common import approve_canon as canon
from common import tiers as catalog


_PROOFS = ("webauthn", "desk", "master")
_WINDOW = frozenset("v opened not_after by proof request record_b64u credential_id".split())
_GRANT = frozenset("v request action args_sha256 door granted not_after used by proof".split())


def _v1(d):
    return isinstance(d, dict) and type(d.get("v")) is int and d["v"] == 1


def _live(start, now, end, limit):
    return (type(start) is int and type(now) is int and type(end) is int
            and start <= now < end and end - start <= limit)


@dataclass(frozen=True)
class Decision:
    verdict: str          # "run" | "park"
    tier: str             # "free" | "window" | "touch": the strictest tier among the matched rows
    rows: tuple           # the row ids that matched, in the order given
    reason: str           # "free" | "window_open" | "window_closed" | "touch" | "not_in_catalog" | "fixed_row"


def decide(actions: list, tiers: dict, window: dict | None, now: int) -> Decision:
    if not (isinstance(actions, list) and 1 <= len(actions) <= 8
            and all(isinstance(a, str) and catalog.ID_RE.fullmatch(a) for a in actions)
            and _v1(tiers) and isinstance(tiers.get("rows"), list) and type(now) is int):
        raise ValueError("invalid gate inputs")
    rows = tuple(actions)
    matches = [catalog.row(tiers, a) for a in rows]
    tier = max(("touch" if r is None else r["tier"] for r in matches), key=catalog.rank)
    if tier == "free":
        return Decision("run", tier, rows, "free")
    if tier == "window":
        if window_is_open(window, now):
            return Decision("run", tier, rows, "window_open")
        return Decision("park", tier, rows, "window_closed")
    if any(r and r["fixed"] for r in matches):
        reason = "fixed_row"
    elif any(r and r["tier"] == "touch" for r in matches):
        reason = "touch"
    else:
        reason = "not_in_catalog"
    return Decision("park", tier, rows, reason)


def decide_gate_row(action: str, tiers: dict, window: dict | None, now: int) -> Decision | None:
    """Session Gate rows must exist; even a Free row requires the operator's window."""
    row = catalog.row(tiers, action)
    if row is None:
        return None
    if row["tier"] == "touch":
        return Decision("park", "touch", (action,), "fixed_row" if row["fixed"] else "touch")
    if row["tier"] not in ("free", "window"):
        return None
    if window_is_open(window, now):
        return Decision("run", "window", (action,), "window_open")
    return Decision("park", "window", (action,), "window_closed")


def window_is_open(window: dict | None, now: int) -> bool:
    """window.json (or None when the file is absent) describes an open window at `now`."""
    w = window
    if not (_v1(w) and w.keys() == _WINDOW and _live(w["opened"], now, w["not_after"], 12 * 3600)
            and w["proof"] in _PROOFS and all(isinstance(w[k], str) and w[k] for k in ("request", "by"))
            and (w["credential_id"] is None if w["proof"] == "master"
                 else isinstance(w["credential_id"], str) and bool(w["credential_id"]))):
        return False
    try:
        record = canon.parse_canonical(canon.b64u_decode(w["record_b64u"]))
    except canon.CanonError:
        return False
    return isinstance(record, dict) and record.get("kind") == "window-open" and record.get("request") == w["request"]


def grant_matches(grant: dict | None, request: str, action: str, args_sha256: str, now: int) -> bool:
    """grants/<request>.json (or None) is an unspent, unexpired grant for exactly this action and argument hash."""
    g = grant
    return (_v1(g) and g.keys() == _GRANT and g["used"] is None and g["proof"] in _PROOFS
            and all(isinstance(g[k], str) and g[k] for k in ("request", "action", "door", "by"))
            and _live(g["granted"], now, g["not_after"], 7200)
            and g["request"] == request and g["action"] == action
            and isinstance(args_sha256, str) and bool(canon.HEX64_RE.fullmatch(args_sha256))
            and isinstance(g["args_sha256"], str) and g["args_sha256"].isascii()
            and hmac.compare_digest(g["args_sha256"], args_sha256))
