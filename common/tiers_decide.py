"""Pure door decisions over a matched tier, approval state, and clock."""

from __future__ import annotations

import hmac

from common import approve_canon as canon


_PROOFS = ("webauthn", "desk", "master", "mobile")
_WINDOW = frozenset("v opened not_after by proof request record_b64u credential_id".split())
_GRANT = frozenset("v request action args_sha256 door granted not_after used by proof".split())


def _v1(d):
    return isinstance(d, dict) and type(d.get("v")) is int and d["v"] == 1


def _live(start, now, end, limit):
    return (type(start) is int and type(now) is int and type(end) is int
            and start <= now < end and end - start <= limit)


def decide(tier: str, window: dict | None, now: int) -> str:
    """Use the matched door row's tier, independently of any Sas lease."""
    if tier == "free":
        return "allow"
    if tier == "window":
        return "allow" if window_is_open(window, now) else "needs_window"
    if tier == "touch":
        return "needs_touch"
    raise ValueError("invalid door tier")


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
