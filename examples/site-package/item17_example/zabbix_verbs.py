"""Fixed verbs of the sample `zabbix` adapter route. Used twice: by the gate (against the class's parameters in the
token) and by the adapter service (against the class named by the gate). No job text reaches the upstream without
passing a fullmatch here.

  verb          upstream call (made by zabbix_adapter.py)
  problems      problem.get + trigger.get: severity, start time, name and host of the open problems (at most 50)
  history_push  history.push of numeric values to host:key items the class lists in its manifest
"""

from __future__ import annotations

import math
import re

from common.registry import VerbError

ROUTE = "zabbix"
VERBS = ("problems", "history_push")
HOST_RE = re.compile(r"^[A-Za-z0-9._ -]{1,128}$")
KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
ITEM_RE = re.compile(r"^[A-Za-z0-9._ -]{1,128}:[A-Za-z0-9._-]{1,128}$")
MAX_ITEMS = 10


def _only(obj, allowed: set[str], what: str) -> None:
    if not isinstance(obj, dict) or set(obj) != allowed:
        raise VerbError(400, f"{what}: arguments must be exactly {sorted(allowed)}")


def validate(verb: str, args, allow: dict) -> dict:
    """Normalized arguments, or VerbError. `allow`: the class's parameters ({"verbs": [...], "items": [...]})."""
    if verb not in VERBS:
        raise VerbError(404, f"{ROUTE}: unknown verb {str(verb)[:40]!r}")
    if verb not in (allow or {}).get("verbs", []):
        raise VerbError(403, f"{ROUTE}/{verb}: not allowed for this class")
    w = f"{ROUTE}/{verb}"
    if verb == "problems":
        _only(args, set(), w)
        return {}
    _only(args, {"items"}, w)
    items = args["items"]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
        raise VerbError(400, f"{w}.items: 1..{MAX_ITEMS} items")
    out = []
    for i, it in enumerate(items):
        _only(it, {"host", "key", "value"}, f"{w}.items[{i}]")
        host, key, v = it["host"], it["key"], it["value"]
        if not isinstance(host, str) or not HOST_RE.fullmatch(host) or not isinstance(key, str) \
                or not KEY_RE.fullmatch(key):
            raise VerbError(400, f"{w}.items[{i}]: host and key")
        if f"{host}:{key}" not in allow.get("items", []):
            raise VerbError(403, f"{w}: item {host}:{key} not listed for this class")
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or abs(v) >= 1e12:
            raise VerbError(400, f"{w}.items[{i}].value: a finite number")
        out.append({"host": host, "key": key, "value": v})
    return {"items": out}
