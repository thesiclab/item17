"""The example site package's adapters entry point (common/registry.py): one sample adapter, zabbix.

Pure: the verb table and the framework's schema helpers only, never the service (zabbix_adapter.py), so the mint
and the gate can import it.
"""

from __future__ import annotations

from common.registry import Adapter
from item17_example import zabbix_verbs as zv
from manifest.schema import ManifestError, check_keys, strlist


def params(d: dict, where: str) -> dict:
    """[routes.zabbix] of a manifest -> the class's parameters (they travel in its run token)."""
    check_keys(d, {"verbs", "items"}, where)
    verbs = strlist(d, "verbs", where)
    if not verbs:
        raise ManifestError(f"{where}.verbs: at least one verb")
    for v in verbs:
        if v not in zv.VERBS:
            raise ManifestError(f"{where}.verbs: {v} is not a zabbix verb ({', '.join(zv.VERBS)})")
    items = strlist(d, "items", where, zv.ITEM_RE)
    if "history_push" in verbs and not items:
        raise ManifestError(f"{where}.items: at least one host:key item")
    if items and "history_push" not in verbs:
        raise ManifestError(f"{where}.items: only the history_push verb takes items")
    return {"verbs": verbs, "items": items}


def adapters(site) -> list[Adapter]:
    return [Adapter(zv.ROUTE, zv.VERBS, zv.validate, params, response_cap=262_144, credential="zabbix-token")]
