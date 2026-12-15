"""Kernel account mapping and the two fixed operation tables."""
from __future__ import annotations

import pwd
import re
from dataclasses import dataclass
from importlib import import_module
from typing import Callable

from adapt.ops_base import Context, Plan, Refusal
from common import approve_canon as canon, config, registry, tiers

HOUSEKEEPING = frozenset(("verbs", "status", "result", "cancel", "history", "bundle-submit"))
REQUESTER_ROW = "root-requester-disk"
CRED_REPLACE_ROW = "root-cred-seal-replace"

# Module suffix, verb, and all rows the handler is permitted to return.
_GROUPS = {
    "containers": {"containers": ("root-docker-read",)},
    "logs": {"logs": ("root-reads",)},
    "data": {"peek": ("root-reads",), "peek-private": ("root-peek-private",)},
    "credentials": {"cred-check": ("root-cred-check",), "cred-decrypt": ("root-cred-decrypt",),
                    "cred-seal": ("root-cred-seal", CRED_REPLACE_ROW), "cred-unseal": ("root-cred-seal",)},
    "facts": {"host-facts": ("root-reads",)},
    "units": {"job": ("root-job-unit-control", "root-oversight-change"),
              "fw-service": ("root-fw-service-restart", "root-fw-service-stop"),
              "unit-enable": ("root-unit-enable", "root-oversight-change", "root-firewall")},
    "free": {"access-probe": ("root-act-as-other-users",), "job-exec": ("root-act-as-other-users",)},
    "checks": {"fw-check": ("root-framework-tools",)},
    "nft": {"nft-try": ("root-nft-try",)},
    "data_changes": {"job-reset": ("root-delete-root-files",), "rm-data": ("root-delete-root-files",),
                     "acl": ("root-acl-perms",), "shred": ("root-secure-delete",)},
    "settings": {"sysctl": ("root-sysctl",), "netcfg": ("root-network-config",),
                 "tpm-pcr": ("root-reads", "root-tpm-pcr"), "linger": ("root-cron-linger",),
                 "broadcast": ("root-broadcast",), "passwd": ("root-passwords-sudoers",)},
    "system": {"apt": ("root-apt", "root-kernel-grub"), "undo": ("root-undo-script", "root-oversight-change"),
               "firewall": ("root-firewall",), "fw-temp-allow": ("root-firewall",),
               "kill": ("root-kill", "root-oversight-change"), "user-add": ("root-users-groups",),
               "reboot": ("root-reboot",), "audit-rule": ("root-audit-rules",),
               "disk": ("root-disks", REQUESTER_ROW), "kernel": ("root-kernel-grub",)},
}
CORE = {name: (module, rows) for module, verbs in _GROUPS.items() for name, rows in verbs.items()}
MAX_STDIN = 65536


@dataclass(frozen=True)
class OpsVerb:
    name: str
    rows: tuple[str, ...]
    prepare: Callable[[Context, list[str], bytes], Plan]
    tables: tuple[str, ...] = ("agent",)
    stdin_max: int = 0


def extensions(site):
    def build():
        mod = registry.module("ops_verbs", site)
        if mod is None:
            return {}
        factory = getattr(mod, "ops_verbs", None)
        if not callable(factory):
            raise registry.RegistryError("the ops_verbs entry point must define ops_verbs(site)")
        result = {}
        for spec in factory(site):
            if not isinstance(spec, OpsVerb) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", spec.name) or \
                    spec.name in CORE or spec.name in HOUSEKEEPING or spec.name in result or \
                    not callable(spec.prepare) or not spec.tables or not set(spec.tables) <= {"agent", "requester"} or \
                    not 1 <= len(spec.rows) <= 8 or len(set(spec.rows)) != len(spec.rows) or \
                    not all(tiers.ID_RE.fullmatch(r) for r in spec.rows) or \
                    type(spec.stdin_max) is not int or not 0 <= spec.stdin_max <= MAX_STDIN:
                raise registry.RegistryError("invalid or duplicate site ops verb")
            result[spec.name] = spec
        return result
    return registry._cached("ops-verbs", site, build)


def caller_uids(site=None, lookup=None):
    """Use names only as configured NSS lookups; an alias may not select another table."""
    site = site or config.site()
    if not site.v("ops", "enabled"):
        return {}
    lookup = lookup or pwd.getpwnam
    try:
        service_uid = lookup(f"{site.prefix}-ops").pw_uid
    except KeyError:
        service_uid = None
    callers = {}
    for name in site.v("ops", "callers"):
        try:
            account = lookup(name)
        except KeyError:
            continue
        if account.pw_uid == 0 or account.pw_uid == service_uid or account.pw_uid in callers:
            raise config.SiteError("ops.callers contains an unsafe or duplicate uid")
        callers[account.pw_uid] = name
    return callers


def _table(ctx, name):
    spec = extensions(ctx.site).get(name)
    if ctx.lane not in ("agent", "requester"):
        return None
    if name in HOUSEKEEPING:
        return ()
    if spec is not None and ctx.lane in spec.tables:
        return spec.rows
    if name == "disk" and ctx.lane == "requester":
        return CORE[name][1]
    if ctx.lane == "agent" and name in CORE:
        return ("root-disks",) if name == "disk" else CORE[name][1]
    return None


def stdin_cap(ctx, verb, argv):
    if verb == "disk":
        return 512 if argv[:1] == ["luks-format"] else 0
    if verb == "cred-seal":
        return MAX_STDIN
    spec = extensions(ctx.site).get(verb)
    return spec.stdin_max if spec else 0


def validate(ctx, verb, argv, length):
    if not isinstance(verb, str) or _table(ctx, verb) is None:
        raise Refusal("not a verb in your table; use verbs or submit a bundle for operator review")
    if not isinstance(argv, list) or len(argv) > 32:
        raise Refusal("use up to 32 argument strings")
    total = 0
    for i, value in enumerate(argv):
        message = i == 1 and verb == "broadcast" and argv[0] == "wall"
        if not isinstance(value, str) or not value.isprintable() or not (value.isascii() or message):
            raise Refusal("use nonempty printable ASCII arguments")
        length_arg = len(value.encode())
        total += length_arg
        if length_arg > 4096 or total > 16384:
            raise Refusal("arguments exceed 4096 bytes each or 16 KiB together")
    cap = stdin_cap(ctx, verb, argv)
    if type(length) is not int or not 0 <= length <= cap:
        raise Refusal(f"{verb} accepts at most {cap} bytes on stdin", reason="too_big")


def describe(ctx, doc):
    live = {r["id"]: r["tier"] for r in doc["rows"]}
    table = {}
    for name in sorted(HOUSEKEEPING | CORE.keys() | extensions(ctx.site).keys()):
        rows = _table(ctx, name)
        if rows is not None:
            table[name] = {r: live.get(r, "touch") for r in rows}
    if ctx.lane == "requester":
        table["disk"][REQUESTER_ROW] = "touch"
    return canon.canonical(table) + b"\n"


def prepare(ctx, verb, argv, payload):
    if verb == "bundle-submit":
        from adapt import ops_bundle
        return ops_bundle.prepare(ctx, verb, argv, payload)
    spec = extensions(ctx.site).get(verb)
    if spec:
        return spec.prepare(ctx, argv, payload)
    module, _ = CORE[verb]
    return import_module(f"adapt.ops_{module}").prepare(ctx, verb, argv, payload)


def checked_rows(ctx, verb, plan):
    rows = list(plan.rows)
    if verb == "disk" and ctx.lane == "requester" and REQUESTER_ROW not in rows:
        rows.append(REQUESTER_ROW)
    if not rows or not set(rows) <= set(_table(ctx, verb)) or len(set(rows)) != len(rows):
        raise ValueError("ops handler returned invalid tier rows")
    return rows
