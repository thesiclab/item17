#!/usr/bin/env python3
"""Item 17 the close: what still blocks the close, and which of the operator's old units can go.
Read-only. Used by `item17 close` and by install/nightly_check.py.

  python3 -I stage8.py scan [--root R] [--user-units DIR] [--manifests DIR] [--calls TSV] [--enabled-json F] [--json]

Blockers (the close is refused while any is listed):
  vault-job      an operator user unit that reads vault items itself (VAULT_UNITS) is installed and enabled (or its timer
                 or path unit is) and its job has no class yet: after the close its next read would be refused
  two-copies     a job HAS a class and its old operator timer, path or service is still enabled (or static); the
                 site plugin's old SYSTEM unit is still enabled or running; an operator unit the site moved to a
                 system unit (records "system_moves") is still enabled while that system unit is enabled
  unknown        an enable or run state the close depends on could not be read (it never counts as "off")
  vault-read     a vault read in the inventory log (secret-calls.tsv) in the last LOG_HOURS hours from a unit the close
                 policy would refuse (an unknown caller; the log names units, never values). For the QUIETED units
                 (the site's records: units whose code no longer reads the vault) only REFUSED lines count.
Removable: the operator's old unit files (and their drop-in folders) of every job that has a class, when disabled.
The policy the close installs: DEFAULT_ALLOW (secret_guard.py patterns).

Nothing here changes anything; the script backs files up, removes them, and writes the undo.
"""
from __future__ import annotations

import argparse
import datetime
import fnmatch
import json
import os
import pwd
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from common import config  # noqa: E402
from manifest.schema import ManifestError, load_dir  # noqa: E402

LOG_HOURS = 48
# What the close knows about the operator's old units is site data: the migrate entry point of the site package
# (common/registry.py migrate_records) holds RECORDS = {"default_allow", "quieted", "class_units", "vault_units",
# "starters", "system_moves"}. Without a site package every table is empty, except class_units: `item17 migrate`
# records the old units it moved in <etc>/migrated/<class>.units, and the close adds those (migrated_class_units).
#   default_allow  vault callers allowed after the close BESIDES the session's scopes (default_allow() adds those by
#                  their whole cgroup path, install/operator_units.py Operator.session_allow)
#   system_moves   name -> {"service": the old operator service, "starters": its old timer/path/service units,
#                  "unit": the system unit that replaced it (its timer, or the service when always on),
#                  "map": {old starter: new system unit} when they differ per starter}: an operator unit that moved to
#                  a system unit of a service user rather than to a job class (an export the operator made for the
#                  classes, for example)


def _rec(key: str):
    from common import registry
    return registry.migrate_records().get(key, [] if key in ("default_allow", "quieted") else {})


UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@._-][A-Za-z0-9@._:-]{0,127}\.(service|timer|path)$")
CLASS_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


def migrated_class_units(root: str = "/") -> tuple[dict[str, list[str]], list[str]]:
    """(class -> the old units `item17 migrate` moved into it, problems). <etc>/migrated/<class>.units holds one line per
    unit, "user <unit>" or "system <unit>", written just before the cutover and removed by the migrate undo (#22). A site
    without a site package learns its old units here. A record that cannot be read, or holds a line that is not one of
    those, is a problem: the close must not pass it as "no migration"."""
    d = os.path.join(root, config.site().etc.lstrip("/"), "migrated")
    out: dict[str, list[str]] = {}
    problems: list[str] = []
    if not os.path.lexists(d):
        return out, problems
    if os.path.islink(d) or not os.path.isdir(d):
        return out, [f"{d} is not a plain folder"]
    try:
        names = sorted(os.listdir(d))
    except OSError as e:
        return out, [f"{d}: cannot list ({e.__class__.__name__})"]
    for n in names:
        cls = n[:-len(".units")]
        if not n.endswith(".units"):
            continue
        p = os.path.join(d, n)
        if not CLASS_NAME_RE.fullmatch(cls) or os.path.islink(p) or not os.path.isfile(p):
            problems.append(f"{p}: not a migrate record")
            continue
        try:
            with open(p, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except (OSError, UnicodeDecodeError) as e:
            problems.append(f"{p}: unreadable ({e.__class__.__name__})")
            continue
        if not lines:
            problems.append(f"{p}: empty")
            continue
        units = []
        for ln in lines:
            scope, _, unit = ln.partition(" ")
            # a user unit spelled "system:..." would read as a system unit in class_units: refused, never guessed
            if scope not in ("user", "system") or not UNIT_NAME_RE.fullmatch(unit) or unit.startswith("system:"):
                problems.append(f"{p}: bad line {ln[:80]!r}")
                continue
            units.append(f"system:{unit}" if scope == "system" else unit)
        out[cls] = units
    return out, problems


def class_units(root: str = "/") -> tuple[dict[str, list[str]], list[str]]:
    """The site package's class_units plus what `item17 migrate` recorded, and the records' problems."""
    out = {c: list(us) for c, us in _rec("class_units").items()}
    migrated, problems = migrated_class_units(root)
    for c, us in migrated.items():
        have = out.setdefault(c, [])
        have += [u for u in us if u not in have]
    return out, problems


def default_allow() -> list[str]:
    """The close's secret guard allow list: the session's scopes by whole cgroup path, then the site's extras."""
    from install import operator_units
    out = operator_units.Operator().session_allow()
    return out + [p for p in _rec("default_allow") if p not in out]


def system_move_units() -> dict[str, str]:
    """old operator starter unit -> the system unit that replaced it (records "system_moves")."""
    out = {}
    for spec in _rec("system_moves").values():
        for a in spec.get("starters", []):
            out[a] = spec.get("map", {}).get(a) or spec["unit"]
    return out


def __getattr__(name: str):
    # DEFAULT_ALLOW (derived), QUIETED, CLASS_UNITS, VAULT_UNITS, STARTERS, SYSTEM_MOVES: the site's records, read when
    # asked for
    if name == "DEFAULT_ALLOW":
        return default_allow()
    keys = {"QUIETED": "quieted", "CLASS_UNITS": "class_units", "VAULT_UNITS": "vault_units", "STARTERS": "starters",
            "SYSTEM_MOVES": "system_moves"}
    if name in keys:
        return _rec(keys[name])
    raise AttributeError(name)


def _defaults() -> dict:
    from common import config
    s = config.site()
    home = s.operator_home.rstrip("/")
    return {"user_units": f"{home}/.config/systemd/user", "manifests": f"{s.etc}/jobs",
            "calls": f"{home}/.local/state/item17/secret-calls.tsv", "wrappers": tuple(s.v("secret_guard", "wrappers"))}


# `systemctl is-enabled` answers that mean the unit starts by itself (directly, or pulled in by another unit) or
# might: each counts as LIVE for a blocker. A unit without [Install] answers "static" and runs when something pulls
# it in (e.g. a recovery service started by OnFailure=). "unknown" is what the script and systemctl_enabled() write when
# the answer could not be read (a user-bus hiccup): that must stop the close, never let it through.
DIRECT_LIVE = ("enabled", "enabled-runtime", "indirect", "generated", "alias", "linked", "linked-runtime", "transient")
LIVE_STATES = DIRECT_LIVE + ("static",)
UNKNOWN = "unknown"
OFF_STATES = ("disabled", "masked", "masked-runtime", "not-found", "bad")


def _starters(unit: str) -> list[str]:
    starters = _rec("starters")
    if unit in starters:
        return starters[unit]
    base = unit.rsplit(".", 1)[0]
    return [unit, base + ".timer", base + ".path"]


def _operator_manager(euid: int | None = None, op_uid: int | None = None) -> list[str] | None:
    """The systemctl words that reach the OPERATOR's user manager from this process: plain --user as the operator,
    --machine=<operator>@.host as root (a bare --user as root asks root's own manager, or no bus at all). None for
    any other caller: it cannot ask."""
    euid = os.geteuid() if euid is None else euid
    user = config.site().operator
    if op_uid is None:
        try:
            op_uid = pwd.getpwnam(user).pw_uid
        except KeyError:
            return None
    if euid == op_uid:
        return ["systemctl", "--user"]
    if euid == 0:
        return ["systemctl", "--user", f"--machine={user}@.host"]
    return None


def systemctl_enabled(units: list[str], euid: int | None = None, op_uid: int | None = None) -> dict[str, str]:
    """`systemctl --user is-enabled` for the operator's units, asked of the operator's own user manager (as the
    operator, or as root through --machine, which is how the close script runs the scan)."""
    out = {}
    base = _operator_manager(euid, op_uid)
    for u in units:
        if base is None:
            out[u] = UNKNOWN
            continue
        try:
            r = subprocess.run(base + ["is-enabled", u], capture_output=True, text=True, timeout=10)
            ans = r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""
            # no answer on stdout means systemctl could not ask (the operator's manager is not running, a timeout):
            # that is "unknown", which blocks, not "not-found", which would wave the unit through
            out[u] = ans if ans in LIVE_STATES + OFF_STATES else UNKNOWN
        except (OSError, subprocess.SubprocessError):
            out[u] = UNKNOWN
    return out


def _state(en: dict, unit: str) -> str:
    v = en.get(unit, UNKNOWN)
    return v if v in LIVE_STATES + OFF_STATES else UNKNOWN


def _live(en: dict, unit: str, starters: list[str]) -> bool:
    """A starter is live when it is enabled in any form. "static" (no [Install]) counts only when the unit is its own
    and only starter (e.g. a recovery service pulled in by OnFailure=): a static service that has a timer or path
    of its own runs when that does, and the timer or path is judged instead."""
    st = _state(en, unit)
    return st in DIRECT_LIVE or (st == "static" and starters == [unit])


def system_unit_state(unit: str) -> tuple[str, str]:
    """(is-enabled, is-active) of a system unit; "unknown" when systemctl gives no answer."""
    out = []
    for verb in ("is-enabled", "is-active"):
        try:
            r = subprocess.run(["systemctl", verb, unit], capture_output=True, text=True, timeout=10)
            out.append(r.stdout.strip().splitlines()[0] if r.stdout.strip() else UNKNOWN)
        except (OSError, subprocess.SubprocessError):
            out.append(UNKNOWN)
    return out[0], out[1]


def recent_calls(path: str, hours: int = LOG_HOURS, now: datetime.datetime | None = None,
                 refused_only: bool = False) -> dict[str, int]:
    """unit -> number of vault reads in the last `hours`.
    refused_only: count only the guard's REFUSED lines (item field ending in /REFUSED)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cut = now - datetime.timedelta(hours=hours)
    out: dict[str, int] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 3 or parts[1] not in _defaults()["wrappers"]:
                    continue
                try:
                    t = datetime.datetime.fromisoformat(parts[0].replace("Z", "+00:00"))
                except ValueError:
                    continue
                if t.tzinfo is None:          # a line without an offset: the inventory writes UTC
                    t = t.replace(tzinfo=datetime.timezone.utc)
                if refused_only and not (len(parts) >= 5 and parts[4].endswith("/REFUSED")):
                    continue
                if t >= cut:
                    out[parts[2]] = out.get(parts[2], 0) + 1
    except OSError:
        pass
    return out


def allowed(unit: str, allow=None) -> bool:
    """For a unit NAME (the inventory log keeps only the last cgroup component): a whole-path pattern is judged by its
    last segment."""
    allow = default_allow() if allow is None else allow
    return any(fnmatch.fnmatchcase(unit, p.rsplit("/", 1)[-1] if p.startswith("/") else p) for p in allow)


def scan(root: str = "/", user_units: str | None = None, manifests: str | None = None, calls: str | None = None,
         enabled: dict[str, str] | None = None, now=None, allow=None, system_state=None) -> dict:
    system_state = system_state or system_unit_state
    d = _defaults()
    user_units, manifests, calls = user_units or d["user_units"], manifests or d["manifests"], calls or d["calls"]
    allow = default_allow() if allow is None else allow
    VAULT_UNITS, QUIETED = _rec("vault_units"), _rec("quieted")
    CLASS_UNITS, record_problems = class_units(root or "/")

    def p(x):
        return x if root in ("", "/") else os.path.join(root, x.lstrip("/"))
    try:
        classes = set(load_dir(p(manifests)))
    except ManifestError as e:
        return {"blockers": [{"kind": "manifests", "unit": "", "why": str(e)}], "removable": [], "classes": []}
    udir = p(user_units)
    present = sorted(n for n in (os.listdir(udir) if os.path.isdir(udir) else [])
                     if n.endswith((".service", ".timer", ".path")))
    wanted = sorted({s for u in VAULT_UNITS for s in _starters(u)} | {u for us in CLASS_UNITS.values() for u in us
                                                                      if not u.startswith("system:")}
                    | set(system_move_units()))
    en = enabled if enabled is not None else systemctl_enabled([u for u in wanted if u in present])
    blockers, removable = [], []
    for why in record_problems:
        blockers.append({"kind": "unknown", "unit": "", "why": f"migrate record: {why}"})
    for unit, cls in sorted(VAULT_UNITS.items()):
        if unit not in present or cls in classes:
            continue
        starters = [s for s in _starters(unit) if s in present]
        if unit not in starters:
            # the service itself enabled (or unreadable) counts too, whatever its usual starter (a timer deleted
            # by hand leaves an enabled service that still starts at boot)
            if _state(en, unit) in DIRECT_LIVE + (UNKNOWN,):
                starters = starters + [unit]
        live = [s for s in starters if _live(en, s, starters)]
        unknown = [s for s in starters if _state(en, s) == UNKNOWN]
        if live:
            blockers.append({"kind": "vault-job", "unit": unit,
                             "why": f"reads vault items as {config.site().operator} and is enabled ({', '.join(live)}); its class "
                                    f"{cls} is not installed"})
        elif unknown:
            blockers.append({"kind": "unknown", "unit": unit,
                             "why": f"reads vault items as {config.site().operator} and the enable state of {', '.join(unknown)} could "
                                    f"not be read; its class {cls} is not installed"})
    for cls in sorted(classes):
        for u in CLASS_UNITS.get(cls, []):
            if u.startswith("system:"):
                sysu = u.split(":", 1)[1]
                f = p(f"/etc/systemd/system/{sysu}")
                if os.path.isfile(f):
                    sen, sact = system_state(sysu)
                    if sen in DIRECT_LIVE or sact in ("active", "activating", "reloading", "deactivating"):
                        blockers.append({"kind": "two-copies", "unit": sysu,
                                         "why": f"class {cls} is installed and the old system unit {sysu} is still "
                                                f"{sen}/{sact}"})
                    elif sen == UNKNOWN or sact == UNKNOWN:
                        blockers.append({"kind": "unknown", "unit": sysu,
                                         "why": f"the state of the old system unit {sysu} could not be read"})
                    else:
                        removable.append({"unit": sysu, "class": cls, "scope": "system", "path": f})
                continue
            if u not in present:
                continue
            state = _state(en, u)
            if state in DIRECT_LIVE:
                blockers.append({"kind": "two-copies", "unit": u,
                                 "why": f"class {cls} is installed and {config.site().operator}'s {u} is still {state}"})
                continue
            if state == UNKNOWN:
                blockers.append({"kind": "unknown", "unit": u,
                                 "why": f"class {cls} is installed and the enable state of {config.site().operator}'s {u} could not be "
                                        f"read"})
                continue
            entry = {"unit": u, "class": cls, "scope": "user", "path": os.path.join(udir, u)}
            d = os.path.join(udir, u + ".d")
            if os.path.isdir(d):
                entry["dropins"] = d
            removable.append(entry)
    # an operator unit the site moved to a system unit must never run twice (both enabled)
    for au, su in sorted(system_move_units().items()):
        if au not in present or not os.path.isfile(p(f"/etc/systemd/system/{su}")):
            continue
        ast = _state(en, au)
        sen, _sact = system_state(su)
        if ast in DIRECT_LIVE and sen in DIRECT_LIVE:
            blockers.append({"kind": "two-copies", "unit": au,
                             "why": f"the operator's {au} is {ast} and its system unit {su} is {sen}: it runs twice"})
        elif ast in DIRECT_LIVE and sen == UNKNOWN:
            blockers.append({"kind": "unknown", "unit": su,
                             "why": f"the operator's {au} is {ast} and the state of {su} could not be read"})
    # an operator unit that moved to a system unit (that unit enabled, the old starters gone or off) read the vault
    # legitimately before the move; those reads stay in the 48 h log and are history, not a blocker
    moved_units = set()
    for _name, _s in sorted(_rec("system_moves").items()):
        _svc, _sys = _s.get("service"), _s.get("unit")
        if not _svc or not _sys or not os.path.isfile(p(f"/etc/systemd/system/{_sys}")):
            continue
        if system_state(_sys)[0] not in DIRECT_LIVE:
            continue
        if any(a in present and _state(en, a) in DIRECT_LIVE for a in _s.get("starters", [])):
            continue
        moved_units.add(_svc)
    reads = recent_calls(p(calls), now=now)
    refused = recent_calls(p(calls), now=now, refused_only=True)
    for unit, n in sorted(reads.items()):
        if allowed(unit, QUIETED):
            n = refused.get(unit, 0)   # a quieted unit: only an attempt the guard refused counts
            if not n:
                continue
        if not allowed(unit, allow):
            if unit in moved_units:
                continue      # a run of the old operator unit before its move to a system unit
            moved = [c for c in classes if unit in CLASS_UNITS.get(c, [])]
            starters = [s for s in _starters(unit) if s in present]
            if moved and not any(_live(en, s, starters) or _state(en, s) == UNKNOWN for s in starters):
                continue      # an old run before its cutover; the job has its class and the operator's copy is disabled
            if any(f"system:{unit}" in CLASS_UNITS.get(c, []) for c in classes) and \
                    system_state(unit)[0] not in DIRECT_LIVE + (UNKNOWN,):
                continue      # the same for a migrated system unit (recorded as system:<unit>), once it is off
            blockers.append({"kind": "vault-read", "unit": unit,
                             "why": (f"{n} refused vault read attempt(s) in the last {LOG_HOURS} h from a unit whose code no longer "
                                    f"reads a vault" if allowed(unit, QUIETED) else
                                    f"{n} vault read(s) in the last {LOG_HOURS} h from a unit the close would refuse")})
    return {"blockers": blockers, "removable": removable, "classes": sorted(classes), "allow": list(allow)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="stage8")
    ap.add_argument("cmd", choices=("scan", "policy"))
    ap.add_argument("--root", default="/")
    ap.add_argument("--user-units", default=None, help="default: the operator's ~/.config/systemd/user")
    ap.add_argument("--manifests", default=None, help="default: /etc/<prefix>/jobs")
    ap.add_argument("--calls", default=None, help="default: the operator's ~/.local/state/item17/secret-calls.tsv")
    ap.add_argument("--enabled-json", help="unit -> is-enabled answer (the script gathers it as the operator)")
    ap.add_argument("--system-json", help="system unit -> [is-enabled, is-active] (simulations; default: systemctl)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "policy":
        print(json.dumps({"mode": "enforce", "allow": _rec("default_allow")}, indent=1))
        return 0
    enabled = None
    if a.enabled_json:
        with open(a.enabled_json, encoding="utf-8") as f:
            enabled = json.load(f)
    system_state = None
    if a.system_json:
        with open(a.system_json, encoding="utf-8") as f:
            sysmap = json.load(f)
        system_state = lambda u: tuple((list(sysmap.get(u) or []) + [UNKNOWN, UNKNOWN])[:2])  # noqa: E731
    elif a.root not in ("", "/"):
        system_state = lambda u: (UNKNOWN, UNKNOWN)  # noqa: E731  (another root: the host's systemd says nothing)
    res = scan(a.root, a.user_units, a.manifests, a.calls, enabled, system_state=system_state)
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        for b in res["blockers"]:
            print(f"BLOCKER {b['kind']:10} {b['unit']}: {b['why']}")
        for r in res["removable"]:
            print(f"remove  {r['scope']:6} {r['unit']} (class {r['class']})")
        print(f"stage8 summary: {len(res['blockers'])} blockers, {len(res['removable'])} removable, "
              f"{len(res['classes'])} classes installed")
    return 1 if res["blockers"] else 0


if __name__ == "__main__":
    sys.exit(main())
