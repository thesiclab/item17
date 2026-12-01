"""Unit status from both systemd scopes, for an existing setup that moves jobs into classes one at a time.

Before the move a job is an operator USER unit (`backup.service`). In a job class it is a generated SYSTEM unit named
`<prefix>-job-<class>.service` (helpers `<prefix>-job-<class>-<helper>.service`): when the class keeps the job's name,
the system name is always "<prefix>-job-" + the old name. Jobs move one at a time, so a status view must read BOTH
scopes and pick, per job, the scope that is real.

Callers keep using the old names ("logical" names). show() answers {logical name: props}; props["Scope"] says which
scope answered ("user" or "system").

Which scope wins when both have the unit loaded (cutover keeps the old unit disabled for a while; undo disables the
new one and re-enables the old):
  1. the one that is running now (ActiveState active/activating/deactivating/reloading; for a timer: waiting)
  2. else the one that started last (ExecMainStartTimestamp)
  3. else the user unit
A unit that is not-found or masked in a scope never wins there. Read-only: `systemctl show`,
`systemctl list-timers`, `systemctl list-units`; nothing is started, stopped or changed.

Inside a job class (the bridge variable <PREFIX>_GW is set) systemctl cannot work: every job unit has an empty
read-only /run (docs/limits.md, "Host IPC is hidden by folder"), so the D-Bus system bus is out of reach, and it
must stay so (systemd-resolved answers over D-Bus too; never bind the bus back). The core writes no unit-state
export. A site that wants unit states in a class runs its own exporter OUTSIDE the job units (a service user with the
host's /run, read-only systemctl calls) and names the file in <PREFIX>_UNITS_EXPORT; the system scope is then read
from it (export_runner). The file:
  {"v": 1, "at": <epoch>, "units": {"<name>": {prop: value}}, "failed": [names], "timers": [list-timers json rows]}
Timestamps as `systemctl --timestamp=unix` prints them ("@N"). Missing, foreign or older than EXPORT_MAX_AGE: the
system scope answers nothing, so callers say unknown, never an old state. Without the variable a class gets the same.
"""
import fnmatch
import json
import os
import re
import subprocess
import time

from item17_client import _stamp, env_name

SYSTEM_PREFIX = f"{_stamp.PREFIX}-job-"
GONE = ("not-found", "masked")
RUNNING = ("active", "activating", "deactivating", "reloading")
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,200}\.(service|timer|socket|path)")


EXPORT_ENV = env_name("UNITS_EXPORT")
EXPORT_MAX_AGE = 120
EXPORT_MAX_BYTES = 4_000_000


def class_mode():
    return bool(os.environ.get(env_name("GW")))


def read_export(path=None, now=None, max_age=EXPORT_MAX_AGE):
    """The unit-state export as a dict, or None (missing, unreadable, foreign-shaped, stale or from the future)."""
    p = path or os.environ.get(EXPORT_ENV) or ""
    if not p or not os.path.isabs(p) or ".." in p.split("/"):
        return None
    try:
        with open(p, "rb") as f:
            raw = f.read(EXPORT_MAX_BYTES + 1)
        if len(raw) > EXPORT_MAX_BYTES:
            return None
        d = json.loads(raw)
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or d.get("v") != 1 or not isinstance(d.get("units"), dict):
        return None
    at = d.get("at")
    if not isinstance(at, (int, float)) or isinstance(at, bool):
        return None
    age = (now or time.time()) - at
    return d if -60 <= age <= max_age else None


def _after(args, verb):
    return [a for a in args[args.index(verb) + 1:] if not a.startswith("-")]


def _match(name, pats):
    return not pats or any(fnmatch.fnmatchcase(name, p) for p in pats)


def export_runner(args, timeout=4, path=None, now=None):
    """A runner for the SYSTEM scope in a class: `show --property=...`, `list-units --state=failed` (one name a line)
    and `list-timers --output=json` answered from the export; (False, "") for the user scope, anything else, or no
    usable export."""
    if "--user" in args:
        return False, ""
    d = read_export(path, now)
    if d is None:
        return False, ""
    if "show" in args:
        props = next((a.split("=", 1)[1].split(",") for a in args if a.startswith("--property=")), None)
        blocks = []
        for name in _after(args, "show"):
            u = d["units"].get(name)
            if isinstance(u, dict):
                keys = props or list(u)
                blocks.append("\n".join(f"{k}={name if k == 'Id' else u.get(k, '')}" for k in keys
                                        if k == "Id" or isinstance(u.get(k, ""), str)))
        return True, "\n\n".join(blocks) + ("\n" if blocks else "")
    if "list-units" in args and "--state=failed" in args:
        pats = _after(args, "list-units")
        return True, "".join(n + "\n" for n in d.get("failed") or [] if isinstance(n, str) and _match(n, pats))
    if "list-timers" in args:
        pats = _after(args, "list-timers")
        return True, json.dumps([t for t in d.get("timers") or []
                                 if isinstance(t, dict) and _match(str(t.get("unit") or ""), pats)])
    return False, ""


def _system(runner):
    return export_runner if class_mode() else runner


def system_name(unit):
    """`backup.service` -> `<prefix>-job-backup.service`."""
    return unit if unit.startswith(SYSTEM_PREFIX) else SYSTEM_PREFIX + unit


def logical_name(unit):
    """`<prefix>-job-backup.service` -> `backup.service`; any other name is returned unchanged."""
    return unit[len(SYSTEM_PREFIX):] if unit.startswith(SYSTEM_PREFIX) else unit


def run(args, timeout=4):
    """(ok, stdout). Never raises."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout
    except Exception:  # noqa: BLE001
        return False, ""


def parse_show(text):
    """systemctl show output for several units (blank-line separated) -> {Id: {prop: value}}."""
    units = {}
    for block in (text or "").strip().split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if props.get("Id"):
            units[props["Id"]] = props
    return units


def _start(props):
    m = re.match(r"@?(\d+)", (props or {}).get("ExecMainStartTimestamp") or "")
    return int(m.group(1)) if m else 0


def pick(user, system):
    """Choose between the user and the system unit's props (either may be None). See the module docstring."""
    u_ok = bool(user) and user.get("LoadState", "loaded") not in GONE
    s_ok = bool(system) and system.get("LoadState", "loaded") not in GONE
    if not s_ok:
        return dict(user, Scope="user") if user else None
    if not u_ok:
        return dict(system, Scope="system")
    u_run = user.get("ActiveState") in RUNNING
    s_run = system.get("ActiveState") in RUNNING
    if s_run != u_run:
        return dict(system, Scope="system") if s_run else dict(user, Scope="user")
    if _start(system) > _start(user):
        return dict(system, Scope="system")
    return dict(user, Scope="user")


def show(units, props, runner=run, timeout=4):
    """{logical name: props} for each name in `units` that either scope knows. Two systemctl calls."""
    units = [u for u in units if _UNIT.fullmatch(u)]
    if not units:
        return {}
    want = list(dict.fromkeys(list(props) + ["Id", "LoadState", "ActiveState", "ExecMainStartTimestamp"]))
    prop_arg = "--property=" + ",".join(want)
    _, uout = runner(["systemctl", "--user", "--timestamp=unix", "show", prop_arg, *units], timeout)
    _, sout = _system(runner)(["systemctl", "--timestamp=unix", "show", prop_arg, *[system_name(u) for u in units]], timeout)
    user, system = parse_show(uout), parse_show(sout)
    out = {}
    for u in units:
        chosen = pick(user.get(u), system.get(system_name(u)))
        if chosen is not None:
            out[u] = chosen
    return out


def failed_count(runner=run, timeout=4):
    """Failed user units plus failed system `<prefix>-*` units (job units and the gateway they need).
    None when either scope cannot be read."""
    ok, out = runner(["systemctl", "--user", "show", "--property=NFailedUnits", "--value"], timeout)
    try:
        n = int(out.strip()) if ok else None
    except ValueError:
        n = None
    if n is None:
        return None
    ok, out = _system(runner)(["systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager",
                      f"{_stamp.PREFIX}-*"], timeout)
    if not ok:
        return None
    return n + sum(1 for line in out.splitlines() if line.strip())


def timers(runner=run, timeout=20):
    """Timers of both scopes: [{"timer", "service", "scope", "next"}] with LOGICAL names, one entry per job.
    System timers are read only for `<prefix>-job-*`. A job present in both scopes keeps the one with a next run
    (an enabled timer); if both or neither have one, the user timer. Raises RuntimeError if the user scope is
    unreadable (the system read is best effort: a box without system job timers answers an empty list)."""
    ok, uout = runner(["systemctl", "--user", "list-timers", "--all", "--output=json"], timeout)
    if not ok:
        raise RuntimeError("systemctl not readable")
    _, sout = _system(runner)(["systemctl", "list-timers", "--all", "--output=json", SYSTEM_PREFIX + "*"], timeout)
    found = {}
    for scope, text in (("user", uout), ("system", sout)):
        try:
            rows = json.loads(text or "[]")
        except ValueError:
            if scope == "user":
                raise RuntimeError("systemctl output not JSON")
            rows = []
        for t in rows if isinstance(rows, list) else []:
            if not isinstance(t, dict):
                continue
            unit = str(t.get("unit") or "")
            if scope == "system" and not unit.startswith(SYSTEM_PREFIX):
                continue
            svc = t.get("activates") or unit.replace(".timer", ".service")
            if not (isinstance(svc, str) and svc.endswith(".service")):
                continue
            nxt = t.get("next") if isinstance(t.get("next"), int) else 0
            entry = {"timer": logical_name(unit), "service": logical_name(svc), "scope": scope, "next": nxt}
            old = found.get(entry["timer"])
            if old is None or (scope == "system" and nxt and not old["next"]):
                found[entry["timer"]] = entry
    return sorted(found.values(), key=lambda e: e["timer"])
