"""The healer's read-only view of systemd.

Only systemd's own properties are read (`systemctl show`, `systemctl list-units`), plus /proc/locks and the mtimes
of unit files. Never a unit's output, never a journal: a job cannot plant a cause. The classifier maps systemd's
fields to one word from a fixed list; no journal reader is needed, because every cause word comes from properties.
"""

from __future__ import annotations

import os
import re
import subprocess
from typing import Callable


# the properties one scan reads per unit (Id first: `systemctl show` of many units prints blocks)
PROPS = ("Id", "LoadState", "ActiveState", "SubState", "Result", "Type", "Restart", "ExecMainCode", "ExecMainStatus",
         "NRestarts", "InvocationID", "StateChangeTimestamp", "ActiveEnterTimestamp", "InactiveEnterTimestamp",
         "InactiveExitTimestamp", "ExecMainStartTimestamp", "NeedDaemonReload", "FragmentPath", "DropInPaths",
         "UnitFileState")
TS_PROPS = ("StateChangeTimestamp", "ActiveEnterTimestamp", "InactiveEnterTimestamp", "InactiveExitTimestamp",
            "ExecMainStartTimestamp")

CAUSES = ("stopped-during-package-run", "start-limit-hit", "exit-code", "signal", "core-dump", "oom-kill", "timeout",
          "watchdog", "dependency-failed", "credentials-failed", "no-run-token", "exec-failed", "unit-file-stale",
          "unit-gone", "unknown")

# the units whose activity means a package run (G1); unattended-upgrades.service is a long-running shutdown helper
# on Ubuntu (always active), so the dpkg locks stand for it
APT_UNITS = ("apt-daily-upgrade.service", "apt-daily.service")
DPKG_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock")

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.@\\-]{0,250}\.(service|socket|timer|path|mount|target|scope|slice|swap|device|automount)$")

Runner = Callable[[list[str]], str]


def run_systemctl(args: list[str]) -> str:
    """systemctl as the healer's own user; never asks for a password (polkit answers or refuses)."""
    r = subprocess.run(["systemctl", "--no-ask-password", *args], capture_output=True, text=True, timeout=60,
                       check=False)
    if r.returncode != 0:
        raise RuntimeError(f"systemctl {args[0]} exited {r.returncode}")
    return r.stdout


def parse_show(text: str) -> dict[str, dict[str, str]]:
    """`systemctl show -p Id,...` of several units: blocks separated by blank lines, keyed by Id."""
    out: dict[str, dict[str, str]] = {}
    cur: dict[str, str] = {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur.get("Id"):
                out[cur["Id"]] = cur
            cur = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            cur[k] = v
    return out


def ts(props: dict, name: str) -> float | None:
    """A `--timestamp=unix` value ("@1796416320") as epoch seconds; None when unset."""
    v = props.get(name, "")
    if v.startswith("@"):
        try:
            return float(v[1:])
        except ValueError:
            return None
    return None


def show(units: list[str], run: Runner = run_systemctl) -> dict[str, dict[str, str]]:
    units = [u for u in dict.fromkeys(units) if NAME_RE.fullmatch(u)]
    if not units:
        return {}
    return parse_show(run(["show", "--timestamp=unix", "-p", ",".join(PROPS), "--", *units]))


def failed_units(run: Runner = run_systemctl) -> list[str]:
    text = run(["list-units", "--all", "--state=failed", "--plain", "--no-legend", "--full"])
    out = []
    for line in text.splitlines():
        f = line.split()
        if f and NAME_RE.fullmatch(f[0]):
            out.append(f[0])
    return out


def need_reload(run: Runner = run_systemctl) -> dict[str, dict[str, str]]:
    """Loaded units whose files changed on disk since systemd read them (NeedDaemonReload=yes)."""
    blocks = parse_show(run(["show", "-p", "Id,NeedDaemonReload,FragmentPath,DropInPaths", "*"]))
    return {u: p for u, p in blocks.items() if p.get("NeedDaemonReload") == "yes"}


def newest_mtime(props: dict, stat: Callable[[str], os.stat_result] = os.stat) -> float | None:
    """The newest mtime of a unit's file and drop-ins (None when none can be read)."""
    paths = [props.get("FragmentPath", "")] + props.get("DropInPaths", "").split()
    best = None
    for p in paths:
        if not p:
            continue
        try:
            m = stat(p).st_mtime
        except OSError:
            continue
        best = m if best is None else max(best, m)
    return best


def held_locks(paths: tuple[str, ...], locks_text: str | None = None,
               stat: Callable[[str], os.stat_result] = os.stat) -> list[str]:
    """Which of `paths` some process holds a lock on, from /proc/locks (no open, no flock: a shared probe of the
    install lock could make an installer's own flock -n fail at that instant)."""
    if locks_text is None:
        with open("/proc/locks") as f:
            locks_text = f.read()
    held = set()
    for line in locks_text.splitlines():
        for tok in line.split():
            if tok.count(":") == 2:
                held.add(tok.lower())
    out = []
    for p in paths:
        try:
            st = stat(p)
        except OSError:
            continue
        key = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
        if key in held:
            out.append(p)
    return out


def classify(props: dict, apt_windows: list[tuple[float, float]] | None = None) -> str:
    """One cause word from systemd's own fields."""
    if props.get("LoadState") == "not-found":
        return "unit-gone"
    result = props.get("Result", "")
    try:
        status = int(props.get("ExecMainStatus", ""))
    except ValueError:
        status = None
    when = ts(props, "StateChangeTimestamp")
    if when is not None and result in ("exit-code", "signal") and apt_windows:
        for start, end in apt_windows:
            if start <= when <= end + 60:
                return "stopped-during-package-run"
    if result in ("start-limit-hit", "core-dump", "oom-kill", "timeout", "watchdog", "signal"):
        return result
    if result == "exit-code":
        return {243: "credentials-failed", 203: "exec-failed", 78: "no-run-token"}.get(status, "exit-code")
    if result == "resources":
        return "exec-failed"
    if props.get("NeedDaemonReload") == "yes":
        return "unit-file-stale"
    return "unknown"


def apt_windows(props_by_unit: dict[str, dict[str, str]]) -> list[tuple[float, float]]:
    """(start, end) of the last run of each apt unit; an active one ends 'now' (inf)."""
    out = []
    for u in APT_UNITS:
        p = props_by_unit.get(u)
        if not p:
            continue
        start = ts(p, "InactiveExitTimestamp")
        if start is None:
            continue
        if p.get("ActiveState") in ("active", "activating", "deactivating", "reloading"):
            out.append((start, float("inf")))
        else:
            end = ts(p, "InactiveEnterTimestamp")
            if end is not None and end >= start:
                out.append((start, end))
    return out
