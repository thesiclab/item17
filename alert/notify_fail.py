"""notify-fail client: runs as `i17-notify-fail@<unit>.service` from every job's OnFailure=.

Reads only systemd's own facts about the failed unit (Result, ExecMainStatus) via `systemctl show`
and sends a sanitized job-failed alert. Never reads the failed job's output or files.

With the healer's agent installed (its queue exists), a failure in the healer's scope becomes one heal case
(heal/cases.py) instead of a message; only when the case cannot be written does the report go out as before.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alert.sender import UNIT_RE, send_alert  # noqa: E402
from common import paths  # noqa: E402
from heal import cases, names  # noqa: E402


def systemctl_show(unit: str, props: tuple[str, ...] = ("Result", "ExecMainStatus", "NRestarts")) -> dict[str, str]:
    out = subprocess.run(
        ["systemctl", "show", *[x for p in props for x in ("-p", p)], "--", unit],
        capture_output=True, text=True, timeout=10, check=False,
    ).stdout
    props = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    return props


def case_props(unit: str) -> dict[str, str]:
    return systemctl_show(unit, cases.PROPS)


def build(unit: str, show: Callable[[str], dict] = systemctl_show) -> dict:
    if not UNIT_RE.fullmatch(unit):
        raise ValueError("bad unit name")
    p = show(unit)
    msg: dict = {"kind": "job-failed", "unit": unit}
    try:
        msg["exit_code"] = int(p.get("ExecMainStatus", ""))
    except ValueError:
        pass
    counts = {}
    try:
        counts["restarts"] = int(p.get("NRestarts", ""))
    except ValueError:
        pass
    # Result is a systemd enum (success, exit-code, signal, timeout, ...); map to a fixed count name
    result = p.get("Result", "")
    if result in ("exit-code", "signal", "core-dump", "timeout", "watchdog", "start-limit-hit", "resources",
                  "oom-kill"):
        counts["result_" + result.replace("-", "_")] = 1
    if counts:
        msg["counts"] = counts
    return msg


def main(argv=None, show: Callable[[str], dict] = systemctl_show, case_show: Callable[[str], dict] = case_props,
         case_queue: str | None = None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-notify-fail")
    ap.add_argument("unit")
    ap.add_argument("--socket", default=paths.ALERT_SOCKET)
    a = ap.parse_args(argv)
    try:
        msg = build(a.unit, show)
    except ValueError:
        print("refusing: bad unit name", file=sys.stderr)
        return 2
    case_queue = case_queue or names.get().case_queue
    if cases.in_scope(a.unit) and os.path.isdir(case_queue):
        try:
            res = cases.write_case(a.unit, case_show(a.unit), "notify-fail", time.time(), case_queue)
        except OSError as e:
            print(f"notify-fail: heal case for {a.unit} not queued ({type(e).__name__}); reporting it instead",
                  file=sys.stderr)
        else:
            print(f"notify-fail: heal case for {a.unit}: {res}")
            return 0
    resp = send_alert(msg, a.socket)
    print(resp)
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
