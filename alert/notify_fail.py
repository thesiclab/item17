"""notify-fail client: runs as `i17-notify-fail@<unit>.service` from every job's OnFailure=.

Reads only systemd's own facts about the failed unit (Result, ExecMainStatus) via `systemctl show`
and sends a sanitized job-failed alert. Never reads the failed job's output or files.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alert.sender import UNIT_RE, send_alert  # noqa: E402
from common import paths  # noqa: E402


def systemctl_show(unit: str) -> dict[str, str]:
    out = subprocess.run(
        ["systemctl", "show", "-p", "Result", "-p", "ExecMainStatus", "-p", "NRestarts", "--", unit],
        capture_output=True, text=True, timeout=10, check=False,
    ).stdout
    props = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    return props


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


def main(argv=None, show: Callable[[str], dict] = systemctl_show) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-notify-fail")
    ap.add_argument("unit")
    ap.add_argument("--socket", default=paths.ALERT_SOCKET)
    a = ap.parse_args(argv)
    try:
        msg = build(a.unit, show)
    except ValueError:
        print("refusing: bad unit name", file=sys.stderr)
        return 2
    resp = send_alert(msg, a.socket)
    print(resp)
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
