"""jobctl: run or enter a job class the way systemd runs it.

  jobctl run <class>      print (or with --exec, run) start + follow-journal commands, then the last gate
                          refusal for the class's uid
  jobctl shell <class>    print the `systemd-run --pty` command with the unit's exact user, sandbox, binds
                          and run-token credential, wrapped in the bridge so the shell has gateway access.
                          It is printed, not run (needs root; the operator with sudo runs it)
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import paths  # noqa: E402
from manifest import generate  # noqa: E402
from manifest.schema import load_dir  # noqa: E402


def shell_command(m, shell: str = "/bin/bash") -> list[str]:
    cmd = ["systemd-run", "--pty", "--wait", "--collect", "--service-type=exec", f"--unit={m.shell_unit}",
           f"--description=jobctl shell for {m.job_class}"]
    for prop in generate.unit_properties(m):
        cmd += ["-p", prop]
    from common import registry
    for e in registry.extensions():
        own = e.shell_command(m, cmd, shell)
        if own is not None:
            return own
    if m.private_network:
        cmd += ["--", "/usr/bin/python3", "-I", f"{paths.FW_LIB}/bridge/bridge.py", "--", shell]
    else:
        cmd += ["--", shell]
    return cmd


def run_commands(m) -> list[list[str]]:
    return [["systemctl", "start", "--no-block", m.unit],
            ["journalctl", "-u", m.unit, "-f", "-n", "50", "-o", "short-iso"]]


def last_refusal(journal_lines, uid: int) -> dict | None:
    """Last gate/mint refusal for this uid from JSON journal lines (`journalctl -o cat`)."""
    last = None
    for line in journal_lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("ev") == "refuse" and ev.get("uid") == uid:
            last = ev
    return last


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="jobctl")
    ap.add_argument("verb", choices=["run", "shell"])
    ap.add_argument("cls")
    ap.add_argument("--manifests", default=paths.MANIFEST_DIR)
    ap.add_argument("--exec", action="store_true", help="run: actually start and follow (needs sudo)")
    a = ap.parse_args(argv)
    ms = load_dir(a.manifests)
    m = ms.get(a.cls)
    if m is None:
        print(f"jobctl: no manifest for {a.cls} in {a.manifests}", file=sys.stderr)
        return 2
    if a.verb == "shell":
        print("sudo " + " ".join(shlex.quote(x) for x in shell_command(m)))
        return 0
    cmds = run_commands(m)
    if not a.exec:
        for c in cmds:
            print("sudo " + " ".join(shlex.quote(x) for x in c))
        print(f"journalctl -u {paths.PREFIX}-gate.service -u {paths.PREFIX}-mint.service -o cat --since -1h  # last refusal for uid "
              f"{m.uid}")
        return 0
    subprocess.run(["sudo"] + cmds[0], check=True)
    try:
        subprocess.run(["sudo"] + cmds[1])
    except KeyboardInterrupt:
        pass
    out = subprocess.run(["journalctl", "-u", f"{paths.PREFIX}-gate.service", "-u", f"{paths.PREFIX}-mint.service", "-o", "cat",
                          "--since", "-1h"], capture_output=True, text=True).stdout.splitlines()
    r = last_refusal(out, m.uid)
    print("last refusal: " + (json.dumps(r) if r else "none in the last hour"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
