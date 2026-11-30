#!/usr/bin/env python3
"""Item 17 the close: may THIS caller read a vault item?

Called by the operator's ~/bin/vault-get and the operator's job tree/secret-get/op_get.py before every read:
    python3 -I /usr/local/lib/i17-fw/install/secret_guard.py --tool vault-get --item <name> --pid <caller pid>
Exit 0: allowed. Exit 3: refused (one line on stderr: the unit and the rule, never the item's value).

The caller is named the way the inventory already logs it: the LAST component of /proc/<pid>/cgroup (the systemd unit or
scope the process runs in). Policy: /etc/i17/secret-guard.json (root-owned, not group or world writable):
    {"mode": "enforce" | "log", "allow": ["/user.slice/user-1000.slice/user@1000.service/tmux-spawn-*.scope",
                                          "/user.slice/user-1000.slice/session-*.scope"]}
  A pattern that starts with "/" is matched against the caller's WHOLE cgroup path, one path segment per pattern
  segment (a "*" never crosses a "/"), so a scope merely NAMED tmux-spawn-x.scope inside app.slice
  (systemd-run --user --scope --unit=...) is refused. A pattern without "/" matches the last component only (the
  older form; `item17 close` writes whole paths, install/operator_units.py Operator.session_allow).
  log      allow everything
  enforce  allow only callers whose unit matches an "allow" pattern (fnmatch). Everything else is refused, and the
           caller writes a REFUSED line to secret-calls.tsv.
No policy file at all: allow (before the close), unless the close marker /etc/i17/stage8-closed exists (the close
script writes it with the policy): then a missing policy is REFUSE, so deleting the policy after the close never
reopens the guard. A policy file that is not root-owned, is group/world writable, is not
JSON or has an unknown mode: REFUSE (fail closed: a broken guard must not look like an open one).

What this is and is not: a TRIPWIRE for the operator's own units, not a boundary. Code running as the operator can read the
vault CLIs' token files directly, or start a scope with an allowed name; only the uid split (job classes
run as their own users and cannot read the operator's home at all) is the boundary. The guard makes a job that still runs
as the operator and still reads a vault item fail loudly, so none is left behind by accident after the move.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import config  # noqa: E402


def policy_path() -> str:
    """<etc>/secret-guard.json (site config)."""
    return f"{config.site().etc}/secret-guard.json"


def closed_marker() -> str:
    """<etc>/stage8-closed: written by the close together with the policy."""
    return f"{config.site().etc}/stage8-closed"


TOOL_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,40}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,200}$")
PATTERN_RE = re.compile(r"^[A-Za-z0-9@._:*?/-]{1,300}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9@._:/\\-]{0,1000}$")
MODES = ("enforce", "log")


class PolicyError(Exception):
    pass


def _tool(v: str) -> str:
    if not TOOL_RE.fullmatch(v):
        raise argparse.ArgumentTypeError("a short tool name")
    return v


def caller_unit(pid: int, proc: str = "/proc") -> str:
    """Last path component of the cgroup v2 line, as the inventory logs it ('?' when unreadable)."""
    try:
        with open(f"{proc}/{int(pid)}/cgroup", encoding="utf-8") as f:
            for line in f:
                if line.startswith("0::"):
                    u = line.strip()[3:].rsplit("/", 1)[-1]
                    return u if UNIT_RE.fullmatch(u) else "?"
    except (OSError, ValueError):
        pass
    return "?"


def caller_cgroup(pid: int, proc: str = "/proc") -> str:
    """The whole cgroup v2 path of the caller ('?' when unreadable or odd)."""
    try:
        with open(f"{proc}/{int(pid)}/cgroup", encoding="utf-8") as f:
            for line in f:
                if line.startswith("0::"):
                    p = line.strip()[3:]
                    return p if PATH_RE.fullmatch(p) and ".." not in p.split("/") else "?"
    except (OSError, ValueError):
        pass
    return "?"


def path_match(path: str, pattern: str) -> bool:
    """Segment-wise fnmatch: the same number of segments, each matched on its own (a "*" never crosses a "/")."""
    if not path.startswith("/") or not pattern.startswith("/"):
        return False
    a, b = path.split("/"), pattern.split("/")
    return len(a) == len(b) and all(fnmatch.fnmatchcase(x, y) for x, y in zip(a, b))


def load_policy(path: str | None = None, require_root: bool = True) -> dict | None:
    path = path or policy_path()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise PolicyError(f"policy unreadable ({type(e).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PolicyError("policy is not a regular file")
        if require_root and st.st_uid != 0:
            raise PolicyError("policy is not root-owned")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PolicyError("policy is group or world writable")
        data = os.read(fd, 65536)
    finally:
        os.close(fd)
    try:
        pol = json.loads(data)
    except ValueError:
        raise PolicyError("policy is not JSON") from None
    if not isinstance(pol, dict) or pol.get("mode") not in MODES:
        raise PolicyError("policy has no known mode")
    allow = pol.get("allow", [])
    if not isinstance(allow, list) or not all(isinstance(p, str) and PATTERN_RE.fullmatch(p) for p in allow):
        raise PolicyError("policy allow list is malformed")
    return {"mode": pol["mode"], "allow": list(allow)}


def decide(unit: str, policy: dict | None, path: str | None = None) -> tuple[bool, str]:
    if policy is None:
        return True, "no policy (before the close)"
    if policy["mode"] == "log":
        return True, "log mode"
    for p in policy["allow"]:
        if p.startswith("/"):
            if path is not None and path_match(path, p):
                return True, f"allowed by {p}"
        elif fnmatch.fnmatchcase(unit, p):
            return True, f"allowed by {p}"
    return False, f"unit {unit} is not allowed to read vault items (after the close a job reads secrets only as " \
                  f"systemd credentials of its own class)"


def main(argv=None, policy_path: str | None = None, proc: str = "/proc", require_root: bool = True,
         closed_path: str | None = None) -> int:
    policy_path = policy_path or globals()["policy_path"]()
    closed_path = closed_path or closed_marker()
    wrappers = config.site().v("secret_guard", "wrappers")
    ap = argparse.ArgumentParser(prog="secret_guard")
    # the vault CLI wrappers that call the guard ([secret_guard] wrappers); any short name when none are listed
    ap.add_argument("--tool", required=True, **({"choices": tuple(wrappers)} if wrappers else {"type": _tool}))
    ap.add_argument("--item", required=True)
    ap.add_argument("--pid", type=int, required=True)
    a = ap.parse_args(argv)
    unit = caller_unit(a.pid, proc)
    path = caller_cgroup(a.pid, proc)
    try:
        pol = load_policy(policy_path, require_root)
    except PolicyError as e:
        print(f"{a.tool}: REFUSED: the secret guard's policy is broken ({e}); nothing was read", file=sys.stderr)
        return 3
    if pol is None and os.path.lexists(closed_path):
        print(f"{a.tool}: REFUSED: the close was made on this host but the secret guard's policy is missing; nothing was "
              f"read", file=sys.stderr)
        return 3
    ok, why = decide(unit, pol, path)
    if ok:
        return 0
    print(f"{a.tool}: REFUSED: {why}", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main())
