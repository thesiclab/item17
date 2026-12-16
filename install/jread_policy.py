"""The job classes' entries in i17-jread's policy (/etc/i17/jread.json), from the installed manifests.

The design: "journal reads via a root reader filtered by unit, not the journal group". A class
lists the units it reads in its manifest (`io.journal_units`); its user `job-<class>` gets exactly those units in
the policy. A class's `io.unit_results` users become "lifecycle:<user>" entries: jread answers
those with unit names and last results only. Entries of other readers (the operator) are kept as they are. A `job-*` entry whose class has no installed
manifest, or no journal_units, is removed. jread reads the policy on every connection (Accept=yes), so no restart.

  python3 -I jread_policy.py --policy /etc/i17/jread.json --manifests /etc/i17/jobs [--root R] [--dry-run]

Writes atomically, mode 0644 (jread refuses a group or world writable policy), and prints what changed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from manifest.schema import ManifestError, load_dir  # noqa: E402
from jread import jread  # noqa: E402

JOB_PREFIX = "job-"


LIFECYCLE_PREFIX = "lifecycle:"   # jread/jread.py: the last results of USER's systemd user units


def job_entries(manifests: dict) -> dict[str, list[str]]:
    out = {}
    for m in manifests.values():
        rules = m.journal_reads + [LIFECYCLE_PREFIX + u for u in m.unit_results]
        if rules:
            out[m.user] = rules
    return out


def merged(policy: dict, manifests: dict) -> dict:
    readers = policy.get("readers") if isinstance(policy, dict) else None
    if not isinstance(readers, dict):
        raise ManifestError("policy has no readers table")
    out = {u: p for u, p in readers.items() if not u.startswith(JOB_PREFIX)}
    out.update(job_entries(manifests))
    return {**policy, "readers": dict(sorted(out.items()))}


def differences(policy: dict, manifests: dict) -> list[str]:
    """What --check reports: job entries that differ from the manifests (names only)."""
    readers = policy.get("readers", {}) if isinstance(policy, dict) else {}
    want = job_entries(manifests)
    have = {u: p for u, p in readers.items() if u.startswith(JOB_PREFIX)}
    out = []
    for u in sorted(set(want) | set(have)):
        if u not in have:
            out.append(f"jread policy: {u} missing (manifest lists {', '.join(want[u])})")
        elif u not in want:
            out.append(f"jread policy: {u} has an entry but its manifest lists no journal_units or unit_results")
        elif sorted(have[u]) != sorted(want[u]):
            out.append(f"jread policy: {u} reads {', '.join(have[u])}, manifest lists {', '.join(want[u])}")
    return out


def _p(root: str, path: str) -> str:
    return path if root in ("", "/") else os.path.join(root, path.lstrip("/"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="jread_policy")
    from common import config
    etc = config.site().etc
    ap.add_argument("--policy", default=f"{etc}/jread.json")
    ap.add_argument("--manifests", default=f"{etc}/jobs")
    ap.add_argument("--root", default="/")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    pol_path, man_dir = _p(a.root, a.policy), _p(a.root, a.manifests)
    try:
        try:
            with open(pol_path) as f:
                policy = json.load(f)
        except FileNotFoundError:
            policy = {"readers": {}}
        ms = load_dir(man_dir)
        new = merged(policy, ms)
        jread.check_policy(new)
    except (OSError, ValueError, ManifestError, jread.Refused) as e:
        print(f"jread_policy: {e}", file=sys.stderr)
        return 1
    before, after = policy.get("readers", {}), new["readers"]
    changes = [f"{u}: {', '.join(before.get(u, [])) or '-'} -> {', '.join(after.get(u, [])) or '(removed)'}"
               for u in sorted(set(before) | set(after)) if before.get(u) != after.get(u)]
    for c in changes or ["no change"]:
        print(("would change " if a.dry_run else "changed ") + c if changes else c)
    if a.dry_run or not changes:
        return 0
    tmp = pol_path + ".new"
    with open(tmp, "w") as f:
        f.write(json.dumps(new, indent=2) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, pol_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
