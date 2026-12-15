#!/usr/bin/env python3
"""Item 17 the close: the nightly check in ALERT mode.
Runs as root from i17-check.service (read-only, no network: only its Unix socket to i17-alert).

  1. newjob --check: installed units, users, groups, binds, policy and credentials match the manifests; no job runs
     as an operator user unit; no config growth in a job's folders
  2. the session write check (install/item16_check.py): no job user can write what the operator's session loads or runs
  3. the close blockers (install/stage8.py scan): no job reads vault items as the operator; no job has two live copies
  4. the secret guard is still closed: after the close (/etc/i17/stage8-closed) the policy exists, loads, is in
     enforce mode
  5. the operator's exports stay private: nothing under /srv/pub/<operator> is readable by others or by its group, and
     only the class a folder belongs to has a named ACL entry that reads it (the export root itself: traverse only);
     the operator keeps a named entry only where it writes on purpose ([operator] export_writes)
  6. nothing runs as the operator outside the session. newjob --check (1) already refuses every operator user unit and
     transient unit; here also (a) every operator process is in a login scope, a session scope, the manager's
     init.scope or an allowed plumbing unit (install/operator_units.py), (b) every child cgroup of the operator's
     manager is a session scope or one of the four the egress lock refuses, (c) once the egress lock is installed, its
     15-minute verify saw the table loaded with matching ids, recently (install/egress/operator_egress.py
     status_findings; this unit has no view of the host's nft), and (d) after the close, the secret guard's allow list
     holds nothing beyond stage8.default_allow() (the session's scopes by whole path and the site's extras). The
     number of egress refusals in the last 24 h (kernel log lines) is printed and sent with an alert, but is not
     itself a finding.
Any finding: ONE alert through i17-alert, kind "check", with counts only (never a path or a name: the alert
sanitizer would drop them anyway), and exit 1 (the unit fails, which the journal keeps). All clear: one line, exit 0.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from alert.sender import send_alert  # noqa: E402
from common import config, paths  # noqa: E402
from install import item16_check, operator_units, read_sweep, secret_guard, stage8  # noqa: E402
from install.egress import operator_egress  # noqa: E402
from manifest import newjob  # noqa: E402


def operator_user_units() -> str:
    return config.site().operator_home.rstrip("/") + "/.config/systemd/user"


def operator_enabled() -> dict[str, str]:
    """The operator's user units' enable state, read from the unit folders (no user bus needed as root)."""
    udir = operator_user_units()
    out = {}
    try:
        names = os.listdir(udir)
    except OSError:
        return out
    wants = set()
    for n in names:
        if n.endswith(".wants") and os.path.isdir(os.path.join(udir, n)):
            wants |= set(os.listdir(os.path.join(udir, n)))
    for n in names:
        if n.endswith((".service", ".timer", ".path")):
            out[n] = "enabled" if n in wants else "disabled"
    return out


def guard_findings(policy: str | None = None, closed: str | None = None) -> list[str]:
    policy = policy or secret_guard.policy_path()
    closed = closed or secret_guard.closed_marker()
    if not os.path.lexists(closed):
        return []
    try:
        pol = secret_guard.load_policy(policy)
    except secret_guard.PolicyError as e:
        return [f"guard: the secret guard's policy is broken ({e})"]
    if pol is None:
        return ["guard: the close was made on this host but the secret guard's policy is missing"]
    if pol["mode"] != "enforce":
        return [f"guard: the secret guard's policy is in {pol['mode']} mode, not enforce"]
    extra = sorted(set(pol["allow"]) - set(stage8.default_allow()))
    if extra:
        return [f"guard: the secret guard allows {len(extra)} pattern(s) beyond the session's scopes"]
    return []


def export_root() -> str:
    """/srv/pub/<operator>, the folder install-core makes for the operator's exports."""
    return f"/srv/pub/{config.site().operator}"


def export_writes() -> dict[str, str]:
    """Export folders the operator itself writes on purpose ([operator] export_writes: a named rwx entry for the
    operator there and nowhere else in the tree; a kill switch file a class reads, for example)."""
    s = config.site()
    return {f: s.operator for f in s.v("operator", "export_writes")}


def egress_unit() -> str:
    return f"/etc/systemd/system/{operator_egress.Egress().loader}"


def operator_findings(proc: str = "/proc", cgroot: str = operator_units.CGROOT, egress_unit_path: str | None = None,
                      status: str | None = None, op=None, *, root: str = "/") -> list[str]:
    op = op or operator_units.Operator()
    pf, _seen = operator_units.process_findings(proc, op, root=root)
    out = pf + operator_units.level4_findings(cgroot, op)
    if os.path.exists(egress_unit_path or egress_unit()):
        out += operator_egress.status_findings(status or operator_egress.Egress().status)
    return out


def egress_refusals(hours: int = 24, run=None) -> int:
    """Kernel log lines of the egress lock in the last `hours` (-1 when the journal could not be read)."""
    import subprocess
    prefix = operator_egress.Egress().log_prefix.strip()
    run = run or (lambda c: subprocess.run(c, capture_output=True, text=True, timeout=120))
    try:
        r = run(["journalctl", "-k", "-q", "--no-pager", "-o", "cat", "--since", f"-{hours}h", "-g", prefix])
    except (OSError, ValueError):
        return -1
    if r.returncode not in (0, 1):       # 1: no match
        return -1
    return sum(1 for ln in r.stdout.splitlines() if prefix in ln)


_ACL_USER_OBJ, _ACL_GROUP_OBJ, _ACL_MASK = 0x01, 0x04, 0x10
_R = 0x04
_X = 0x01


def _export_owner_classes(folder: str, classes) -> set[str]:
    """The ONE class an export folder belongs to: the folder named exactly <class>, else the longest <class>-<part>
    prefix (reports-weekly -> reports). notes-hw belongs to notes-hw only, never also to notes."""
    if folder in classes:
        return {folder}
    pref = [c for c in classes if folder.startswith(c + "-")]
    return {max(pref, key=len)} if pref else set()


def export_findings(root: str | None = None, classes=None, acl=item16_check._acl, uid_name=None,
                    writes: dict[str, str] | None = None, operator_uid: int | None = None) -> list[str]:
    """Nothing in the operator's export tree is readable beyond the class it belongs to: no read for others or the
    group, no named ACL read (or, on a folder, traverse) for another job user, and every entry owned by the operator or
    root (an owner reads its own file whatever the mode, so a file owned by a job uid is that class's to read)."""
    import pwd
    import stat as st_mod
    if root is None:
        root = export_root()
    if operator_uid is None:
        try:
            operator_uid = pwd.getpwnam(config.site().operator).pw_uid
        except KeyError:
            operator_uid = -1
    if not os.path.isdir(root):
        return [f"export {root}: missing or not a folder (install-core made it; the classes read their exports there)"]
    if classes is None:
        classes = {u.pw_name[4:] for u in pwd.getpwall()
                   if u.pw_name.startswith("job-") and item16_check.UID_MIN <= u.pw_uid <= item16_check.UID_MAX}

    def name_of(uid):
        if uid_name is not None:
            return uid_name(uid)
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)
    writes = export_writes() if writes is None else writes
    out = []

    def one(path, st, owners, writer=None):
        if st_mod.S_ISLNK(st.st_mode):
            return
        if st.st_uid not in (0, operator_uid):
            out.append(f"export {path}: owned by {name_of(st.st_uid)}, not the operator or root")
        if st.st_mode & st_mod.S_IROTH:
            out.append(f"export {path}: readable by others")
        entries = acl(path, "system.posix_acl_access")
        gperm = next((p for t, p, _i in entries if t == _ACL_GROUP_OBJ), None)
        if gperm is None:
            gperm = (st.st_mode >> 3) & 7          # no ACL: the group bits are the group's
        if gperm & _R and path != root:
            out.append(f"export {path}: its group can read it")
        for t, p, ident in entries:
            if t == item16_check.ACL_GROUP and p & _R:
                out.append(f"export {path}: an ACL lets group {ident} read it")
            if t == item16_check.ACL_USER and p & _R:
                n = name_of(ident)
                if path != root and writer is not None and n == writer:
                    continue
                if path == root or not (n.startswith("job-") and n[4:] in owners):
                    out.append(f"export {path}: ACL lets {n} read it")
            elif t == item16_check.ACL_USER and p & _X and st_mod.S_ISDIR(st.st_mode) and path != root:
                # traverse alone opens every file below whose name is known (and whose own mode lets it): only the
                # owner class (and the operator's own writer entry) may pass; the root is every class's way in
                n = name_of(ident)
                if n.startswith("job-") and n[4:] not in owners:
                    out.append(f"export {path}: ACL lets {n} traverse it")
    try:
        one(root, os.lstat(root), set())
        for top in sorted(os.listdir(root)):
            owners = _export_owner_classes(top.split(".new-")[0].split(".old-")[0], classes)
            base = os.path.join(root, top)
            writer = writes.get(top)
            one(base, os.lstat(base), owners, writer)
            def walk_error(e, base=base):
                out.append(f"export {base}: part could not be read ({type(e).__name__})")
            for dirpath, dirnames, filenames in os.walk(base, followlinks=False, onerror=walk_error):
                for n in dirnames + filenames:
                    p = os.path.join(dirpath, n)
                    try:
                        one(p, os.lstat(p), owners, writer)
                    except OSError:
                        continue
    except OSError as e:
        out.append(f"export {root}: could not be read ({type(e).__name__})")
    return out


def run(send=send_alert, check=None, session_write=None, scan=None, guard=None, exports=None, operator=None,
        refusals=None, reads=None) -> int:
    res = (check or (lambda: newjob.check(paths.MANIFEST_DIR, newjob.System("/"))))()
    found16, seen16, _missing = (session_write or item16_check.check)()
    sc = (scan or (lambda: stage8.scan(enabled=operator_enabled())))()
    gf = (guard or guard_findings)()
    ef = (exports or export_findings)()
    of = (operator or operator_findings)()
    nref = (refusals or egress_refusals)()
    # the read sweep (install/read_sweep.py): what each job class can read beyond its manifest and the allow file
    rf = (reads or (lambda: read_sweep.sweep(paths.MANIFEST_DIR, read_sweep.allow_file(), out=lambda _x: None)))()
    notes = rf.get("notes", [])      # what the sweep did not enter (site skips, the backup class's limits): printed
    rf = rf["findings"]
    counts = {"mismatch": len(res["mismatch"]), "not_visible": len(res["not_visible"]), "session_write": len(found16),
              "blockers": len(sc["blockers"]), "guard": len(gf), "exports": len(ef), "operator": len(of),
              "egress_refused": nref, "reads": len(rf)}
    for x in res["mismatch"]:
        print(f"MISMATCH {x}")
    for x in found16:
        print(x)
    for b in sc["blockers"]:
        print(f"BLOCKER {b['kind']} {b['unit']}: {b['why']}")
    for x in gf + ef + of + rf + notes:
        print(x)
    print("check summary: " + " ".join(f"{k}={v}" for k, v in counts.items()) + f" session_write_paths={seen16}")
    bad = {k: v for k, v in counts.items() if v and k not in ("not_visible", "egress_refused")}
    if not bad:
        return 0
    if nref > 0:
        bad["egress_refused"] = nref
    resp = send({"kind": "check", "unit": f"{paths.PREFIX}-check.service", "counts": bad})
    print("alert: " + json.dumps(resp)[:200])
    return 1


if __name__ == "__main__":
    sys.exit(run())
