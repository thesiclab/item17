#!/usr/bin/env python3
"""The session write check: no job user can WRITE what the operator's own session loads or
runs. Read-only; run as root by the close script and nightly by i17-check (install/nightly_check.py).

For every path below (folders walked, at most MAX_FILES entries per root), and for every link met on the way (a root
that is itself a link included) the file or folder it resolves to, walked the same way, and each folder on the way to
it (a writable one lets a job replace the target):
  - the owner must be the operator or root (a file owned by a job user is a finding)
  - no write bit for a group that has a job user (uid 20000-29999) as a member or as its primary group
  - no write bit for others
  - no POSIX ACL entry (access ACL, and the default ACL on folders) granting write to a job user or to such a group
Prints one line per finding ("session-write <path>: <why>") and a summary; exit 1 when anything was found.

The paths: the operator's Claude settings, hooks and scripts, memory folders, CLAUDE.md files, the operator's own memory files, ~/bin, ~/.local/bin, all of the operator's job tree (the operator's user units run its code),
the operator's user units and environment.d, the shell start files, ~/.ssh/authorized_keys and config, ~/.claude.json, and
the claude binary on root's path; plus the parent folders themselves (SELF_ONLY, not walked). Missing paths are
skipped (counted). A root with more than MAX_FILES entries is a finding of its own (the rest of it was not checked);
the other roots are still checked.
"""
from __future__ import annotations

import argparse
import glob
import grp
import os
import pwd
import stat
import struct
import sys

MAX_FILES = 20000


def _site():
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from common import config
    return config.site()


def protected_paths() -> tuple[str, ...]:
    """What no job user may write: [operator] protected_paths (walked; globs allowed), from the site config."""
    return tuple(_site().v("operator", "protected_paths"))


def protected_parents() -> tuple[str, ...]:
    """Folders checked themselves, NOT walked: a job-writable parent lets a job rename or replace what is inside it."""
    return tuple(_site().v("operator", "protected_parents"))


def __getattr__(name: str):
    # UID_MIN/UID_MAX/AGENT/PATHS/SELF_ONLY: from the site config when asked for (no duplicate constants here)
    s = _site()
    lazy = {"UID_MIN": lambda: s.uid_min, "UID_MAX": lambda: s.uid_max, "AGENT": lambda: s.operator,
            "PATHS": protected_paths, "SELF_ONLY": protected_parents}
    if name in lazy:
        return lazy[name]()
    raise AttributeError(name)


ACL_USER, ACL_GROUP = 0x02, 0x08
ACL_WRITE = 0x02


def job_uids_and_groups(passwd=None, groups=None) -> tuple[set[int], set[int]]:
    """Job uids (the block) and every gid that is a job user's primary group or has a job user as a member."""
    passwd = passwd if passwd is not None else pwd.getpwall()
    groups = groups if groups is not None else grp.getgrall()
    site = _site()
    users = {p.pw_name: p for p in passwd if site.uid_min <= p.pw_uid <= site.uid_max}
    gids = {p.pw_gid for p in users.values()}
    for g in groups:
        if any(m in users for m in g.gr_mem):
            gids.add(g.gr_gid)
    return {p.pw_uid for p in users.values()}, gids


def parse_acl(blob: bytes) -> list[tuple[int, int, int]]:
    """Linux posix_acl xattr (version 2): [(tag, perm, id)]."""
    if len(blob) < 4 or struct.unpack("<I", blob[:4])[0] != 2:
        return []
    out = []
    for off in range(4, len(blob) - 7, 8):
        tag, perm, ident = struct.unpack("<HHI", blob[off:off + 8])
        out.append((tag, perm, ident))
    return out


def _acl(path: str, name: str) -> list[tuple[int, int, int]]:
    try:
        return parse_acl(os.getxattr(path, name, follow_symlinks=False))
    except OSError:
        return []


def findings_for(path: str, st: os.stat_result, job_uids: set[int], job_gids: set[int], operator_uid: int,
                 acl=_acl, sticky_ok: bool = False) -> list[str]:
    """sticky_ok: `path` is a folder on the way to a link's target; a sticky folder (/tmp) lets nobody but an entry's
    owner (and the folder's) rename or remove it, so only its owner counts."""
    out = []
    if st.st_uid not in (0, operator_uid):
        out.append(f"owned by uid {st.st_uid}" + (" (a job user)" if st.st_uid in job_uids else ""))
    if stat.S_ISLNK(st.st_mode):
        return out          # a link's own mode means nothing; its owner still counts (walk follows it)
    if sticky_ok and stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX:
        return out
    if st.st_mode & stat.S_IWOTH:
        out.append("writable by others")
    if st.st_mode & stat.S_IWGRP and st.st_gid in job_gids:
        out.append(f"group {st.st_gid} (has a job user) can write")
    names = ["system.posix_acl_access"] + (["system.posix_acl_default"] if stat.S_ISDIR(st.st_mode) else [])
    for name in names:
        for tag, perm, ident in acl(path, name):
            if not perm & ACL_WRITE:
                continue
            if tag == ACL_USER and ident in job_uids:
                out.append(f"ACL ({name.rsplit('_', 1)[-1]}) gives job uid {ident} write")
            elif tag == ACL_GROUP and ident in job_gids:
                out.append(f"ACL ({name.rsplit('_', 1)[-1]}) gives group {ident} (has a job user) write")
    return out


TRUNCATED = "truncated"


PARENT = "parent"   # a folder on the way to a link's target: checked itself, not walked


def _follow(link: str, max_files: int, seen: set):
    """What a link resolves to: each folder on the way to it (PARENT), then the target itself, walked when it is a
    folder. Entries are labelled "<real path> (through <link>)"; a target already visited is not walked again."""
    target = os.path.realpath(link)
    via = f" (through {link})"
    try:
        tst = os.lstat(target)
    except OSError:
        return      # a dangling link: nothing the session can load
    parts = target.split(os.sep)
    for i in range(1, len(parts)):
        anc = os.sep.join(parts[:i]) or os.sep
        if (PARENT, anc) in seen:
            continue
        seen.add((PARENT, anc))
        try:
            yield anc + via, anc, os.lstat(anc), PARENT
        except OSError:
            continue
    if target in seen:
        return
    seen.add(target)
    yield target + via, target, tst, ""
    if stat.S_ISDIR(tst.st_mode):
        for label, real, st, kind in _walk_one(target, max_files, seen):
            yield (label + via if label == real else label), real, st, kind


def _walk_one(root: str, max_files: int, seen: set | None = None):
    seen = set() if seen is None else seen
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", "node_modules")]
        for name in dirnames + filenames:
            if n >= max_files:
                yield root, root, TRUNCATED, ""
                return
            p = os.path.join(dirpath, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            yield p, p, st, ""
            n += 1
            if stat.S_ISLNK(st.st_mode):
                yield from _follow(p, max_files, seen)


def walk(roots, max_files: int = MAX_FILES, self_only=()):
    """(label, path, lstat, kind) for each root and, for folders, everything below it. A link is listed, then followed
    (_follow): the session loads what it points at. A root that has more than max_files entries yields TRUNCATED once
    and the walk goes on with the next root."""
    seen: set = set()
    for root in roots:
        try:
            st = os.lstat(root)
        except OSError:
            continue
        yield root, root, st, ""
        if stat.S_ISLNK(st.st_mode):
            yield from _follow(root, max_files, seen)
            continue
        if root in self_only or not stat.S_ISDIR(st.st_mode):
            continue
        real = os.path.realpath(root)
        if real in seen:
            continue        # already walked through a link that points here
        seen.add(real)
        yield from _walk_one(root, max_files, seen)


def expand(paths=None) -> list[str]:
    paths = protected_paths() if paths is None else paths
    out = []
    for p in paths:
        out += sorted(glob.glob(p)) if any(c in p for c in "*?[") else [p]
    return out


def check(paths=None, job_uids=None, job_gids=None, operator_uid=None, acl=_acl, self_only=None,
          max_files: int = MAX_FILES) -> tuple[list[str], int, int]:
    if job_uids is None or job_gids is None:
        job_uids, job_gids = job_uids_and_groups()
    if operator_uid is None:
        try:
            operator_uid = pwd.getpwnam(_site().operator).pw_uid
        except KeyError:
            operator_uid = -1
    paths = protected_paths() if paths is None else paths
    self_only = protected_parents() if self_only is None else self_only
    roots = expand(paths) + [s for s in self_only if s not in paths]
    missing = sum(1 for r in roots if not os.path.lexists(r))
    found, seen = [], 0
    for label, p, st, kind in walk(roots, max_files, self_only):
        if st == TRUNCATED:
            found.append(f"session-write {label}: more than {max_files} entries; the rest of this folder was NOT checked")
            continue
        seen += 1
        for why in findings_for(p, st, job_uids, job_gids, operator_uid, acl, sticky_ok=kind == PARENT):
            found.append(f"session-write {label}: {why}")
    return found, seen, missing


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="session_write_check")
    ap.add_argument("--path", action="append", help="check these paths instead of the fixed list (tests)")
    a = ap.parse_args(argv)
    found, seen, missing = check(tuple(a.path), self_only=()) if a.path else check()
    for f in found:
        print(f)
    print(f"session-write summary: {seen} paths checked, {len(found)} findings, {missing} listed paths missing")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
