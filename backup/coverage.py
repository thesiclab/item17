"""What the nightly backup (job class `backup`) covers, and the coverage check.

Rule: anything new that holds data is backed up or listed as SKIP with a reason, in the
same change. This file IS that list for the paths the framework creates; `check()` is the safety net: it walks the
places the framework writes and reports every entry that has no decision as UNCOVERED.

  python3 -I backup/coverage.py [--root R] [--manifests DIR]     # read-only; exit 1 if anything is UNCOVERED

Runs as the operator (names only: lstat and listdir; a root-only folder it cannot list is reported, not guessed) and
inside every backup run (the count goes into the result message).

Job state is automatic: /var/lib/<class> of every installed manifest is backed up (except the backup's own
state, which is its restic cache), so a job moved in migration-6 is covered the moment its manifest is installed.
The state of a class this framework ships (install/jobs/<class>.toml.in) whose manifest is NOT installed is backed up
too while it exists: an undone install keeps /var/lib/<class> for the next attempt,
and that state was copied forward from the operator's and is what the class starts from.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import stat
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from manifest import schema  # noqa: E402
from manifest.schema import ManifestError, load_dir  # noqa: E402

BACKUP, SKIP = "BACKUP", "SKIP"

@dataclass(frozen=True)
class Decision:
    pattern: str    # fnmatch on the absolute path (no root prefix)
    action: str     # BACKUP or SKIP
    reason: str


def _site():
    from common import config
    return config.site()


def default_decisions(s=None) -> list[Decision]:
    """What a site without its own backup decisions gets: the framework's own paths, from the prefix."""
    s = s or _site()
    p, gen = s.prefix, "written by install-core and install-class from the framework and the manifests"
    return [
        Decision(s.etc, BACKUP, "config needed to rebuild: manifests, site.toml, nft rules, agentgateway config"),
        Decision(f"{s.etc}/*", BACKUP, "config needed to rebuild (see the folder)"),
        Decision("/etc/credstore.encrypted", SKIP, "sealed with this host's key: unreadable on any other machine"),
        Decision("/etc/credstore", SKIP, "sealed with this host's key: unreadable on any other machine"),
        Decision("/var/lib/systemd/credential.secret", SKIP, "the host credential key: never off-box"),
        Decision(f"/var/lib/{p}-mint", SKIP, "the mint's signing key: never off-box; install-core makes a new one"),
        Decision("/srv/pub", BACKUP, "what jobs publish"),
        Decision("/srv/pub/*", BACKUP, "what jobs publish"),
        Decision("/srv/queue", SKIP, "in-flight handoffs between jobs: a restore would replay old requests"),
        Decision("/srv/queue/*", SKIP, "in-flight handoffs (see /srv/queue)"),
        Decision(f"/usr/local/lib/{p}-*", SKIP, "reproducible: installed from a release"),
        Decision(f"/etc/systemd/system/{p}-*", SKIP, gen),
        Decision(f"/etc/sysusers.d/{p}-*", SKIP, gen),
        Decision(f"/etc/tmpfiles.d/{p}-*", SKIP, gen),
    ]


def _table(name: str, default):
    """A list from the site package's backup_decisions entry point (common/registry.py), else the default."""
    from common import registry
    mod = registry.backup_decisions()
    if mod is not None and hasattr(mod, name):
        return list(getattr(mod, name))
    return default() if callable(default) else list(default)


def decisions() -> list[Decision]:
    return _table("DECISIONS", default_decisions)


def fixed_sources() -> list[str]:
    """Sources restic is given besides /var/lib/<class> per manifest (missing ones are left out at run time)."""
    # the healer's ledger and state when it is on (docs/heal.md)
    return _table("FIXED_SOURCES", lambda: [_site().etc, "/srv/pub"] +
                  ([f"/var/lib/{_site().prefix}-heal"] if _site().v("heal", "enabled") else []))


def pub_skips() -> list[str]:
    """Published by a job, SKIP in the decisions, so excluded from the /srv/pub source."""
    return _table("PUB_SKIPS", [])


def fixed_excludes() -> list[str]:
    """Excluded inside the sources whatever the operator's excludes say (paths the unit makes inaccessible), plus the
    pub_skips."""
    return _table("FIXED_EXCLUDES", lambda: pub_skips())


def __getattr__(name: str):
    # FIXED_SOURCES, PUB_SKIPS, FIXED_EXCLUDES, DECISIONS: the site's tables, read when asked for
    fns = {"FIXED_SOURCES": fixed_sources, "PUB_SKIPS": pub_skips, "FIXED_EXCLUDES": fixed_excludes,
           "DECISIONS": decisions}
    if name in fns:
        return fns[name]()
    raise AttributeError(name)


def _p(root: str, path: str) -> str:
    return path if root in ("", "/") else os.path.join(root, path.lstrip("/"))


SHIPPED_JOBS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "install", "jobs")


def shipped_classes(jobs_dir: str | None = None) -> list[str]:
    """Class names shipped as templates (install/jobs/<class>.toml.in and the site package's JOBS_DIR), installed or
    not."""
    if jobs_dir:
        dirs = [jobs_dir]
    else:
        from common import registry
        dirs = [SHIPPED_JOBS_DIR] + [d for d in [registry.jobs_dir()] if d]
    names = set()
    for d in dirs:
        try:
            names |= set(os.listdir(d))
        except OSError:
            continue
    return sorted(n[: -len(".toml.in")] for n in names if n.endswith(".toml.in") and len(n) > len(".toml.in"))


def _skip_decided(path: str) -> bool:
    """True when a SKIP decision covers path (e.g. /var/lib/i17-mint, the signing key): never a source, whatever
    class name a future manifest takes."""
    return any(d.action == SKIP and fnmatch.fnmatchcase(path, d.pattern) for d in decisions())


def manifest_classes(root: str, manifests: str | None = None) -> list[str]:
    d = manifests or _p(root, f"{_site().etc}/jobs")
    return sorted(load_dir(d))


def sources(root: str = "/", manifests: str | None = None, own_class: str = "backup",
            classes: list[str] | None = None) -> list[str]:
    """Absolute paths (no root prefix) restic is given, existing ones only, sorted, no duplicates."""
    classes = manifest_classes(root, manifests) if classes is None else classes
    out = list(fixed_sources()) + [f"/var/lib/{c}" for c in classes if c != own_class]
    out += [f"/var/lib/{c}" for c in shipped_classes()                         # an undone install's state, if present
            if c != own_class and not _skip_decided(f"/var/lib/{c}")]
    return sorted({p for p in out if os.path.lexists(_p(root, p))})


def _service_uids(root: str) -> set[int]:
    """uids of the framework's service users (<prefix>-*) and job users (job-*) from <root>/etc/passwd."""
    uids = set()
    pre = f"{_site().prefix}-"
    try:
        with open(_p(root, "/etc/passwd")) as f:
            for line in f:
                parts = line.split(":")
                if len(parts) > 2 and (parts[0].startswith(pre) or parts[0].startswith("job-")):
                    try:
                        uids.add(int(parts[2]))
                    except ValueError:
                        pass
    except OSError:
        pass
    return uids


def candidates(root: str = "/", classes: list[str] | None = None) -> tuple[list[str], list[str]]:
    """Every path the framework creates or may create that needs a decision. Returns (paths, notes)."""
    notes: list[str] = []
    found: list[str] = []
    classes = classes or []

    def ls(d: str) -> list[str]:
        try:
            return sorted(os.listdir(_p(root, d)))
        except FileNotFoundError:
            return []
        except PermissionError:
            notes.append(f"cannot list {d} as uid {os.getuid()} (decided as a whole)")
            return []

    etc, pre = _site().etc, f"{_site().prefix}-"
    for p in (etc, "/etc/credstore.encrypted", "/etc/credstore", "/var/lib/systemd/credential.secret"):
        if os.path.lexists(_p(root, p)):
            found.append(p)
    found += [f"{etc}/{n}" for n in ls(etc)]
    for n in ls("/srv"):
        found.append(f"/srv/{n}")
        if n in ("pub", "queue", "state"):
            found += [f"/srv/{n}/{m}" for m in ls(f"/srv/{n}")]
    svc = _service_uids(root)
    for n in ls("/var/lib"):
        p = f"/var/lib/{n}"
        try:
            st = os.lstat(_p(root, p))
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        if n.startswith(pre) or n in classes or schema.UID_MIN <= st.st_uid <= schema.UID_MAX or st.st_uid in svc:
            found.append(p)
    found += [f"/usr/local/lib/{n}" for n in ls("/usr/local/lib") if n.startswith(pre)]
    # a class whose HOME a plugin puts under /home (a browser in a snap refuses others)
    found += [f"/home/{n}" for n in ls("/home") if n.startswith("job-")]
    for d in ("/etc/systemd/system", "/etc/sysusers.d", "/etc/tmpfiles.d"):
        found += [f"{d}/{n}" for n in ls(d) if n.startswith(pre)]
    return sorted(set(found)), notes


def decide(path: str, classes: list[str], own_class: str = "backup") -> tuple[str | None, str]:
    for c in classes:
        if path == f"/var/lib/{c}":
            if c == own_class:
                return SKIP, "the backup's own state: restic cache and run records, rebuilt by the next run"
            return BACKUP, f"state of job class {c} (automatic: every installed manifest)"
    for c in shipped_classes():
        if path == f"/var/lib/{c}" and c != own_class and not _skip_decided(path):
            return BACKUP, (f"state of job class {c}, manifest not installed (an undone install keeps it for the "
                            "next one)")
    for d in decisions():
        if fnmatch.fnmatchcase(path, d.pattern):
            return d.action, d.reason
    return None, "no decision: add it to the site's backup decisions (BACKUP, or SKIP with a reason)"


def check(root: str = "/", manifests: str | None = None, own_class: str = "backup") -> dict:
    """{"rows": [(path, action|None, reason)], "uncovered": [paths], "notes": [...], "sources": [...]}.
    A BACKUP row must also lie inside a source (else it is reported as uncovered)."""
    notes: list[str] = []
    try:
        classes = manifest_classes(root, manifests)
    except (ManifestError, OSError) as e:
        classes = []
        notes.append(f"manifests unreadable: {e}")
    srcs = sources(root, manifests, own_class, classes)
    paths, n2 = candidates(root, classes)
    notes += n2
    rows, uncovered = [], []
    for p in paths:
        action, reason = decide(p, classes, own_class)
        if action == BACKUP and not any(p == s or p.startswith(s.rstrip("/") + "/") for s in srcs):
            action, reason = None, f"decided BACKUP but not inside any source ({reason})"
        rows.append((p, action, reason))
        if action is None:
            uncovered.append(p)
    return {"rows": rows, "uncovered": uncovered, "notes": notes, "sources": srcs, "classes": classes}


def format_report(res: dict) -> str:
    out = ["sources: " + " ".join(res["sources"])]
    w = max([len(r[0]) for r in res["rows"]] + [10])
    for p, a, why in res["rows"]:
        out.append(f"{(a or 'UNCOVERED'):9} {p:{w}}  {why}")
    out += [f"note: {n}" for n in res["notes"]]
    out.append(f"{len(res['rows'])} paths, {len(res['uncovered'])} uncovered")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="backup-coverage")
    ap.add_argument("--root", default="/")
    ap.add_argument("--manifests", default=None)
    ap.add_argument("--own-class", default="backup")
    a = ap.parse_args(argv)
    res = check(a.root, a.manifests, a.own_class)
    print(format_report(res))
    return 1 if res["uncovered"] else 0


if __name__ == "__main__":
    sys.exit(main())
