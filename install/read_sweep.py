#!/usr/bin/env python3
"""Read sweep: what each job class can READ. Read-only; run as root (by an install script, and nightly through
nightly_check.py). The write sweep (item16_check.py) asks "can a job change what the session
loads"; this one asks "can a job read a secret, another class's state, or a secret-shaped file in a home".

For every class in the manifests folder it models the unit's view, then walks the SENSITIVE roots:
  view   what the generator gives the unit: ProtectHome=tmpfs hides /home, /root and /run/user except the class's binds;
         TemporaryFileSystem=/run:ro hides /run except the framework's socket folders; PrivateTmp hides /tmp and
         /var/tmp; read_everything (backup) gets its InaccessiblePaths hidden too. A class without a mount namespace (a plugin's own unit,
         schema.own_unit) keeps the host view.
         The folders systemd creates on those empty tmpfs mounts to hold a bind (/home/op above a bound
         /home/op/jobs/x) are its own, root 0755, whatever the host's folder is: they are searched as such.
  rights the class user's uid, its primary group, every group the group database gives it, and the Group= and
         SupplementaryGroups= the unit sets (the union: an over-estimate is safe for a "cannot read" claim), checked
         against the mode, owner, group and POSIX ACL (with its mask) of the file and of every folder on the way
         (search bit). read_everything has CAP_DAC_READ_SEARCH: every file in its view is readable.
  roots  secrets() (the credential stores, the mint's keys, the password databases, ssh host keys, the operator's
         secret paths: generate.read_everything_inaccessible()) and framework_private() (/etc/<prefix>, the services'
         /var/lib folders, the install records, the site's state_binds folders); every other class's /var/lib/<class>,
         /srv/pub/<class>, /srv/queue/<queue> (in a queue the class submits to, only its own files are its own); and inside the class's binds under a home, any file
         or link whose NAME looks like a secret (secret_shaped()).
         read_everything reads every class's folders by design (it backs them up), so for it: each secrets() path must
         not be reachable through another mount (a bind alias, from the mount table), and in every home under /home
         the top-level files and the credential folders (HOME_CREDENTIAL_PATHS) are checked by name. The rest of each
         home (code, toolchains, caches) and /etc, /var/lib, /srv, /opt are NOT swept for it by name (package files
         and job data; its sources there are decided in backup/coverage.py): said on every run ("note").
A readable file is a finding unless the class owns it by the manifest (its own state, publish folder, queue, binds,
reads_pub) or an ALLOW entry covers it (built in below, or <etc>/read-sweep-allow.json:
[{"class": "<class>|*", "path": "/abs/prefix", "reason": "..."}], a reason of at least 20 characters each). An entry
with "skip": true is a path the sweep must not enter at all (another person's home): it is never walked and every run
prints it as a note.
Nothing it cannot inspect passes quietly: a folder it cannot list, a file it cannot stat, an ACL it cannot read, a
link it cannot resolve, a root over MAX_FILES files: each is a finding ("cannot inspect"). No folder is skipped by name.
Prints "read <class> <path>: <why>" per finding, the notes, and a summary; exit 1 when anything was found. Never prints
content.
"""
from __future__ import annotations

import argparse
import errno
import grp
import json
import os
import pwd
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from install import item16_check as _i16  # noqa: E402  (a from-import of its names reads the site at import)
from common import config  # noqa: E402
from manifest import generate  # noqa: E402
from manifest import schema  # noqa: E402
from manifest.schema import ManifestError, load_dir  # noqa: E402

MAX_FILES = 200000      # per root; the whole live sweep reads ~180k names in seconds
ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER = 0x01, 0x04, 0x10, 0x20
R, X = 4, 1
ACL_USER, ACL_GROUP = _i16.ACL_USER, _i16.ACL_GROUP
_acl = _i16._acl
parse_acl = _i16.parse_acl


def allow_file() -> str:
    return f"{config.site().etc}/read-sweep-allow.json"


def secrets() -> list[str]:
    return sorted({p.lstrip("-") for p in generate.read_everything_inaccessible()})


def framework_private() -> list[str]:
    s = config.site()
    p = s.prefix
    return [s.etc, f"/usr/local/lib/{p}-fw-install", f"/var/lib/{p}-mint", f"/var/lib/{p}-gate", f"/var/lib/{p}-agw",
            f"/var/lib/{p}-login", f"/var/lib/{p}-alert"] + \
        sorted({b for v in schema.STATE_BINDS.values() for b in v})   # the site's per-class state folders


def builtin_allow() -> list[tuple[str, str, str]]:
    """Readable on purpose, for every class (a site adds its own in the allow file)."""
    s = config.site()
    return [
        ("*", f"{s.etc}/jobs", "the manifests: a class's own rights, no secret (root 0644)"),
        ("*", f"{s.etc}/gate", "the gate's caps per class, generated from the manifests, no secret"),
        ("*", generate.signoff(), "the sign-off marker every job unit asserts (AssertPathExists=)"),
        ("*", f"/var/lib/{s.prefix}-mint/pub", "the mint's PUBLIC verification keys; the signing key is in keys/"),
    ] + [("*", f"/etc/ssh/{n}", "OpenSSH's world-readable files, no secret")
         for n in ("ssh_config", "sshd_config", "moduli", "ssh_import_id")]


# a name that is a secret by its shape, whatever the folder: key files, env files, keystores
SECRET_NAME_RE = re.compile(r"(?i)(^\.env(\..*)?$|\.pem$|\.key$|^id_(rsa|ed25519|ecdsa)|^\.netrc$|^hosts\.yml$|"
                            r"\.kdbx$|\.p12$|\.pfx$|\.keyring$|^\.git-credentials$|^\.pgpass$)")
# a word that often names a secret; not when the file is source code or documentation (token.py, credentials.md)
SECRET_WORD_RE = re.compile(r"(?i)(credential|token|secret|(?<![0-9])password)")    # not after a digit: a product name
CODE_NAME_RE = re.compile(r"(?i)\.(py|pyc|js|mjs|cjs|jsx|ts|mts|cts|tsx|map|md|rst|rb|go|rs|sol|kt|kts|swift|gradle|html|"
                          r"css|scss|c|cc|cpp|h|hpp|java|1)$")     # not .sh: a script often holds literal exports
# read_everything: where a home keeps credentials (checked by name); the rest of a home is code, toolchains and caches
HOME_CREDENTIAL_PATHS = (".ssh", ".gnupg", ".aws", ".azure", ".docker", ".kube", ".config", ".local/share/keyrings",
                         ".local/state", ".password-store", ".pki", ".claude", ".netrc", ".git-credentials",
                         ".pgpass", ".npmrc", ".pypirc")
# of those, the ones that hold nothing but credentials: every readable file in them is a finding (by place, not
# name: .npmrc, .docker/config.json and .kube/config carry tokens under plain names), except store_public() names
CREDENTIAL_STORES = (".ssh", ".gnupg", ".aws", ".azure", ".docker", ".kube", ".local/share/keyrings",
                     ".password-store", ".pki", ".netrc", ".git-credentials", ".pgpass", ".npmrc", ".pypirc")
MOUNTINFO = "/proc/self/mountinfo"
# public by name: a public key, a CA bundle (certifi), an env TEMPLATE (no values)
PUBLIC_NAME_RE = re.compile(r"(?i)(\.pub$|^cacert\.pem$|^\.env\.(example|template|sample|dist)$)")
ROOT = ""      # tests: a temp folder standing for /; every path below is the host path, read under ROOT


def _p(path: str) -> str:
    return ROOT + path


HOST_HIDDEN = ("/home", "/root", "/run", "/tmp", "/var/tmp", "/proc", "/sys", "/dev")


# inside a credential store: what is public by design or a cache with no credential (path below the store)
STORE_PUBLIC_RE = re.compile(r"(^|/)\.ssh/(known_hosts(\.old)?|authorized_keys|allowed_signers|config(\.[^/]*)?)$|"
                             r"(^|/)\.gnupg/(pubring\.kbx~?|trustdb\.gpg|sshcontrol|crls\.d/.*)$|"
                             r"(^|/)\.kube/cache/|(^|/)\.docker/buildx/|(^|/)\.aws/config$")


def store_public(path: str) -> bool:
    """Inside a credential store: public keys, ssh's known hosts, authorized keys, allowed signers and client config,
    gnupg's public keyring and trust database, kubectl's discovery cache, docker buildx state, the aws region file."""
    return bool(PUBLIC_NAME_RE.search(os.path.basename(path)) or STORE_PUBLIC_RE.search(path))


def secret_shaped(name: str) -> bool:
    if PUBLIC_NAME_RE.search(name):
        return False
    return bool(SECRET_NAME_RE.search(name) or (SECRET_WORD_RE.search(name) and not CODE_NAME_RE.search(name)))


class Uninspectable(Exception):
    """A path the sweep could not inspect (not ENOENT): reported as a finding, never read as 'not readable'."""


class Identity:
    def __init__(self, uid: int, gids: set[int]):
        self.uid, self.gids = uid, gids


def identity(user: str, passwd=None, groups=None) -> Identity | None:
    try:
        p = (passwd or pwd.getpwnam)(user)
    except KeyError:
        return None
    gids = {p.pw_gid}
    for g in (groups if groups is not None else grp.getgrall()):
        if user in g.gr_mem:
            gids.add(g.gr_gid)
    return Identity(p.pw_uid, gids)


def allowed(st: os.stat_result, acl: list[tuple[int, int, int]], who: Identity, want: int) -> bool:
    """POSIX access check (acl(5) algorithm) for a non-root caller without capabilities."""
    mode = st.st_mode
    if st.st_uid == who.uid:
        return (mode >> 6) & want == want
    mask = next((p for t, p, _ in acl if t == ACL_MASK), None)
    named = [(t, p, i) for t, p, i in acl if t in (ACL_USER, ACL_GROUP)]
    if acl and named:
        for t, p, i in named:
            if t == ACL_USER and i == who.uid:
                return (p & (mask if mask is not None else 7)) & want == want
        group_perms = []
        if st.st_gid in who.gids:
            # with an ACL mask, the group class bits of the mode ARE the mask; the owning group's own entry is in acl
            gobj = next((p for t, p, _ in acl if t == ACL_GROUP_OBJ), (mode >> 3) & 7)
            group_perms.append(gobj)
        group_perms += [p for t, p, i in named if t == ACL_GROUP and i in who.gids]
        if group_perms:
            m = mask if mask is not None else 7
            return any((p & m) & want == want for p in group_perms)
        return mode & want == want
    if st.st_gid in who.gids:
        return (mode >> 3) & want == want
    return mode & want == want


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


class View:
    """What a class's unit can see of the host's filesystem (by path)."""

    def __init__(self, m):
        self.m = m
        self.host = schema.own_unit(m)   # a plugin's own unit (an always-on display) keeps the host view
        ro, rw = generate.run_binds(m)
        self.binds = [b.lstrip("-") for b in ro + rw + list(m.bind_read_only) + list(m.bind_read_write)]
        self.hidden = [] if self.host else list(HOST_HIDDEN)
        if not self.host and not m.read_everything:
            self.hidden += [p.lstrip("-") for p in generate.job_inaccessible()]
        if m.read_everything:
            self.hidden += [p.lstrip("-") for p in generate.read_everything_inaccessible()]
            self.binds = [b for b in self.binds if not b.startswith("/home")]   # ProtectHome=read-only: /home shows
            self.hidden.remove("/home")

    def synthetic(self, d: str) -> bool:
        """d is a folder systemd made on an empty tmpfs (ProtectHome=tmpfs, TemporaryFileSystem=/run) to hold a bind
        below it, or that tmpfs's root itself: root 0755 in the unit's namespace, whatever the host's folder is."""
        if self.host or any(_under(d, b) for b in self.binds):
            return False
        return any(_under(d, h) for h in self.hidden) and any(_under(b, d) and b != d for b in self.binds)

    def visible(self, path: str) -> bool:
        if self.m.read_everything and any(_under(path, h) for h in
                                          [p.lstrip("-") for p in generate.read_everything_inaccessible()]):
            return False
        if any(_under(path, b) for b in self.binds):
            return True
        return not any(_under(path, h) for h in self.hidden)


def owned_prefixes(m) -> list[str]:
    own = [f"/var/lib/{m.job_class}"] + list(m.bind_read_only) + list(m.bind_read_write)
    own += list(schema.STATE_BINDS.get(m.job_class, ()))   # read at call time, never at import
    own.append(f"{config.site().etc}/{m.job_class}")     # a class's own site config (ACL to the class)
    if m.publishes:
        own.append(f"/srv/pub/{m.job_class}")
    own += [f"/srv/pub/{r}" for r in m.reads_pub]
    if m.consumes_queue:
        own.append(f"/srv/queue/{m.queue_name}")
    # a queue it only submits to is NOT its own: other writers' files there are checked (only its own files pass,
    # submit_queues), so a drifted ACL that lets one writer read another's request is found
    return own


def submit_queues(m) -> list[str]:
    return [f"/srv/queue/{t}" for t in m.submits_to if not (m.consumes_queue and t == m.queue_name)]


def load_allow(path: str, skips: list | None = None) -> list[tuple[str, str, str]]:
    """The allow entries; entries with "skip": true go to `skips` instead (paths never entered)."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    out = []
    for e in data:
        if not (isinstance(e, dict) and isinstance(e.get("path"), str) and e["path"].startswith("/")
                and isinstance(e.get("class"), str) and isinstance(e.get("reason"), str) and len(e["reason"]) >= 20
                and isinstance(e.get("skip", False), bool) and set(e) <= {"class", "path", "reason", "skip"}):
            raise ValueError(f"{path}: each entry needs class, an absolute path and a reason of 20+ characters "
                             f"(and optionally skip: true)")
        if not e.get("skip"):
            out.append((e["class"], e["path"], e["reason"]))
        elif skips is None:
            raise ValueError(f"{path}: {e['path']} is a skip entry, and this caller does not honour skips")
        else:
            skips.append((e["class"], e["path"], e["reason"]))
    return out


def mounts(path: str | None = None) -> list[tuple[str, str, str]]:
    """(device, root inside its file system, mount point) for every mount in the sweep's own (host) namespace."""
    out = []
    with open(path or _p(MOUNTINFO), encoding="utf-8") as f:
        for line in f:
            x = line.split()
            dec = [re.sub(r"\\([0-7]{3})", lambda mm: chr(int(mm.group(1), 8)), v) for v in (x[3], x[4])]
            out.append((x[2], dec[0], dec[1]))
    return out


def mount_aliases(secret: str, table: list[tuple[str, str, str]]) -> list[str]:
    """Other paths where the host's mount table shows `secret` or part of it (a bind of it, of a folder above it, or
    of something inside it)."""
    def holder(p):
        best = None
        for dev, r, mp in table:
            if _under(p, mp) and (best is None or len(mp) >= len(best[2])):
                best = (dev, r, mp)
        return best
    h = holder(secret)
    if h is None:
        return []
    dev, r, mp = h
    rel = os.path.normpath(r.rstrip("/") + "/" + secret[len(mp.rstrip("/")):].lstrip("/"))
    out = []
    for d2, r2, mp2 in table:
        if d2 != dev:
            continue
        if _under(rel, r2):          # a bind of the secret or of a folder above it
            alias = os.path.normpath(mp2.rstrip("/") + "/" + rel[len(r2.rstrip("/")):].lstrip("/"))
        elif _under(r2, rel):        # a bind of something INSIDE the secret (one credential file)
            alias = os.path.normpath(mp2)
        else:
            continue
        if alias != secret and holder(alias) == (d2, r2, mp2):     # not covered by a later mount on top
            out.append(alias)
    return sorted(set(out))


def strict_acl(path: str, name: str) -> list[tuple[int, int, int]]:
    """The POSIX ACL; [] when the file has none (or the file system has no ACLs). Any other error: Uninspectable."""
    try:
        return parse_acl(os.getxattr(path, name, follow_symlinks=False))
    except OSError as e:
        if e.errno in (errno.ENODATA, errno.EOPNOTSUPP):
            return []
        raise Uninspectable(f"its ACL: {e.strerror}") from e


def _stat(path: str, follow: bool):
    """os.stat/lstat under ROOT; None when absent; Uninspectable on any other error."""
    try:
        return os.stat(_p(path)) if follow else os.lstat(_p(path))
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Uninspectable(f"{path}: {e.strerror}") from e


def _search_ok(d: str, who: Identity, acl, view) -> bool:
    if view is not None and view.synthetic(d):
        return True                      # a tmpfs folder systemd made in the unit's namespace: root 0755
    st = _stat(d, True)
    if st is None:
        return False
    real = os.path.realpath(_p(d)) if os.path.islink(_p(d)) else _p(d)     # a folder link: its target's ACL
    return allowed(st, acl(real, "system.posix_acl_access"), who, X)


def readable(path: str, who: Identity, cap_read: bool, acl=_acl, view=None) -> bool:
    """Can `who` open `path` for reading: search on every folder above it (as the unit's namespace has them), read on
    it (lstat; links not followed: a link is judged by its target, see resolve()). Uninspectable when a stat fails."""
    if cap_read:
        return True
    parts = path.split("/")
    for i in range(1, len(parts) - 1):
        if not _search_ok("/".join(parts[:i + 1]) or "/", who, acl, view):
            return False
    st = _stat(path, False)
    if st is None or stat.S_ISLNK(st.st_mode):
        return False
    return allowed(st, acl(_p(path), "system.posix_acl_access"), who, R)


def _searchable(d: str, who: Identity, acl=_acl, view=None) -> bool:
    """Search (x) on d and every folder above it (as the unit's namespace has them)."""
    parts = d.rstrip("/").split("/")
    return all(_search_ok("/".join(parts[:i + 1]), who, acl, view) for i in range(1, len(parts)))


def resolve(path: str) -> str | None:
    """The host path a link resolves to, the way the kernel does (folder links followed before ".."). None when it
    ends at nothing. Uninspectable on a loop or another error."""
    try:
        real = os.path.realpath(_p(path), strict=True)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Uninspectable(f"{path}: {e.strerror}") from e
    return real[len(ROOT):] if ROOT and real.startswith(ROOT + "/") else real


def walk(root: str, max_files: int = MAX_FILES, prune=lambda _p: False, depth: int | None = None):
    """Entries under root (root itself when it is not a folder), lstat-based, no links followed. Yields (kind, path, detail):
    kind "file" (regular), "link", "truncated" (over max_files), "error" (path: what failed). A folder it cannot
    list is an "error" (detail: why), never an empty folder. prune(path) True: not entered (the caller reports it). depth 0: the
    root's own entries only."""
    n = 0
    try:
        st = os.lstat(_p(root))
    except FileNotFoundError:
        return
    except OSError as e:
        yield "error", root, e.strerror
        return
    if not stat.S_ISDIR(st.st_mode):
        if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            yield ("file" if stat.S_ISREG(st.st_mode) else "link"), root, ""
        return
    errors = []
    for dirpath, dirnames, filenames in os.walk(_p(root), followlinks=False, onerror=errors.append):
        while errors:
            e = errors.pop()
            yield "error", (e.filename or dirpath)[len(ROOT):], e.strerror
        host_dir = dirpath[len(ROOT):]
        if depth is not None and host_dir.count("/") - root.rstrip("/").count("/") >= depth:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if not prune(os.path.join(host_dir, d))]
        # os.walk lists folder links with the folders; they are entries here (never followed)
        names = filenames + [d for d in list(dirnames) if os.path.islink(os.path.join(dirpath, d))]
        for f in names:
            n += 1
            if n > max_files:
                yield "truncated", root, ""
                return
            p = os.path.join(dirpath, f)
            try:
                m = os.lstat(p).st_mode
            except FileNotFoundError:
                continue
            except OSError as e:
                yield "error", p[len(ROOT):], e.strerror
                continue
            if stat.S_ISREG(m):
                yield "file", p[len(ROOT):], ""
            elif stat.S_ISLNK(m):
                yield "link", p[len(ROOT):], ""
    while errors:
        e = errors.pop()
        yield "error", (e.filename or root)[len(ROOT):], e.strerror


def answers_prefixes(m, all_classes: dict) -> list[str]:
    """A class that submits to another class's queue reads that consumer's answers to it: /srv/pub/<consumer>/<class>
    (a request consumer writes its answers there, ACL to the asking class only)."""
    by_queue = {om.queue_name: c for c, om in all_classes.items() if om.consumes_queue}
    return [f"/srv/pub/{by_queue[t]}/{m.job_class}" for t in m.submits_to if t in by_queue]


def class_roots(m, all_classes: dict, skipped=lambda _p: False) -> list[tuple[str, str]]:
    """(root, why) for one class: the secrets, the framework's private state, the other classes' folders. The
    read_everything class reads every class's folders by design (it backs them up): for it, the credential places of
    every home, by name (home_roots)."""
    if m.read_everything:
        return home_roots(skipped)
    out = [(p, "secret") for p in secrets()]
    out += [(p, "framework private") for p in framework_private()]
    for other, om in sorted(all_classes.items()):
        if other == m.job_class:
            continue
        out.append((f"/var/lib/{other}", f"class {other}'s state"))
        if om.publishes:
            out.append((f"/srv/pub/{other}", f"class {other}'s published folder"))
        if om.consumes_queue:
            out.append((f"/srv/queue/{om.queue_name}", f"class {other}'s queue"))
    return out


BY_NAME = ("home (bound)", "home credentials", "home top level")
BY_PLACE = ("credential store",)


def home_roots(skipped=lambda _p: False) -> list[tuple[str, str]]:
    """Every home under /home (a site skip entry: not even looked at): its top level and credential places."""
    try:
        names = sorted(os.listdir(_p("/home")))
    except FileNotFoundError:
        return []
    except OSError as e:
        raise Uninspectable(f"/home: {e.strerror}") from e
    homes = []
    for d in names:
        if skipped(f"/home/{d}"):
            continue
        st = _stat(f"/home/{d}", True)
        if st is None or not stat.S_ISDIR(st.st_mode):
            continue
        h = resolve(f"/home/{d}") or f"/home/{d}"      # a home that is a link is swept at its target, once
        if h not in homes and not skipped(h):
            homes.append(h)
    out = []
    for h in homes:
        # the credential places first: a file judged there (by place) is not first passed over by name
        out += [(f"{h}/{c}", "credential store" if c in CREDENTIAL_STORES else "home credentials")
                for c in HOME_CREDENTIAL_PATHS]
        out.append((h, "home top level"))
    return out


def sweep(manifests_dir: str, allow_file: str | None = None, identity_of=identity, acl=strict_acl,
          max_files: int = MAX_FILES, out=print, root: str = "", group_gid=None, mountinfo: str | None = None) -> dict:
    """{"findings": [...], "notes": [...], "checked": n, "classes": n}. root, mountinfo: tests only (see ROOT)."""
    global ROOT
    ROOT = root.rstrip("/")
    group_gid = group_gid or (lambda name: grp.getgrnam(name).gr_gid)
    try:
        if not os.path.isdir(manifests_dir):
            raise OSError(f"{manifests_dir} is not a folder this sweep can read")
        ms = load_dir(manifests_dir)
        if not ms:
            raise OSError(f"no manifest in {manifests_dir}: nothing to certify")
    except (ManifestError, OSError) as e:
        out(f"read sweep: manifests in {manifests_dir}: {e}")
        return {"findings": [f"manifests: {e}"], "notes": [], "checked": 0, "classes": 0}
    skips: list[tuple[str, str, str]] = []
    allow = builtin_allow() + (load_allow(allow_file, skips) if allow_file else [])
    findings, notes, checked = [], [], 0
    table = None
    if any(m.read_everything for m in ms.values()):
        try:
            table = mounts(mountinfo)
        except OSError as e:
            if ROOT and mountinfo is None and isinstance(e, FileNotFoundError):
                table = []                     # a test root without a mount table
            else:
                findings.append(f"read sweep: the mount table {mountinfo or MOUNTINFO}: cannot inspect ({e.strerror})")
    for cls, m in sorted(ms.items()):
        who = identity_of(m.user)
        if who is None:
            findings.append(f"read {cls}: user {m.user} missing (not swept)")
            continue
        # what systemd gives the process: Group= and SupplementaryGroups= on top of the group database (F8)
        for g in [m.user] + generate.groups_for(m):
            try:
                who.gids.add(group_gid(g))
            except KeyError:
                findings.append(f"read {cls}: group {g} (Group=/SupplementaryGroups=) missing: the unit does not start")
        view, own = View(m), owned_prefixes(m)
        cap = m.read_everything
        mine_queues = submit_queues(m)
        cls_allow = [p for c, p, _ in allow if c in ("*", cls)]
        cls_skip = [(p, why) for c, p, why in skips if c in ("*", cls)]
        ok_prefixes = own + answers_prefixes(m, ms) + cls_allow
        for p, why in cls_skip:
            if view.visible(p) or any(_under(b, p) for b in view.binds):
                notes.append(f"note {cls} {p}: not swept (site: {why})")

        def skipped(p):
            return any(_under(p, sp) for sp, _w in cls_skip)

        try:
            roots = class_roots(m, ms, skipped)
        except Uninspectable as e:
            findings.append(f"read {cls}: cannot inspect ({e})")
            roots = []
        if cap:
            notes.append(f"note {cls}: not swept: each home outside its top level and "
                         f"{', '.join(HOME_CREDENTIAL_PATHS)} (code, toolchains, caches), and /etc, /var/lib, /srv, "
                         f"/opt (package files and job data; its sources there: backup/coverage.py)")
            for sec in secrets():
                for alias in mount_aliases(sec, table or []):
                    if view.visible(alias) and not skipped(alias):
                        findings.append(f"read {cls} {alias}: readable (secret {sec} mounted here too, outside "
                                        f"InaccessiblePaths)")
        # a home through the class's binds: only secret-shaped names count
        home_binds = [b for b in list(m.bind_read_only) + list(m.bind_read_write) if b.startswith("/home/")]
        seen: set[str] = set()
        for r, why in roots + [(b, "home (bound)") for b in home_binds]:
            if skipped(r):
                continue
            if not view.visible(r) and not any(_under(b, r) for b in view.binds):
                continue
            by_name, by_place = why in BY_NAME, why in BY_PLACE
            try:
                wr = r
                if os.path.islink(_p(r)):
                    # a home, a credential folder or a bind that is a link: walked at its target (backup opens files
                    # through it); a dangling link holds nothing
                    wr = resolve(r)
                    if wr is None:
                        continue
                    if skipped(wr):
                        notes.append(f"note {cls} {r}: not swept (links to {wr}, a site skip entry)")
                        continue
                if not cap and os.path.isdir(_p(wr)) and not _searchable(wr, who, acl, view):
                    continue          # nothing below a folder the class cannot enter is readable: not walked
            except Uninspectable as e:
                findings.append(f"read {cls} {r}: cannot inspect ({e})")
                continue
            for kind, p, detail in walk(wr, max_files, prune=skipped, depth=0 if why == "home top level" else None):
                if kind == "truncated":
                    findings.append(f"read {cls} {r}: more than {max_files} files, the rest not checked")
                    break
                if kind == "error":
                    findings.append(f"read {cls} {p}: cannot inspect ({detail})")
                    continue
                if skipped(p) or not view.visible(p) or p in seen:
                    continue
                seen.add(p)            # a file under two roots (a home's top level and .netrc) counts once
                checked += 1
                if by_name and not secret_shaped(os.path.basename(p)):
                    continue
                if by_place and store_public(p):
                    continue
                if not (by_name or by_place) and any(_under(p, o) for o in ok_prefixes):
                    continue
                if why == "secret" and PUBLIC_NAME_RE.search(os.path.basename(p)):
                    continue
                if (by_name or by_place) and any(_under(p, a) for a in cls_allow):
                    continue
                try:
                    if kind == "link":
                        if not (by_name or by_place):
                            continue      # a link is judged at its target, which is swept where it lives
                        target = resolve(p)
                        if target is None or skipped(target) or not view.visible(target):
                            continue
                        tst = _stat(target, False)
                        if tst is None or not stat.S_ISREG(tst.st_mode) or not readable(target, who, cap, acl, view):
                            continue      # a link to a folder (node_modules/js-tokens) is walked where it lives
                        findings.append(f"read {cls} {p}: readable through the link to {target} ({why}"
                                        f"{', secret-shaped name' if by_name else ''})")
                        continue
                    if mine_queues and any(_under(p, q) for q in mine_queues):
                        st = _stat(p, False)
                        if st is not None and st.st_uid == who.uid:
                            continue      # its own request in a queue it submits to
                    if readable(p, who, cap, acl, view):
                        findings.append(f"read {cls} {p}: readable ({why}{', secret-shaped name' if by_name else ''})")
                except Uninspectable as e:
                    findings.append(f"read {cls} {p}: cannot inspect ({e})")
    for f in findings:
        out(f)
    for n in notes:
        out(n)
    out(f"read sweep: {len(ms)} classes, {checked} files checked, {len(findings)} finding(s)")
    return {"findings": findings, "notes": notes, "checked": checked, "classes": len(ms)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="read_sweep", description=__doc__.splitlines()[0])
    ap.add_argument("--manifests", default=None, help="default <etc>/jobs")
    ap.add_argument("--allow", default=None, help="default <etc>/read-sweep-allow.json")
    ap.add_argument("--max-files", type=int, default=MAX_FILES)
    a = ap.parse_args(argv)
    try:
        res = sweep(a.manifests or f"{config.site().etc}/jobs", a.allow or allow_file(), max_files=a.max_files)
    except ValueError as e:
        print(f"read sweep: {e}")
        return 1
    return 1 if res["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
