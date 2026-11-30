"""item17 inventory: a read-only inventory of an existing setup.

For the operator user it lists every user unit (service, timer, path, socket), every transient unit the user manager
holds, every root unit and cron line that runs the operator's code, with schedule, ExecStart, environment files and
working folders, what the job names (from the unit and a static read of the command's own code files: names only),
and for each job candidate a draft manifest. Two optional inputs make it sharper:

  --secret-log FILE   the vault-call log (inventory/vault_log.py, optional and off by default): one TSV line per
                      vault CLI call, `time  tool  unit  comm  item` (names only, never values)
  --egress-log FILE   hosts per unit from an egress proxy: lines `unit host` (or JSON lines {"unit", "host"})

It also lists what it cannot see: login files (the Claude login, gh, kubeconfig, SSH keys, ...). It checks only
whether those exist; it never opens them.

What it never does: read a secret. It opens unit files, crontabs and the code files a unit's ExecStart names
(regular files under the operator's home or the site's job code folders, at most 1 MiB each, and the local modules
they import). It never opens an EnvironmentFile, a credential, anything under the site's secret paths, ~/.ssh,
~/.gnupg, or a file whose name looks like a key or credential; every open goes through `Host.read`, which checks
that rule on the real path first.

Run it as the operator (or root): reading another user's ~/.config/systemd/user needs that, and the transient units
come from that user's manager. As anyone else it reports what it could not read. Nothing is written but the report
and the drafts (--out, --drafts), and those never over an existing file.
"""

from __future__ import annotations

import fnmatch
import json
import os
import pwd
import re
import shlex
import subprocess
import time
from dataclasses import dataclass, field

from common import config

MAX_CODE_BYTES = 1 << 20
MAX_CODE_FILES = 60
UNIT_SUFFIXES = (".service", ".timer", ".path", ".socket")
INTERPRETERS = ("python3", "python", "bash", "sh", "dash", "node", "perl", "ruby", "deno", "bun")
# generic vault CLIs (the site's [secret_guard] wrappers are added): matched as an argv string or a shell command
VAULT_CLIS = ("op", "bw", "pass", "gopass", "vault", "secret-tool", "keepassxc-cli", "pass-cli")
VAULT_VERBS = r"(read|get|item|items|show|inject|run|list|unlock|kv|lookup|item-view|view)"
# login files: credentials a job may use from a file that no vault log sees (checked for existence only)
LOGIN_FILES = (
    ("~/.claude/.credentials.json", "Claude Code login"),
    ("~/.config/gh/hosts.yml", "GitHub CLI login"),
    ("~/.kube/config", "kubeconfig"),
    ("~/.docker/config.json", "Docker registry login"),
    ("~/.netrc", "netrc logins"),
    ("~/.aws/credentials", "AWS credentials"),
    ("~/.config/gcloud", "Google Cloud login"),
    ("~/.ssh", "SSH keys"),
    ("~/.gnupg", "GnuPG keys"),
)
# never opened, whatever the site says (real path, after ~ expansion)
DENY_DIRS = ("~/.ssh", "~/.gnupg", "~/.password-store", "~/.local/share/keyrings", "~/.aws", "~/.config/gcloud",
             "~/.config/gh", "~/.kube", "~/.docker")
DENY_NAME_RE = re.compile(r"(?i)(credential|secret|token|password|passwd|\.pem$|\.key$|\.p12$|\.pfx$|id_rsa|id_ed25519"
                          r"|id_ecdsa|\.kdbx$|\.netrc$|\.env$|\.age$|\.gpg$|\.asc$|keyring|cookies)")
HOST_RE = re.compile(r"\bhttps?://([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})+)(?::\d+)?")
PATH_RE = re.compile(r"""["'](~/[^"'\s]{1,200}|/(?:home|srv|var|etc|run|opt|mnt|data)/[^"'\s]{1,200})["']""")
PY_IMPORT_RE = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w]*)(?:\.[\w.]+)?\s+import|import\s+([A-Za-z_][\w]*))", re.M)
SH_SOURCE_RE = re.compile(r"^\s*(?:\.|source)\s+([^\s;|&]+)", re.M)


class ReadRefused(Exception):
    """Host.read refused a path by the secret rule (the message names the rule, never content)."""


# ---------------------------------------------------------------- the host (files under a root, systemctl)


def _run(args, timeout=20):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return False, ""


class Host:
    """Read-only view of a machine. `root` != "/" is a simulated tree (tests, --root); then no command runs."""

    def __init__(self, root: str = "/", runner=_run, euid: int | None = None):
        self.root = os.path.abspath(root)
        self.runner = runner
        self.euid = os.geteuid() if euid is None else euid
        self.opened: list[str] = []
        self.deny_dirs: list[str] = []

    @property
    def live(self) -> bool:
        return self.root == "/"

    def p(self, path: str) -> str:
        return path if self.live else os.path.join(self.root, path.lstrip("/"))

    def unroot(self, real: str) -> str:
        if self.live:
            return real
        rel = os.path.relpath(real, self.root)
        return "/" + rel if not rel.startswith("..") else real

    def denied(self, path: str, code: bool = True) -> str | None:
        """The rule that forbids opening `path` (a host path), or None. Checked on the real path. The name rule
        applies to code files; unit files and crontabs (code=False) are checked against the folders only (a unit may
        well be called secrets.service)."""
        real = self.unroot(os.path.realpath(self.p(path)))
        for d in self.deny_dirs:
            if real == d or real.startswith(d.rstrip("/") + "/"):
                return f"under {d}"
        if code and DENY_NAME_RE.search(os.path.basename(real)):
            return "a credential-like name"
        return None

    def read(self, path: str, limit: int = MAX_CODE_BYTES, code: bool = True) -> str:
        why = self.denied(path, code)
        if why:
            raise ReadRefused(f"{path}: not opened ({why})")
        hp = self.p(path)
        if os.path.islink(hp) and not os.path.isfile(os.path.realpath(hp)):
            raise OSError(f"{path}: not a regular file")
        st = os.stat(hp)
        if not os.path.isfile(hp):
            raise OSError(f"{path}: not a regular file")
        if st.st_size > limit:
            raise OSError(f"{path}: larger than {limit} bytes")
        self.opened.append(path)
        with open(hp, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")

    def exists(self, path: str) -> bool:
        return os.path.lexists(self.p(path))

    def isdir(self, path: str) -> bool:
        return os.path.isdir(self.p(path))

    def listdir(self, path: str) -> list[str]:
        try:
            return sorted(os.listdir(self.p(path)))
        except OSError:
            return []

    def readlink(self, path: str) -> str | None:
        try:
            return os.readlink(self.p(path))
        except OSError:
            return None

    def cmd(self, args: list[str]) -> tuple[bool, str]:
        if not self.live:
            return False, ""
        return self.runner(args)


# ---------------------------------------------------------------- unit files


def parse_unit(text: str) -> dict[str, dict[str, list[str]]]:
    """systemd unit text -> {section: {key: [values in order]}}; continuation lines joined; an empty assignment
    resets the list (systemd's rule)."""
    out: dict[str, dict[str, list[str]]] = {}
    sec = None
    buf = ""
    for raw in text.splitlines():
        line = buf + raw
        if line.endswith("\\"):
            buf = line[:-1] + " "
            continue
        buf = ""
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            sec = s[1:-1]
            out.setdefault(sec, {})
            continue
        if sec is None or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k, v = k.strip(), v.strip()
        if v == "":
            out[sec][k] = []
        else:
            out[sec].setdefault(k, []).append(v)
    return out


def merge_units(base: dict, dropin: dict) -> dict:
    out = {s: {k: list(v) for k, v in kv.items()} for s, kv in base.items()}
    for s, kv in dropin.items():
        for k, v in kv.items():
            if not v:
                out.setdefault(s, {})[k] = []
            else:
                out.setdefault(s, {}).setdefault(k, []).extend(v)
    return out


def _first(u: dict, sec: str, key: str, default: str = "") -> str:
    v = u.get(sec, {}).get(key) or []
    return v[-1] if v else default


def _all(u: dict, sec: str, key: str) -> list[str]:
    return list(u.get(sec, {}).get(key) or [])


def split_template(name: str) -> tuple[str, str | None]:
    """`a@b.timer` -> (`a@.timer`, `b`); `a.timer` -> (`a.timer`, None)."""
    m = re.fullmatch(r"([^@]+)@(.*)(\.[a-z]+)", name)
    if not m:
        return name, None
    return f"{m.group(1)}@{m.group(3)}", m.group(2) or None


def specifiers(s: str, home: str, user: str, inst: str | None, name: str) -> str:
    prefix = name.split("@", 1)[0].rsplit(".", 1)[0]
    rep = {"%h": home, "%u": user, "%U": str(""), "%i": inst or "", "%I": inst or "", "%n": name, "%N": name.rsplit(".", 1)[0],
           "%p": prefix, "%%": "%"}
    return re.sub(r"%[hiIuUnNp%]", lambda m: rep.get(m.group(0), m.group(0)), s)


def exec_argv(line: str) -> list[str]:
    s = line.lstrip("@-:+!|")
    try:
        return shlex.split(s)
    except ValueError:
        return s.split()


# ---------------------------------------------------------------- the report model


@dataclass
class Job:
    name: str                        # the unit the job is known by (timer, path, socket or service)
    scope: str                       # user | transient | root | cron
    kind: str                        # timer | path | socket | service | scope | cron
    category: str                    # job | session | allowed | distro | template | helper
    enabled: bool = False
    schedule: list[str] = field(default_factory=list)
    service: str = ""
    exec_start: list[str] = field(default_factory=list)
    run_as: str = ""
    env_files: list[str] = field(default_factory=list)
    env_names: list[str] = field(default_factory=list)
    workdirs: list[str] = field(default_factory=list)
    unit_paths: list[str] = field(default_factory=list)     # ReadWritePaths= etc., PathChanged=, ...
    code_files: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    vault_code: list[str] = field(default_factory=list)     # vault CLIs named in the code
    vault_log: list[str] = field(default_factory=list)      # tool item, from the secret-call log
    egress_log: list[str] = field(default_factory=list)
    login_files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Report:
    site: str
    user: str
    home: str
    when: str
    jobs: list[Job] = field(default_factory=list)
    cannot_see: list[str] = field(default_factory=list)
    login_files: list[tuple[str, str]] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    unmatched_vault: list[str] = field(default_factory=list)
    unmatched_egress: list[str] = field(default_factory=list)

    def by_category(self, cat: str) -> list[Job]:
        return [j for j in self.jobs if j.category == cat]


# ---------------------------------------------------------------- scanning


class Scanner:
    def __init__(self, site: "config.Site", user: str, host: Host):
        self.s, self.user, self.h = site, user, host
        self.home = self._home(user)
        self.secret_paths = [self._exp(p) for p in site.v("operator", "secret_paths")]
        host.deny_dirs = sorted(set(self._exp(d) for d in DENY_DIRS) | set(self.secret_paths))
        self.code_roots = [self.home] + list(site.v("operator", "job_code_dirs"))
        self.session_globs = list(site.v("operator", "session_units"))
        self.allowed_globs = list(site.v("operator", "allowed_user_units"))
        self.wrappers = list(site.v("secret_guard", "wrappers"))
        self.refused: list[str] = []
        self.cannot_see: list[str] = []
        self.distro: set[str] = set()
        self.templates: set[str] = set()

    def _home(self, user: str) -> str:
        if user == self.s.operator:
            return self.s.operator_home
        if self.h.live:
            try:
                return pwd.getpwnam(user).pw_dir
            except KeyError:
                pass
        return f"/home/{user}"

    def _exp(self, p: str) -> str:
        return self.home if p == "~" else (self.home + p[1:] if p.startswith("~/") else p)

    def _match(self, name: str, globs: list[str]) -> bool:
        return any(fnmatch.fnmatchcase(name, g) for g in globs)

    # ---- user units
    def user_dir(self) -> str:
        return f"{self.home}/.config/systemd/user"

    def load_user_unit(self, name: str) -> dict | None:
        d = self.user_dir()
        base_name, inst = split_template(name)
        text = None
        for cand in (name, base_name):
            path = f"{d}/{cand}"
            if self.h.exists(path) and not self.h.isdir(path):
                try:
                    text = self.h.read(path, code=False)
                    break
                except ReadRefused as e:
                    self.refused.append(str(e))
                except OSError:
                    continue
        if text is None:
            return None
        u = parse_unit(text)
        for dname in (f"{base_name}.d", f"{name}.d") if inst else (f"{name}.d",):
            for f in self.h.listdir(f"{d}/{dname}"):
                if f.endswith(".conf"):
                    try:
                        u = merge_units(u, parse_unit(self.h.read(f"{d}/{dname}/{f}", code=False)))
                    except (ReadRefused, OSError) as e:
                        self.refused.append(str(e))
        return u

    def enabled_units(self) -> set[str]:
        out = set()
        d = self.user_dir()
        for entry in self.h.listdir(d):
            if entry.endswith((".wants", ".requires")) and self.h.isdir(f"{d}/{entry}"):
                out.update(self.h.listdir(f"{d}/{entry}"))
        return out

    def user_unit_names(self) -> list[str]:
        d = self.user_dir()
        if not self.h.isdir(d):
            if self.h.exists(d) or self.h.exists(self.home):
                self.cannot_see.append(f"{d}: not readable as uid {self.h.euid} (run as {self.user} or root)")
            return []
        names = [n for n in self.h.listdir(d) if n.endswith(UNIT_SUFFIXES) and not self.h.isdir(f"{d}/{n}")]
        if not names and not os.access(self.h.p(d), os.R_OK):
            self.cannot_see.append(f"{d}: not readable as uid {self.h.euid} (run as {self.user} or root)")
        # enabled instances of templates (a@b.timer linked only in timers.target.wants); a link to the distribution's
        # own user unit (pipewire, wireplumber: /usr/lib/systemd/user) is not the operator's code
        for n, target in self.enabled_links().items():
            if n.endswith(UNIT_SUFFIXES) and n not in names:
                if target and not self._under(target, d):
                    self.distro.add(n)
                    continue
                names.append(n)
        return sorted(set(names))

    def _under(self, target: str, d: str) -> bool:
        real = target if target.startswith("/") else os.path.normpath(os.path.join(d, "x.wants", target))
        return real == d or real.startswith(d.rstrip("/") + "/")

    def enabled_links(self) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        d = self.user_dir()
        for entry in self.h.listdir(d):
            if entry.endswith((".wants", ".requires")) and self.h.isdir(f"{d}/{entry}"):
                for n in self.h.listdir(f"{d}/{entry}"):
                    out.setdefault(n, self.h.readlink(f"{d}/{entry}/{n}"))
        return out

    def classify(self, name: str, scope: str) -> str:
        if self._match(name, self.session_globs):
            return "session"
        if self._match(name, self.allowed_globs):
            return "allowed"
        return "job"

    def job_from_service(self, job: Job, svc_name: str, svc: dict | None, inst: str | None) -> None:
        if svc is None:
            job.notes.append(f"{svc_name}: unit file not found")
            return
        job.service = svc_name
        sx = lambda v: specifiers(v, self.home, self.user, inst, svc_name)  # noqa: E731
        execs = [exec_argv(sx(x)) for x in _all(svc, "Service", "ExecStart")]
        job.exec_start = [shlex.join(a) for a in execs if a]
        job.run_as = _first(svc, "Service", "User", self.user if job.scope != "root" else "root")
        job.env_files = [sx(x).lstrip("-") for x in _all(svc, "Service", "EnvironmentFile")]
        names = []
        for e in _all(svc, "Service", "Environment"):
            for part in exec_argv(e):
                if "=" in part:
                    names.append(part.split("=", 1)[0])
        job.env_names = sorted(set(names))
        job.workdirs = [sx(x).lstrip("-~") or self.home for x in _all(svc, "Service", "WorkingDirectory")]
        for k in ("ReadWritePaths", "ReadOnlyPaths", "BindPaths", "BindReadOnlyPaths", "StateDirectory",
                  "LoadCredential", "LoadCredentialEncrypted", "SetCredential"):
            for v in _all(svc, "Service", k):
                if k.startswith(("LoadCredential", "SetCredential")):
                    job.unit_paths.append(f"{k}: {v.split(':', 1)[0]}")   # the credential's name only
                else:
                    job.unit_paths.extend(f"{k}: {sx(x)}" for x in v.split())
        for argv in execs:
            for f in self.code_of(argv):
                if f not in job.code_files:
                    job.code_files.append(f)
        self.static_read(job)

    def scan_user(self) -> list[Job]:
        names = self.user_unit_names()
        enabled = self.enabled_units()
        jobs: list[Job] = []
        claimed: set[str] = set()
        units = {n: self.load_user_unit(n) for n in names}
        self.templates = {n for n in names if "@" in n and split_template(n)[1] is None}
        on_failure: dict[str, int] = {}
        for u in units.values():
            for v in _all(u or {}, "Unit", "OnFailure"):
                for t in v.split():
                    base = split_template(t)[0]
                    on_failure[base] = on_failure.get(base, 0) + 1
        for n in names:
            kind = n.rsplit(".", 1)[1]
            if kind == "service":
                continue
            u = units[n] or {}
            base, inst = split_template(n)
            job = Job(name=n, scope="user", kind=kind, category=self.classify(n, "user"), enabled=n in enabled)
            if "@" in n and inst is None:
                job.category = "template"
                jobs.append(job)
                continue
            sec = {"timer": "Timer", "path": "Path", "socket": "Socket"}[kind]
            if kind == "timer":
                job.schedule = [f"OnCalendar={x}" for x in _all(u, "Timer", "OnCalendar")] + \
                    [f"{k}={x}" for k in ("OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnUnitInactiveSec",
                                          "OnActiveSec") for x in _all(u, "Timer", k)]
            elif kind == "path":
                job.schedule = [f"{k}={specifiers(x, self.home, self.user, inst, n)}"
                                for k in ("PathChanged", "PathModified", "PathExists", "PathExistsGlob",
                                          "DirectoryNotEmpty") for x in _all(u, "Path", k)]
                job.unit_paths.extend(job.schedule)
            else:
                job.schedule = [f"{k}={x}" for k in ("ListenStream", "ListenDatagram", "ListenFIFO")
                                for x in _all(u, "Socket", k)]
            svc_name = _first(u, sec, "Unit") or n.rsplit(".", 1)[0] + ".service"
            svc_name = specifiers(svc_name, self.home, self.user, inst, n)
            claimed.add(svc_name)
            sbase, sinst = split_template(svc_name)
            svc = units.get(svc_name) or (self.load_user_unit(svc_name) if svc_name not in units else None)
            self.job_from_service(job, svc_name, svc, sinst or inst)
            jobs.append(job)
        for n in names:
            if not n.endswith(".service") or n in claimed:
                continue
            base, inst = split_template(n)
            if "@" in n and inst is None:
                used = [j for j in jobs if split_template(j.service)[0] == n]
                job = Job(name=n, scope="user", kind="service", category="template" if used else "helper")
                if not used and on_failure.get(n):
                    job.category = "onfailure"
                    job.notes.append(f"the OnFailure= handler of {on_failure[n]} unit(s)")
                elif not used:
                    job.notes.append("a template no timer or path unit starts here (started by hand or by another "
                                     "unit)")
                u = units[n]
                if u:
                    job.exec_start = [shlex.join(exec_argv(x)) for x in _all(u, "Service", "ExecStart")]
                jobs.append(job)
                continue
            job = Job(name=n, scope="user", kind="service", category=self.classify(n, "user"), enabled=n in enabled)
            u = units[n]
            if u and not job.enabled:
                job.notes.append("not enabled (started by hand, by another unit, or paused)")
            if u and _first(u, "Service", "Type") != "oneshot" and job.enabled:
                job.schedule = ["always on (enabled service)"]
            self.job_from_service(job, n, u, inst)
            jobs.append(job)
        for n in sorted(self.distro):
            jobs.append(Job(name=n, scope="user", kind=n.rsplit(".", 1)[1], category="distro", enabled=True))
        return jobs

    # ---- transient and runtime units from the user manager
    def scan_transient(self, known: set[str]) -> list[Job]:
        if not self.h.live:
            return []
        base = ["systemctl", "--user"]
        try:
            uid = pwd.getpwnam(self.user).pw_uid
        except KeyError:
            uid = -1
        if self.h.euid == 0 and uid != 0:
            base = ["systemctl", "--user", f"--machine={self.user}@.host"]
        elif self.h.euid != uid:
            self.cannot_see.append(f"transient units of {self.user}: only {self.user} or root can ask its user manager")
            return []
        ok, out = self.h.cmd(base + ["list-units", "--all", "--plain", "--no-legend", "--no-pager"])
        if not ok:
            self.cannot_see.append(f"transient units of {self.user}: the user manager did not answer")
            return []
        names = [ln.split()[0] for ln in out.splitlines() if ln.split()]
        names = [n for n in names if n.endswith((".service", ".scope", ".timer", ".path", ".socket")) and n not in known]
        if not names:
            return []
        props = "Id,Transient,FragmentPath,ActiveState,ExecStart"
        ok, out = self.h.cmd(base + ["show", f"--property={props}", *names])
        shown = {}
        for block in out.strip().split("\n\n") if ok else []:
            d = dict(ln.split("=", 1) for ln in block.splitlines() if "=" in ln)
            if d.get("Id"):
                shown[d["Id"]] = d
        jobs = []
        ud = self.user_dir()
        for n in names:
            if n == "init.scope" or n in self.distro:
                continue        # the user manager itself; the distribution's units enabled by a link
            d = shown.get(n, {})
            frag = d.get("FragmentPath", "")
            transient = d.get("Transient") == "yes" or n.endswith(".scope")
            if not transient and frag and not frag.startswith(ud):
                continue            # the distribution's own user units (pipewire, dbus, the targets)
            if not transient and not frag:
                continue
            kind = "scope" if n.endswith(".scope") else n.rsplit(".", 1)[1]
            job = Job(name=n, scope="transient", kind=kind, category=self.classify(n, "transient"))
            tmpl = split_template(n)[0]
            if not transient and tmpl in self.templates:
                job.category = "instance"
                job.notes.append(f"an instance of {tmpl}")
            m = re.search(r"argv\[\]=([^;]*)", d.get("ExecStart", ""))
            if m:
                job.exec_start = [m.group(1).strip()]
            job.notes.append(f"state {d.get('ActiveState', '?')}")
            jobs.append(job)
        # a transient timer and the service it starts (systemd-run --on-calendar) are one job
        by = {j.name: j for j in jobs}
        for j in list(jobs):
            if j.kind == "timer":
                svc = by.get(j.name[:-len(".timer")] + ".service")
                if svc is not None and svc.category == j.category:
                    j.service, j.exec_start = svc.name, svc.exec_start or j.exec_start
                    jobs.remove(svc)
        return jobs

    # ---- root units and cron
    def runs_operator_code(self, text: str) -> bool:
        return any(r and r != "/" and (r.rstrip("/") + "/") in text for r in self.code_roots)

    def scan_root_units(self) -> list[Job]:
        jobs = []
        d = "/etc/systemd/system"
        own = f"{self.s.prefix}-"
        for n in self.h.listdir(d):
            if not n.endswith(".service") or n.startswith(own) or self.h.isdir(f"{d}/{n}"):
                continue
            path = f"{d}/{n}"
            target = self.h.readlink(path)
            if target == "/dev/null":
                continue
            try:
                u = parse_unit(self.h.read(path, code=False))
            except ReadRefused as e:
                self.refused.append(str(e))
                continue
            except OSError:
                continue
            user = _first(u, "Service", "User")
            execs = " ".join(_all(u, "Service", "ExecStart"))
            if user != self.user and not self.runs_operator_code(execs):
                continue
            job = Job(name=n, scope="root", kind="service", category="job")
            self.job_from_service(job, n, u, split_template(n)[1])
            job.run_as = user or "root"
            jobs.append(job)
        return jobs

    def scan_cron(self) -> list[Job]:
        jobs = []
        sources: list[tuple[str, str, bool]] = []      # (label, text, has user field)
        for path, has_user in [("/etc/crontab", True)] + [(f"/etc/cron.d/{n}", True)
                                                          for n in self.h.listdir("/etc/cron.d")]:
            if self.h.exists(path) and not self.h.isdir(path):
                try:
                    sources.append((path, self.h.read(path, code=False), has_user))
                except ReadRefused as e:
                    self.refused.append(str(e))
                except OSError:
                    pass
        spool = f"/var/spool/cron/crontabs/{self.user}"
        if self.h.exists(spool):
            try:
                sources.append((spool, self.h.read(spool, code=False), False))
            except ReadRefused as e:
                self.refused.append(str(e))
            except OSError:
                ok, out = (False, "")
                if self.h.live and self.h.euid == self._uid():
                    ok, out = self.h.cmd(["crontab", "-l"])
                if ok:
                    sources.append(("crontab -l", out, False))
                else:
                    self.cannot_see.append(f"{spool}: not readable as uid {self.h.euid} (run as {self.user} or root)")
        n = 0
        for label, text, has_user in sources:
            for line in text.splitlines():
                s = line.strip()
                if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", s):
                    continue
                parts = s.split()
                if s.startswith("@"):
                    sched, rest = parts[0], parts[1:]
                else:
                    sched, rest = " ".join(parts[:5]), parts[5:]
                user = None
                if has_user and rest:
                    user, rest = rest[0], rest[1:]
                cmd = " ".join(rest)
                if has_user and user != self.user and not self.runs_operator_code(cmd):
                    continue
                n += 1
                job = Job(name=f"cron:{os.path.basename(label)}:{n}", scope="cron", kind="cron", category="job",
                          schedule=[sched], exec_start=[cmd], run_as=user or self.user, enabled=True)
                for f in self.code_of(exec_argv(cmd)):
                    job.code_files.append(f)
                self.static_read(job)
                jobs.append(job)
        return jobs

    def _uid(self) -> int:
        try:
            return pwd.getpwnam(self.user).pw_uid
        except KeyError:
            return -1

    # ---- static read of the code a job runs
    def code_of(self, argv: list[str]) -> list[str]:
        """The code files an ExecStart names: the executable when it is a script, or an interpreter's script."""
        if not argv:
            return []
        out = []
        exe = argv[0]
        cand = []
        base = os.path.basename(exe)
        if re.fullmatch(r"(%s)(\d+(\.\d+)?)?" % "|".join(map(re.escape, INTERPRETERS)), base):
            rest = argv[1:]
            if base in ("bash", "sh", "dash") and "-c" in rest:
                i = rest.index("-c")
                if i + 1 < len(rest):
                    for tok in exec_argv(rest[i + 1]):
                        if tok.startswith("/") or tok.startswith("~/"):
                            cand.append(self._exp(tok))
            else:
                skip_next = False
                for tok in rest:
                    if skip_next:
                        skip_next = False
                        continue
                    if tok in ("-m",):
                        break
                    if tok in ("-W", "-X", "-O"):
                        skip_next = True
                        continue
                    if tok.startswith("-"):
                        continue
                    cand.append(self._exp(tok))
                    break
        else:
            cand.append(self._exp(exe))
        for c in cand:
            if self._code_ok(c):
                out.append(c)
        return out

    def _code_ok(self, path: str) -> bool:
        if not path.startswith("/"):
            return False
        real = self.h.unroot(os.path.realpath(self.h.p(path)))
        return any(real == r or real.startswith(r.rstrip("/") + "/") for r in self.code_roots) \
            and os.path.isfile(self.h.p(path))

    def static_read(self, job: Job) -> None:
        queue = list(job.code_files)
        seen: set[str] = set()
        hosts, paths, vault = set(), set(), set()
        while queue and len(seen) < MAX_CODE_FILES:
            f = queue.pop(0)
            if f in seen:
                continue
            seen.add(f)
            try:
                text = self.h.read(f)
            except ReadRefused as e:
                self.refused.append(str(e))
                continue
            except OSError as e:
                job.notes.append(f"code not read: {e}")
                continue
            hosts.update(h.lower() for h in HOST_RE.findall(text))
            for p in PATH_RE.findall(text):
                paths.add(p)
            vault.update(self.vault_calls(text))
            here = os.path.dirname(f)
            if f.endswith(".py") or text.startswith("#!") and "python" in text.split("\n", 1)[0]:
                for a, b in PY_IMPORT_RE.findall(text):
                    mod = a or b
                    for c in (f"{here}/{mod}.py", f"{here}/{mod}/__init__.py", f"{os.path.dirname(here)}/lib/{mod}.py"):
                        if self._code_ok(c) and c not in seen:
                            queue.append(c)
                            break
            elif f.endswith(".sh") or text.startswith("#!") and re.search(r"\b(ba)?sh\b", text.split("\n", 1)[0]):
                for src in SH_SOURCE_RE.findall(text):
                    c = src if src.startswith("/") else f"{here}/{src}"
                    if self._code_ok(c) and c not in seen:
                        queue.append(c)
        job.code_files = sorted(seen)
        job.hosts = sorted(hosts)
        job.paths = sorted(paths)
        job.vault_code = sorted(vault)
        login = []
        for lf, what in LOGIN_FILES:
            e = self._exp(lf)
            short = lf
            if any(p == short or p.startswith(short.rstrip("/") + "/") or p == e or p.startswith(e.rstrip("/") + "/")
                   for p in paths):
                login.append(what)
        job.login_files = sorted(set(login))

    def vault_calls(self, text: str) -> set[str]:
        found = set()
        for w in self.wrappers:
            if re.search(r"(?<![\w.-])%s(?![\w.-])" % re.escape(w), text):
                found.add(w)
        for c in VAULT_CLIS:
            q = re.escape(c)
            if re.search(r"""["']%s["']\s*,""" % q, text) or \
                    re.search(r"(^|[\s;|&(`$])%s\s+%s\b" % (q, VAULT_VERBS), text, re.M):
                found.add(c)
        return found

    # ---- what the inventory cannot see
    def login_file_list(self) -> list[tuple[str, str]]:
        out = []
        for lf, what in LOGIN_FILES:
            if self.h.exists(self._exp(lf)):
                out.append((lf, what))
        listed = {self._exp(lf) for lf, _ in out}
        for p in self.secret_paths:
            if self.h.exists(p) and p not in listed:
                rel = "~" + p[len(self.home):] if p.startswith(self.home + "/") else p
                out.append((rel, "a secret path of the site ([operator] secret_paths)"))
        return out


def read_secret_log(text: str) -> list[tuple[str, str, str]]:
    """(unit, tool, item) per line of `time tool unit comm item` (TSV)."""
    out = []
    for line in text.splitlines():
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 5 and parts[2]:
            out.append((parts[2], parts[1], parts[4]))
    return out


def read_egress_log(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("{"):
            try:
                d = json.loads(s)
            except ValueError:
                continue
            if isinstance(d, dict) and d.get("unit") and d.get("host"):
                out.append((str(d["unit"]), str(d["host"]).lower()))
            continue
        parts = s.split()
        if len(parts) >= 2:
            out.append((parts[0], parts[1].lower()))
    return out


def scan(site: "config.Site", user: str | None = None, host: Host | None = None, secret_log: str | None = None,
         egress_log: str | None = None, now: float | None = None) -> Report:
    """Build the inventory. `secret_log`, `egress_log`: the logs' text (already read by the caller)."""
    host = host or Host()
    user = user or site.operator
    sc = Scanner(site, user, host)
    rep = Report(site=site.name, user=user, home=sc.home,
                 when=time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(now if now is not None else time.time())))
    jobs = sc.scan_user()
    known = {j.name for j in jobs} | {j.service for j in jobs if j.service}
    jobs += sc.scan_transient(known)
    jobs += sc.scan_root_units()
    jobs += sc.scan_cron()
    by_unit = {}
    for j in jobs:
        by_unit[j.name] = j
        if j.service:
            by_unit.setdefault(j.service, j)
    if secret_log:
        for unit, tool, item in read_secret_log(secret_log):
            j = by_unit.get(unit)
            entry = f"{item} ({tool})"
            if j is None:
                if not sc._match(unit, sc.session_globs):
                    rep.unmatched_vault.append(f"{unit}: {entry}")
                continue
            if entry not in j.vault_log:
                j.vault_log.append(entry)
    if egress_log:
        for unit, h in read_egress_log(egress_log):
            j = by_unit.get(unit)
            if j is None:
                if not sc._match(unit, sc.session_globs):
                    rep.unmatched_egress.append(f"{unit}: {h}")
                continue
            if h not in j.egress_log:
                j.egress_log.append(h)
    for j in jobs:
        j.vault_log.sort()
        j.egress_log.sort()
    rep.jobs = jobs
    rep.unmatched_vault = sorted(set(rep.unmatched_vault))
    rep.unmatched_egress = sorted(set(rep.unmatched_egress))
    rep.cannot_see = sc.cannot_see
    rep.login_files = sc.login_file_list()
    rep.refused = sorted(set(sc.refused))
    return rep


# ---------------------------------------------------------------- output


def class_name(job: Job) -> str:
    n = job.name.rsplit(".", 1)[0] if job.kind != "cron" else job.name.replace(":", "-")
    n = re.sub(r"[^a-z0-9-]+", "-", n.lower()).strip("-")
    if not n or not n[0].isalpha():
        n = "job-" + n
    return n[:32].rstrip("-") if len(n) > 2 else (n + "-job")


def draft_manifest(site: "config.Site", job: Job, uid: int, cls: str | None = None) -> str:
    """A starting point for jobs/<class>.toml: DRAFT, to be decided by a human."""
    cls = cls or class_name(job)
    code_dir = (site.v("operator", "job_code_dirs") or ["/srv/jobs"])[0].rstrip("/")
    argv = exec_argv(job.exec_start[0]) if job.exec_start else []
    home = None
    cmd = []
    for tok in argv:
        if tok.startswith("/home/") or (job.code_files and tok in job.code_files and not tok.startswith(code_dir)):
            home = tok
            tok = f"{code_dir}/{cls}/{os.path.basename(tok)}"
        cmd.append(tok)
    lines = [f"# DRAFT from `item17 inventory` for {job.name} ({job.scope} {job.kind}). Decide every line, then",
             f"# `item17 install-class jobs/{cls}.toml` (or `item17 migrate`). Nothing here was checked against the site.",
             "schema = 1", f'class = "{cls}"', f"uid = {uid}   # pick a free uid in [site] job_uid_min..job_uid_max",
             f"description = {json.dumps('Moved from ' + job.name)}"]
    if cmd:
        lines.append(f"command = {json.dumps(cmd)}")
        if home:
            lines.append(f"# was {json.dumps(home)}: class code lives outside the operator's home (root-owned, read-only)")
    else:
        lines.append(f'command = ["/usr/bin/true"]   # no ExecStart found')
    cal = [s.split("=", 1)[1] for s in job.schedule if s.startswith("OnCalendar=")]
    if job.kind == "cron":
        lines.append(f"# cron schedule {json.dumps(job.schedule[0])}: write it as an OnCalendar expression")
    other = [s for s in job.schedule if not s.startswith("OnCalendar=")]
    if cal:
        lines += ["", "[schedule]", f"on_calendar = {json.dumps(cal)}"]
    for s in other:
        lines.append(f"# trigger {s}: [schedule] path_changed (files under /srv/pub/), on_boot_sec, or [service]")
    lines += ["", "[sandbox]", "runtime_max_sec = 900"]
    if job.workdirs:
        lines.append(f"# working folder(s) {json.dumps(job.workdirs)}: state moves to /var/lib/{cls}")
    if job.env_files:
        lines.append(f"# EnvironmentFile {json.dumps(job.env_files)} (not opened): seal each secret in it as a credential")
    hosts = sorted(set(job.hosts) | set(job.egress_log))
    if hosts:
        lines += ["", "[routes.fetch]", f"hosts = {json.dumps(hosts)}   # every host the code or the egress log names; "
                  "keep only what the job reads with GET", "max_bytes = 1000000"]
    if job.vault_code or job.vault_log:
        lines += ["", "# vault reads: " + ", ".join(job.vault_log or job.vault_code),
                  "# decide per item: an agentgateway credential behind a route (the job never holds it), a raw",
                  "# credential sealed for this class ([credentials.raw] of site.toml), or a documented exception"]
    if job.login_files:
        lines.append("# login files named in the code: " + ", ".join(job.login_files) +
                     " (a class cannot read them; give it a route or its own credential)")
    lines += ["", "[quota]", "requests_per_minute = 20", "max_connections = 2", ""]
    return "\n".join(lines)


def _md_list(xs, empty="none") -> str:
    return ", ".join(f"`{x}`" for x in xs) if xs else empty


def render(rep: Report, site: "config.Site") -> str:
    jobs = rep.by_category("job")
    out = [f"# Inventory of {rep.user} on {rep.site}, {rep.when}", "",
           "Written by `item17 inventory` (read-only). Names only: no value, no secret was read. A job candidate is a "
           "unit or cron line that runs the operator's code outside the session; the Decide column is for a human "
           "(class, route, what is published to the operator, or a documented exception).", "",
           "## Summary", "",
           f"- job candidates: {len(jobs)}",
           f"- session units: {len(rep.by_category('session'))}; allowed user units ([operator] allowed_user_units): "
           f"{len(rep.by_category('allowed'))}",
           f"- templates and helpers: {len(rep.by_category('template')) + len(rep.by_category('helper'))}",
           f"- with vault reads (code or log): {sum(1 for j in jobs if j.vault_code or j.vault_log)}; "
           f"naming a login file: {sum(1 for j in jobs if j.login_files)}", ""]
    if jobs:
        out += ["## Job candidates", "",
                "| Job | Scope | Schedule | Runs | Vault (log / code) | Hosts | Login files | Decide |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        for j in jobs:
            run = j.exec_start[0] if j.exec_start else "?"
            vault = "; ".join(j.vault_log) or (", ".join(j.vault_code) + " (code)" if j.vault_code else "none")
            out.append(f"| `{j.name}`{'' if j.enabled else ' (not enabled)'} | {j.scope} | "
                       f"{'; '.join(j.schedule) or '-'} | `{run}` | {vault} | "
                       f"{len(set(j.hosts) | set(j.egress_log))} | {', '.join(j.login_files) or '-'} |  |")
        out += ["", "## Per job", ""]
        for j in jobs:
            out += [f"### {j.name}", "",
                    f"- scope {j.scope}, {j.kind}, runs as `{j.run_as or rep.user}`, "
                    f"{'enabled' if j.enabled else 'not enabled'}; service `{j.service or '-'}`",
                    f"- schedule: {'; '.join(j.schedule) or '-'}",
                    f"- ExecStart: {_md_list(j.exec_start)}",
                    f"- environment files (not opened): {_md_list(j.env_files)}; environment names: "
                    f"{_md_list(j.env_names)}",
                    f"- working folders: {_md_list(j.workdirs)}; unit paths: {_md_list(j.unit_paths)}",
                    f"- code read: {_md_list(j.code_files)}",
                    f"- hosts in the code: {_md_list(j.hosts)}; in the egress log: {_md_list(j.egress_log, 'no log')}",
                    f"- paths named in the code: {_md_list(j.paths)}",
                    f"- vault: log {_md_list(j.vault_log, 'no log line')}; code {_md_list(j.vault_code)}",
                    f"- login files named: {', '.join(j.login_files) or 'none'}",
                    f"- draft manifest: `{class_name(j)}.toml`"]
            out += [f"- note: {n}" for n in j.notes]
            out.append("")
    other = [j for j in rep.jobs if j.category != "job"]
    if other:
        out += ["## Not job candidates", "", "| Unit | Scope | Why |", "| --- | --- | --- |"]
        why = {"distro": "the distribution's own user unit, enabled by a link",
               "onfailure": "a template named in OnFailure= of the units here (the failure handler)",
               "instance": "a loaded instance of a template listed here (OnFailure= handler or started by a unit)",
               "session": "a session unit ([operator] session_units)",
               "allowed": "allowed ([operator] allowed_user_units)",
               "template": "a template; its instances are listed", "helper": "a template no unit here starts"}
        for j in other:
            out.append(f"| `{j.name}` | {j.scope} | {why.get(j.category, j.category)} |")
        out.append("")
    out += ["## What the inventory cannot see", "",
            "Login files: credentials a job may read from a file that no vault log shows. Checked for existence only, "
            "never opened:", ""]
    out += [f"- `{p}`: {w}" for p, w in rep.login_files] or ["- none found"]
    out += [""]
    out += [f"- {c}" for c in rep.cannot_see]
    if rep.refused:
        out += ["", "Files a unit or the code named that the inventory did not open (the secret rule):", ""]
        out += [f"- {r}" for r in rep.refused]
    if rep.unmatched_vault or rep.unmatched_egress:
        out += ["", "## Log lines no unit here explains", ""]
        out += [f"- vault: {x}" for x in rep.unmatched_vault]
        out += [f"- egress: {x}" for x in rep.unmatched_egress]
    out.append("")
    return "\n".join(out)


def to_json(rep: Report) -> str:
    d = {"site": rep.site, "user": rep.user, "home": rep.home, "when": rep.when,
         "jobs": [j.__dict__ for j in rep.jobs], "cannot_see": rep.cannot_see,
         "login_files": [list(x) for x in rep.login_files], "refused": rep.refused,
         "unmatched_vault": rep.unmatched_vault, "unmatched_egress": rep.unmatched_egress}
    return json.dumps(d, indent=2, sort_keys=True) + "\n"


def drafts(rep: Report, site: "config.Site") -> dict[str, str]:
    """{class name: draft text} for every job candidate; uids counted up from job_uid_min + 100."""
    out = {}
    uid = site.uid_min + 100
    for j in rep.by_category("job"):
        name = class_name(j)
        base, n = name, 2
        while name in out:
            name = f"{base[:29]}-{n}"
            n += 1
        out[name] = draft_manifest(site, j, uid, name)
        uid += 1
    return out
