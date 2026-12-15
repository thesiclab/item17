#!/usr/bin/env python3
"""What may run as the operator outside the interactive session.

The goal: nothing runs as the operator's uid except the interactive session. Once a site has moved every job to a
class, the operator's user manager holds only the session (tmux-spawn-*.scope directly under user@<uid>.service, the
logins' session-*.scope beside it) and the desktop plumbing the distribution ships in /usr/lib/systemd/user. That
plumbing is an explicit list: DISTRO_SESSION_UNITS (Ubuntu 24.04, the tested OS) plus [operator] allowed_user_units
from site.toml (fnmatch patterns: a unit of another distribution, or an operator unit a site keeps on purpose while it
migrates). A new unit is a finding until it is added on purpose.

Rules (each one returns findings: plain strings, never a file's content):
  user_dir_findings   any unit file, drop-in folder or other entry in ~/.config/systemd/user that is not allowed; a
                      *.wants/*.requires link is allowed when it points at /usr/lib/systemd/user/<name> with <name>
                      on the list
  transient_findings  any transient unit in /run/user/<uid>/systemd/transient other than the session's scopes
  process_findings    an operator process whose cgroup is not a login scope, a session scope, the manager's init.scope
                      or an allowed unit inside app/session/background.slice
                      or the subtree of the audited rootless Docker system unit
  level4_findings     a child cgroup of user@<uid>.service that is not a session scope or one of the four names the
                      egress lock refuses (a custom slice there would escape that rule)
  removable           what leaves the operator's user unit folder at the close (everything but allowed links)

CLI (read-only; root for another user's /proc entries):
  operator_units.py check [--root R] [--json]       all four rules
  operator_units.py removable [--root R] [--json]   the close's removal list
Standard library only.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import pwd
import sys

SYSTEM_USER_UNITS = "/usr/lib/systemd/user"
CGROOT = "/sys/fs/cgroup"

# The four children of the operator's manager the egress lock refuses (install/egress/operator_egress.py)
REFUSED_CHILDREN = ("app.slice", "session.slice", "background.slice", "init.scope")
LOGIN_SCOPE = "session-*.scope"

# The user units Ubuntu 24.04 ships (/usr/lib/systemd/user, /etc/systemd/user and the units systemd generates from
# /etc/xdg/autostart). A site on another distribution adds its own names to [operator] allowed_user_units.
DISTRO_SESSION_UNITS = frozenset({
    # slices, scopes and targets of the manager itself
    "app.slice", "session.slice", "background.slice", "init.scope", "-.slice",
    "basic.target", "bluetooth.target", "default.target", "exit.target", "graphical-session-pre.target",
    "graphical-session.target", "paths.target", "printer.target", "shutdown.target", "smartcard.target",
    "sockets.target", "sound.target", "timers.target", "xdg-desktop-autostart.target",
    # desktop plumbing
    "at-spi-dbus-bus.service", "dbus.service", "dbus.socket", "dconf.service", "glib-pacrunner.service",
    "dirmngr.service", "dirmngr.socket", "keyboxd.service", "keyboxd.socket",
    "gpg-agent.service", "gpg-agent.socket", "gpg-agent-browser.socket", "gpg-agent-extra.socket",
    "gpg-agent-ssh.socket", "ssh-agent.service",
    "pipewire.service", "pipewire.socket", "pipewire-pulse.service", "pipewire-pulse.socket", "wireplumber.service",
    "filter-chain.service", "pk-debconf-helper.service", "pk-debconf-helper.socket", "session-migration.service",
    "snapd.session-agent.service", "snapd.session-agent.socket",
    "systemd-exit.service", "systemd-tmpfiles-clean.service", "systemd-tmpfiles-clean.timer",
    "systemd-tmpfiles-setup.service",
    "launchpadlib-cache-clean.service", "launchpadlib-cache-clean.timer",
    # xdg autostart units systemd generates from /etc/xdg/autostart
    "app-at\\x2dspi\\x2ddbus\\x2dbus@autostart.service", "app-snap\\x2duserd\\x2dautostart@autostart.service",
    "app-xdg\\x2duser\\x2ddirs@autostart.service",
})
# templates whose instances are plumbing (wireplumber@<profile>.service)
DISTRO_SESSION_TEMPLATES = ("wireplumber@",)


class Operator:
    """The operator's names, from site.toml unless given: user, uid (None when the user does not exist), home, the
    session scope patterns and the allowed unit patterns."""

    def __init__(self, user: str | None = None, uid: int | None = None, home: str | None = None,
                 session_units=None, allowed=None, lookup: bool = True):
        s = None
        if user is None or home is None or session_units is None or allowed is None:
            from common import config
            s = config.site()
        self.user = user if user is not None else s.operator
        self.home = (home if home is not None else s.operator_home).rstrip("/")
        self.session_units = tuple(session_units if session_units is not None else s.v("operator", "session_units"))
        self.allowed = tuple(allowed if allowed is not None else s.v("operator", "allowed_user_units"))
        if uid is None and lookup:
            try:
                uid = pwd.getpwnam(self.user).pw_uid
            except KeyError:
                uid = None
        self.uid = uid

    @property
    def user_dir(self) -> str:
        return f"{self.home}/.config/systemd/user"

    @property
    def manager(self) -> str:
        return f"user.slice/user-{self.uid}.slice/user@{self.uid}.service"

    @property
    def session_scopes(self) -> tuple[str, ...]:
        """Session scope patterns that live under the manager (tmux-spawn-*.scope); login scopes sit beside it. The
        Sas run scopes (`item17 vault get --exec`, sasmode/runscope.py) sit there too, only while Sas Mode is on."""
        from sasmode import runscope
        return (*(p for p in self.session_units if p != LOGIN_SCOPE), runscope.scope_prefix() + "*.scope")

    def session_unit(self, name: str) -> bool:
        if name in DISTRO_SESSION_UNITS or any(fnmatch.fnmatchcase(name, p) for p in self.allowed):
            return True
        return any(name.startswith(t) and name.endswith(".service") for t in DISTRO_SESSION_TEMPLATES)

    def session_allow(self) -> list[str]:
        """The secret guard's allow list for this operator: each session pattern by its WHOLE cgroup path (a scope
        merely named like the session's inside app.slice does not match). Empty when the operator has no uid."""
        if self.uid is None:
            return []
        return ([f"/{self.manager}/{p}" for p in self.session_scopes]
                + [f"/user.slice/user-{self.uid}.slice/{p}" for p in self.session_units if p == LOGIN_SCOPE])


def _p(root: str, path: str) -> str:
    return os.path.join(root, path.lstrip("/")) if root not in ("", "/") else path


def _allowed_link(op: Operator, path: str, name: str) -> bool:
    """A *.wants entry is allowed when it is a symlink to /usr/lib/systemd/user/<name> and <name> is plumbing."""
    if not os.path.islink(path) or not op.session_unit(name):
        return False
    return os.readlink(path) == f"{SYSTEM_USER_UNITS}/{name}"


def user_dir_entries(root: str = "/", op: Operator | None = None) -> tuple[list[dict], list[str]]:
    """Every entry in the operator's user unit folder: (entries, unreadable). An entry: {path, name, kind, allowed}.
    kind: unit (a file or link in the folder itself), dropin (a <unit>.d folder), wants (a link in a
    *.wants/*.requires/*.upholds folder), wants-dir, other. A unit file is allowed only when its name matches
    [operator] allowed_user_units (an operator unit a site keeps on purpose)."""
    op = op or Operator()
    base = _p(root, op.user_dir)
    out, hidden = [], []
    try:
        names = sorted(os.listdir(base))
    except FileNotFoundError:
        return [], []
    except PermissionError:
        return [], [op.user_dir]
    keep = lambda n: any(fnmatch.fnmatchcase(n, p) for p in op.allowed)  # noqa: E731
    for n in names:
        full = os.path.join(base, n)
        if os.path.isdir(full) and not os.path.islink(full):
            if n.endswith((".wants", ".requires", ".upholds")):
                try:
                    inner = sorted(os.listdir(full))
                except PermissionError:
                    hidden.append(os.path.join(op.user_dir, n))
                    continue
                for m in inner:
                    p = os.path.join(full, m)
                    ok = _allowed_link(op, p, m) or (keep(m) and os.path.islink(p)
                                                     and os.readlink(p) == os.path.join(base, m))
                    out.append({"path": p, "name": f"{n}/{m}", "kind": "wants", "allowed": ok})
                out.append({"path": full, "name": n, "kind": "wants-dir", "allowed": True})
            elif n.endswith(".d"):
                out.append({"path": full, "name": n, "kind": "dropin", "allowed": keep(n[:-2])})
            else:
                out.append({"path": full, "name": n, "kind": "other", "allowed": False})
        else:
            out.append({"path": full, "name": n, "kind": "unit", "allowed": keep(n)})
    return out, hidden


def user_dir_findings(root: str = "/", op: Operator | None = None) -> tuple[list[str], list[str]]:
    entries, hidden = user_dir_entries(root, op)
    bad = []
    for e in entries:
        if e["allowed"]:
            continue
        what = {"unit": "unit file", "dropin": "drop-in folder", "wants": "enable link", "other": "entry"}[e["kind"]]
        bad.append(f"operator user {what} {e['name']} (nothing runs as the operator outside the session)")
    return bad, [f"{h} (permission)" for h in hidden]


def removable(root: str = "/", op: Operator | None = None) -> list[dict]:
    """The close: what leaves the operator's user unit folder (files, drop-in folders, links that are not plumbing).
    The *.wants folders themselves stay (an empty one is harmless; the allowed links live in them)."""
    entries, _hidden = user_dir_entries(root, op)
    return [e for e in entries if not e["allowed"]]


def transient_findings(root: str = "/", op: Operator | None = None) -> tuple[list[str], list[str]]:
    op = op or Operator()
    if op.uid is None:
        return [], []
    d = _p(root, f"/run/user/{op.uid}/systemd/transient")
    try:
        names = sorted(os.listdir(d))
    except FileNotFoundError:
        return [], []
    except PermissionError:
        return [], [f"/run/user/{op.uid}/systemd/transient (permission)"]
    bad = [f"operator transient unit {n} (only the session's scopes may be transient)" for n in names
           if not any(fnmatch.fnmatchcase(n, p) for p in op.session_scopes)]
    return bad, []


def cgroup_allowed(path: str, op: Operator | None = None, *, docker_cgroup: str = "") -> bool:
    """Does this process belong to the session, its plumbing, or the audited Docker unit?"""
    if docker_cgroup and (path == docker_cgroup or path.startswith(docker_cgroup + "/")):
        return True
    op = op or Operator()
    uid = op.uid
    parts = [x for x in path.split("/") if x]
    if parts[:2] != ["user.slice", f"user-{uid}.slice"]:
        return False
    rest = parts[2:]
    if len(rest) == 1 and fnmatch.fnmatchcase(rest[0], LOGIN_SCOPE):
        return True
    if not rest or rest[0] != f"user@{uid}.service":
        return False
    rest = rest[1:]
    if len(rest) == 1 and (any(fnmatch.fnmatchcase(rest[0], p) for p in op.session_scopes) or rest[0] == "init.scope"):
        return True
    if len(rest) == 2 and rest[0] in ("app.slice", "session.slice", "background.slice") and op.session_unit(rest[1]):
        return True
    return False


def process_findings(proc: str = "/proc", op: Operator | None = None, *, root: str = "/") -> tuple[list[str], int]:
    """Audit the Docker exception and count operator and subordinate UID processes, never reading command lines."""
    from common import config, paths
    from install import operator_docker as docker

    op = op or Operator()
    s = config.site()
    files = docker.docker_files_findings(root, s=s)
    ranges, problems = docker.operator_subuid_ranges(root, op.user, uid=op.uid)
    findings = files + problems
    if op.uid is None and not ranges:
        return findings, 0
    n = paths.table(s)
    tree = f'/{n["DOCKER_SLICE"]}/{n["DOCKER_UNIT"]}'
    docker_cgroup = tree if (s.v("egress", "docker") and op.user == s.operator and not files
                             and docker.docker_installed(root, s=s)) else ""
    seen = 0
    odd: dict[tuple[bool, str], int] = {}
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return findings + ["could not list processes"], 0
    for pid in pids:
        try:
            st = os.stat(os.path.join(proc, pid))
            subordinate = st.st_uid != op.uid
            if subordinate and not any(lo <= st.st_uid <= hi for lo, hi in ranges):
                continue
            with open(os.path.join(proc, pid, "cgroup"), encoding="utf-8", errors="replace") as f:
                cg = next((ln.strip()[3:] for ln in f if ln.startswith("0::")), "")
        except (OSError, StopIteration):
            continue
        seen += 1
        if not cgroup_allowed(cg, op, docker_cgroup=docker_cgroup):
            key = subordinate, cg.rsplit("/", 1)[-1] or "?"
            odd[key] = odd.get(key, 0) + 1
    findings.extend(f"operator{' subordinate-uid' if sub else ''} process(es) outside the session: {n} in {leaf}"
                    for (sub, leaf), n in sorted(odd.items()))
    return findings, seen


def level4_findings(cgroot: str = CGROOT, op: Operator | None = None) -> list[str]:
    op = op or Operator()
    if op.uid is None:
        return []
    d = os.path.join(cgroot, op.manager)
    try:
        kids = sorted(n for n in os.listdir(d) if os.path.isdir(os.path.join(d, n)))
    except FileNotFoundError:
        return []        # the operator's manager is not running (no lingering session): nothing under it can run
    except OSError:
        return [f"{op.manager}: could not be listed"]
    return [f"operator manager child cgroup {n} is neither a session scope nor one of {', '.join(REFUSED_CHILDREN)} "
            f"(it would escape the egress lock)" for n in kids
            if not (any(fnmatch.fnmatchcase(n, p) for p in op.session_scopes) or n in REFUSED_CHILDREN)]


def check(root: str = "/", proc: str = "/proc", cgroot: str = CGROOT, op: Operator | None = None) -> dict:
    op = op or Operator()
    ud, udh = user_dir_findings(root, op)
    tr, trh = transient_findings(root, op)
    pr, seen = process_findings(_p(root, proc), op, root=root)
    l4 = level4_findings(_p(root, cgroot) if root not in ("", "/") else cgroot, op)
    return {"mismatch": ud + tr + pr + l4, "not_visible": udh + trh, "processes": seen}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="operator_units")
    ap.add_argument("cmd", choices=("check", "removable"))
    ap.add_argument("--root", default="/")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "removable":
        rm = removable(a.root)
        if a.json:
            print(json.dumps(rm, indent=1))
        else:
            for e in rm:
                print(f"remove {e['kind']:8} {e['name']}")
            print(f"removable: {len(rm)}")
        return 0
    res = check(a.root)
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        for x in res["mismatch"]:
            print(f"MISMATCH {x}")
        for x in res["not_visible"]:
            print(f"NOT VISIBLE {x}")
        print(f"operator units summary: {len(res['mismatch'])} mismatch, {res['processes']} operator processes seen")
    return 1 if res["mismatch"] else 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    sys.exit(main())
