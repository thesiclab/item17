#!/usr/bin/env python3
"""The operator egress lock: the nft table <prefix>_<operator>_egress (`item17 egress-lock` installs it).

Nothing that runs as the operator goes out except the interactive session. nft cannot match a cgroup by wildcard and
the session's scope names change, so the table names what the session is NOT: the four children of the operator's
user manager that hold units (app.slice, session.slice, background.slice, init.scope). A socket made there by the
operator's uid is refused (TCP reset, otherwise ICMP), loopback included on purpose (an operator unit could otherwise
reach the internet through a local proxy whose own outbound socket belongs to another user). The session's scopes
(directly under user@<uid>.service) and the logins' session-N.scope (beside it) do not match and go out as before.
Unix sockets are not network traffic and are not affected. The nightly check (install/operator_units.py
level4_findings) reports any other child cgroup of the manager, which this rule would not see.

`socket cgroupv2 level N "<path>"` is resolved to a cgroup id when the rule loads. A slice stopped and started again,
or a restart of the operator's manager, gets a NEW id the rule no longer matches (fail open). So:
  load    (<prefix>-<operator>-egress.service: After=, PartOf= and WantedBy=user@<uid>.service, so a manager restart
          reloads) starts the three slices in the operator's manager (each then exists and has an id; an empty started
          slice stays active and keeps its cgroup), checks the five cgroups exist, loads the table in ONE nft
          transaction (the old table, if any, is deleted in the same transaction), reads it back and writes the status
  verify  (<prefix>-<operator>-egress-verify.timer, every 15 minutes) reads the table back and compares all of it with
          the rendered table: chains, hook, priority, policy, the uid exemption, every rule and verdict, and each
          cgroup path (nft prints a cgroup id it can no longer resolve as a number). A difference or a missing table
          is reloaded, with ONE counts-only alert per reload; the status file says what it saw
  delete  (the service's ExecStop and the undo) deletes the table: one `nft delete table`
  render  prints the table (`item17 egress-lock` checks it with `nft -c -f`)
  status  prints the status file

The status file (/run/<prefix>-<operator>-egress/status.json, root 0644): {"checked": iso time, "table": bool,
"match": bool, "ids": {path: cgroup id}, "reloaded": n, "manager": bool}. The nightly check (which has no view of the
host's nft from its own network namespace) reads it: missing, older than 40 minutes, or match false is a finding.

What this is: like the secret guard, a TRIPWIRE for the operator's units, not a boundary (the operator has sudo, and
its manager's subtree is delegated). The uid split is the boundary; the nightly check catches the rest.
Standard library only.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import pwd
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))

FAMILY = "inet"
CGROOT = "/sys/fs/cgroup"
NFT = "/usr/sbin/nft"
SYSTEMCTL = "/usr/bin/systemctl"
SETPRIV = "/usr/bin/setpriv"
SLICES = ("app.slice", "session.slice", "background.slice")
CHILDREN = SLICES + ("init.scope",)
STALE_MIN = 40


class Egress:
    """The lock's names for one site: prefix and operator from site.toml unless given; uid from the user database."""

    def __init__(self, prefix: str | None = None, operator: str | None = None, uid: int | None = None):
        if prefix is None or operator is None:
            from common import config
            s = config.site()
            prefix = s.prefix if prefix is None else prefix
            operator = s.operator if operator is None else operator
        self.prefix, self.operator = prefix, operator
        if uid is None:
            try:
                uid = pwd.getpwnam(operator).pw_uid
            except KeyError:
                uid = None
        self.uid = uid

    @property
    def name(self) -> str:
        return f"{self.prefix}-{self.operator}-egress"

    @property
    def table(self) -> str:
        return self.name.replace("-", "_")

    @property
    def loader(self) -> str:
        return f"{self.name}.service"

    @property
    def verify_unit(self) -> str:
        return f"{self.name}-verify.service"

    @property
    def run_dir(self) -> str:
        return f"/run/{self.name}"

    @property
    def status(self) -> str:
        return f"{self.run_dir}/status.json"

    @property
    def nft_file(self) -> str:
        return f"{self.run_dir}/table.nft"

    @property
    def log_prefix(self) -> str:
        return f"{self.name} refused: "

    @property
    def manager(self) -> str:
        return f"user.slice/user-{self.uid}.slice/user@{self.uid}.service"

    def expected(self) -> list[str]:
        """The five cgroup paths the table names, in rule order: the manager (level 3), then its four children."""
        m = self.manager
        return [m] + [f"{m}/{c}" for c in CHILDREN]

    def render(self) -> str:
        m = self.manager
        kids = "\n".join(f'\t\tsocket cgroupv2 level 4 "{m}/{c}" goto refuse' for c in CHILDREN)
        return f"""#!/usr/sbin/nft -f
# item17 egress-lock (install/egress/operator_egress.py render): uid {self.uid} ({self.operator}) may not open network
# sockets from its user manager's unit cgroups; the interactive session (session scopes, login scopes) is not matched.
# Own table, replaced in one transaction; no other table is touched.
table {FAMILY} {self.table}
delete table {FAMILY} {self.table}
table {FAMILY} {self.table} {{
\tchain output {{
\t\ttype filter hook output priority filter - 5; policy accept;
\t\tmeta skuid != {self.uid} accept
\t\tsocket cgroupv2 level 3 "{m}" jump operator_manager
\t}}

\tchain operator_manager {{
{kids}
\t}}

\tchain refuse {{
\t\tlimit rate 6/minute log prefix "{self.log_prefix}" level info
\t\tmeta l4proto tcp counter reject with tcp reset
\t\tcounter reject
\t}}
}}
"""


def live_ids(e: Egress, cgroot: str = CGROOT) -> dict[str, int | None]:
    """path -> cgroup id (the cgroup folder's inode number on cgroup v2), None when the cgroup does not exist."""
    out: dict[str, int | None] = {}
    for p in e.expected():
        try:
            out[p] = os.stat(os.path.join(cgroot, p)).st_ino
        except OSError:
            out[p] = None
    return out


def readback_rights(e: Egress, nft_json: str) -> list:
    """The right-hand sides of the table's `socket cgroupv2` matches, in rule order (strings when nft could name the
    cgroup, numbers when it could not)."""
    data = json.loads(nft_json)
    out = []
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule or rule.get("table") != e.table:
            continue
        for x in rule.get("expr", []):
            m = x.get("match") if isinstance(x, dict) else None
            if m and isinstance(m.get("left"), dict) and m["left"].get("socket", {}).get("key") == "cgroupv2":
                out.append(m.get("right"))
    return out


def compare(e: Egress, rights: list) -> list[str]:
    """Differences between the loaded matches and the expected paths ([] = every id still names the live cgroup)."""
    want = e.expected()
    if len(rights) != len(want):
        return [f"the table has {len(rights)} cgroup matches, expected {len(want)}"]
    return [f"rule {i + 1}: loaded cgroup no longer names {w}" for i, (r, w) in enumerate(zip(rights, want)) if r != w]


def _rule_tokens(e: Egress, expr: list) -> list[tuple]:
    """A listed rule reduced to what decides its effect: matches (operator, what is matched, value) and the verdict.
    Counters are dropped; a limit and a log are kept by kind (they never end the rule's chain). A cgroup match keeps
    its level when nft prints one; its path is checked by compare()."""
    out: list[tuple] = []
    for x in expr:
        if not isinstance(x, dict) or len(x) != 1:
            out.append(("other", json.dumps(x, sort_keys=True)))
            continue
        (k, v), = x.items()
        if k == "counter":
            continue
        if k == "reject" and out and out[-1] == ("match", "==", "meta l4proto", "tcp"):
            out.pop()           # the protocol test `reject with tcp reset` needs; nft may or may not list it
        if k in ("limit", "log", "reject", "accept", "drop", "return", "continue"):
            out.append((k,))
        elif k in ("jump", "goto"):
            out.append((k, v.get("target") if isinstance(v, dict) else None))
        elif k == "match" and isinstance(v, dict) and isinstance(v.get("left"), dict):
            left, op, right = v["left"], v.get("op", "=="), v.get("right")
            if isinstance(left.get("meta"), dict) and left["meta"].get("key") == "skuid":
                right = e.uid if right == e.operator else right
                out.append(("match", op, "meta skuid", right))
            elif isinstance(left.get("meta"), dict) and left["meta"].get("key") == "l4proto":
                out.append(("match", op, "meta l4proto", "tcp" if right in ("tcp", 6) else right))
            elif isinstance(left.get("socket"), dict) and left["socket"].get("key") == "cgroupv2":
                out.append(("match", op, "socket cgroupv2", left["socket"].get("level")))
            else:
                out.append(("other", json.dumps(x, sort_keys=True)))
        else:
            out.append(("other", k))
    return out


def _same(got: tuple, want: tuple) -> bool:
    # a cgroup match listed without its level is compared without it (nft versions differ in printing it)
    if got[:3] == want[:3] == ("match", "==", "socket cgroupv2") and got[3] is None:
        return True
    return got == want


def structure_diffs(e: Egress, nft_json: str) -> list[str]:
    """Differences between the listed table and the one render() writes, apart from the cgroup paths (compare() checks
    those): the same three chains, the output chain hooked with the same priority and policy, and in each chain the
    same rules in the same order (the uid exemption, the jumps and gotos, and the rejects in the refuse chain). A table
    whose rejects were removed, or that accepts before it refuses, does not match."""
    try:
        items = json.loads(nft_json).get("nftables", [])
    except (ValueError, AttributeError):
        return ["the table listing is not readable"]
    chains: dict[str, tuple | None] = {}
    rules: dict[str, list] = {}
    for it in items:
        if not isinstance(it, dict):
            continue
        c, r = it.get("chain"), it.get("rule")
        if isinstance(c, dict) and c.get("table") == e.table:
            chains[c.get("name")] = (c.get("type"), c.get("hook"), c.get("prio"), c.get("policy")) \
                if c.get("hook") else None
            rules.setdefault(c.get("name"), [])
        elif isinstance(r, dict) and r.get("table") == e.table:
            rules.setdefault(r.get("chain"), []).append(_rule_tokens(e, r.get("expr") or []))
    want_chains = {"output": ("filter", "output", -5, "accept"), "operator_manager": None, "refuse": None}
    cg = lambda level, verdict: [("match", "==", "socket cgroupv2", level), verdict]   # noqa: E731
    want_rules = {
        "output": [[("match", "!=", "meta skuid", e.uid), ("accept",)], cg(3, ("jump", "operator_manager"))],
        "operator_manager": [cg(4, ("goto", "refuse")) for _ in CHILDREN],
        "refuse": [[("limit",), ("log",)], [("reject",)], [("reject",)]],
    }
    out = []
    if set(chains) != set(want_chains):
        out.append(f"chains {sorted(map(str, chains))}, expected {sorted(want_chains)}")
    for name, attrs in want_chains.items():
        if name in chains and chains[name] != attrs:
            out.append(f"chain {name}: hook/priority/policy {chains[name]}, expected {attrs}")
    for name, want in want_rules.items():
        got = rules.get(name, [])
        if len(got) != len(want):
            out.append(f"chain {name}: {len(got)} rule(s), expected {len(want)}")
            continue
        for i, (g, w) in enumerate(zip(got, want)):
            if len(g) != len(w) or not all(_same(a, b) for a, b in zip(g, w)):
                out.append(f"chain {name} rule {i + 1} differs from the rendered table")
    return out


def table_diffs(e: Egress, nft_json: str) -> list[str]:
    """Everything that differs between the listed table and the rendered one ([] = the lock is as loaded)."""
    return structure_diffs(e, nft_json) + compare(e, readback_rights(e, nft_json))


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, **kw)


def start_slices_cmd(e: Egress) -> list[str]:
    """The command that starts the three slices AS the operator (its own bus; no PAM session). The loader runs it, and
    `item17 egress-lock` runs it before `nft -c`: nft resolves each cgroup path when it parses the table, so the paths
    must exist first."""
    uid = e.uid
    env = {"XDG_RUNTIME_DIR": f"/run/user/{uid}", "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus",
           "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    return [SETPRIV, f"--reuid={uid}", f"--regid={uid}", "--init-groups", "--reset-env", "--",
            "/usr/bin/env"] + [f"{k}={v}" for k, v in env.items()] + [SYSTEMCTL, "--user", "start", *SLICES]


def start_slices(e: Egress, run=_run) -> list[str]:
    """`systemctl --user start` the three slices AS the operator. Returns problems."""
    r = run(start_slices_cmd(e))
    return [] if r.returncode == 0 else [f"could not start {', '.join(SLICES)} in the operator's manager "
                                         f"(exit {r.returncode})"]


def table_json(e: Egress, run=_run) -> str | None:
    r = run([NFT, "-j", "list", "table", FAMILY, e.table])
    return r.stdout if r.returncode == 0 else None


def write_status(st: dict, path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=1, sort_keys=True)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def read_status(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else None
    except (OSError, ValueError):
        return None


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def load(e: Egress, run=_run, cgroot: str = CGROOT, nft_file: str | None = None, status: str | None = None,
         reloaded: int = 0) -> int:
    nft_file, status = nft_file or e.nft_file, status or e.status
    probs = start_slices(e, run)
    ids = live_ids(e, cgroot)
    missing = [p for p, i in ids.items() if i is None]
    if missing:
        probs.append(f"cgroup(s) missing: {', '.join(missing)}")
    if probs:
        for p in probs:
            print(f"egress-lock: {p}", file=sys.stderr)
        write_status({"checked": now_iso(), "table": table_json(e, run) is not None, "match": False, "ids": ids,
                      "reloaded": reloaded, "manager": ids[e.manager] is not None, "error": "load"}, status)
        return 1
    os.makedirs(os.path.dirname(nft_file), exist_ok=True)
    with open(nft_file, "w", encoding="utf-8") as f:
        f.write(e.render())
    r = run([NFT, "-f", nft_file])
    if r.returncode != 0:
        print(f"egress-lock: nft refused the table (exit {r.returncode}): {r.stderr.strip()[:300]}", file=sys.stderr)
        write_status({"checked": now_iso(), "table": table_json(e, run) is not None, "match": False, "ids": ids,
                      "reloaded": reloaded, "manager": True, "error": "nft"}, status)
        return 1
    js = table_json(e, run)
    diffs = ["the table is not listed after loading"] if js is None else table_diffs(e, js)
    write_status({"checked": now_iso(), "table": js is not None, "match": not diffs, "ids": ids,
                  "reloaded": reloaded, "manager": True}, status)
    for d in diffs:
        print(f"egress-lock: read-back: {d}", file=sys.stderr)
    if diffs:
        return 1
    print(f"egress-lock: table {e.table} loaded; ids " + " ".join(f"{p.rsplit('/', 1)[-1]}={i}" for p, i in ids.items()))
    return 0


def verify(e: Egress, run=_run, cgroot: str = CGROOT, nft_file: str | None = None, status: str | None = None,
           send=None) -> int:
    nft_file, status = nft_file or e.nft_file, status or e.status
    ids = live_ids(e, cgroot)
    old = read_status(status) or {}
    n = old.get("reloaded") if isinstance(old.get("reloaded"), int) else 0
    if ids[e.manager] is None:
        # the operator's manager is not running: nothing can run under it; the loader runs when it starts (WantedBy=)
        write_status({"checked": now_iso(), "table": table_json(e, run) is not None, "match": True, "ids": ids,
                      "reloaded": n, "manager": False}, status)
        print("egress-lock: the operator's user manager is not running; nothing to verify")
        return 0
    js = table_json(e, run)
    diffs = ["the table is not loaded"] if js is None else table_diffs(e, js)
    if not diffs:
        write_status({"checked": now_iso(), "table": True, "match": True, "ids": ids, "reloaded": n,
                      "manager": True}, status)
        print("egress-lock: ok, the table is as rendered and the five cgroup ids match")
        return 0
    for d in diffs:
        print(f"egress-lock: {d}; reloading", file=sys.stderr)
    rc = load(e, run, cgroot, nft_file, status, reloaded=n + 1)
    if send is None:
        from alert.sender import send_alert as send
    try:
        send({"kind": "check", "unit": e.verify_unit,
              "counts": {"egress_reloaded": 1, "egress_reload_failed": int(rc != 0)}})
    except OSError as x:
        print(f"egress-lock: alert not sent ({type(x).__name__})", file=sys.stderr)
    return rc


def delete(e: Egress, run=_run) -> int:
    if table_json(e, run) is None:
        print(f"egress-lock: no table {e.table}")
        return 0
    r = run([NFT, "delete", "table", FAMILY, e.table])
    print(f"egress-lock: table {e.table} deleted" if r.returncode == 0 else f"egress-lock: delete failed ({r.returncode})")
    return 0 if r.returncode == 0 else 1


def status_findings(path: str, now: datetime.datetime | None = None, stale_min: int = STALE_MIN,
                    verify_unit: str = "the egress verify unit") -> list[str]:
    """For the nightly check (no nft access there): what the 15-minute verify last saw."""
    st = read_status(path)
    if st is None:
        return [f"egress: no status from {verify_unit} (table never loaded, or the timer is not running)"]
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        t = datetime.datetime.fromisoformat(str(st.get("checked")))
    except ValueError:
        return ["egress: the status file has no readable time"]
    if t.tzinfo is None:
        t = t.replace(tzinfo=datetime.timezone.utc)
    out = []
    if (now - t).total_seconds() > stale_min * 60:
        out.append(f"egress: the last verify is older than {stale_min} minutes")
    if st.get("manager") is not False:
        if not st.get("table"):
            out.append("egress: the egress lock's table is not loaded")
        elif not st.get("match"):
            out.append("egress: the table's cgroup ids do not match the live cgroups")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="operator_egress")
    ap.add_argument("cmd", choices=("load", "verify", "delete", "render", "status"))
    a = ap.parse_args(argv)
    e = Egress()
    if e.uid is None:
        print(f"egress-lock: operator user {e.operator} does not exist", file=sys.stderr)
        return 2
    if a.cmd == "render":
        sys.stdout.write(e.render())
        return 0
    if a.cmd == "status":
        st = read_status(e.status)
        print(json.dumps(st, indent=1, sort_keys=True) if st else "no status")
        f = status_findings(e.status, verify_unit=e.verify_unit)
        for x in f:
            print(x)
        return 1 if f else 0
    if os.geteuid() != 0:
        print("egress-lock: run as root", file=sys.stderr)
        return 2
    if a.cmd == "load":
        return load(e)
    if a.cmd == "verify":
        return verify(e)
    return delete(e)


if __name__ == "__main__":
    sys.exit(main())
