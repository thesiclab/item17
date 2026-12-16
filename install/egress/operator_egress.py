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

With rootless Docker enabled, the system slice is matched before the uid exemption, regardless of socket uid.
It can reply on loopback and reach only the configured proxy and optional DNS stub. The operator's subordinate
uids are subject to the same manager rules as its main uid. Broken Docker policy still gets the manager's base
table, but only after the Docker slice is empty. `require-docker` checks the live policy and table without changing
either; the daemon's ExecStartPre uses it to refuse unsafe starts.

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
import fcntl
import json
import os
import pwd
import subprocess
import sys
from copy import copy
from dataclasses import dataclass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))

from common import config, paths  # noqa: E402
from install import operator_docker  # noqa: E402

FAMILY = "inet"
CGROOT = "/sys/fs/cgroup"
NFT = "/usr/sbin/nft"
SYSTEMCTL = "/usr/bin/systemctl"
SETPRIV = "/usr/bin/setpriv"
SLICES = ("app.slice", "session.slice", "background.slice")
CHILDREN = SLICES + ("init.scope",)
STALE_MIN = 40
DOCKER_CHAIN = "operator_docker"
DOCKER_REFUSE = "refuse_docker"
DOCKER_PROXY_NAT = "docker_proxy_output"
SLIRP_HOST = "127.0.0.1"
DNS_PORT = 53


class Egress:
    """The lock's names for one site: prefix and operator from site.toml unless given; uid from the user database."""

    def __init__(self, prefix: str | None = None, operator: str | None = None, uid: int | None = None, *,
                 s: config.Site | None = None, root: str = "/"):
        if s is None and (prefix is None or operator is None):
            s = config.site()
        self.prefix = s.prefix if prefix is None else prefix
        self.operator = s.operator if operator is None else operator
        self.site, self.root = s, root
        self.docker = s is not None and s.v("egress", "docker")
        self._subids: list[tuple[int, int]] | None = None
        if uid is None:
            try:
                uid = pwd.getpwnam(self.operator).pw_uid
            except KeyError:
                uid = None
        self.uid = uid

    @property
    def proxy(self) -> tuple[str, int]:
        host, port = self.site.v("egress", "proxy").split(":")
        return host, int(port)

    @property
    def translate_proxy(self) -> bool:
        return self.docker and self.proxy[0] != SLIRP_HOST

    @property
    def allow_dns(self) -> bool:
        return self.site.v("egress", "allow_dns")

    @property
    def docker_log_prefix(self) -> str:
        return f"{self.log_prefix}docker: "

    @property
    def docker_names(self) -> dict:
        return paths.table(self.site)

    @property
    def docker_slice(self) -> str:
        return self.docker_names["DOCKER_SLICE"]

    @property
    def docker_unit(self) -> str:
        return self.docker_names["DOCKER_UNIT"]

    def _variant(self, *, docker: bool, subids: list[tuple[int, int]]) -> Egress:
        variant = copy(self)
        variant.docker, variant._subids = docker, subids
        return variant

    def base(self) -> Egress:
        """The manager's table, without a dependency on the Docker cgroup."""
        return self._variant(docker=False, subids=self.subids()) if self.docker else self

    def subids(self) -> list[tuple[int, int]]:
        if self._subids is not None:
            return self._subids
        return self._read_subids()[0] if self.docker else []

    def _read_subids(self) -> tuple[list[tuple[int, int]], list[str]]:
        return operator_docker.operator_subuid_ranges(self.root, self.operator, uid=self.uid)

    def _skuid_elements(self) -> list[int | tuple[int, int]]:
        return [lo if lo == hi else (lo, hi)
                for lo, hi in operator_docker.merge_ranges([*self.subids(), (self.uid, self.uid)])]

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
        """Cgroup paths in comparison order: manager, its children, then the optional Docker slice."""
        m = self.manager
        children = [m, *(f"{m}/{c}" for c in CHILDREN)]
        if self.docker:
            children.append(self.docker_slice)
        if self.translate_proxy:
            children.append(self.docker_slice)  # the translation also binds to the live slice
        return children

    def render(self) -> str:
        m = self.manager
        kids = "\n".join(f'\t\tsocket cgroupv2 level 4 "{m}/{c}" goto refuse' for c in CHILDREN)
        jump = docker_chains = ""
        subids = self.subids()
        skuid = str(self.uid)
        if subids:
            merged = operator_docker.merge_ranges([*subids, (self.uid, self.uid)])
            skuid = "{ " + ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in merged) + " }"
        if self.docker:
            host, port = self.proxy
            jump = f'\t\tsocket cgroupv2 level 1 "{self.docker_slice}" jump {DOCKER_CHAIN}\n'
            dns = (f'\t\toif "lo" ip daddr {self.site.v("egress", "dns_address")} '
                   f'meta l4proto {{ tcp, udp }} th dport {DNS_PORT} accept\n') if self.allow_dns else ""
            docker_chains = f"""
\tchain {DOCKER_CHAIN} {{
\t\toif "lo" ct direction reply accept
\t\toif "lo" ip daddr {host} tcp dport {port} accept
{dns}\t\tgoto {DOCKER_REFUSE}
\t}}

\tchain {DOCKER_REFUSE} {{
\t\tlimit rate 6/minute log prefix "{self.docker_log_prefix}" level info
\t\tmeta l4proto tcp counter reject with tcp reset
\t\tcounter reject
\t}}
"""
            if self.translate_proxy:
                docker_chains += f"""
\tchain {DOCKER_PROXY_NAT} {{
\t\ttype nat hook output priority dstnat; policy accept;
\t\tsocket cgroupv2 level 1 "{self.docker_slice}" oif "lo" ip daddr {SLIRP_HOST} tcp dport {port} dnat ip to {host}
\t}}
"""
        return f"""#!/usr/sbin/nft -f
# item17 egress-lock (install/egress/operator_egress.py render): uid {self.uid} ({self.operator}) may not open network
# sockets from its user manager's unit cgroups; the interactive session (session scopes, login scopes) is not matched.
# Own table, replaced in one transaction; no other table is touched.
table {FAMILY} {self.table}
delete table {FAMILY} {self.table}
table {FAMILY} {self.table} {{
\tchain output {{
\t\ttype filter hook output priority filter - 5; policy accept;
{jump}\t\tmeta skuid != {skuid} accept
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
{docker_chains}}}
"""


def _cgroup_id(cgroot: str, name: str) -> int | None:
    try:
        return os.stat(os.path.join(cgroot, name)).st_ino
    except OSError:
        return None


def live_ids(e: Egress, cgroot: str = CGROOT) -> dict[str, int | None]:
    """A cgroup v2 folder's inode is its id; absent or unreadable paths have no id."""
    return {p: _cgroup_id(cgroot, p) for p in e.expected()}


def _items(nft_json: str) -> list | None:
    try:
        data = json.loads(nft_json)
    except (TypeError, ValueError):
        return None
    items = data.get("nftables") if isinstance(data, dict) else None
    return items if isinstance(items, list) else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _rules(e: Egress, items: list):
    for item in items:
        rule = _dict(_dict(item).get("rule"))
        if rule.get("table") == e.table:
            yield rule


def _rights(e: Egress, items: list) -> list:
    output, children, docker, extra = [], [], [], []
    for rule in _rules(e, items):
        expr = rule.get("expr")
        if not isinstance(expr, list):
            continue
        if rule.get("chain") == "output":
            to_docker = any(_dict(_dict(x).get("jump")).get("target") == DOCKER_CHAIN for x in expr)
            rights = docker if to_docker else output
        else:
            rights = children if rule.get("chain") == "operator_manager" else extra
        for stmt in expr:
            match = _dict(_dict(stmt).get("match"))
            if _dict(_dict(match.get("left")).get("socket")).get("key") == "cgroupv2":
                rights.append(match.get("right"))
    return output + children + docker + extra


def readback_rights(e: Egress, nft_json: str) -> list:
    """Cgroup operands, ordered by chain and jump target rather than nft's chain listing order."""
    return _rights(e, _items(nft_json) or [])


def compare(e: Egress, rights: list) -> list[str]:
    """A numeric id is stale, not a substitute for a resolved cgroup path."""
    want = e.expected()
    if len(rights) != len(want):
        return [f"the table has {len(rights)} cgroup matches, expected {len(want)}"]
    return [f"rule {i}: loaded cgroup no longer names {w}" for i, (r, w) in enumerate(zip(rights, want), 1) if r != w]


_INVALID = object()
_L4 = {6: "tcp", 17: "udp"}


def _integer(value, *, names=False):
    if type(value) is int:
        return value
    if names and isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 10:
        return int(value)
    return _INVALID


def _scalar(value):
    # bool and float compare equal to some ints in Python. Neither is an nft integer.
    return value if type(value) in (int, str) else _INVALID


def _set_values(value):
    if isinstance(value, dict) and set(value) == {"set"} and isinstance(value["set"], list):
        return value["set"]
    return value if isinstance(value, list) else None


def _skuid(e: Egress, value) -> frozenset:
    def element(x):
        if x == e.operator:
            return e.uid
        if isinstance(x, dict) and set(x) == {"range"}:
            interval = x["range"]
            if isinstance(interval, list) and len(interval) == 2:
                lo, hi = (_integer(v, names=True) for v in interval)
                if lo is not _INVALID and hi is not _INVALID:
                    return lo if lo == hi else (lo, hi)
        return _integer(x, names=True)

    elements = _set_values(value)
    return frozenset(map(element, elements if elements is not None else (value,)))


def _l4proto(value):
    def name(x):
        number = _integer(x, names=True)
        return _L4.get(number, _scalar(x))

    elements = _set_values(value)
    return frozenset(map(name, elements)) if elements is not None else name(value)


def _match(e: Egress, value: dict) -> tuple:
    left, op, right = value.get("left"), value.get("op"), value.get("right")
    if not isinstance(left, dict) or len(left) != 1:
        return (_INVALID,)
    (kind, spec), = left.items()
    spec = _dict(spec)
    key = spec.get("key")
    if kind == "meta" and key == "skuid":
        return ("match", op, "meta skuid", _skuid(e, right))
    if kind == "meta" and key == "l4proto":
        return ("match", op, "meta l4proto", _l4proto(right))
    if kind == "socket" and key == "cgroupv2":
        level = _integer(spec["level"]) if "level" in spec else None
        return ("match", op, "socket cgroupv2", level)
    if kind == "meta" and key == "oif":
        return ("match", op, "meta oif", _scalar(right))
    if kind == "ct" and key == "direction":
        return ("match", op, "ct direction", _scalar(right))
    if kind == "payload":
        proto, field = spec.get("protocol"), spec.get("field")
        if proto == "ip" and field == "daddr":
            return ("match", op, "ip daddr", _scalar(right))
        if proto in ("tcp", "th") and field == "dport":
            return ("match", op, f"{proto} dport", _integer(right))
        # Some nft versions print the generic transport-header read in its raw form.
        if spec.get("base") == "transport header" and _integer(spec.get("offset")) == 16 \
                and _integer(spec.get("len")) == 16 and len(spec) == 3:
            return ("match", op, "th dport", _integer(right))
    return (_INVALID,)


def _rule_tokens(e: Egress, expr, *, strict: bool) -> list[tuple]:
    if not isinstance(expr, list):
        return [(_INVALID,)]
    out = []
    tcp = ("match", "==", "meta l4proto", "tcp")
    for stmt in expr:
        if not isinstance(stmt, dict) or len(stmt) != 1:
            out.append((_INVALID,))
            continue
        (kind, value), = stmt.items()
        spec = _dict(value)
        if kind == "counter" and (value is None or isinstance(value, dict)):
            if strict:
                out.append((kind,))
        elif kind == "match":
            out.append(_match(e, spec))
        elif kind in ("jump", "goto"):
            out.append((kind, _scalar(spec.get("target"))))
        elif kind == "accept" and value is None:
            out.append((kind,))
        elif kind == "dnat" and set(spec) == {"addr", "family"} and spec["family"] == "ip":
            out.append((kind, _scalar(spec["addr"])))
        elif kind == "reject":
            if spec == {"type": "tcp reset"}:
                # nft may omit the protocol dependency that a TCP reset implies.
                i = -2 if strict and out[-1:] == [("counter",)] else -1
                if len(out) >= -i and out[i] == tcp:
                    del out[i]
                out.append((kind, "tcp reset"))
            elif value is None or spec == {"type": "icmpx", "expr": "port-unreachable"}:
                out.append((kind, None))
            else:
                out.append((_INVALID,))
        elif kind == "limit" and isinstance(value, dict):
            out.append((kind, _integer(spec.get("rate")), _scalar(spec.get("per"))) if strict else (kind,))
        elif kind == "log" and isinstance(value, dict):
            out.append((kind, _scalar(spec.get("prefix")), _scalar(spec.get("level"))) if strict else (kind,))
        else:
            out.append((_INVALID,))
    return out


def _same(got: tuple, want: tuple) -> bool:
    # Some nft versions omit the cgroup level when listing a rule.
    if got[:3] == want[:3] == ("match", "==", "socket cgroupv2") and got[3] is None:
        return True
    return got == want


def _wanted_rules(e: Egress) -> dict[str, list]:
    def cg(level, action, target):
        return [("match", "==", "socket cgroupv2", level), (action, target)]

    out = {
        "output": [[("match", "!=", "meta skuid", frozenset(e._skuid_elements())), ("accept",)],
                   cg(3, "jump", "operator_manager")],
        "operator_manager": [cg(4, "goto", "refuse") for _ in CHILDREN],
        "refuse": [[("limit",), ("log",)], [("reject", "tcp reset")], [("reject", None)]],
    }
    if e.docker:
        out["output"].insert(0, cg(1, "jump", DOCKER_CHAIN))
        host, port = e.proxy
        lo = ("match", "==", "meta oif", "lo")
        accept = ("accept",)
        allow = [[lo, ("match", "==", "ct direction", "reply"), accept],
                 [lo, ("match", "==", "ip daddr", host), ("match", "==", "tcp dport", port), accept]]
        if e.allow_dns:
            allow.append([lo, ("match", "==", "ip daddr", e.site.v("egress", "dns_address")),
                          ("match", "==", "meta l4proto", frozenset({"tcp", "udp"})),
                          ("match", "==", "th dport", DNS_PORT), accept])
        out[DOCKER_CHAIN] = [*allow, [("goto", DOCKER_REFUSE)]]
        out[DOCKER_REFUSE] = [[("limit", 6, "minute"), ("log", e.docker_log_prefix, "info")],
                              [("counter",), ("reject", "tcp reset")], [("counter",), ("reject", None)]]
        if e.translate_proxy:
            out[DOCKER_PROXY_NAT] = [[("match", "==", "socket cgroupv2", 1), lo,
                                      ("match", "==", "ip daddr", SLIRP_HOST),
                                      ("match", "==", "tcp dport", port), ("dnat", host)]]
    return out


def _structure(e: Egress, items: list) -> list[str]:
    chains, rules, out = {}, {}, []
    tables = 0
    for item in items:
        if not isinstance(item, dict):
            out.append("an entry in the table listing is malformed")
            continue
        table = _dict(item.get("table"))
        if table.get("name") == e.table:
            tables += 1
            if table.get("family") != FAMILY or ("flags" in table and table["flags"] != []):
                out.append("the table has the wrong family or carries flags")
        chain = _dict(item.get("chain"))
        if chain.get("table") != e.table:
            continue
        name = chain.get("name")
        if not isinstance(name, str) or name in chains or chain.get("family") != FAMILY:
            out.append("a chain entry is malformed or duplicated")
            continue
        chains[name] = (chain.get("type"), chain.get("hook"), _integer(chain.get("prio")), chain.get("policy")) \
            if any(k in chain for k in ("type", "hook", "prio", "policy")) else None
    for rule in _rules(e, items):
        name = rule.get("chain")
        if not isinstance(name, str) or rule.get("family") != FAMILY:
            out.append("a rule entry is malformed")
            continue
        rules.setdefault(name, []).append(_rule_tokens(e, rule.get("expr"), strict=name == DOCKER_REFUSE))
    if tables != 1:
        out.append(f"expected one listing of table {FAMILY} {e.table}")
    want_rules = _wanted_rules(e)
    if set(chains) != set(want_rules) or set(rules) - set(want_rules):
        out.append(f"chains {sorted(set(chains) | set(rules))}, expected {sorted(want_rules)}")
    for name, want in want_rules.items():
        attrs = ("filter", "output", -5, "accept") if name == "output" else None
        if name == DOCKER_PROXY_NAT:
            attrs = ("nat", "output", -100, "accept")
        if name in chains and chains[name] != attrs:
            out.append(f"chain {name}: hook/priority/policy differs from the rendered table")
        got = rules.get(name, [])
        if len(got) != len(want):
            out.append(f"chain {name}: {len(got)} rule(s), expected {len(want)}")
            continue
        for i, (g, w) in enumerate(zip(got, want), 1):
            if len(g) != len(w) or not all(_same(a, b) for a, b in zip(g, w)):
                out.append(f"chain {name} rule {i} differs from the rendered table")
    return out


def structure_diffs(e: Egress, nft_json: str) -> list[str]:
    """Check chains, hook and rules in each chain's order, apart from the cgroup path operands."""
    items = _items(nft_json)
    return ["the table listing is not readable"] if items is None else _structure(e, items)


def table_diffs(e: Egress, nft_json: str) -> list[str]:
    """Everything that differs between the listed table and the rendered one."""
    items = _items(nft_json)
    return ["the table listing is not readable"] if items is None else _structure(e, items) + compare(e, _rights(e, items))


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
    try:
        r = run([NFT, "-j", "list", "table", FAMILY, e.table])
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"egress-lock: could not list the table ({type(exc).__name__})", file=sys.stderr)
        return None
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


@dataclass
class _Policy:
    installed: bool
    ranges: list[tuple[int, int]]
    problems: list[str]


def _installed(e: Egress) -> bool:
    if e.site is None:
        return False
    return operator_docker.docker_installed(e.root, s=e.site) or os.path.lexists(
        os.path.join(e.root, e.docker_names["DOCKER_UNIT_FILE"].lstrip("/")))


def _policy(e: Egress) -> _Policy:
    installed = _installed(e)
    if not e.docker:
        return _Policy(installed, [], ["Docker is installed but disabled in site.toml"] if installed else [])
    ranges, problems = e._read_subids()
    findings = operator_docker.docker_files_findings(e.root, s=e.site)
    return _Policy(installed, ranges, findings + problems)


def _slice_populated(e: Egress, cgroot: str) -> bool:
    """Only an absent slice or a known-empty cgroup.events is safe to release."""
    if e.site is None:
        return False
    folder = os.path.join(cgroot, e.docker_slice)
    try:
        with open(os.path.join(folder, "cgroup.events"), encoding="ascii") as f:
            state = [parts[1:] for line in f if (parts := line.split())[:1] == ["populated"]]
            return state != [["0"]]
    except FileNotFoundError:
        try:
            os.stat(folder)
        except FileNotFoundError:
            return False
        except OSError:
            pass
    except (OSError, UnicodeError):
        pass
    return True


def _systemctl(run, action: str, unit: str, *options: str) -> list[str]:
    try:
        result = run([SYSTEMCTL, action, *options, unit], env={})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"could not {action} {unit} ({type(exc).__name__})"]
    return [] if result.returncode == 0 else [f"could not {action} {unit} (exit {result.returncode})"]


def _drain(e: Egress, run, cgroot: str) -> list[str]:
    if not _slice_populated(e, cgroot):
        return []
    problems = _systemctl(run, "stop", e.docker_unit)
    if not problems and _slice_populated(e, cgroot):
        problems.append(f"{e.docker_slice} is still populated after stopping {e.docker_unit}")
    return problems


def _recover(e: Egress, run) -> list[str]:
    try:
        result = run([SYSTEMCTL, "is-enabled", e.docker_unit], env={})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"could not check enablement of {e.docker_unit} ({type(exc).__name__})"]
    state = result.stdout.strip()
    if result.returncode == 0 and state in ("enabled", "enabled-runtime"):
        # The daemon is ordered after the loader; never wait for this start job.
        return _systemctl(run, "start", e.docker_unit, "--no-block")
    if result.returncode == 0 or state in ("disabled", "masked", "masked-runtime", "linked", "linked-runtime"):
        return []
    return [f"could not check enablement of {e.docker_unit} (exit {result.returncode})"]


def _report(e: Egress, policy: _Policy, path: str, ids: dict, reloaded: int, *, table: bool, match: bool,
            docker_match: bool = False, docker_errors: tuple | list = (), error: str | None = None) -> None:
    st = {"checked": now_iso(), "table": table, "match": match, "ids": ids, "reloaded": reloaded,
          "manager": ids[e.manager] is not None}
    if error:
        st["error"] = error
    if e.docker or policy.installed or docker_errors:
        st["docker"] = {"installed": policy.installed, "match": docker_match, "id": ids.get(e.docker_slice)}
        st["subids"] = policy.ranges
        if docker_errors:
            st["docker"]["error"] = "; ".join(docker_errors)[:300]
    write_status(st, path)


def _problems(messages) -> None:
    for message in messages:
        print(f"egress-lock: {message}", file=sys.stderr)


def _transaction(e: Egress, run, nft_file: str) -> tuple[list[str], bool]:
    try:
        with open(nft_file, "w", encoding="utf-8") as f:
            f.write(e.render())
        r = run([NFT, "-f", nft_file])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"could not write or load the table ({type(exc).__name__})"], False
    if r.returncode != 0:
        return [f"nft refused the table (exit {r.returncode}): {r.stderr.strip()[:200]}"], False
    js = table_json(e, run)
    if js is None:
        return ["the table is not listed after loading"], False
    return table_diffs(e, js), True


def load(e: Egress, run=_run, cgroot: str = CGROOT, nft_file: str | None = None, status: str | None = None,
         reloaded: int = 0, *, recover_docker: bool = False) -> int:
    nft_file, status = nft_file or e.nft_file, status or e.status
    os.makedirs(os.path.dirname(nft_file), exist_ok=True)
    # The timer, service and installer share a single nft input. Serialise updates and guard checks.
    with open(f"{nft_file}.lock", "a", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _load(e, run, cgroot, nft_file, status, reloaded, recover_docker)


def _load(e: Egress, run, cgroot: str, nft_file: str, status: str, reloaded: int, recover_docker: bool) -> int:
    policy = _policy(e)
    base = e._variant(docker=False, subids=policy.ranges) if e.docker else e
    problems = start_slices(e, run)
    docker_errors = policy.problems
    use_docker = e.docker and policy.installed and not docker_errors
    if use_docker:
        docker_errors.extend(_systemctl(run, "start", e.docker_slice))
    ids = live_ids(base, cgroot)
    if e.site is not None and (e.docker or policy.installed):
        ids[e.docker_slice] = _cgroup_id(cgroot, e.docker_slice)
        if use_docker and ids[e.docker_slice] is None:
            docker_errors.append(f"cgroup {e.docker_slice} is missing")
    missing = [p for p in base.expected() if ids[p] is None]
    if missing:
        problems.append(f"cgroup(s) missing: {', '.join(missing)}")
    if problems:
        # Don't replace a working table with one that would miss the manager's units.
        docker_errors.extend(_drain(e, run, cgroot))
        _problems(problems + docker_errors)
        _report(e, policy, status, ids, reloaded, table=table_json(e, run) is not None, match=False,
                docker_errors=docker_errors, error="load")
        return 1

    if use_docker and not docker_errors:
        full = e._variant(docker=True, subids=policy.ranges)
        diffs, _ = _transaction(full, run, nft_file)
        if not diffs:
            if recover_docker:
                docker_errors.extend(_recover(e, run))
            _problems(docker_errors)
            _report(e, policy, status, ids, reloaded, table=True, match=True, docker_match=True,
                    docker_errors=docker_errors)
            return int(bool(docker_errors))
        docker_errors.extend(f"Docker table did not take: {d}" for d in diffs)

    # Falling back must not unrestrict a populated slice, including a half-install or recent uninstall.
    guard = _drain(e, run, cgroot)
    if guard:
        docker_errors.extend(guard)
        _problems(docker_errors)
        _report(e, policy, status, ids, reloaded, table=table_json(e, run) is not None, match=False,
                docker_errors=docker_errors, error="load")
        return 1
    diffs, listed = _transaction(base, run, nft_file)
    # An already-approved start can race the swap. Base read-back prevents new starts; recheck now.
    docker_errors.extend(_drain(e, run, cgroot))
    _problems(docker_errors + diffs)
    _report(e, policy, status, ids, reloaded, table=listed or table_json(e, run) is not None, match=not diffs,
            docker_errors=docker_errors, error="nft" if diffs else None)
    if not diffs and not docker_errors:
        print(f"egress-lock: table {e.table} loaded")
        return 0
    return 1


def verify(e: Egress, run=_run, cgroot: str = CGROOT, nft_file: str | None = None, status: str | None = None,
           send=None) -> int:
    nft_file, status = nft_file or e.nft_file, status or e.status
    policy = _policy(e)
    docker = e.docker and policy.installed
    want = e._variant(docker=docker, subids=policy.ranges) if e.docker else e
    ids = live_ids(want, cgroot)
    old = read_status(status) or {}
    n = old.get("reloaded") if type(old.get("reloaded")) is int else 0
    js = table_json(e, run)
    if ids[e.manager] is None:
        # The manager's loader is started when the manager returns. A system slice, unlike its manager,
        # can still have processes now; don't claim that they're protected or leave them running.
        errors = policy.problems + _drain(e, run, cgroot)
        _problems(errors)
        _report(e, policy, status, ids, n, table=js is not None, match=not errors, docker_errors=errors)
        return int(bool(errors))
    diffs = ["the table is not loaded"] if js is None else table_diffs(want, js)
    diffs.extend(f"cgroup {p} is missing" for p, inode in ids.items() if inode is None)
    diffs.extend(policy.problems)
    if not docker and _slice_populated(e, cgroot):
        diffs.append(f"{e.docker_slice} is populated without a Docker policy")
    if not diffs:
        prev_docker = _dict(old.get("docker"))
        # A prior recovery problem can be retried without touching a matching table.
        errors = _recover(e, run) if docker and prev_docker.get("match") and prev_docker.get("error") else []
        _report(e, policy, status, ids, n, table=True, match=True, docker_match=docker, docker_errors=errors)
        _problems(errors)
        return int(bool(errors))
    _problems(f"{d}; reloading" for d in diffs)
    rc = load(e, run, cgroot, nft_file, status, reloaded=n + 1, recover_docker=docker)
    if send is None:
        from alert.sender import send_alert as send
    try:
        send({"kind": "check", "unit": e.verify_unit,
              "counts": {"egress_reloaded": 1, "egress_reload_failed": int(rc != 0)}})
    except OSError as exc:
        print(f"egress-lock: alert not sent ({type(exc).__name__})", file=sys.stderr)
    return rc


def require_docker(e: Egress, run=_run, cgroot: str = CGROOT) -> int:
    """Read-only startup gate: a clean install, live cgroups and the exact loaded table are required."""
    policy = _policy(e)
    reasons = policy.problems
    if not e.docker:
        reasons.append("Docker is not enabled in site.toml")
    elif not policy.installed:
        reasons.append("the Docker unit and slice are not installed")
    else:
        full = e._variant(docker=True, subids=policy.ranges)
        before = live_ids(full, cgroot)
        js = table_json(e, run)
        reasons.extend(["the table is not loaded"] if js is None else table_diffs(full, js))
        for path, inode in live_ids(full, cgroot).items():
            if inode is None:
                reasons.append(f"cgroup {path} is missing")
            elif inode != before[path]:
                reasons.append(f"cgroup {path} changed during verification")
    _problems(reasons)
    return int(bool(reasons))


def delete(e: Egress, run=_run, cgroot: str = CGROOT) -> int:
    if _installed(e) or _slice_populated(e, cgroot):
        _problems(["refusing to remove egress protection; undo the Docker install and empty its slice first"])
        return 1
    if table_json(e, run) is None:
        print(f"egress-lock: no table {e.table}")
        return 0
    r = run([NFT, "delete", "table", FAMILY, e.table])
    print(f"egress-lock: table {e.table} deleted" if r.returncode == 0 else f"egress-lock: delete failed ({r.returncode})")
    return int(r.returncode != 0)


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
    docker = _dict(st.get("docker"))
    if docker.get("installed") and not docker.get("match"):
        out.append("egress: the Docker slice is installed but its rule is not verified")
    if docker.get("error"):
        out.append(f"egress: Docker policy: {docker['error']}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="operator_egress")
    ap.add_argument("cmd", choices=("load", "verify", "require-docker", "delete", "render", "status"))
    ap.add_argument("--recover-docker", action="store_true", help="queue an enabled Docker daemon after loading")
    a = ap.parse_args(argv)
    if a.recover_docker and a.cmd != "load":
        ap.error("--recover-docker requires load")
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
        return load(e, recover_docker=a.recover_docker)
    if a.cmd == "verify":
        return verify(e)
    if a.cmd == "require-docker":
        return require_docker(e)
    return delete(e)

if __name__ == "__main__":
    sys.exit(main())
