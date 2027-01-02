"""Job-class manifest. One TOML file per class: jobs/<class>/job.toml,
installed as /etc/i17/jobs/<class>.toml.

Policy keys on the CLASS (sub = spiffe://homebox/job/<class>), never on the uid.
Validation is strict: unknown keys are errors, so a typo cannot silently widen or drop a limit.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from typing import Any

from common import config, doors, paths, request_rules, tiers
from common.httpmini import HttpError
from manifest.keys import SANDBOX_KEYS, TOP_KEYS



# Known site-backed attributes, computed only when requested. Import-time introspection
# (including dataclasses resolving annotations) must not load the site.
_SITE_VALUES = {
    "UID_MIN": lambda s: s.uid_min,
    "UID_MAX": lambda s: s.uid_max,
    # The operator's home may only supply read-only binds.
    "AGENT_HOME": lambda s: s.operator_home.rstrip("/"),
    # Queues consumed by the operator's own user units, not by a job class.
    "AGENT_QUEUES": lambda s: (s.operator,),
    "FORBIDDEN_BIND_PREFIXES": lambda s: s.forbidden_binds,
    "ALLOWED_BIND_PREFIXES": lambda s: ("/srv/pub/", "/srv/queue/", "/usr/local/"),
    "JOB_CODE_DIRS": lambda s: tuple(d.rstrip("/") + "/" for d in s.data["operator"]["job_code_dirs"]),
    "RAW_CREDENTIALS": lambda s: dict(s.v("credentials", "raw")),
    # Classes with CAP_DAC_READ_SEARCH may run only root-owned framework code.
    "READ_EVERYTHING_CLASSES": lambda s: tuple(s.v("classes", "read_everything")),
    "READ_EVERYTHING_CODE_PREFIX": lambda s: s.fw_lib + "/",
    "UNIT_RESULT_USERS": lambda s: (s.operator,),
    "QUEUE_NAMES": lambda s: dict(s.v("classes", "queue_names")),
    "STATE_BINDS": lambda s: {c: tuple(v) for c, v in s.v("classes", "state_binds").items()},
    "PY": lambda s: s.python,
    "PREFIX": lambda s: s.prefix,
}


def _v(name: str):
    return _SITE_VALUES[name](config.site())


def __getattr__(name: str):
    if name not in _SITE_VALUES:
        raise AttributeError(f"manifest.schema has no {name}")
    return _v(name)


CLASS_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
HELPER_RE = re.compile(r"^[a-z][a-z0-9-]{0,20}$")
ONCAL_RE = re.compile(r"^[A-Za-z0-9*:,./ ~-]{1,80}$")
ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]*$")
CODE_ROOT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)*")
CODE_ROOTS_MAX = 16
SPAN_RE = re.compile(r"^[0-9]{1,6}(ms|s|min|h|d)$")   # systemd time span, one unit (AccuracySec=)
READER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# Legacy journal reader names are syntax-only; class enrollment does not grant a journal socket.
JOURNAL_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,126}\.(service|timer|socket|path|scope)$")
PATH_TRIGGER_PREFIX = "/srv/pub/"
QUEUE_START_GLOBS = {"uuid": "[0-9a-f]???????-????-????-????-???????????[0-9a-f]", "json": "*.json"}


class ManifestError(Exception):
    pass


def _check_keys(d: dict, allowed: set[str], where: str) -> None:
    if not isinstance(d, dict):
        raise ManifestError(f"{where}: expected a table")
    extra = set(d) - allowed
    if extra:
        raise ManifestError(f"{where}: unknown key(s) {sorted(extra)}")


def _req(d: dict, key: str, typ, where: str):
    if key not in d:
        raise ManifestError(f"{where}: missing {key}")
    v = d[key]
    if not isinstance(v, typ) or (typ is int and isinstance(v, bool)):
        raise ManifestError(f"{where}.{key}: expected {getattr(typ, '__name__', typ)}")
    return v


def _opt(d: dict, key: str, typ, default, where: str):
    if key not in d:
        return default
    return _req(d, key, typ, where)


def check_keys(d: dict, allowed: set[str], where: str) -> None:
    """For site adapters and plugins: refuse unknown keys (ManifestError)."""
    _check_keys(d, allowed, where)


def req(d: dict, key: str, typ, where: str):
    """For site adapters and plugins: a required key of this type (ManifestError)."""
    return _req(d, key, typ, where)


def opt(d: dict, key: str, typ, default, where: str):
    """For site adapters and plugins: an optional key of this type (ManifestError)."""
    return _opt(d, key, typ, default, where)


def _strlist(d: dict, key: str, where: str, pattern: re.Pattern | None = None, default=()) -> list[str]:
    v = d.get(key, list(default))
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ManifestError(f"{where}.{key}: expected a list of strings")
    if pattern:
        for x in v:
            if not pattern.fullmatch(x):
                raise ManifestError(f"{where}.{key}: bad value {x!r}")
    if len(set(v)) != len(v):
        raise ManifestError(f"{where}.{key}: duplicates")
    return list(v)


def strlist(d: dict, key: str, where: str, pattern: "re.Pattern | None" = None, default=()) -> list[str]:
    """For site adapters and plugins: a list of strings, each matching pattern, no duplicates (ManifestError)."""
    return _strlist(d, key, where, pattern, default)


@dataclass
class Manifest:
    job_class: str
    uid: int
    description: str
    command: list[str]
    helpers: dict[str, list[str]]  # helper name -> command; unit i17-job-<class>-<name>.service
    on_calendar: list[str]
    persistent: bool
    accuracy_sec: str
    on_boot_sec: str          # monotonic timer: OnBootSec=, "" = none
    on_unit_active_sec: str   # OnUnitActiveSec=, "" = none
    helper_schedules: dict[str, dict]  # helper name -> {"on_calendar", "persistent", "accuracy_sec"}
    enabled: bool
    ttl: int
    max_lifetime: int
    runtime_max_sec: int
    private_network: bool
    ip_address_allow: list[str]
    read_everything: bool
    idle_priority: bool
    bind_read_only: list[str]
    bind_read_write: list[str]
    reads_pub: list[str]
    publishes: bool
    pub_readers: list[str]
    journal_units: list[str]
    unit_results: list[str]
    consumes_queue: bool
    submits_to: list[str]
    routes: dict[str, dict]
    requests_per_minute: int
    max_connections: int
    llm_tokens_per_hour: int
    raw_credentials: list[str]
    environment: dict[str, str]
    stop_post: list[str] = field(default_factory=list)   # ExecStopPost= of the main unit
    forward: dict = field(default_factory=dict)   # long-running services: name -> {"to", "allow", "name"} (sandbox.forward)
    service: dict | None = None   # long-running services: a long-running class ([service]): restart_sec, heartbeat_sec, start limits
    path_changed: list[str] = field(default_factory=list)
    test_without: list[str] = field(default_factory=list)
    test_rows: dict[str, list[str]] = field(default_factory=dict)
    queue_trigger: str = ""
    queue_start: str = ""
    # a helper systemd starts after EVERY run of the main unit (OnSuccess= and OnFailure=). The helper is its own unit,
    # so the mint gives it its own token; an ExecStopPost= behind the bridge gets none (the mint is asked only while a
    # unit is starting) and fails every run with 78/CONFIG.
    after_run: str = ""
    # [sandbox.hardening_opt_out] name -> reason; names from HARDENING_OPT_OUTS (generate.EXTRA_HARDENING)
    hardening_opt_out: dict = field(default_factory=dict)
    agent: dict | None = None   # [agent]: deterministic job or model runner
    rotating_credential: str = ""   # [credentials] rotating in site.toml, not a grant in the manifest
    source: str = ""
    raw: dict = field(default_factory=dict, repr=False)
    source_text: str = field(default="", repr=False)
    code_roots: list[str] = field(default_factory=list)   # release-relative files and directories
    private_code: str = ""   # the class's configured private part, if a code root uses it
    monitor: dict | None = None   # [monitor]: how a watcher outside Item 17 checks the class (_monitor)
    site_managed: bool = False   # only the site's private installer may provision this class

    def require_core_generation(self) -> None:
        if self.site_managed:
            raise ManifestError(f"{self.job_class}: site-managed class; use the site's root-owned private installer "
                                "instead of native class generation or changes")

    # ---- derived names
    @property
    def user(self) -> str:
        return f"job-{self.job_class}"

    @property
    def unit(self) -> str:
        return f"{_v('PREFIX')}-job-{self.job_class}.service"

    @property
    def units(self) -> list[str]:
        return [self.unit] + [f"{_v('PREFIX')}-job-{self.job_class}-{h}.service" for h in self.helpers]

    @property
    def shell_unit(self) -> str:
        """Transient unit `jobctl shell` creates (only root can create system units); the mint accepts it."""
        return f"{_v('PREFIX')}-job-{self.job_class}-shell.service"

    @property
    def timer(self) -> str | None:
        return f"{_v('PREFIX')}-job-{self.job_class}.timer" if (self.on_calendar or self.on_boot_sec) else None

    def helper_timer(self, helper: str) -> str | None:
        return f"{_v('PREFIX')}-job-{self.job_class}-{helper}.timer" if helper in self.helper_schedules else None

    @property
    def timers(self) -> list[str]:
        """Every timer of the class: the main unit's, then one per scheduled helper (sorted)."""
        out = [self.timer] if self.timer else []
        return out + [f"{_v('PREFIX')}-job-{self.job_class}-{h}.timer" for h in sorted(self.helper_schedules)]

    @property
    def long_running(self) -> bool:
        """an always-on service (a chat bot, an editor, a panel server), no timer."""
        return self.service is not None

    @property
    def heartbeat(self) -> str:
        return f"{self.state_dir}/heartbeat"

    @property
    def path_unit(self) -> str | None:
        return f"{_v('PREFIX')}-job-{self.job_class}.path" if self.path_changed or self.queue_start else None

    @property
    def after_run_unit(self) -> str | None:
        """<prefix>-job-<class>-<helper>.service for after_run (started by systemd after each run of the main unit)."""
        return f"{_v('PREFIX')}-job-{self.job_class}-{self.after_run}.service" if self.after_run else None

    @property
    def queue_path_unit(self) -> str | None:
        """The path unit for schedule.queue_trigger, which starts the main command or a helper."""
        if not self.queue_trigger:
            return None
        return self.queue_target_unit.removesuffix(".service") + ".path"

    @property
    def relay_units(self) -> list[str]:
        """The socket and relay units of service.ingress and sandbox.forward."""
        names = [f"in-{n}" for n in (self.service or {}).get("ingress", {})] + [f"fwd-{n}" for n in self.forward]
        return [f"{_v('PREFIX')}-job-{self.job_class}-{n}{kind}" for n in names for kind in (".socket", ".service")]

    @property
    def queue_target_unit(self) -> str:
        if self.queue_trigger == "@main":
            return self.unit
        return f"{_v('PREFIX')}-job-{self.job_class}-{self.queue_trigger}.service"

    @property
    def sub(self) -> str:
        from common import tokens
        return tokens.sub_prefix() + self.job_class

    @property
    def state_dir(self) -> str:
        return f"/var/lib/{self.job_class}/state"

    @property
    def queue_name(self) -> str:
        """The name of the class's own queue folder /srv/queue/<name> and group q-<name>: the class name, unless
        [classes] queue_names gives it another (a class that took over a queue its writers already submit to, such as
        the operator's own queue)."""
        return _v("QUEUE_NAMES").get(self.job_class, self.job_class)

    @property
    def home_dir(self) -> str:
        return f"/var/lib/{self.job_class}/home"

    @property
    def scope(self) -> list[str]:
        return sorted(self.routes)

    def tctx(self) -> dict:
        """Per-door row selection, opaque adapter parameters and the job's own request rules for a normal run."""
        return {name: {"rows": r.get("rows"), "params": {k: v for k, v in r.items() if k not in ("rows", "rules")},
                       "rules": r.get("rules", {})}
                for name, r in self.routes.items()}

    @property
    def test_unit(self) -> str:
        return f"{_v('PREFIX')}-job-{self.job_class}-test.service"

    def scope_for(self, unit: str) -> list[str]:
        """The token scope for one of the class's units: the TEST unit loses the routes in test_without."""
        if unit == self.test_unit and self.test_without:
            return [s for s in self.scope if s not in self.test_without]
        return self.scope

    def tctx_for(self, unit: str) -> dict:
        t = self.tctx()
        if unit == self.test_unit:
            for name in self.test_without:
                del t[name]
            for name, rows in self.test_rows.items():
                t[name]["rows"] = rows
        return t


def narrow_rules(door: dict | None, job, auth, max_body: int) -> dict:
    """The rules a job file sets for a door row, with everything it leaves out filled in from the door's rules.

    Raises RuleError when they allow more than the door does or name something the door does not list. Whether one
    `match` allows more than another is only compared by length, so a request has to pass the door's own rules too.
    """
    if door is None:
        raise request_rules.RuleError("the door has no rules for this row, so a job cannot narrow them")
    if not isinstance(job, dict):
        raise request_rules.RuleError("expected a table")
    if "show" in job:
        raise request_rules.RuleError("show: only the door file can set what the approval card shows")
    kind, body = request_rules._kind(door), job.get("body", door.get("body"))
    if "body" in job and (not body or request_rules._kind(job) != kind or kind is None and body != door.get("body")):
        raise request_rules.RuleError("body: expected the same kind of body as in the door")
    if kind in request_rules.CALLS and isinstance(body[kind], dict):
        names, inner = request_rules.CALLS[kind]
        body = {kind: {**{k: v for k, v in door["body"][kind].items() if k != inner}, **body[kind]}}
    request_rules.validate({**job, "body": body} if body is not None else job, auth, max_body)
    out = {**door, **job}
    if request_rules.max_bytes(out) > request_rules.max_bytes(door):
        raise request_rules.RuleError(f"max_bytes: the door allows {request_rules.max_bytes(door)}")
    for part in ("query", "headers"):
        given, listed = job.get(part, {}), door.get(part, {})
        if given == "any" != listed:
            raise request_rules.RuleError(f"{part}: allows more than the door")
        if part in job and listed != "any":
            out[part] = _narrow_fields(listed, given, part, text=True)
    if "body" not in job or kind is None:
        return out
    given, listed = body[kind], door["body"][kind]
    if kind == "json":
        given = _narrow_value(listed, given, "body")
    elif kind == "graphql":
        (operation, fields), = given.items()
        _listed(fields, listed.get(operation, ()), f"body.graphql.{operation}")
    else:
        for flag in ("handshake", "answers"):
            if flag in given and flag not in listed:
                raise request_rules.RuleError(f"body.{kind}.{flag}: the door does not allow it")
        _listed(given.get(names, ()), listed.get(names, ()), f"body.{kind}.{names}")
        rules = {name: rule for name, rule in listed.get(inner, {}).items() if name in given.get(names, ())}
        for name, rule in given.get(inner, {}).items():
            rules[name] = _narrow_value(rules.get(name, {"any": True}), rule, f"body.{kind}.{inner}.{name}")
        given = {**given, inner: rules}
    return {**out, "body": {kind: given}}


def _listed(names, listed, where: str) -> None:
    if unknown := set(names) - set(listed):
        raise request_rules.RuleError(f"{where}: the door does not list {min(unknown)!r}")


def _narrow_fields(door: dict, job: dict, where: str, *, text: bool = False) -> dict:
    _listed(job, door, where)
    out = dict(door)
    for name, rule in job.items():
        if "optional" in rule and "optional" not in door[name]:
            raise request_rules.RuleError(f"{where}.{name}.optional: the door requires this field")
        out[name] = _narrow_value(door[name], rule, f"{where}.{name}", text=text)
    return out


def _narrow_value(door: dict, job: dict, where: str, *, text: bool = False) -> dict:
    kind = next(k for k in request_rules.VALUES if k in job)
    if "any" in door:
        return job
    if kind == "in":
        ready = request_rules._ready(door)
        for value in job["in"]:
            try:
                request_rules._check_value(ready, value, where, text=text)
            except HttpError:
                raise request_rules.RuleError(f"{where}.in: the door does not allow {value!r}") from None
        return job
    if kind == "fields" and kind in door and ("more" in door or "more" not in job):
        # Not the door's `optional`: a field the job names is required unless the job says so too.
        more = {"more": True} if "more" in door else {}
        return {**more, **job, "fields": _narrow_fields(door["fields"], job["fields"], where)}
    if kind == "list" and kind in door and _range_fits(job["size"], door["size"]):
        return {**job, "list": _narrow_value(door["list"], job["list"], f"{where}[]")}
    if kind == "int" and kind in door and _range_fits(job["int"], door["int"]):
        return job
    if (kind == "match" and door.keys() & {"match", "text"} or kind == "text" and kind in door) and \
            _range_fits(_lengths(job), _lengths(door)):
        return job
    raise request_rules.RuleError(f"{where}: {kind} allows more than the door or is another kind of value")


def _range_fits(inner, outer) -> bool:
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def _lengths(rule: dict) -> tuple[int, int]:
    """The shortest and the longest text a `text` or `match` accepts."""
    if "text" in rule:
        return 1, rule["text"]
    parts = [(int(part[1] or 1), int(part[2] or part[1] or 1)) for part in request_rules.PART.finditer(rule["match"])]
    return sum(low for low, _ in parts), sum(high for _, high in parts)


def door_context(manifest: Manifest, unit: str, catalog: dict[str, doors.Door]) -> dict:
    """Bind the unit's grant to current installed door rows, or refuse the manifest."""
    context = manifest.tctx_for(unit)
    for name, grant in context.items():
        door = catalog.get(name)
        if door is None:
            raise ManifestError(f"{manifest.job_class}: door {name!r} is not installed")
        try:
            selected = door.allowed_rows(manifest.job_class, grant["rows"])
        except doors.DoorError as exc:
            raise ManifestError(f"{manifest.job_class}: {exc}") from exc
        if not selected:
            raise ManifestError(f"{manifest.job_class}: no allowed rows for door {name!r}")
        grant["rows"] = [row.id for row in selected]
        where = f"{manifest.job_class}: routes.{name}.rules"
        # TEST can have fewer rows than the run that the rules are written for.
        if unit != manifest.test_unit and (unknown := grant["rules"].keys() - set(grant["rows"])):
            raise ManifestError(f"{where}: {min(unknown)} is not a row of this job")
        for row in selected:
            if row.id in grant["rules"]:
                try:
                    narrow_rules(row.rules, grant["rules"][row.id], door.auth, door.max_body)
                except request_rules.RuleError as exc:
                    raise ManifestError(f"{where}.{row.id}: {exc}") from None
    return context


def _route(name: str, d: dict, where: str) -> dict:
    if not doors.NAME_RE.fullmatch(name):
        raise ManifestError(f"{where}: invalid door name")
    if not isinstance(d, dict):
        raise ManifestError(f"{where}: expected a table")
    if not isinstance(d.get("rules", {}), dict):
        raise ManifestError(f"{where}.rules: expected a table of row IDs")
    out = dict(d)
    if "rows" in out:
        out["rows"] = _strlist(out, "rows", where, tiers.ID_RE)
        if not out["rows"]:
            raise ManifestError(f"{where}.rows: expected a nonempty list")
    try:
        json.dumps(out, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ManifestError(f"{where}: door params must be representable in a JSON pass") from exc
    return out


def _timer_fields(d: dict, where: str) -> dict:
    """on_calendar, persistent (default true, the design), accuracy_sec (default empty = systemd's 1min), and the
    monotonic pair on_boot_sec / on_unit_active_sec (a job that runs every few minutes, counted from its last
    start, as an hourly watch timer does). OnUnitActiveSec= alone never fires after an enable
    (the unit was never active), so it needs on_boot_sec too. Persistent= only applies to on_calendar."""
    on_cal = _strlist(d, "on_calendar", where, ONCAL_RE)
    persistent = _opt(d, "persistent", bool, True, where)
    accuracy = _opt(d, "accuracy_sec", str, "", where)
    if accuracy and not SPAN_RE.fullmatch(accuracy):
        raise ManifestError(f"{where}.accuracy_sec: a span like 1s, 15s or 1min")
    boot = _opt(d, "on_boot_sec", str, "", where)
    active = _opt(d, "on_unit_active_sec", str, "", where)
    for k, v in (("on_boot_sec", boot), ("on_unit_active_sec", active)):
        if v and not SPAN_RE.fullmatch(v):
            raise ManifestError(f"{where}.{k}: a span like 2min or 90s")
    if active and not boot:
        raise ManifestError(f"{where}.on_unit_active_sec: needs on_boot_sec (it never fires after an enable alone)")
    if active and _span_seconds(active) < 60:
        raise ManifestError(f"{where}.on_unit_active_sec: at least 1min")
    if "persistent" in d and not on_cal:
        raise ManifestError(f"{where}.persistent: persistent/accuracy_sec need on_calendar (Persistent= only applies to it)")
    if (accuracy or not persistent) and not (on_cal or boot) and where.endswith(".schedule"):
        raise ManifestError(f"{where}: persistent/accuracy_sec need on_calendar or on_boot_sec")
    return {"on_calendar": on_cal, "persistent": persistent, "accuracy_sec": accuracy,
            "on_boot_sec": boot, "on_unit_active_sec": active}


def _span_seconds(span: str) -> float:
    m = re.fullmatch(r"([0-9]+)(ms|s|min|h|d)", span)
    n, u = int(m.group(1)), m.group(2)
    return n * {"ms": 0.001, "s": 1, "min": 60, "h": 3600, "d": 86400}[u]


# The default hardening a manifest may drop, each only with a reason ([sandbox.hardening_opt_out]); the generator's
# base list (generate.HARDENING) can never be dropped. Kept equal to generate.EXTRA_HARDENING (a test).
HARDENING_OPT_OUTS = ("PrivateIPC", "MemoryDenyWriteExecute", "SystemCallFilterPrivileged", "SystemCallFilterResources",
                      "LimitCORE", "NoExecPaths", "IPAddressDeny")
OPT_OUT_REASON_MIN, OPT_OUT_REASON_MAX = 20, 300
SERVICE_KEYS = {"restart_sec", "heartbeat_sec", "start_limit_burst", "start_limit_interval_sec", "stop_timeout_sec",
                "recycle_grace_sec", "ingress"}
# long-running services: names of ingress listeners and egress forwarders (unit names i17-job-<class>-in-<name> / -fwd-<name>)
PORT_NAME_RE = re.compile(r"^[a-z][a-z0-9]{0,15}$")
ADDR_PORT_RE = re.compile(r"^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$")
NAME_PORT_RE = re.compile(r"^((?:[a-z0-9-]+\.)+[a-z]{2,63}):([0-9]{1,5})$")
# a forwarder's allow list may never reach these (loopback, this-host, the other private ranges, link-local); a LAN
# target allows exactly its own address. A tailnet target passes only when lan_cidrs lists that one address (_forward).
TAILNET = ipaddress.ip_network("100.64.0.0/10")
NOT_FIXED_UPSTREAM = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "0.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "100.64.0.0/10", "169.254.0.0/16", "::1/128",
    "fe80::/10", "fc00::/7"))
CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/[0-9]{1,3}$|^[0-9.]+$")


def _ingress(d, where: str) -> dict:
    """[service] ingress = {name = "127.0.0.1:8090", ...}: a host-side socket unit listens there and
    systemd-socket-proxyd (its own dynamic user) relays each connection to the class's Unix socket
    /run/i17-job-<class>/<name>.sock. The class itself keeps PrivateNetwork=yes: nothing on the host's loopback
    (an egress proxy, the review proxy, the adapters) is reachable from it, which an IPAddressAllow=127.0.0.1 exception would
    not give. Addresses: 127.0.0.1 or a VPN address (100.64.0.0/10)."""
    if not isinstance(d, dict) or len(d) > 4:
        raise ManifestError(f"{where}: a table name -> address, at most 4")
    for n, a in d.items():
        if not PORT_NAME_RE.fullmatch(n) or not isinstance(a, str):
            raise ManifestError(f"{where}: bad entry {n!r}")
        m = ADDR_PORT_RE.fullmatch(a)
        if not m or not 10 <= int(m.group(2)) <= 65535 or not config.site().ingress_ok(m.group(1)):
            raise ManifestError(f"{where}.{n}: 127.0.0.1:<port> or another address in [network] ingress_cidrs "
                                f"({', '.join(config.site().v('network', 'ingress_cidrs'))}) with a port")
    return dict(sorted(d.items()))


def _forward(d, where: str) -> dict:
    """[sandbox.forward.<name>] to = "host:port", allow = [CIDRs]: ONE fixed upstream the class reaches through the
    Unix socket /run/i17-fwd/<class>-<name>.sock (socket unit, SocketUser=job-<class>, 0600), relayed by
    systemd-socket-proxyd as a dynamic user whose IPAddressAllow= is `allow` (plus 127.0.0.53 for its own name
    lookup when `to` is a name). TLS stays end to end in the class (SNI and certificate = the host name)."""
    if not isinstance(d, dict) or len(d) > 4:
        raise ManifestError(f"{where}: a table of forwarders, at most 4")
    out = {}
    for n, f in d.items():
        w = f"{where}.{n}"
        if not PORT_NAME_RE.fullmatch(n) or not isinstance(f, dict):
            raise ManifestError(f"{w}: bad forwarder")
        _check_keys(f, {"to", "allow"}, w)
        to = _req(f, "to", str, w)
        lan = ADDR_PORT_RE.fullmatch(to)
        named = NAME_PORT_RE.fullmatch(to)
        m = lan if lan and config.site().lan_ok(lan.group(1)) else named
        if not m or not 10 <= int(m.group(2)) <= 65535:
            raise ManifestError(f"{w}.to: <LAN address in [network] lan_cidrs>:<port> or <exact host name>:<port>")
        lan_addr = m.group(1) if m is lan else None
        allow = _strlist(f, "allow", w, CIDR_RE)
        if not allow or len(allow) > 32:
            raise ManifestError(f"{w}.allow: 1..32 addresses or CIDRs")
        if lan_addr and allow != [lan_addr]:
            raise ManifestError(f"{w}.allow: a LAN target allows exactly its own address")
        for a in allow:
            try:
                net = ipaddress.ip_network(a, strict=False)
            except ValueError:
                raise ManifestError(f"{w}.allow: {a} is not an address or CIDR") from None
            # lan_cidrs must name the address itself: a wider range there does not open the tailnet
            listed = lan_addr and net.subnet_of(TAILNET) and net in map(
                ipaddress.ip_network, config.site().v("network", "lan_cidrs"))
            if net.prefixlen == 0 or not listed and any(
                    net.version == bad.version and net.overlaps(bad) for bad in NOT_FIXED_UPSTREAM):
                raise ManifestError(f"{w}.allow: {a} is not a fixed upstream")
            if net.prefixlen < (16 if net.version == 4 else 29):
                raise ManifestError(f"{w}.allow: {a} is too wide")
        out[n] = {"to": to, "allow": allow, "name": lan_addr is None}
    return dict(sorted(out.items()))


def _service(d, w: str) -> dict | None:
    """[service] makes the class an always-on unit (Restart=always, RestartMode=direct, no timer). The bridge
    recycles it (clean exit 0, then a restart with a fresh run token) before its refresh chain reaches
    token.max_lifetime_seconds; RuntimeMaxSec = that + 15 min is only the backstop. heartbeat_sec: the job touches
    $I17_HEARTBEAT at least this often while healthy (the install's health probe and gw doctor read it)."""
    if d is None:
        return None
    where = f"{w}.service"
    if not isinstance(d, dict):
        raise ManifestError(f"{where}: expected a table")
    _check_keys(d, SERVICE_KEYS, where)
    out = {"restart_sec": _opt(d, "restart_sec", int, 30, where),
           "heartbeat_sec": _req(d, "heartbeat_sec", int, where),
           "start_limit_burst": _opt(d, "start_limit_burst", int, 5, where),
           "start_limit_interval_sec": _opt(d, "start_limit_interval_sec", int, 900, where),
           "stop_timeout_sec": _opt(d, "stop_timeout_sec", int, 30, where),
           # how long the bridge's recycle waits after SIGTERM before SIGKILL: a job finishing a command (a bot)
           # asks for more; it stays well inside the recycle margin (20 min before the chain ends)
           "recycle_grace_sec": _opt(d, "recycle_grace_sec", int, 25, where)}
    if not 5 <= out["restart_sec"] <= 600:
        raise ManifestError(f"{where}.restart_sec: 5..600")
    if not 30 <= out["heartbeat_sec"] <= 3600:
        raise ManifestError(f"{where}.heartbeat_sec: 30..3600")
    if not 1 <= out["start_limit_burst"] <= 20:
        raise ManifestError(f"{where}.start_limit_burst: 1..20")
    if not 60 <= out["start_limit_interval_sec"] <= 86400:
        raise ManifestError(f"{where}.start_limit_interval_sec: 60..86400")
    if out["start_limit_burst"] * out["restart_sec"] >= out["start_limit_interval_sec"]:
        raise ManifestError(f"{where}: start_limit_burst x restart_sec must stay under start_limit_interval_sec, or a "
                            "crash loop never reaches the limit (and never alerts)")
    if not 5 <= out["stop_timeout_sec"] <= 300:
        raise ManifestError(f"{where}.stop_timeout_sec: 5..300")
    if not 5 <= out["recycle_grace_sec"] <= 900:
        raise ManifestError(f"{where}.recycle_grace_sec: 5..900")
    out["ingress"] = _ingress(d.get("ingress", {}), f"{where}.ingress")
    return out


MONITOR_KINDS = ("success_within", "heartbeat_within", "url", "none")
MONITOR_URL_RE = re.compile(r"^https?://[a-z0-9.-]+(:[0-9]{2,5})?/[A-Za-z0-9._~/-]*$")


def _monitor_span(d: dict, key: str, where: str, low: int, high: int) -> int:
    v = _req(d, key, str, where)
    sec = int(_span_seconds(v)) if SPAN_RE.fullmatch(v) else 0
    if not low <= sec <= high:
        raise ManifestError(f"{where}.{key}: a span like 26h or 15min, {low // 60} min to {high // 86400} d")
    return sec


def _monitor(d, w: str, *, timer: bool, service: dict | None, helper_schedules: dict) -> dict | None:
    """[monitor] tells a watcher how the class is checked; Item 17 validates it and does not watch anything itself.
    Exactly one of MONITOR_KINDS, spans in seconds; helpers.<name> = the longest time a scheduled helper may go
    without a success."""
    if d is None:
        return None
    where = f"{w}.monitor"
    _check_keys(d, {*MONITOR_KINDS, "helpers"}, where)
    kinds = [k for k in MONITOR_KINDS if k in d]
    if len(kinds) != 1:
        raise ManifestError(f"{where}: exactly one of {', '.join(MONITOR_KINDS)}")
    kind = kinds[0]
    if kind == "success_within":
        if not timer:
            raise ManifestError(f"{where}.success_within: only for a class with a timer (on_calendar or on_boot_sec)")
        value = _monitor_span(d, kind, where, 900, 100 * 86400)
    elif kind == "none":
        value = _req(d, kind, str, where).strip()
        if not value:
            raise ManifestError(f"{where}.none: write the reason nothing watches this class")
    elif service is None:
        raise ManifestError(f"{where}.{kind}: only for an always-on class ([service])")
    elif kind == "heartbeat_within":
        value = _monitor_span(d, kind, where, max(300, 2 * service["heartbeat_sec"]), 86400)
    else:
        value = _req(d, kind, str, where)
        if not MONITOR_URL_RE.fullmatch(value):
            raise ManifestError(f"{where}.url: http(s)://host[:port]/path without a query")
    helpers = _opt(d, "helpers", dict, {}, where)
    for h in helpers:
        if h not in helper_schedules:
            raise ManifestError(f"{where}.helpers.{h}: not a helper with a timer")
    return {"kind": kind, "value": value,
            "helpers": {h: _monitor_span(helpers, h, f"{where}.helpers", 900, 100 * 86400) for h in sorted(helpers)}}


def _no_control_chars(v: Any, path: str) -> None:
    """No string anywhere in a manifest may hold a control character: every value can end up in a
    generated unit file, where a newline would start a new directive (e.g. "\nExecStartPost=...")."""
    if isinstance(v, str):
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in v):
            raise ManifestError(f"{path}: control character (newline, tab, ...) not allowed")
    elif isinstance(v, dict):
        for k, x in v.items():
            _no_control_chars(k, f"{path} key")
            _no_control_chars(x, f"{path}.{k}")
    elif isinstance(v, list):
        for i, x in enumerate(v):
            _no_control_chars(x, f"{path}[{i}]")


def _under_code_prefix(path: str, prefix: str | None = None) -> bool:
    """path names a file under prefix (the root-owned framework tree), as written and once every link is resolved."""
    prefix = prefix or _v('READ_EVERYTHING_CODE_PREFIX')
    # the framework folder itself is a link to the installed version (<fw>.d/<version>): compare resolved with resolved
    real_prefix = os.path.realpath(prefix.rstrip("/")) + "/"
    return (path.startswith("/") and os.path.normpath(path) == path and path.startswith(prefix)
            and os.path.realpath(path).startswith(real_prefix))


def _check_framework_code(argv, where: str) -> None:
    """A class with a privileged capability runs root-owned code in one of two shapes:
    [<python>, "-I", <script under a code tree>, args...] or [<executable under a code tree>, args...]. The code trees
    are the framework and the site's [classes] privileged_code_dir (see check_privileged_code for its owner and modes).
    The script is the program Python runs, never a later argument: -c, -m and other options before it are refused,
    and a path with "..", "." or a link out of the tree is refused."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ManifestError(f"{where}: a non-empty list of strings")
    program = argv[2] if argv[0] == _v('PY') and len(argv) >= 3 else argv[0]
    if "$" in program:
        raise ManifestError(f"{where}: privileged program path must be literal")
    prefixes = [_v('READ_EVERYTHING_CODE_PREFIX')]
    if site_code := config.site().v("classes", "privileged_code_dir"):
        prefixes.append(site_code + "/")
    allowed = " or ".join(prefixes)
    if argv[0] == _v('PY'):
        if len(argv) < 3 or argv[1] != "-I" or not any(_under_code_prefix(argv[2], p) for p in prefixes):
            raise ManifestError(f"{where}: expected [{_v('PY')}, -I, <script under {allowed}>, ...] "
                                f"(root-owned code), not {argv[:3]}")
    elif not any(_under_code_prefix(argv[0], p) for p in prefixes):
        raise ManifestError(f"{where}: expected root-owned code under {allowed}, not {argv[0]}")


def check_privileged_code(m: "Manifest", root: str = "/") -> None:
    """When a privileged class runs code from [classes] privileged_code_dir: that folder, its parents and everything in
    it are real folders and files that belong to root and that no one else can write to."""
    folder = config.site().v("classes", "privileged_code_dir")
    privileged = m.read_everything or m.rotating_credential or (m.agent and not m.private_network)
    if not folder or not privileged or not any(
            _within(a, folder) for argv in (m.command, *m.helpers.values(), m.stop_post) for a in argv):
        return
    owner = 0 if root == "/" else os.geteuid()      # a simulation has no root-owned files

    def check(path: str) -> None:
        st = os.lstat(path)
        if st.st_uid != owner or st.st_mode & 0o022 or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise ManifestError(f"{path}: must be a file or folder (no link) that belongs to root and that no one else "
                                "can write to ([classes] privileged_code_dir)")

    def unreadable(error: OSError) -> None:
        raise error

    try:
        path = root
        check(path)
        for part in folder.strip("/").split("/"):
            path = os.path.join(path, part)
            check(path)
        for base, dirs, files in os.walk(path, onerror=unreadable):
            for name in dirs + files:
                check(os.path.join(base, name))
    except OSError as e:
        raise ManifestError(f"{e.filename}: {e.strerror} ([classes] privileged_code_dir)") from None


def _agent(d, w: str, *, binds_ro, rms, publishes) -> dict:
    where = f"{w}.agent"
    if not isinstance(d, dict):
        raise ManifestError(f"{where}: expected a table")
    engine = _req(d, "engine", str, where)
    if engine == "deterministic":
        _check_keys(d, {"engine"}, where)
        return {"engine": engine}
    if engine == "hermes":
        # Existing site-specific engine configuration is metadata; the manifest's command owns execution.
        _check_keys(d, {"engine", "python", "profile", "model", "dispatch_users"}, where)
        return dict(d)
    if engine not in ("claude", "codex", "watch"):
        raise ManifestError(f"{where}.engine: expected claude, codex, hermes, deterministic or watch")
    keys = {"engine", "brief", "time_limit_sec"}
    if engine != "watch":
        keys.update(("model", "notify"))
    _check_keys(d, keys, where)
    brief = _req(d, "brief", str, where)
    if not ABS_PATH_RE.fullmatch(brief) or brief.startswith("//") or os.path.normpath(brief) != brief:
        raise ManifestError(f"{where}.brief: use an absolute, normalized file path")
    bound = any(brief == b.rstrip("/") or brief.startswith(b.rstrip("/") + "/") for b in binds_ro)
    under_home = brief == _v('AGENT_HOME') or brief.startswith(_v('AGENT_HOME') + "/")
    if not bound and (under_home or not (brief.startswith("/usr/local/") or _under_code_prefix(brief))):
        raise ManifestError(f"{where}.brief: put the file under the framework tree, /usr/local, or a "
                            "sandbox.bind_read_only path (operator home requires a read-only bind)")
    limit = _req(d, "time_limit_sec", int, where)
    if limit < 60 or limit + 120 > rms:
        raise ManifestError(f"{where}.time_limit_sec: at least 60 and at least 120 below sandbox.runtime_max_sec")
    model = _opt(d, "model", str, "", where)
    if model and not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", model):
        raise ManifestError(f"{where}.model: use 1–64 letters, digits, or . _ : - (or leave empty)")
    notify = _opt(d, "notify", bool, False, where)
    if engine == "watch":
        if publishes:
            raise ManifestError(f"{where}: watch jobs cannot publish")
    elif not publishes:
        raise ManifestError(f"{where}: set io.publishes = true for the report")
    return {"engine": engine, "brief": brief, "time_limit_sec": limit, "model": model, "notify": notify}


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/")


def _release_path(value: str, where: str, roots: list[str], store: str, run: str, private_store: str) -> str | None:
    if not value.startswith("/"):
        return None
    # Check both spellings so //, /./ and .. cannot bypass the release path rules.
    normal = os.path.normpath("/" + value.lstrip("/"))
    if not any(_within(p, base) for p in (value, normal) for base in (store, private_store)):
        return normal
    if normal != value:
        raise ManifestError(f"{where}: release path {value!r} is not normalized")
    if not _within(value, run):
        raise ManifestError(f"{where}: use the stable release path {run}, not a store path")
    rel = value[len(run) + 1:]
    if not CODE_ROOT_RE.fullmatch(rel) or not any(_within(rel, root) for root in roots):
        raise ManifestError(f"{where}: {value!r} is not a path inside sandbox.code_roots")
    return normal


def _check_release_paths(m: Manifest, w: str, custom_unit: bool) -> None:
    s = config.site()
    layout = paths.table(s)
    store, run, private_store = (layout[key] for key in ("JOBS_STORE", "JOBS_RUN", "JOBS_PRIVATE_STORE"))
    enabled = s.v("jobs_store", "enabled")
    if m.code_roots:
        if not enabled:
            raise ManifestError(f"{w}.sandbox.code_roots: requires [jobs_store] enabled = true")
        if m.read_everything or custom_unit:
            raise ManifestError(f"{w}.sandbox.code_roots: requires a standard job sandbox without read_everything")
        if "test" not in m.helpers:
            raise ManifestError(f"{w}.sandbox.code_roots: requires an explicit helpers.test command")
        private_parts = s.v("jobs_store", "private_parts")
        if m.private_code and (m.private_code != m.job_class or m.private_code not in m.code_roots or
                               m.private_code not in private_parts):
            raise ManifestError(f"{w}.sandbox.private_code: expected this class's configured private code root")
        if any(root.split("/", 1)[0] in private_parts and root.split("/", 1)[0] != m.private_code
               for root in m.code_roots):
            raise ManifestError(f"{w}.sandbox.code_roots: private roots require sandbox.private_code")
    elif m.private_code:
        raise ManifestError(f"{w}.sandbox.private_code: requires sandbox.code_roots")

    home = s.operator_home.rstrip("/")
    legacy = ()
    if m.code_roots:
        legacy = (home + "/jobs", *s.v("operator", "job_code_dirs"))
    release_data = s.v("classes", "release_data_binds").get(m.job_class, ()) if legacy else ()
    for read_only, binds in ((True, m.bind_read_only), (False, m.bind_read_write)):
        for bind in binds:
            path = bind.rstrip("/")
            if any(_within(path, base) or (enabled and _within(base, path)) for base in (store, private_store)):
                raise ManifestError(f"{w}.sandbox: {bind}: the release store is bound by the generator, never by a manifest")
            if (not read_only or path not in release_data) and any(
                    _within(path, base) or _within(base, path) for base in legacy):
                raise ManifestError(f"{w}.sandbox: {bind}: a job with code_roots cannot bind legacy job code")

    commands = [("command", m.command), *((f"helpers.{name}", argv) for name, argv in m.helpers.items())]
    if m.stop_post:
        commands.append(("stop_post", m.stop_post))
    for field, argv in commands:
        where = f"{w}.{field}"
        for value in argv:
            normal = _release_path(value, where, m.code_roots, store, run, private_store)
            if normal is not None and any(_within(normal, base) for base in legacy):
                raise ManifestError(f"{where}: {value}: a job with code_roots cannot use legacy job code")
        if m.code_roots and any(a.startswith("/") and _within(os.path.normpath("/" + a.lstrip("/")), home)
                                for a in entry_point(argv)):
            raise ManifestError(f"{where}: a job with code_roots cannot run code from the operator's home")
    if m.agent and "brief" in m.agent:
        where = f"{w}.agent.brief"
        brief = m.agent["brief"]
        _release_path(brief, where, m.code_roots, store, run, private_store)
        if any(_within(brief, base) for base in legacy):
            raise ManifestError(f"{where}: a job with code_roots cannot use legacy job code")
    current = layout["JOBS_CURRENT"] + "/"
    for key, value in m.environment.items():
        where = f"{w}.environment.{key}"
        if value.startswith(current):
            rel = value[len(current):]
            if m.agent and not m.private_network and value not in s.v("classes", "release_data_binds").get(m.job_class, ()):
                raise ManifestError(f"{where}: backup input needs an exact release_data_binds grant")
            if not enabled or custom_unit:
                raise ManifestError(f"{where}: release data requires an enabled jobs store and a standard job sandbox")
            if "test" not in m.helpers:
                raise ManifestError(f"{where}: release data requires an explicit helpers.test command")
            if not CODE_ROOT_RE.fullmatch(rel) or rel.partition("/")[0] in s.v("jobs_store", "private_parts"):
                raise ManifestError(f"{where}: expected a normalized public release data path")
        else:
            _release_path(value, where, m.code_roots, store, run, private_store)


# helper names that would collide with a unit the framework makes itself: <prefix>-job-<class>-shell.service is the
# transient unit `jobctl shell` creates (the mint accepts it). "test" stays a helper name: it is the TEST unit.
RESERVED_HELPERS = frozenset({"shell"})


def parse(data: dict, source: str = "") -> Manifest:
    w = source or "manifest"
    if not isinstance(data, dict):
        raise ManifestError(f"{w}: expected a table")
    cls = _req(data, "class", str, w)
    if not CLASS_RE.fullmatch(cls):
        raise ManifestError(f"{w}: class {cls!r} must match {CLASS_RE.pattern}")
    policy = config.site().v("classes", "site_managed").get(cls)
    _check_keys(data, TOP_KEYS.union(policy["manifest_keys"]) if policy is not None else TOP_KEYS, w)
    for key, value in data.items():
        if key != "routes":
            _no_control_chars(value, f"{w}.{key}")
    if type(data.get("schema")) is not int or data["schema"] != 1:
        raise ManifestError(f"{w}: schema = 1 required")
    uid = _req(data, "uid", int, w)
    if not _v('UID_MIN') <= uid <= _v('UID_MAX'):
        raise ManifestError(f"{w}: uid {uid} outside {_v('UID_MIN')}-{_v('UID_MAX')}")
    command = data.get("command")
    if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
        raise ManifestError(f"{w}: command must be a non-empty list of strings")
    if not command[0].startswith("/"):
        raise ManifestError(f"{w}: command[0] must be an absolute path")
    if command[0].startswith("/home/"):
        raise ManifestError(f"{w}: command must not run from /home (jobs read /srv/jobs, /usr/local)")
    helpers_in = data.get("helpers", {})
    if not isinstance(helpers_in, dict):
        raise ManifestError(f"{w}.helpers: table of name -> command list")
    helpers = {}
    for hname, hcmd in helpers_in.items():
        if not HELPER_RE.fullmatch(hname):
            raise ManifestError(f"{w}.helpers: bad name {hname!r}")
        if hname in RESERVED_HELPERS:
            raise ManifestError(f"{w}.helpers: {hname!r} is reserved (the unit name of `jobctl shell`)")
        if not isinstance(hcmd, list) or not hcmd or not all(isinstance(c, str) for c in hcmd) \
                or not hcmd[0].startswith("/") or hcmd[0].startswith("/home/"):
            raise ManifestError(f"{w}.helpers.{hname}: absolute command list outside /home")
        helpers[hname] = list(hcmd)

    sched = data.get("schedule", {})
    if not isinstance(sched, dict):
        raise ManifestError(f"{w}.schedule: expected a table")
    _check_keys(sched, {"on_calendar", "persistent", "accuracy_sec", "on_boot_sec", "on_unit_active_sec", "helpers",
                        "path_changed", "queue_trigger", "queue_start"}, f"{w}.schedule")
    # A helper can start when a finished entry arrives in the class's own queue.
    queue_trigger = _opt(sched, "queue_trigger", str, "", f"{w}.schedule")
    path_changed = _strlist(sched, "path_changed", f"{w}.schedule", ABS_PATH_RE)
    if len(path_changed) > 4:
        raise ManifestError(f"{w}.schedule.path_changed: at most 4")
    for p in path_changed:
        if os.path.normpath(p) != p or not p.startswith(PATH_TRIGGER_PREFIX) or p.count("/") < 4:
            raise ManifestError(f"{w}.schedule.path_changed: {p} is not a file under {PATH_TRIGGER_PREFIX}<class>/")
    queue_start = _opt(sched, "queue_start", str, "", f"{w}.schedule")
    if queue_start and (queue_start not in QUEUE_START_GLOBS or path_changed or queue_trigger == "@main"):
        raise ManifestError(f"{w}.schedule.queue_start: use uuid or json without another main path trigger")
    sched = {k: v for k, v in sched.items() if k not in ("path_changed", "queue_trigger", "queue_start")}
    tf = _timer_fields(sched, f"{w}.schedule")
    on_cal, persistent, accuracy = tf["on_calendar"], tf["persistent"], tf["accuracy_sec"]
    hs_in = sched.get("helpers", {})
    if not isinstance(hs_in, dict):
        raise ManifestError(f"{w}.schedule.helpers: table of helper name -> schedule")
    helper_schedules = {}
    for hname, hs in hs_in.items():
        where = f"{w}.schedule.helpers.{hname}"
        if hname not in helpers:
            raise ManifestError(f"{where}: no helper {hname!r} in [helpers]")
        if hname == "test":
            raise ManifestError(f"{where}: the TEST helper runs by hand only, never on a timer")
        if not isinstance(hs, dict):
            raise ManifestError(f"{where}: expected a table")
        _check_keys(hs, {"on_calendar", "persistent", "accuracy_sec", "on_boot_sec", "on_unit_active_sec"}, where)
        htf = _timer_fields(hs, where)
        if not htf["on_calendar"] and not htf["on_boot_sec"]:
            raise ManifestError(f"{where}: at least one on_calendar entry, or on_boot_sec")
        helper_schedules[hname] = htf

    tok = data.get("token", {})
    _check_keys(tok, {"ttl_seconds", "max_lifetime_seconds", "test_without", "test_rows"}, f"{w}.token")
    test_without = _strlist(tok, "test_without", f"{w}.token", doors.NAME_RE)
    test_rows = tok.get("test_rows", {})
    if not isinstance(test_rows, dict):
        raise ManifestError(f"{w}.token.test_rows: expected a table")
    ttl = _opt(tok, "ttl_seconds", int, 900, f"{w}.token")
    if not 60 <= ttl <= 3600:
        raise ManifestError(f"{w}.token.ttl_seconds: 60-3600")
    mlt = _opt(tok, "max_lifetime_seconds", int, 8 * 3600, f"{w}.token")
    if not ttl <= mlt <= 24 * 3600:
        raise ManifestError(f"{w}.token.max_lifetime_seconds: ttl..86400")

    sb = data.get("sandbox", {})
    _check_keys(sb, SANDBOX_KEYS.union(policy["sandbox_keys"]) if policy is not None else SANDBOX_KEYS, f"{w}.sandbox")
    code_roots = _strlist(sb, "code_roots", f"{w}.sandbox", CODE_ROOT_RE)
    private_code = _opt(sb, "private_code", str, "", f"{w}.sandbox")
    if len(code_roots) > CODE_ROOTS_MAX:
        raise ManifestError(f"{w}.sandbox.code_roots: at most {CODE_ROOTS_MAX} paths")
    opt_in = sb.get("hardening_opt_out", {})
    if not isinstance(opt_in, dict):
        raise ManifestError(f"{w}.sandbox.hardening_opt_out: a table of name = \"reason\"")
    hardening_opt_out = {}
    for k, why in opt_in.items():
        if k not in HARDENING_OPT_OUTS:
            raise ManifestError(f"{w}.sandbox.hardening_opt_out: {k!r} cannot be dropped (only {', '.join(HARDENING_OPT_OUTS)})")
        if not isinstance(why, str) or not OPT_OUT_REASON_MIN <= len(why.strip()) <= OPT_OUT_REASON_MAX:
            raise ManifestError(f"{w}.sandbox.hardening_opt_out.{k}: needs a reason of {OPT_OUT_REASON_MIN} to "
                                f"{OPT_OUT_REASON_MAX} characters")
        hardening_opt_out[k] = why.strip()
    forward = _forward(sb.get("forward", {}), f"{w}.sandbox.forward")
    private_network = _opt(sb, "private_network", bool, True, f"{w}.sandbox")
    ip_allow = _strlist(sb, "ip_address_allow", f"{w}.sandbox", re.compile(r"^[0-9a-fA-F:.]+(/[0-9]{1,3})?$|^localhost$"))
    if private_network and ip_allow:
        raise ManifestError(f"{w}.sandbox: ip_address_allow only applies with private_network = false")
    if not private_network and not ip_allow:
        raise ManifestError(f"{w}.sandbox: private_network = false needs an exact ip_address_allow list")
    binds_ro = _strlist(sb, "bind_read_only", f"{w}.sandbox", ABS_PATH_RE)
    binds_rw = _strlist(sb, "bind_read_write", f"{w}.sandbox", ABS_PATH_RE)
    for p in binds_ro + binds_rw:
        norm = os.path.normpath("/" + p.lstrip("/"))
        if norm != p.rstrip("/") or ".." in p.split("/"):
            raise ManifestError(f"{w}.sandbox: path {p!r} is not normalized")
        if any(norm == f or norm.startswith(f + "/") for f in _v('FORBIDDEN_BIND_PREFIXES')):
            raise ManifestError(f"{w}.sandbox: {p} may never be bound into a job")
        data_folder = norm in config.site().v("classes", "release_data_binds").get(cls, ())
        state_folder = norm in _v('STATE_BINDS').get(cls, ())
        if (data_folder or state_folder) and config.site().holds_protected(norm):
            raise ManifestError(f"{w}.sandbox: {p} holds the operator's home or a path no job may bind")
        if state_folder:
            continue      # a state folder this class owns outside /var/lib ([classes] state_binds)
        # JOB_CODE_DIRS are prefixes ending in "/", so they match what is inside a folder, never the folder itself. A
        # class with code_roots may read a whole one that [classes] release_data_binds names.
        if data_folder and code_roots and p in binds_ro and norm + "/" in _v('JOB_CODE_DIRS'):
            continue
        if not any(norm.startswith(a) for a in _v('ALLOWED_BIND_PREFIXES') + _v('JOB_CODE_DIRS')):
            raise ManifestError(f"{w}.sandbox: {p} is outside /srv/pub, /srv/queue, /usr/local and the class code "
                                f"folders ({', '.join(d.rstrip('/') for d in _v('JOB_CODE_DIRS'))})")
    for p in binds_rw:
        if p.startswith("/usr/local") or any(p.startswith(d) or p == d.rstrip("/") for d in _v('JOB_CODE_DIRS')):
            raise ManifestError(f"{w}.sandbox: {p} must not be writable by a job")
        if p == _v('AGENT_HOME') or p.startswith(_v('AGENT_HOME') + "/"):
            raise ManifestError(f"{w}.sandbox: {p}: a job never writes the operator's home (bind it read-only)")
    # Job code read from the operator's home (migration: the operator's job tree/<job> bound read-only at the same path, ProtectHome=tmpfs
    # hides the rest): every such path in a command must lie inside a read-only bind, or the unit fails at start.
    for argv in [list(command)] + list(helpers.values()):
        for a in argv[1:]:
            if a.startswith(_v('AGENT_HOME') + "/") and not any(a == b or a.startswith(b + "/") for b in binds_ro):
                raise ManifestError(f"{w}: {a} is in the operator's home but not inside a sandbox.bind_read_only path")
    rms = _opt(sb, "runtime_max_sec", int, 3600, f"{w}.sandbox")
    read_everything = _opt(sb, "read_everything", bool, False, f"{w}.sandbox")
    if policy is not None and read_everything:
        raise ManifestError(f"{w}.sandbox.read_everything: not allowed for site-managed classes")
    idle_priority = _opt(sb, "idle_priority", bool, False, f"{w}.sandbox")

    io = data.get("io", {})
    _check_keys(io, {"reads_pub", "publishes", "pub_readers", "consumes_queue", "submits_to", "journal_units",
                     "unit_results"}, f"{w}.io")
    # the adapters: the last result of another user's systemd USER units (unit names and ok/failed only, no output),
    # summarized by i17-jread from the user manager's own journal lines. Only the operator's units exist to read.
    unit_results = _strlist(io, "unit_results", f"{w}.io", READER_RE)
    for u in unit_results:
        if u not in _v('UNIT_RESULT_USERS'):
            raise ManifestError(f"{w}.io.unit_results: {u} (only {', '.join(_v('UNIT_RESULT_USERS'))})")
    # journal reads through i17-jread;
    # install/jread_policy.py turns them into the class user's entry in /etc/i17/jread.json
    journal_units = _strlist(io, "journal_units", f"{w}.io", JOURNAL_UNIT_RE)
    if len(journal_units) > 16:
        raise ManifestError(f"{w}.io.journal_units: at most 16")
    reads_pub = _strlist(io, "reads_pub", f"{w}.io", CLASS_RE)
    submits = _strlist(io, "submits_to", f"{w}.io", CLASS_RE)
    publishes = _opt(io, "publishes", bool, False, f"{w}.io")
    # Non-job readers of /srv/pub/<class> get a named ACL entry (read and traverse; default ACL for new files),
    # because a group added to the operator reaches its user units only when its user manager restarts. Job readers
    # use reads_pub (group pub-<class>), never this.
    pub_readers = _strlist(io, "pub_readers", f"{w}.io", READER_RE)
    if pub_readers and not publishes:
        raise ManifestError(f"{w}.io.pub_readers: needs publishes = true")
    for r in pub_readers:
        if r.startswith("job-") or r == "root":
            raise ManifestError(f"{w}.io.pub_readers: {r} (job classes use reads_pub; root reads anyway)")

    routes_in = data.get("routes", {})
    if not isinstance(routes_in, dict):
        raise ManifestError(f"{w}.routes: expected a table")
    if policy is not None and routes_in:
        raise ManifestError(f"{w}.routes: site-managed classes cannot have public door grants")
    routes = {}
    for name, d in routes_in.items():
        routes[name] = _route(name, d, f"{w}.routes.{name}")
    agent = None
    if "agent" in data:
        agent = _agent(data["agent"], w, binds_ro=binds_ro, rms=rms, publishes=publishes)
        if agent["engine"] == "watch" and any(
                _within(p, "/srv/pub") or _within("/srv/pub", p.rstrip("/")) for p in binds_rw):
            raise ManifestError(f"{w}.sandbox: watch jobs cannot write publication folders")
        if agent["engine"] == "deterministic":
            if "test" not in helpers:
                raise ManifestError(f"{w}.agent: deterministic jobs need a TEST helper")
            if queue_start == "json" and queue_trigger:
                raise ManifestError(f"{w}.schedule: only one JSON queue consumer per job")
            if "stop_post" in data or "after_run" in data:
                raise ManifestError(f"{w}.agent: deterministic jobs cannot have stop hooks or after_run")
        else:
            if not private_network or forward:
                raise ManifestError(f"{w}.sandbox: model jobs need private_network = true and no forwarders")
            if agent["engine"] != "hermes" and (queue_trigger or any(k in data for k in ("service", "stop_post", "after_run"))):
                raise ManifestError(f"{w}.agent: one-shot jobs cannot have a service, stop hook or queue helper trigger")
    backup_network = config.site().v("classes", "backup_network")
    direct_backup = not private_network and (agent is not None or cls in backup_network)
    if direct_backup:
        if not agent or agent["engine"] != "deterministic" or set(ip_allow) != set(backup_network.get(cls, ())):
            raise ManifestError(f"{w}.sandbox: deterministic backup needs the exact [classes.backup_network] list for {cls}")
        if (policy is not None or not on_cal or "service" in data or forward or path_changed or queue_start
                or queue_trigger or tf["on_boot_sec"] or any(t["on_boot_sec"] for t in helper_schedules.values())
                or binds_ro or binds_rw or code_roots or hardening_opt_out):
            raise ManifestError(f"{w}.sandbox: backup network requires a scheduled one-shot without extra triggers, "
                                "binds, code roots or hardening opt-outs")
    adapters = _strlist(data, "adapters", w, doors.NAME_RE)
    if adapters:
        raise ManifestError(f"{w}.adapters: declare each installed adapter as a [routes.<door>] grant")

    q = data.get("quota", {})
    _check_keys(q, {"requests_per_minute", "max_connections", "llm_tokens_per_hour"}, f"{w}.quota")
    creds = data.get("credentials", {})
    _check_keys(creds, {"raw"}, f"{w}.credentials")
    raw = _strlist(creds, "raw", f"{w}.credentials")
    if policy is not None and raw:
        raise ManifestError(f"{w}.credentials.raw: site-managed classes cannot have raw credentials")
    if raw and agent and agent["engine"] == "watch":
        raise ManifestError(f"{w}.credentials.raw: watch jobs cannot have raw credentials")
    rotation = config.site().v("credentials", "rotating")
    rotating = ""
    for c in raw:
        if c not in _v('RAW_CREDENTIALS'):
            raise ManifestError(f"{w}.credentials.raw: {c!r} is not in [credentials] raw of site.toml")
        if c in rotation:
            if rotation[c] != cls:
                raise ManifestError(f"{w}.credentials.raw: {c!r} is a rotating credential of class {rotation[c]} only")
            if rotating:
                raise ManifestError(f"{w}.credentials.raw: at most one rotating credential per class")
            rotating = c
    if rotating and data.get("stop_post"):
        raise ManifestError(f"{w}.stop_post: not allowed with a rotating credential")
    if read_everything:
        # Privileged readers must be explicitly named and run only root-owned framework code.
        if cls not in _v('READ_EVERYTHING_CLASSES'):
            raise ManifestError(f"{w}.sandbox.read_everything: only class(es) {', '.join(_v('READ_EVERYTHING_CLASSES'))}")
        if private_network:
            raise ManifestError(f"{w}.sandbox.read_everything: needs private_network = false")
        if binds_ro or binds_rw:
            raise ManifestError(f"{w}.sandbox.read_everything: no binds (it reads in place, read-only)")
    if rotating or read_everything or direct_backup:
        # Check every command that runs with privileged access, including TEST.
        stop_post_in = data.get("stop_post", [])
        for what, argv in [("command", list(command))] + [(f"helpers.{h}", c) for h, c in helpers.items()] + \
                ([("stop_post", stop_post_in)] if stop_post_in else []):
            _check_framework_code(argv, f"{w}.{what}")
    stop_post = data.get("stop_post", [])
    if stop_post:
        if not isinstance(stop_post, list) or not all(isinstance(c, str) for c in stop_post) \
                or not stop_post[0].startswith("/") or stop_post[0].startswith("/home/"):
            raise ManifestError(f"{w}.stop_post: absolute command list outside /home")
        for a in stop_post[1:]:
            if a.startswith(_v('AGENT_HOME') + "/") and not any(a == b or a.startswith(b + "/") for b in binds_ro):
                raise ManifestError(f"{w}.stop_post: {a} is in the operator's home but not inside a sandbox.bind_read_only path")
    after_run = _opt(data, "after_run", str, "", w)
    if after_run:
        if after_run not in helpers or after_run == "test":
            raise ManifestError(f"{w}.after_run: {after_run!r} is not a helper of this class (nor test)")
        if stop_post:
            raise ManifestError(f"{w}.after_run: one step after a run; drop stop_post")
        if after_run == queue_trigger:
            raise ManifestError(f"{w}.after_run: helper {after_run} is the queue trigger")
    service = _service(data.get("service"), w)
    if rotating and service and service["ingress"]:
        raise ManifestError(f"{w}.service.ingress: not allowed with the private rotating directory")
    if path_changed and service is not None:
        raise ManifestError(f"{w}.schedule.path_changed: not for a [service] class")
    if (forward or (service and service["ingress"])) and not private_network:
        raise ManifestError(f"{w}: forwarders and ingress are for PrivateNetwork classes")
    if service is not None:
        if on_cal or tf["on_boot_sec"]:
            raise ManifestError(f"{w}: a [service] class runs always; it has no schedule")
        if stop_post:
            raise ManifestError(f"{w}.stop_post: not for a [service] class")
        if after_run:
            raise ManifestError(f"{w}.after_run: not for a [service] class")
        if mlt < 3600:
            raise ManifestError(f"{w}.token.max_lifetime_seconds: a [service] class recycles at this age; at least 3600")
    monitor = _monitor(data.get("monitor"), w, timer=bool(on_cal or tf["on_boot_sec"]), service=service,
                       helper_schedules=helper_schedules)
    env = data.get("environment", {})
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        raise ManifestError(f"{w}.environment: table of strings")
    for k in env:
        if not re.fullmatch(r"^[A-Z][A-Z0-9_]{0,63}$", k):
            raise ManifestError(f"{w}.environment: bad name {k}")
        ep = config.site().env_prefix
        if (k in (f"{ep}_HEARTBEAT", f"{ep}_GW", f"{ep}_GATE_SOCKET", f"{ep}_INGRESS_DIR")
                or k.startswith((f"{ep}_FORWARD_", "XDG_"))
                or k in ("HOME", "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "NODE_OPTIONS")):
            raise ManifestError(f"{w}.environment: {k} is set by the generator or forbidden")
        if (rotating or direct_backup) and (k == f"{ep}_ROTATING_DIR" or k.startswith("LD_") or
                                            k in ("GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH", "INVOCATION_ID")):
            raise ManifestError(f"{w}.environment: {k} is reserved for a class with a root stop hook or backup network")
        if agent and (k.startswith(f"{ep}_AGENT_") or k in {
            f"{ep}_{suffix}" for suffix in ("CLASS", "PUB_DIR")
        } or k == "STATE_DIRECTORY"):
            raise ManifestError(f"{w}.environment: {k} is set by the agent job unit")

    if (test_without or test_rows) and "test" not in helpers:
        raise ManifestError(f"{w}.token: TEST narrowing requires helpers.test")
    for name in test_without:
        if name not in routes:
            raise ManifestError(f"{w}.token.test_without: {name} is not a door of this class")
    for name in test_rows:
        if name not in routes or name in test_without:
            raise ManifestError(f"{w}.token.test_rows: {name} is not in the TEST grant")
        selected = _strlist(test_rows, name, f"{w}.token.test_rows", tiers.ID_RE)
        ceiling = routes[name].get("rows")
        if not selected or (ceiling is not None and not set(selected) <= set(ceiling)):
            raise ManifestError(f"{w}.token.test_rows.{name}: must narrow the run grant")
    if queue_trigger:
        if queue_trigger != "@main" and (queue_trigger not in helpers or queue_trigger == "test"):
            raise ManifestError(f"{w}.schedule.queue_trigger: expected '@main' or a helper other than test")
        if queue_trigger == "@main" and path_changed:
            raise ManifestError(f"{w}.schedule: queue_trigger = '@main' and path_changed use the same path unit")
        if queue_trigger in helper_schedules:
            raise ManifestError(f"{w}.schedule.queue_trigger: helper {queue_trigger} also has a timer")
        if not _opt(io, "consumes_queue", bool, False, f"{w}.io"):
            raise ManifestError(f"{w}.schedule.queue_trigger: needs io.consumes_queue = true (its own queue)")
        if service is not None:
            raise ManifestError(f"{w}.schedule.queue_trigger: not for a [service] class")
    if queue_start and (service is not None or not io.get("consumes_queue") or not (on_cal or tf["on_boot_sec"])):
        raise ManifestError(f"{w}.schedule.queue_start: needs a one-shot queue consumer with a fallback timer")
    if "IPAddressDeny" in hardening_opt_out and not private_network:
        raise ManifestError(f"{w}.sandbox.hardening_opt_out.IPAddressDeny: only PrivateNetwork classes get the "
                            f"loopback-only rule (this class keeps its ip_address_allow list)")
    m = Manifest(
        job_class=cls, uid=uid, description=_opt(data, "description", str, "", w), command=list(command),
        helpers=helpers, on_calendar=on_cal, persistent=persistent, accuracy_sec=accuracy,
        on_boot_sec=tf["on_boot_sec"], on_unit_active_sec=tf["on_unit_active_sec"],
        helper_schedules=helper_schedules, enabled=_opt(data, "enabled", bool, True, w), ttl=ttl,
        max_lifetime=mlt, runtime_max_sec=rms, private_network=private_network, ip_address_allow=ip_allow,
        read_everything=read_everything, idle_priority=idle_priority,
        bind_read_only=binds_ro, bind_read_write=binds_rw, reads_pub=reads_pub,
        publishes=publishes, pub_readers=pub_readers, journal_units=journal_units, unit_results=unit_results,
        consumes_queue=_opt(io, "consumes_queue", bool, False, f"{w}.io"), submits_to=submits, routes=routes,
        requests_per_minute=_opt(q, "requests_per_minute", int, 30, f"{w}.quota"),
        max_connections=_opt(q, "max_connections", int, 4, f"{w}.quota"),
        llm_tokens_per_hour=_opt(q, "llm_tokens_per_hour", int, 0, f"{w}.quota"), raw_credentials=raw,
        environment=dict(env), stop_post=list(stop_post), service=service, forward=forward, source=source, raw=data,
        path_changed=path_changed, test_without=test_without, test_rows=test_rows,
        queue_trigger=queue_trigger, queue_start=queue_start, after_run=after_run,
        hardening_opt_out=hardening_opt_out, agent=agent, code_roots=code_roots, private_code=private_code,
        rotating_credential=rotating, monitor=monitor,
        site_managed=policy is not None,
    )
    _check_release_paths(m, w, False)
    _check_entry_points(m, w)
    return m


INTERPRETER_RE = re.compile(r"^(python[0-9.]*|bash|sh|dash|zsh|node|nodejs|bun|deno|perl|ruby|env)$")


def entry_point(argv: list[str]) -> tuple[str, ...]:
    """The part of a command that decides what runs: the executable alone, or for an interpreter (python, bash,
    node, env, ...) every argument up to and including its script (the first absolute path), or the whole command
    when it names no script (python -c, node -e)."""
    if not INTERPRETER_RE.fullmatch(os.path.basename(argv[0])):
        return (argv[0],)
    for i, a in enumerate(argv[1:], 1):
        if a.startswith("/"):
            return tuple(argv[:i + 1])
    return tuple(argv)


def _check_entry_points(m: "Manifest", w: str) -> None:
    """The install TEST must prove the class can start under NoExecPaths=. (1) No command the unit executes (the
    main command, a helper, stop_post; the bridge execs the same argv[0]) lives under a path NoExecPaths= covers:
    execve there fails. (2) The TEST helper runs the class's own entry point, so the TEST unit (which gets the main
    unit's hardening lines, NoExecPaths= included) loads the same program and code."""
    from manifest import generate
    if "NoExecPaths" not in m.hardening_opt_out:
        noexec = generate.writable_paths(m)
        runs = [("command", m.command)] + [(f"helpers.{h}", c) for h, c in m.helpers.items()] + \
            ([("stop_post", m.stop_post)] if m.stop_post else [])
        for what, argv in runs:
            exe = os.path.normpath(argv[0])      # the spelling the kernel resolves (//, /./, ..); links: the TEST
            hit = next((p for p in noexec if exe == p or exe.startswith(p.rstrip("/") + "/")), None)
            if hit:
                raise ManifestError(f"{w}.{what}: {argv[0]} is under {hit}, which NoExecPaths= makes non-executable "
                                    f"for this class (install it under /usr/local or /srv/jobs, read-only)")
    if m.site_managed:
        return  # the private installer performs its own TEST
    want = entry_point(m.command)
    if "test" in m.helpers and tuple(m.helpers["test"][:len(want)]) != want:
        raise ManifestError(f"{w}.helpers.test: runs {' '.join(m.helpers['test'])}, the class runs "
                            f"{' '.join(want)}: the TEST must start with the class's own entry point "
                            f"(with a test flag) so it proves that entry point runs under the unit's hardening")


def load(path: str, *, named: bool = True) -> Manifest:
    with open(path, "rb") as f:
        text = f.read().decode("utf-8")
    m = parse(tomllib.loads(text), source=str(path))
    base = os.path.basename(path)
    if named and base.endswith(".toml") and base not in ("job.toml", f"{m.job_class}.toml"):
        raise ManifestError(f"{path}: file name must be job.toml or {m.job_class}.toml")
    m.source_text = text
    return m


def installed_manifest(m: Manifest) -> str:
    """Publish exactly the bytes already parsed and validated for this install."""
    return m.source_text


def load_dir(path: str) -> dict[str, Manifest]:
    """Load /etc/i17/jobs/*.toml (or jobs/*/job.toml). Duplicate class, uid or unit = error."""
    out: dict[str, Manifest] = {}
    files = []
    if not os.path.isdir(path):
        return out
    for name in sorted(os.listdir(path)):
        p = os.path.join(path, name)
        if name.endswith(".toml") and os.path.isfile(p):
            files.append(p)
        elif os.path.isfile(os.path.join(p, "job.toml")):
            files.append(os.path.join(p, "job.toml"))
    uids: dict[int, str] = {}
    for p in files:
        m = load(p)
        if m.job_class in out:
            raise ManifestError(f"duplicate class {m.job_class}")
        if m.uid in uids:
            raise ManifestError(f"uid {m.uid} used by {uids[m.uid]} and {m.job_class}")
        uids[m.uid] = m.job_class
        out[m.job_class] = m
    check_units(out)
    return out


def check_units(manifests: dict[str, Manifest]) -> None:
    """Every unit name (the units, timers and the `jobctl shell` unit) belongs to one class only. Class "daily" with
    helper "score-x" and class "daily-score" with helper "x" both name <prefix>-job-daily-score-x.service; the mint would
    refuse to start on that ("claimed twice"), for every class, so an install checks it before writing anything."""
    owner: dict[str, str] = {}
    for m in manifests.values():
        names = m.units + [m.shell_unit] + m.relay_units + m.timers + [u for u in (m.path_unit, m.queue_path_unit) if u]
        for u in names:
            if u in owner:
                raise ManifestError(f"unit {u} is named by both class {owner[u]} and class {m.job_class}")
            owner[u] = m.job_class


class ManifestIndex:
    """unit -> manifest lookup for the mint."""

    def __init__(self, manifests: dict[str, Manifest]):
        self.by_class = manifests
        self.by_unit: dict[str, Manifest] = {}
        check_units(manifests)
        for m in manifests.values():
            for u in m.units + [m.shell_unit]:
                if u in self.by_unit:
                    raise ManifestError(f"unit {u} claimed twice")
                self.by_unit[u] = m

    @classmethod
    def from_dir(cls, path: str) -> "ManifestIndex":
        return cls(load_dir(path))

    def for_unit(self, unit: str) -> Manifest | None:
        return self.by_unit.get(unit)
