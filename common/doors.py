"""The installed v2 HTTP door catalog, shared by mint, gate and gateway."""
from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from common import config, paths, request_rules, root_files, tiers

VERSION = 2
PROVIDER_MODES = ("chat_completions", "anthropic_messages")
NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,30}")
CLASS_RE = re.compile(r"[a-z][a-z0-9-]{1,30}[a-z0-9]")
SEAL_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
HEADER_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}")
PARAM_RE = re.compile(r"[A-Za-z0-9_.~-]{1,64}")
HOST_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
PATH_RE = re.compile(r"/[A-Za-z0-9._~!$&'()+,=:@/-]*")
SOCKET_RE = re.compile(r"/run/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)+[A-Za-z0-9_-][A-Za-z0-9._-]*\.sock")
WORD_RE = re.compile(r"[A-Za-z0-9._~!$&'()+,=:@/-]{1,64}")  # the characters of PATH_RE
WORDS_MAX = 50
PLAIN_HTTP_RE = re.compile(r"http://([0-9.]+):([1-9][0-9]{0,4})")
PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
READS = ("GET", "HEAD")
FILE_MAX = 64 * 1024
MAX_BODY = 16 * 1024 * 1024        # the largest request body the gate takes for a door without max_body_bytes
MAX_BODY_CEILING = 50 * 1024 * 1024  # the most a door file can raise it to
MAX_ANSWER_CEILING = 512 * 1024 * 1024  # the most max_answer_bytes can raise an answer to; MAX_BODY without it
LARGE_TIMEOUT = 600  # seconds a client waits on a large upload, as long as the gate does
SESSION_UNIT = "session"


class DoorError(ValueError):
    pass


@dataclass(frozen=True)
class DoorAuth:
    type: str
    credential: str | None = None
    header: str | None = None
    prefix: str = ""
    param: str | None = None


@dataclass(frozen=True)
class DoorRow:
    id: str
    methods: tuple[str, ...]
    exact: str | None
    prefix: str | None
    tier: str
    users: tuple[str, ...]
    pattern: str | None = None
    rules: dict | None = None  # as written in the file; common/request_rules.py checks requests against it
    contains: tuple[str, ...] | None = None  # with prefix: only paths with one of these words, in lower case

    @property
    def path(self) -> str:
        return self.exact or self.pattern or self.prefix

    def matches(self, method: str, path: str) -> bool:
        if method not in self.methods:
            return False
        if self.pattern is not None:
            return _segments_fit(self.pattern.split("/"), path.split("/"))
        if self.exact is not None:
            return path == self.exact
        return _within(path, self.prefix) and (self.contains is None or self.has_word(path))

    def has_word(self, path: str) -> bool:
        path = path.lower()
        return any(word in path for word in self.contains)

    def overrides(self, other: DoorRow) -> bool:
        """Whether this row, and not `other`, decides every request that fits both: its tier is stricter, and `other`
        is a prefix row that keeps some paths. Rows whose body lists names are left out: there the body picks the
        row."""
        if other.prefix is None or (self.prefix is not None and _within(other.prefix, self.prefix)
                                    and (self.contains is None or self.has_word(other.prefix))):
            return False
        jobs = "jobs" in self.users
        return (tiers.rank(self.tier) > tiers.rank(other.tier)
                and all(u in self.users or jobs and u.startswith("job:") for u in other.users)
                and not any(request_rules.lists_names(r.rules) for r in (self, other)))

    def allows(self, job_class: str | None) -> bool:
        if job_class is None:
            return "session" in self.users
        if job_class.startswith("workload:"):
            return "workloads" in self.users
        return "jobs" in self.users or f"job:{job_class}" in self.users


@dataclass(frozen=True)
class Door:
    name: str
    service: str
    account: str
    upstream: str
    auth: DoorAuth
    users: tuple[str, ...]
    rows: tuple[DoorRow, ...]
    test: dict | None
    doc: dict = field(repr=False, compare=False)
    enrollment_id: str | None = None
    max_body: int = MAX_BODY
    address: str | None = None  # where the gateway connects instead of looking up the upstream's name
    max_answer: int = MAX_BODY

    def rows_for(self, method: str, path: str) -> list[DoorRow]:
        """The rows that decide a request. A caller who may not use them is refused: a looser row that also fits must
        not be used instead."""
        rows = [r for r in self.rows if r.matches(method, path)]
        return [r for r in rows if not any(s.overrides(r) for s in rows)]

    def overridden(self, row: DoorRow) -> list[DoorRow]:
        return [r for r in self.rows if row.overrides(r) and _rows_overlap(row, r)]

    def allowed_rows(self, job_class: str | None, selected: list[str] | None = None) -> tuple[DoorRow, ...]:
        allowed = tuple(r for r in self.rows if r.allows(job_class))
        if selected is None:
            return allowed
        wanted = set(selected)
        missing = wanted.difference(r.id for r in allowed)
        if missing:
            raise DoorError(f"door {self.name}: unknown or disallowed row(s): {', '.join(sorted(missing))}")
        return tuple(r for r in allowed if r.id in wanted)

    def tier_rows(self) -> list[dict]:
        return [{"id": row.id, "area": f"door {self.name}", "action": row.id,
                 "what": f"{', '.join(row.methods)} {row.path}", "tier": row.tier,
                 "fixed": False, "set_by": "operator", "count_14d": None, "history": []}
                for row in self.rows]


def _within(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def _segments_fit(a: list[str], b: list[str]) -> bool:
    """Whether two split paths can be the same path; * stands for one segment that is not empty."""
    return len(a) == len(b) and all(x == y or "*" in (x, y) and "" not in (x, y) for x, y in zip(a, b))


def _keys(doc, required: set[str], optional: set[str], where: str) -> None:
    if not isinstance(doc, dict) or not required <= doc.keys() <= required | optional:
        raise DoorError(f"{where}: expected keys {sorted(required)}, optional {sorted(optional)}")


def _text(value, where: str, cap: int = 200) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= cap or not value.isprintable() or not value.strip():
        raise DoorError(f"{where}: expected printable text of 1–{cap} characters")
    return value


def validate_path(path: str) -> str:
    """Accept an unambiguous, case-preserving absolute HTTP path (without the query)."""
    if not isinstance(path, str) or len(path) > 1024 or not PATH_RE.fullmatch(path) or \
            "//" in path or any(seg in (".", "..") for seg in path.split("/")):
        raise DoorError("expected an unambiguous absolute HTTP path")
    return path


def _ipv4(value, where: str) -> ipaddress.IPv4Address:
    try:
        if isinstance(value, str):
            return ipaddress.IPv4Address(value)
    except ValueError:
        pass
    raise DoorError(f"{where}: expected an IPv4 address, not a name")


def _address(value, upstream: str) -> str:
    ip = _ipv4(value, "address")
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.packed[0] == 0:
        raise DoorError("address: loopback, link-local, multicast and reserved addresses are not allowed")
    host = urlsplit(upstream).hostname if upstream.startswith("https://") else None
    try:
        ipaddress.ip_address(host or "0.0.0.0")
    except ValueError:
        return value
    raise DoorError("address: needs an https upstream with a host name")


def _upstream(value) -> str:
    if not isinstance(value, str) or not value.isascii() or any(not 0x21 <= ord(c) <= 0x7e for c in value):
        raise DoorError("upstream: expected a fixed HTTPS origin or a socket under /run")
    if value.startswith("unix:") and SOCKET_RE.fullmatch(value[5:]) and len(value[5:]) < 108:
        return value
    if value.startswith("http://"):
        plain = PLAIN_HTTP_RE.fullmatch(value)
        if not plain or int(plain[2]) > 65535 or not any(_ipv4(plain[1], "upstream") in net for net in PRIVATE):
            raise DoorError("upstream: plain http needs http://<IPv4>:<port> with a private address "
                            "(10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16), not a name")
        return value
    if not value.startswith("https://") or any(c in value[8:] for c in "/?#@%\\"):
        raise DoorError("upstream: expected https://host[:port], http://<private IPv4>:<port> or "
                        "unix:/run/<dir>/<name>.sock")
    try:
        url = urlsplit(value)
        port = url.port
        if port is not None and not 1 <= port <= 65535 or value.endswith(":"):
            raise ValueError
        if url.netloc.startswith("["):
            ipaddress.IPv6Address(url.hostname)
            if not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", url.netloc):
                raise ValueError
        else:
            host = url.hostname or ""
            if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in host.split(".")):
                raise ValueError
    except (ValueError, TypeError):
        raise DoorError("upstream: invalid HTTPS host or port") from None
    return value


def _auth(doc) -> DoorAuth:
    kind = doc.get("type") if isinstance(doc, dict) else None
    if kind == "none":
        _keys(doc, {"type"}, set(), "auth")
        return DoorAuth(kind)
    if kind not in ("bearer", "header", "query"):
        raise DoorError("auth.type: expected none, bearer, header or query")
    required = {"type", "credential"}
    if kind == "header":
        required.add("header")
    elif kind == "query":
        required.add("param")
    _keys(doc, required, {"prefix"} if kind == "header" else set(), "auth")
    credential = doc["credential"]
    if not isinstance(credential, str) or not SEAL_RE.fullmatch(credential):
        raise DoorError("auth.credential: expected a sealed credential name")
    if kind == "bearer":
        return DoorAuth(kind, credential, "Authorization", "Bearer ")
    if kind == "query":
        param = doc["param"]
        if not isinstance(param, str) or not PARAM_RE.fullmatch(param):
            raise DoorError("auth.param: expected a plain query parameter name")
        return DoorAuth(kind, credential, param=param)
    header = doc["header"]
    if not isinstance(header, str) or not HEADER_RE.fullmatch(header) or header.lower() in {
        "connection", "content-length", "host", "keep-alive", "proxy-authenticate", "proxy-authorization",
        "te", "trailer", "transfer-encoding", "upgrade",
    } or header.lower().startswith("x-item17-"):
        raise DoorError("auth.header: expected an end-to-end credential header name")
    prefix = doc.get("prefix", "")
    if not isinstance(prefix, str) or len(prefix) > 64 or any(not 0x20 <= ord(c) <= 0x7e for c in prefix):
        raise DoorError("auth.prefix: expected plain ASCII text")
    return DoorAuth(kind, credential, header, prefix)


def _sequence(value, valid, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(x, str) and valid(x) for x in value) or \
            len(set(value)) != len(value):
        raise DoorError(f"{where}: expected a nonempty list of unique valid values")
    return tuple(value)


def _users(value, where: str) -> tuple[str, ...]:
    return _sequence(value, lambda s: s in ("session", "jobs", "workloads") or
                     (s.startswith("job:") and CLASS_RE.fullmatch(s[4:])), where)


def _rows_overlap(a: DoorRow, b: DoorRow) -> bool:
    if not any(method in b.methods for method in a.methods):
        return False
    x, y = (r.path.split("/") if r.prefix is None else r.prefix.rstrip("/").split("/") for r in (a, b))
    # A prefix row also covers every longer path, so only its own segments are compared.
    if a.prefix is not None:
        y = y[:len(x)]
    if b.prefix is not None:
        x = x[:len(y)]
    # Against a prefix or a pattern a word is taken to be possible.
    return _segments_fit(x, y) and all(r.contains is None or s.exact is None or r.has_word(s.exact)
                                       for r, s in ((a, b), (b, a)))


def _share_caller(a: DoorRow, b: DoorRow) -> bool:
    def jobs(row):
        return {u for u in row.users if u == "jobs" or u.startswith("job:")}

    return bool(set(a.users) & set(b.users)) or any("jobs" in x.users and jobs(y) for x, y in ((a, b), (b, a)))


def parse(doc, source: str = "door", *, installed: bool = False) -> Door:
    optional = {"test", "enrollment_id", "template"} if installed else {"test"}
    _keys(doc, {"v", "door", "service", "account", "upstream", "auth", "users", "rows"},
          optional | {"address", "api_mode", "max_answer_bytes", "max_body_bytes"}, source)
    if "api_mode" in doc and doc["api_mode"] not in PROVIDER_MODES:
        raise DoorError(f"{source}: invalid provider API mode")
    max_body = doc.get("max_body_bytes", MAX_BODY)
    if "max_body_bytes" in doc and (type(max_body) is not int or not MAX_BODY < max_body <= MAX_BODY_CEILING):
        raise DoorError(f"{source}: max_body_bytes must be over {MAX_BODY} and at most {MAX_BODY_CEILING}")
    max_answer = doc.get("max_answer_bytes", MAX_BODY)
    if "max_answer_bytes" in doc and (type(max_answer) is not int or not MAX_BODY < max_answer <= MAX_ANSWER_CEILING):
        raise DoorError(f"{source}: max_answer_bytes must be over {MAX_BODY} and at most {MAX_ANSWER_CEILING}")
    enrollment_id = doc.get("enrollment_id")
    if "enrollment_id" in doc and (
        not isinstance(enrollment_id, str) or not re.fullmatch(r"[0-9a-f]{32}", enrollment_id)
    ):
        raise DoorError(f"{source}: invalid enrollment ID")
    if "template" in doc and (not isinstance(doc["template"], str) or not NAME_RE.fullmatch(doc["template"])):
        raise DoorError(f"{source}: invalid template name")
    if type(doc["v"]) is not int or doc["v"] != VERSION:
        raise DoorError(f"{source}: v must be {VERSION}")
    name = doc["door"]
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise DoorError(f"{source}: invalid door name")
    service = _text(doc["service"], "service")
    account = _text(doc["account"], "account")
    upstream = _upstream(doc["upstream"])
    address = _address(doc["address"], upstream) if "address" in doc else None
    auth = _auth(doc["auth"])
    users = _users(doc["users"], "users")
    if not isinstance(doc["rows"], list) or not doc["rows"]:
        raise DoorError("rows: expected a nonempty list")
    rows, ids = [], set()
    for value in doc["rows"]:
        _keys(value, {"id", "methods", "path", "tier"}, {"users", "rules"}, "row")
        rid = value["id"]
        if not isinstance(rid, str) or not tiers.ID_RE.fullmatch(rid) or not rid.startswith(name + "-") or \
                len(rid) <= len(name) + 1 or rid in ids:
            raise DoorError(f"row.id: expected a unique ID starting with {name}-")
        ids.add(rid)
        methods = _sequence(value["methods"], METHODS.__contains__, f"{rid}.methods")
        path = value["path"]
        if not isinstance(path, dict) or set(path) not in ({"exact"}, {"prefix"}, {"pattern"}, {"prefix", "contains"}):
            raise DoorError(f"{rid}.path: expected exactly one of exact, prefix or pattern; contains needs prefix")
        match = next(k for k in path if k != "contains")
        target = path[match]
        if match == "pattern":
            segments = target.split("/") if isinstance(target, str) else []
            if "*" not in segments or any("*" in s and s != "*" for s in segments):
                raise DoorError(f"{rid}.path.pattern: expected * as at least one whole path segment")
            validate_path(target.replace("*", "x"))
        else:
            validate_path(target)
        if match == "prefix" and target != "/" and target.endswith("/"):
            raise DoorError(f"{rid}.path.prefix: no trailing slash except at /")
        tier = value["tier"]
        if tier not in tiers.TIERS:
            raise DoorError(f"{rid}.tier: expected free, window or touch")
        contains = None
        if "contains" in path:
            if tier == "free":
                raise DoorError(f"{rid}.path.contains: only for a window or touch row")
            contains = tuple(w.lower() for w in _sequence(path["contains"], WORD_RE.fullmatch, f"{rid}.path.contains"))
            if len(contains) > WORDS_MAX:
                raise DoorError(f"{rid}.path.contains: at most {WORDS_MAX} words")
        audience = _users(value["users"], f"{rid}.users") if "users" in value else users
        if any(u not in users and not (u.startswith("job:") and "jobs" in users) for u in audience):
            raise DoorError(f"{rid}.users: must narrow the door's users")
        if "rules" in value:
            try:
                request_rules.validate(value["rules"], auth, max_body)
            except request_rules.RuleError as e:
                raise DoorError(f"{rid}.rules: {e}") from None
        row = DoorRow(rid, methods, path.get("exact"), path.get("prefix"), tier, audience, path.get("pattern"),
                      value.get("rules"), contains)
        for previous in rows:
            if (_rows_overlap(row, previous) and _share_caller(row, previous)
                    and not (row.overrides(previous) or previous.overrides(row))
                    and not request_rules.separate(row.rules, previous.rules)):
                raise DoorError(f"{rid}: overlapping method and path rows: a request could fit {previous.id} too")
        rows.append(row)
    test = None
    if "test" in doc:
        test = doc["test"]
        _keys(test, {"method", "path", "expect"}, set(), "test")
        if test["method"] not in READS:
            raise DoorError("test.method: expected GET or HEAD")
        target = _text(test["path"], "test.path", 1024)
        if any(not 0x21 <= ord(c) <= 0x7e for c in target) or "#" in target:
            raise DoorError("test.path: expected an HTTP path and optional query")
        path = validate_path(target.partition("?")[0])
        if type(test["expect"]) is not int or not 200 <= test["expect"] <= 299:
            raise DoorError("test.expect: expected a 2xx status")
    door = Door(name, service, account, upstream, auth, users, tuple(rows), test, doc, enrollment_id, max_body,
                address, max_answer)
    if test and not any(row.tier == "free" for row in door.rows_for(test["method"], path)):
        raise DoorError("test: must match a free read row, and no stricter one")
    return door


def _unique_object(pairs: list[tuple]) -> dict:
    doc = {}
    for k, v in pairs:
        if k in doc:
            raise DoorError(f"duplicate JSON key: {k}")
        doc[k] = v
    return doc


def loads(data: bytes, source: str = "door", *, installed: bool = False) -> Door:
    if len(data) > FILE_MAX:
        raise DoorError(f"{source}: over {FILE_MAX} bytes")
    try:
        doc = json.loads(data, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError) as exc:
        raise DoorError(f"{source}: invalid JSON ({exc})") from None
    return parse(doc, source, installed=installed)


def load(path: str | os.PathLike, *, installed: bool = False) -> Door:
    path = os.fspath(path)
    if installed:
        with root_files.parent(path) as (directory, filename), root_files.open_file(directory, filename) as f:
            return _load_named(f, path)
    with open(path, "rb") as f:
        return loads(f.read(FILE_MAX + 1), path)


def body_limit(name: str, default: int) -> int:
    """How much a client command may send: its own default, or the higher limit the installed door file sets."""
    try:
        door = load(Path(paths.DOORS_DIR, f"{name}.json"), installed=True)
    except (OSError, ValueError, config.SiteError):
        return default
    return door.max_body if door.max_body > MAX_BODY else default


def _load_named(f, path: str) -> Door:
    door = loads(f.read(FILE_MAX + 1), path, installed=True)
    if os.path.basename(path) != door.name + ".json":
        raise DoorError(f"{path}: expected filename {door.name}.json")
    return door


def load_dir(directory: str | os.PathLike, *, trusted: bool = True) -> dict[str, Door]:
    """Load installed definitions; only an explicit test root may bypass root ownership checks."""
    path = Path(directory)
    out = {}

    def definitions(names):
        return sorted(n for n in names if n.endswith(".json") and not n.endswith(".probe.json"))

    if not trusted:
        try:
            names = os.listdir(path)
        except FileNotFoundError:
            return out
        for name in definitions(names):
            entry = path / name
            with entry.open("rb") as f:
                door = _load_named(f, str(entry))
            out[door.name] = door
        return out

    try:
        with root_files.parent(str(path / "catalog")) as (directory_fd, _):
            scan_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=directory_fd)
            try:
                names = os.listdir(scan_fd)
            finally:
                os.close(scan_fd)
            for name in definitions(names):
                with root_files.open_file(directory_fd, name) as f:
                    door = _load_named(f, str(path / name))
                out[door.name] = door
    except FileNotFoundError:
        if out or os.path.lexists(path):
            raise
    return out


def dumps(door: Door) -> bytes:
    return (json.dumps(door.doc, indent=2, sort_keys=True) + "\n").encode()


def doors_dir(root: str = "") -> str:
    return root + paths.DOORS_DIR


def cred_dir(root: str = "") -> str:
    return f"{root}{paths.CREDSTORE}/{paths.PREFIX}-agw"


def record_path(cfg: str) -> str:
    return cfg + ".sha256"


def session_class(operator: str | None = None) -> str:
    return f"uid:{operator or config.site().operator}"


def subject(operator: str | None = None) -> str:
    return config.site().sub_prefix + session_class(operator)
