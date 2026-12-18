"""Doors (docs/doors.md): one small declarative file per door, and the checks the gateway generator and
`door doctor` share.

A door lets the operator's session reach one HTTP service through the pipe without ever holding its key:

    session -> mint (a pass for the operator) -> gate (the door's tier rows) -> agentgateway route /<door>/ -> upstream

and agentgateway adds the sealed key as one request header. Every door is built the same way, by `door add`
(cli/door.py): mint (seal the key), gate (add the tier rows), agentgateway (generate and load the route, TEST).

The file, `/etc/<prefix>/doors/<door>.json` (root 0644), JSON:

    {"v": 1,
     "door": "open-webui",                      the name: route /open-webui/, sealed credential "open-webui"
     "service": "Open WebUI admin API",         what it is, for people and the access map
     "upstream": "http://127.0.0.1:3000",    scheme://host[:port], no path; plain http only to a private or loopback address
     "auth": {"header": "Authorization", "prefix": "Bearer "},
     "rows": [{"id": "open-webui-read", "methods": ["GET", "HEAD"], "tier": "free",
               "action": "Read Open WebUI", "what": "..."},
              {"id": "open-webui-keys", "methods": ["GET"], "paths": ["*api_key*"], "tier": "window", ...},
              {"id": "open-webui-write", "methods": ["POST", "PUT", "PATCH", "DELETE"], "tier": "window", ...}],
     "test": {"method": "GET", "path": "/api/models", "expect": 200},
     "limits": ["reads that can return a key or secret config need the window too"],
     "probe": {"path": "/api/v1/users/all", "access": "admin"}}

Rows: every method must have a row without `paths`; a request takes every row whose methods and paths match it, and
the strictest tier wins. `paths` are lower-case patterns matched against the lower-cased path inside the door
(`*` matches anything: "/api/v1/configs*", "*api_key*"). A row that allows a write is never Free, except in a
door marked `"money": true` (the wallet door, docs/wallet.md): a loopback signer whose spending limits are enforced
on-chain, where the chain, not the window, is the limit. Row ids start with "<door>-". The TEST and
the probe are reads (GET or HEAD): they never need a touch. `limits` (optional): what does not work through the door,
one line each, for the access map.

The probe runs at install and its answer is recorded in `<door>.probe.json` for the access map (extensions/item17
access.ts in Trailcam): {"at", "path", "status", "access", "account"}. `access` is the kind the door file declares
(e.g. "admin", "read"), recorded only when the probe answers 2xx; `account` names a dotted key of the JSON answer
whose value is the account the key acts as (e.g. "login").

Standard library only.
"""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from common import config, paths, tiers

VERSION = 1
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
PICK_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}$")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
READS = ("GET", "HEAD")
# names the core routes and the pipe's own services use
RESERVED = frozenset(("telegram", "anthropic", "fetch", "mcp", "adapt", "approve", "gate", "mint", "agw", "doors"))
KEYS = frozenset(("v", "door", "service", "upstream", "auth", "rows", "test", "probe", "limits", "money"))
ROW_KEYS = frozenset(("id", "methods", "paths", "tier", "action", "what"))
FILE_MAX = 64 * 1024
SESSION_UNIT = "session"


class DoorError(ValueError):
    pass


@dataclass(frozen=True)
class Door:
    name: str
    service: str
    host: str              # host:port
    tls: bool
    header: str
    prefix: str
    rows: tuple
    test: dict
    probe: dict | None
    doc: dict = field(repr=False, compare=False)

    @property
    def cred(self) -> str:
        """The sealed credential's name, in the gateway's credential store."""
        return self.name

    @property
    def route(self) -> str:
        """The agentgateway route's name."""
        return f"door-{self.name}"

    @property
    def upstream(self) -> dict:
        return {"host": self.host, "tls": self.tls}

    def row_ids(self) -> list[str]:
        return [r["id"] for r in self.rows]

    def tier_rows(self) -> list[dict]:
        """The rows `door add` puts in the tier list (common/tiers.py shape)."""
        return [{"id": r["id"], "area": f"door {self.name}", "action": r["action"], "what": r["what"],
                 "tier": r["tier"], "fixed": False, "set_by": "operator", "count_14d": None, "history": []}
                for r in self.rows]

    def rows_for(self, method: str, path: str) -> list[str]:
        """The row ids a request takes: `path` is the path inside the door (after /<door>)."""
        low = path.lower()
        return [r["id"] for r in self.rows
                if method in r["methods"] and (not r["paths"] or any(fnmatch.fnmatchcase(low, p) for p in r["paths"]))]


def _text(x, where: str, cap: int = 600) -> str:
    if not isinstance(x, str) or not x or len(x) > cap or not x.isprintable():
        raise DoorError(f"{where}: printable text of 1-{cap} characters")
    return x


def _read_call(c, where: str, keys: frozenset, required: frozenset) -> dict:
    if not isinstance(c, dict) or not required <= set(c) <= keys:
        raise DoorError(f"{where}: keys {sorted(required)} (and optionally {sorted(keys - required)})")
    if c.get("method", "GET") not in READS:
        raise DoorError(f"{where}: method must be GET or HEAD (a read never needs a touch)")
    p = c["path"]
    if not isinstance(p, str) or not p.startswith("/") or len(p) > 512 or any(ord(ch) < 0x21 or ord(ch) > 0x7e for ch in p):
        raise DoorError(f"{where}: path must start with / and be plain ASCII")
    return c


def _upstream(u) -> tuple[str, bool]:
    if not isinstance(u, str):
        raise DoorError("upstream: scheme://host[:port]")
    s = urlsplit(u)
    if s.scheme not in ("http", "https") or not s.hostname or s.path not in ("", "/") or s.query or s.fragment \
            or s.username or s.password:
        raise DoorError("upstream: http(s)://host[:port] with no path, query or login")
    try:
        port = s.port or (443 if s.scheme == "https" else 80)
    except ValueError:
        raise DoorError("upstream: bad port") from None
    if s.scheme == "http":
        try:
            ip = ipaddress.ip_address(s.hostname)
        except ValueError:
            ip = None
        if ip is None or not (ip.is_private or ip.is_loopback):
            raise DoorError("upstream: plain http only to a private or loopback address (the key would cross the "
                            "internet unencrypted)")
    host = f"[{s.hostname}]" if ":" in s.hostname else s.hostname
    return f"{host}:{port}", s.scheme == "https"


def parse(doc, source: str = "door") -> Door:
    if not isinstance(doc, dict) or not {"v", "door", "service", "upstream", "auth", "rows", "test"} <= set(doc) <= KEYS:
        raise DoorError(f"{source}: keys v, door, service, upstream, auth, rows, test (and optionally limits, probe)")
    if doc["v"] != VERSION or isinstance(doc["v"], bool):
        raise DoorError(f"{source}: v must be {VERSION}")
    name = doc["door"]
    if not isinstance(name, str) or not NAME_RE.fullmatch(name) or name in RESERVED:
        raise DoorError(f"{source}: door must be [a-z][a-z0-9-]{{0,30}} and not one of {sorted(RESERVED)}")
    where = f"door {name}"
    service = _text(doc["service"], f"{where}: service", 200)
    host, tls = _upstream(doc["upstream"])
    money = doc.get("money", False)
    if money is not False and (money is not True or tls or not host.startswith(("127.", "[::1]"))):
        raise DoorError(f"{where}: money is true only for a loopback signer whose limits the chain enforces "
                        "(docs/wallet.md)")
    auth = doc["auth"]
    if not isinstance(auth, dict) or not {"header"} <= set(auth) <= {"header", "prefix"} or \
            not isinstance(auth["header"], str) or not HEADER_RE.fullmatch(auth["header"]) or \
            not isinstance(auth.get("prefix", ""), str) or len(auth.get("prefix", "")) > 32 or \
            not auth.get("prefix", "").isprintable():
        raise DoorError(f"{where}: auth is {{\"header\": NAME, \"prefix\": TEXT}}")
    rows = doc["rows"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 8:
        raise DoorError(f"{where}: rows is a list of 1-8 rows")
    out, ids, bare = [], set(), set()
    for r in rows:
        if not isinstance(r, dict) or not ROW_KEYS - {"paths"} <= set(r) <= ROW_KEYS:
            raise DoorError(f"{where}: a row has id, methods, tier, action, what (and optionally paths)")
        rid = r["id"]
        if not isinstance(rid, str) or not tiers.ID_RE.fullmatch(rid) or not rid.startswith(name + "-") or rid in ids:
            raise DoorError(f"{where}: row ids are unique tier ids starting with {name}-")
        ids.add(rid)
        ms = r["methods"]
        if not isinstance(ms, list) or not ms or len(set(ms)) != len(ms) or not set(ms) <= set(METHODS):
            raise DoorError(f"{where}: row {rid}: methods from {list(METHODS)}")
        if r["tier"] not in tiers.TIERS:
            raise DoorError(f"{where}: row {rid}: tier is one of {list(tiers.TIERS)}")
        if r["tier"] == "free" and not set(ms) <= set(READS) and not money:
            raise DoorError(f"{where}: row {rid}: a row that allows a write is never free")
        ps = r.get("paths", [])
        if not isinstance(ps, list) or len(ps) > 16 or not all(
                isinstance(p, str) and p[:1] in ("/", "*") and 1 <= len(p) <= 256 and p.isascii() and p.isprintable()
                and p == p.lower() for p in ps):
            raise DoorError(f"{where}: row {rid}: paths are lower-case path patterns (* matches anything) "
                            "starting with / or *")
        if not ps:
            bare |= set(ms)
        out.append({"id": rid, "methods": list(ms), "paths": list(ps), "tier": r["tier"],
                    "action": _text(r["action"], f"{where}: row {rid}: action"),
                    "what": _text(r["what"], f"{where}: row {rid}: what")})
    if bare != set(METHODS):
        raise DoorError(f"{where}: methods without a row for every path: {sorted(set(METHODS) - bare)}")
    test = dict(_read_call(doc["test"], f"{where}: test", frozenset(("method", "path", "expect")), frozenset(("path",))))
    test.setdefault("method", "GET")
    test.setdefault("expect", 200)
    if not isinstance(test["expect"], int) or isinstance(test["expect"], bool) or not 200 <= test["expect"] <= 299:
        raise DoorError(f"{where}: test.expect is a 2xx status")
    limits = doc.get("limits", [])
    if not isinstance(limits, list) or len(limits) > 8:
        raise DoorError(f"{where}: limits is a list of at most 8 lines")
    for x in limits:
        _text(x, f"{where}: a limit", 300)
    probe = None
    if "probe" in doc:
        probe = dict(_read_call(doc["probe"], f"{where}: probe", frozenset(("path", "access", "account")),
                                frozenset(("path", "access"))))
        _text(probe["access"], f"{where}: probe.access", 60)
        if "account" in probe and (not isinstance(probe["account"], str) or not PICK_RE.fullmatch(probe["account"])):
            raise DoorError(f"{where}: probe.account is a dotted key of the answer")
    return Door(name, service, host, tls, auth["header"], auth.get("prefix", ""), tuple(out), test, probe, doc)


def loads(data: bytes, source: str = "door") -> Door:
    if len(data) > FILE_MAX:
        raise DoorError(f"{source}: over {FILE_MAX} bytes")
    try:
        doc = json.loads(data)
    except (ValueError, UnicodeDecodeError) as e:
        raise DoorError(f"{source}: not JSON ({e})") from None
    return parse(doc, source)


def load(path: str) -> Door:
    with open(path, "rb") as f:
        d = loads(f.read(FILE_MAX + 1), path)
    if os.path.basename(path) != d.name + ".json":
        raise DoorError(f"{path}: the file is named after its door ({d.name}.json)")
    return d


def dumps(d: Door) -> bytes:
    """The bytes `door add` installs: the description as given, sorted keys, one trailing newline."""
    return (json.dumps(d.doc, indent=2, sort_keys=True) + "\n").encode()


# ------------------------------------------------------------------ where things live (site config)


def doors_dir(root: str = "") -> str:
    return root + paths.DOORS_DIR


def generic(name: str, host: str, test: str, header: str = "Authorization", prefix: str | None = None) -> Door:
    """The generic route (`seal NAME --for HOST`): https://HOST, the key in one header (`Bearer ` before it in
    Authorization), reads Free, writes Window."""
    if prefix is None:
        prefix = "Bearer " if header.lower() == "authorization" else ""
    reads, writes = ["GET", "HEAD"], ["POST", "PUT", "PATCH", "DELETE"]
    return parse({"v": VERSION, "door": name, "service": f"{host} (generic route)", "upstream": f"https://{host}",
                  "auth": {"header": header, "prefix": prefix},
                  "rows": [{"id": f"{name}-read", "methods": reads, "tier": "free", "action": f"Read {host}",
                            "what": f"GET and HEAD requests to {host} with the sealed key {name}."},
                           {"id": f"{name}-write", "methods": writes, "tier": "window", "action": f"Change {host}",
                            "what": f"POST, PUT, PATCH and DELETE requests to {host} with the sealed key {name}."}],
                  "test": {"method": "GET", "path": test}}, f"seal {name}")


def door_names(root: str = "") -> list[str]:
    """Door names by file name only (no parse): what the gate routes and the mint scopes."""
    try:
        names = os.listdir(doors_dir(root))
    except OSError:
        return []
    return sorted(n[:-5] for n in names if n.endswith(".json") and NAME_RE.fullmatch(n[:-5]) and n[:-5] not in RESERVED)


def registered_names() -> set[str]:
    """Manifest-checker inventory, not permission to dispatch jobs to these doors."""
    registered = set()
    directory = doors_dir()
    try:
        files = os.listdir(directory)
    except (FileNotFoundError, PermissionError):
        return registered
    for filename in files:
        name = filename.removesuffix(".json")
        if not filename.endswith(".json") or not NAME_RE.fullmatch(name):
            continue
        path = os.path.join(directory, filename)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
                    continue
                data = f.read(FILE_MAX + 1)
        except (FileNotFoundError, PermissionError):
            continue
        except OSError as e:
            if e.errno == errno.ELOOP:
                continue
            raise
        if len(data) > FILE_MAX:
            continue
        try:
            doc = json.loads(data)
            if not isinstance(doc, dict) or type(doc.get("v")) is not int or doc["v"] != VERSION or doc.get("door") != name:
                continue
            if {"service", "account", "routes", "creds", "rows", "users", "probe"} <= doc.keys():
                # Older installed inventories list exact gateway route names; no upstream/auth is defined here.
                routes = doc["routes"]
                if isinstance(routes, list) and routes and all(isinstance(r, str) for r in routes):
                    registered.add(name)
                    registered.update(r for r in routes if NAME_RE.fullmatch(r))
            else:
                parse(doc, path)
                registered.add(name)
        except (ValueError, TypeError):
            continue
    return registered


def load_door(name: str, root: str = "") -> Door:
    if not NAME_RE.fullmatch(name):
        raise DoorError(f"bad door name {name!r}")
    return load(os.path.join(doors_dir(root), name + ".json"))


def load_all(root: str = "") -> tuple[dict[str, Door], list[str]]:
    """Every door file: (good doors by name, problems with the rest)."""
    good, bad = {}, []
    d = doors_dir(root)
    try:
        names = sorted(os.listdir(d))
    except FileNotFoundError:
        return good, bad
    for n in names:
        p = os.path.join(d, n)
        if n.endswith(".probe.json"):
            continue
        if not n.endswith(".json"):
            bad.append(f"{n}: not a door file")
            continue
        try:
            door = load(p)
        except (OSError, DoorError) as e:
            bad.append(f"{n}: {e}")
            continue
        good[door.name] = door
    return good, bad


def cred_dir(root: str = "") -> str:
    """The gateway's sealed credentials (cli/ops.py seal_target "gateway")."""
    return f"{root}{paths.CREDSTORE}/{paths.PREFIX}-agw"


def gateway_config(root: str = "") -> str:
    return root + paths.AGW_CONFIG


def record_path(cfg: str) -> str:
    """The generator's record of the config it last wrote: its SHA-256."""
    return cfg + ".sha256"


def probe_path(name: str, root: str = "") -> str:
    return os.path.join(doors_dir(root), name + ".probe.json")


def subject(operator: str | None = None) -> str:
    """The operator session's identity in a pass (no job class has a ':')."""
    return config.site().sub_prefix + session_class(operator)


def session_class(operator: str | None = None) -> str:
    return f"uid:{operator or config.site().operator}"


# ------------------------------------------------------------------ the checks (generator, doctor, door add)


def missing(d: Door, tiers_doc: dict | None, root: str = "") -> list[str]:
    """What door `d` lacks of mint and gate: its sealed credential, its tier rows."""
    out = []
    if not os.path.isfile(os.path.join(cred_dir(root), d.cred)):
        out.append(f"door {d.name}: no sealed credential {cred_dir()}/{d.cred} (the mint step)")
    if tiers_doc is None:
        out.append(f"door {d.name}: no tier list {paths.TIERS} (the gate step)")
    else:
        have = {r["id"] for r in tiers_doc["rows"]}
        gone = [i for i in d.row_ids() if i not in have]
        if gone:
            out.append(f"door {d.name}: tier rows missing from {paths.TIERS}: {', '.join(gone)} (the gate step)")
    return out


def read_tiers(root: str = "", owner: int = 0) -> tuple[dict | None, str | None]:
    path = root + paths.TIERS
    if not os.path.lexists(path):
        return None, None
    try:
        return tiers.read(path, owner), None
    except tiers.TierError as e:
        return None, f"tier list {paths.TIERS}: {e.detail or e.reason}"


def sha256_file(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except FileNotFoundError:
        return None


def edited(root: str = "") -> str | None:
    """None when the live gateway config is the one the generator last wrote; otherwise why not."""
    cfg = gateway_config(root)
    have = sha256_file(cfg)
    if have is None:
        return None
    try:
        with open(record_path(cfg), encoding="ascii") as f:
            want = f.read().strip()
    except FileNotFoundError:
        return f"{paths.AGW_CONFIG}: no record of the config the generator wrote ({paths.AGW_CONFIG}.sha256)"
    if have != want:
        return f"{paths.AGW_CONFIG} was changed after the generator wrote it (a hand edit)"
    return None


def problems(doors: dict[str, Door], core_creds, root: str = "", owner: int = 0) -> list[str]:
    """Every reason the generator must refuse: a door without its sealed credential or its tier rows, a sealed
    gateway credential that is neither a door's nor one the core routes use, an unreadable tier list."""
    out = []
    tdoc, err = read_tiers(root, owner)
    if err:
        out.append(err)
    for d in doors.values():
        out += missing(d, tdoc, root)
    known = {d.cred for d in doors.values()} | set(core_creds)
    try:
        sealed = sorted(os.listdir(cred_dir(root)))
    except FileNotFoundError:
        sealed = []
    for c in sealed:
        if c not in known:
            out.append(f"sealed credential {c} in {cred_dir()} has no door (a key with no route)")
    return out


def live_routes(root: str = "") -> list[str]:
    try:
        with open(gateway_config(root), encoding="utf-8") as f:
            cfg = json.loads(f.read().partition("\n")[2])
        return [r["name"] for r in cfg.get("routes", [])]
    except (OSError, ValueError, KeyError, TypeError):
        return []
