"""Site configuration: one root-owned site.toml holds every value that names a site.

Finding the file (no config argument: units run `python3 -I <script>`):

  1. an in-process override set with `use()` (tests),
  2. the environment variable ITEM17_SITE (tests and `--simulate` runs; only root sets a unit's environment),
  3. the file SITE at the top of the framework tree (`<FW_LIB>/SITE`, written root-owned by install-core): one line,
     the absolute path of site.toml (default /etc/<prefix>/site.toml).

Nothing is read at import time. Code asks `site()` when it needs a value, so a test can load two different site files
in one process (`use()` drops the cache). `from <module> import <site constant>` is not allowed in framework code: the
value would be frozen at import.

Validation is strict, like manifests: an unknown section or key is an error, except inside `[adapters.<name>]`, which
its adapter validates itself, and inside `[mcp.servers.<name>]`, whose keys are checked here.
"""

from __future__ import annotations

import copy
import ipaddress
import os
import re
import stat
import threading
import tomllib
from typing import Any

from manifest.keys import SANDBOX_KEYS, TOP_KEYS

FW_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE_POINTER = os.path.join(FW_ROOT, "SITE")
ENV = "ITEM17_SITE"
SCHEMA_VERSION = 1

UNIT_CREDENTIAL_BYTES = 1 << 20  # systemd's aggregate plaintext budget per unit
RUN_TOKEN_BYTES = 32 << 10  # reserve for a fresh token, not just this invocation's token

PREFIX_RE = re.compile(r"^[a-z][a-z0-9]{0,14}$")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
CRED_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
WORD_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,40}$")
TZ_RE = re.compile(r"^$|^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$")
UNIT_GLOB_RE = re.compile(r"^[A-Za-z0-9@._:*-]{1,128}$")
FAILURE_UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}(@%n)?\.service")
ABS_RE = re.compile(r"^/[A-Za-z0-9._/@+*-]*$")   # "*": a glob in protected_paths
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class SiteError(Exception):
    """site.toml is missing, unreadable or invalid. The message names the key, never a secret (there are none)."""


# ---------------------------------------------------------------- schema
DEFAULT_SECRET_PATHS = ("~/.ssh", "~/.gnupg", "~/.claude/.credentials.json", "~/.config/gh", "~/.kube", "~/.aws",
                        "~/.docker/config.json", "~/.netrc", "~/.password-store", "~/.local/share/keyrings")

# section -> key -> (kind, default). "<prefix>" in a default string is replaced by [site] prefix after loading.
# Kinds: str, int, bool, strlist, path, pathlist ("~" expands against operator.home), table (free-form dict).

SCHEMA: dict[str, dict[str, tuple[str, Any]]] = {
    "site": {
        "name": ("name", None),                 # required: the trust domain (sub = spiffe://<name>/job/<class>)
        "prefix": ("prefix", "i17"),            # unit, user, path, header and env prefix
        "job_uid_min": ("int", 20000),
        "job_uid_max": ("int", 29999),
        "timezone": ("tz", ""),                 # empty = the host's zone
    },
    "operator": {
        "user": ("user", "operator"),
        "home": ("path", "/home/operator"),
        "session_units": ("unitlist", ["session-*.scope", "tmux-spawn-*.scope"]),
        "allowed_user_units": ("unitlist", []),
        "max_connections": ("int", 4),          # what the session may have open at the gate at once, at most 32
        "requests_per_minute": ("int", 60),     # at most 600
        "protected_paths": ("pathlist", ["~/.claude/settings.json", "~/.claude/hooks", "~/.ssh", "~/bin"]),
        "protected_parents": ("pathlist", ["~", "~/.claude", "~/.config"]),
        "job_code_dirs": ("pathlist", ["/srv/jobs"]),
        "host_label": ("word", None),           # default: [site] name
        # made inaccessible to a read_everything (backup) class: the usual credential files of common tools, no
        # one vendor's; a site adds its own vault CLI's folder. A missing path is fine (InaccessiblePaths=-).
        "secret_paths": ("pathlist", list(DEFAULT_SECRET_PATHS)),
        "forbidden_bind_paths": ("pathlist", ["~/.claude", "~/.config", "~/.ssh", "~/.local", "~/.gnupg"]),
        # folders under /srv/pub/<operator> the operator itself writes (the nightly check accepts its named entry there)
        "export_writes": ("wordlist", []),
    },
    "python": {
        "bin": ("path", "/usr/bin/python3"),
    },
    "gateway": {
        "agentgateway": ("path", "/usr/local/lib/<prefix>-fw/agentgateway/agentgateway"),
        "bridge_port": ("port", 8088),
    },
    "ports": {
        "agw": ("port", 15100),
    },
    "network": {
        "ingress_cidrs": ("cidrlist", ["127.0.0.1/32"]),
        "lan_cidrs": ("cidrlist", []),
    },
    "classes": {
        # The site's own service that systemd starts when a job fails; "@%n" passes it the failed unit's name.
        "on_failure": ("failure_unit", ""),
        "read_everything": ("wordlist", []),
        # Backup class -> exact IPAddressAllow entries for a scheduled, root-owned program.
        "backup_network": ("backup_network", {}),
        # host paths (beyond the fixed list) a read_everything class must never see; /root is always added
        "read_everything_hidden": ("pathlist", []),
        # class -> the name of its own queue (/srv/queue/<name>, group q-<name>) when it is not the class name: a class
        # that took over a queue its writers already submit to (for example the operator's own queue)
        "queue_names": ("wordtable", {}),
        # class -> state folders outside /var/lib it owns and binds, which the operator's session also writes
        "state_binds": ("pathtable", {}),
        # Exact read-only legacy data binds for classes with release code roots (normal sandbox rules still apply).
        "release_data_binds": ("pathtable", {}),
        # One more folder of root-owned code that classes with read_everything or a rotating credential may run.
        "privileged_code_dir": ("path", ""),
        # Private installer owns these classes; the core parser recognizes only the listed extension keys.
        "site_managed": ("site_managed", {}),
    },
    "credentials": {
        "raw": ("credtable", {}),               # name -> what it is; a list of names is accepted too
        "rotating": ("table", {}),             # raw credential name -> the class that can re-seal it
    },
    "approve": {
        "rp_id": ("str", ""),                   # WebAuthn relying party (host name); empty: no service
        "tiers": ("path", "/etc/<prefix>/approve/tiers.json"),  # the tier list every door and the gate read
        "window_s": ("int", 28800),             # how long one touch opens the window
        "grant_life_s": ("int", 7200),          # how long a touch's single-use grant waits for its door
        "request_life_s": ("int", 7200),        # how long a parked request waits for a touch
        "max_pending": ("int", 50),             # waiting requests at most
        "signer_users": ("wordlist", []),       # system users that may deliver a proof (a touch service); root always
        "web_user": ("str", ""),
        "listen": ("str", ""),                  # the approval page's own private IPv4 address (port 443); empty: no page
        "operator_devices": ("table", {}),
        "cert_tool": ("path", "/usr/bin/tailscale"),
    },
    "jobs_store": {
        "enabled": ("bool", False),
        "private_parts": ("wordlist", []),
    },
    "sas": {
        "default_minutes": ("int", 60),
        "max_minutes": ("int", 240),
    },
    # One agent per Kubernetes pod (common/workload.py, docs/agent-mail.md). Empty api: no workloads.
    "kubernetes": {
        "api": ("str", ""),                     # https://host:port of the cluster's API server
        "issuer": ("str", ""),                  # the cluster's service account token issuer
        "audience": ("str", ""),                # the audience of the pods' projected tokens
        "ca_file": ("path", ""),                # the API server's CA (PEM)
        "reviewer_file": ("path", ""),          # a token allowed to create tokenreviews, readable by the mint
        "relay_user": ("user", "<prefix>-workload-relay"),
        "listen": ("str", ""),                  # ip:port the relay serves pods on (TLS)
        "tls_cert": ("path", ""),
        "tls_key": ("path", ""),
        "max_connections": ("int", 4),          # for each workload by itself, with the same bounds as in [operator]
        "requests_per_minute": ("int", 60),
        "workloads": ("table", {}),             # name -> {namespace, service_account, uid}
    },
}


def _expand(p: str, home: str) -> str:
    if p == "~":
        return home
    if p.startswith("~/"):
        return home.rstrip("/") + p[1:]
    return p


def _check(kind: str, v: Any, where: str) -> Any:
    def bad(why: str):
        raise SiteError(f"{where}: {why}")

    if kind == "bool":
        if not isinstance(v, bool):
            bad("must be a boolean")
        return v
    if kind in ("str", "tz", "name", "prefix", "user", "word", "path", "failure_unit"):
        if not isinstance(v, str):
            bad("must be a string")
        if kind == "tz" and not TZ_RE.fullmatch(v):
            bad("not a time zone name")
        if kind == "name" and not NAME_RE.fullmatch(v):
            bad("must be lower-case letters, digits and dashes")
        if kind == "prefix" and not PREFIX_RE.fullmatch(v):
            bad("must be 1-15 lower-case letters and digits, starting with a letter")
        if kind == "user" and not USER_RE.fullmatch(v):
            bad("not a user name")
        if kind == "word" and not WORD_RE.fullmatch(v):
            bad("must be a short lower-case word")
        if kind == "failure_unit" and v and not FAILURE_UNIT_RE.fullmatch(v):
            bad("must be a service name such as site-alert.service or site-alert@%n.service")
        if kind == "path" and v and not (ABS_RE.fullmatch(v) or (v.startswith("~") and ABS_RE.fullmatch(v[1:] or "/"))):
            bad("must be an absolute path (or start with ~)")
        return v
    if kind in ("int", "port"):
        if not isinstance(v, int) or isinstance(v, bool):
            bad("must be an integer")
        if kind == "port" and not 1 <= v <= 65535:
            bad("not a port")
        return v
    if kind in ("strlist", "wordlist", "pathlist", "unitlist", "cidrlist"):
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            bad("must be a list of strings")
        for x in v:
            if kind == "wordlist" and not WORD_RE.fullmatch(x):
                bad(f"{x!r} is not a short lower-case word")
            if kind == "pathlist":
                _check("path", x, where)
            if kind == "unitlist" and not UNIT_GLOB_RE.fullmatch(x):
                bad(f"{x!r} is not a unit name or glob")
            if kind == "cidrlist":
                try:
                    ipaddress.ip_network(x)
                except ValueError:
                    bad(f"{x!r} is not a CIDR")
        return list(v)
    if kind == "table":
        if not isinstance(v, dict):
            bad("must be a table")
        return copy.deepcopy(v)
    if kind in ("wordtable", "pathtable"):
        if not isinstance(v, dict):
            bad("must be a table")
        for k, d in v.items():
            if not WORD_RE.fullmatch(k):
                bad(f"{k!r} is not a class name")
            if kind == "wordtable" and (not isinstance(d, str) or not WORD_RE.fullmatch(d)):
                bad(f"{k}: a short lower-case name")
            if kind == "pathtable":
                if not isinstance(d, list) or not all(isinstance(x, str) and x.startswith("/") and ABS_RE.fullmatch(x)
                                                      and "*" not in x and ".." not in x.split("/") for x in d):
                    bad(f"{k}: a list of absolute paths")
        return copy.deepcopy(v)
    if kind == "backup_network":
        if not isinstance(v, dict):
            bad("must be a table of backup classes")
        for cls, addresses in v.items():
            if len(cls) < 3 or not NAME_RE.fullmatch(cls):
                bad(f"{cls!r} is not a class name")
            _check("cidrlist", addresses, f"{where}.{cls}")
            if not 1 <= len(addresses) <= 32 or len(set(addresses)) != len(addresses):
                bad(f"{cls}: expected 1..32 distinct addresses or CIDRs")
            for address in addresses:
                net = ipaddress.ip_network(address)
                # Use unambiguous systemd syntax. Only the resolver stub may be on host loopback.
                if (net.version != 4 or address not in (str(net), str(net.network_address))
                        or net.prefixlen < 24 or net.is_link_local or net.is_multicast or net.is_reserved
                        or net.network_address.packed[0] == 0
                        or net.is_loopback and net != ipaddress.ip_network("127.0.0.53")):
                    bad(f"{cls}: expected a backup IPv4 address or /24 or narrower network")
        return copy.deepcopy(v)
    if kind == "site_managed":
        if not isinstance(v, dict):
            bad("must be a table")
        namespaces = {"manifest_keys": TOP_KEYS, "sandbox_keys": SANDBOX_KEYS}
        out = {}
        for cls, policy in v.items():
            if len(cls) < 3 or not NAME_RE.fullmatch(cls):
                bad(f"{cls!r} is not a class name")
            if not isinstance(policy, dict) or policy.keys() - namespaces.keys():
                bad(f"{cls}: expected a table of manifest_keys and sandbox_keys")
            fields = {}
            for key, reserved in namespaces.items():
                loc = f"{where}.{cls}.{key}"
                names = _check("strlist", policy.get(key, []), loc)
                if any(not IDENTIFIER_RE.fullmatch(name) for name in names):
                    raise SiteError(f"{loc}: expected field identifiers")
                unique = set(names)
                if len(unique) != len(names):
                    raise SiteError(f"{loc}: duplicate field names")
                if unique & reserved:
                    raise SiteError(f"{loc}: cannot delegate core keys {sorted(unique & reserved)}")
                fields[key] = names
            out[cls] = fields
        return out
    if kind == "credtable":
        if isinstance(v, list) and all(isinstance(x, str) for x in v):
            v = dict.fromkeys(v, "")
        if not isinstance(v, dict):
            bad("must be a table or a list of names")
        for k, d in v.items():
            if not CRED_RE.fullmatch(k) or k in {".", "..", "run-token"} or not isinstance(d, str):
                bad(f"{k!r}: a credential name with a string description")
        return dict(v)
    raise AssertionError(kind)


def parse(doc: dict, source: str = "site.toml") -> "Site":
    if not isinstance(doc, dict):
        raise SiteError(f"{source}: not a table")
    if type(doc.get("schema")) is not int or doc["schema"] != SCHEMA_VERSION:
        raise SiteError(f"{source}: schema must be {SCHEMA_VERSION}")
    for k in doc:
        if k != "schema" and k not in SCHEMA:
            raise SiteError(f"{source}: unknown section [{k}]")
    raw_site = doc.get("site")
    if not isinstance(raw_site, dict) or "name" not in raw_site:
        raise SiteError(f"{source}: [site] name is required")
    prefix = raw_site.get("prefix", SCHEMA["site"]["prefix"][1])
    _check("prefix", prefix, f"{source}: site.prefix")
    out: dict[str, dict[str, Any]] = {}
    for sec, keys in SCHEMA.items():
        given = doc.get(sec, {})
        if not isinstance(given, dict):
            raise SiteError(f"{source}: [{sec}] must be a table")
        vals: dict[str, Any] = {}
        for k, v in given.items():
            if k not in keys:
                raise SiteError(f"{source}: unknown key {sec}.{k}")
            vals[k] = _check(keys[k][0], v, f"{source}: {sec}.{k}")
        for k, (kind, default) in keys.items():
            if k not in vals:
                if isinstance(default, str):
                    default = default.replace("<prefix>", prefix)
                vals[k] = copy.deepcopy(default)
        out[sec] = vals
    release_binds = out["classes"]["release_data_binds"]
    for cls, binds in release_binds.items():
        release_binds[cls] = [os.path.normpath("/" + path.lstrip("/")) for path in binds]
    creds = out["credentials"]
    for name, owner in creds["rotating"].items():
        where = f"{source}: credentials.rotating"
        if name not in creds["raw"] or name in (".", "..", "run-token"):
            raise SiteError(f"{where}: use a name from credentials.raw, not a reserved name")
        if not isinstance(owner, str) or len(owner) < 3 or not NAME_RE.fullmatch(owner):
            raise SiteError(f"{where}: each credential must name a job class")
    s = out["site"]
    if not (0 < s["job_uid_min"] <= s["job_uid_max"] < 2 ** 31) or s["job_uid_min"] < 1000:
        raise SiteError(f"{source}: site.job_uid_min..job_uid_max must be a range at or above 1000")
    op = out["operator"]
    if op["user"] == "root" or op["user"].startswith("job-"):
        raise SiteError(f"{source}: operator.user must be a non-job, non-root login")
    if "home" not in doc.get("operator", {}):
        op["home"] = f"/home/{op['user']}"
    home = op["home"]
    if not home.startswith("/") or home.startswith("//") or os.path.normpath(home) != home or home == "/":
        raise SiteError(f"{source}: operator.home must be a normalized absolute directory below /")
    for key in ("protected_paths", "protected_parents", "job_code_dirs", "secret_paths", "forbidden_bind_paths"):
        op[key] = [_expand(p, home) for p in op[key]]
    op["job_code_dirs"] = [os.path.normpath("/" + p.lstrip("/")) for p in op["job_code_dirs"]]
    out["classes"]["read_everything_hidden"] = [_expand(p, home) for p in out["classes"]["read_everything_hidden"]]
    for key, most in (("max_connections", 32), ("requests_per_minute", 600)):
        for section in ("operator", "kubernetes"):
            if not 1 <= out[section][key] <= most:
                raise SiteError(f"{source}: {section}.{key} must be from 1 to {most}")
    if op["host_label"] is None:
        op["host_label"] = s["name"]
    approve = out["approve"]
    if approve["tiers"] != f"/etc/{prefix}/approve/tiers.json":
        raise SiteError(f"{source}: approve.tiers must be inside the native approval configuration")
    if any(approve[key] <= 0 for key in ("window_s", "grant_life_s", "request_life_s", "max_pending")):
        raise SiteError(f"{source}: approval lifetimes and queue limit must be positive")
    sas = out["sas"]
    if not 1 <= sas["default_minutes"] <= sas["max_minutes"] <= 1440:
        raise SiteError(f"{source}: invalid Sas lease duration")
    private_parts = out["jobs_store"]["private_parts"]
    if len(set(private_parts)) != len(private_parts) or not all(NAME_RE.fullmatch(x) for x in private_parts):
        raise SiteError(f"{source}: jobs_store.private_parts must contain distinct class names")
    if out["ports"]["agw"] == out["gateway"]["bridge_port"]:
        raise SiteError(f"{source}: gateway and bridge cannot share a port")
    site = Site(out, source)
    for folder in op["job_code_dirs"]:
        if site.holds_protected(folder):
            raise SiteError(f"{source}: operator.job_code_dirs: {folder} holds the operator's home or a path no job may bind")
    code_dir = out["classes"]["privileged_code_dir"]
    if code_dir and (not code_dir.startswith("/") or code_dir.startswith("//") or "*" in code_dir
                     or os.path.normpath(code_dir) != code_dir or site.holds_protected(code_dir)):
        raise SiteError(f"{source}: classes.privileged_code_dir: must be a normalized absolute folder that does not hold "
                        "the operator's home or a path no job may bind")
    from common import workload
    workload.cluster(site)
    return site


class Site:
    """A validated site config. `s.v("operator", "home")` reads a key; the properties are the derived names."""

    def __init__(self, data: dict, source: str):
        self.data = data
        self.source = source

    def v(self, section: str, key: str) -> Any:
        return self.data[section][key]

    # --- names derived from [site]
    @property
    def name(self) -> str:
        return self.data["site"]["name"]

    @property
    def prefix(self) -> str:
        return self.data["site"]["prefix"]

    @property
    def env_prefix(self) -> str:
        """Prefix of environment variable names (I17_GW for prefix i17)."""
        return self.prefix.upper()

    @property
    def issuer(self) -> str:
        return f"{self.prefix}-mint/{self.name}"

    @property
    def audience(self) -> str:
        return f"{self.prefix}-gw"

    @property
    def sub_prefix(self) -> str:
        return f"spiffe://{self.name}/job/"

    @property
    def etc(self) -> str:
        return f"/etc/{self.prefix}"

    @property
    def fw_lib(self) -> str:
        return f"/usr/local/lib/{self.prefix}-fw"

    @property
    def uid_min(self) -> int:
        return self.data["site"]["job_uid_min"]

    @property
    def uid_max(self) -> int:
        return self.data["site"]["job_uid_max"]

    @property
    def operator(self) -> str:
        return self.data["operator"]["user"]

    @property
    def operator_home(self) -> str:
        return self.data["operator"]["home"]

    @property
    def python(self) -> str:
        return self.data["python"]["bin"]

    @property
    def forbidden_binds(self) -> tuple[str, ...]:
        """Paths no job may bind, nor anything inside them."""
        return (*self.data["operator"]["forbidden_bind_paths"], "/etc/credstore", "/etc/credstore.encrypted",
                f"/var/lib/{self.prefix}-mint", "/var/lib/systemd", "/root", "/proc", "/sys", "/dev",
                f"/run/{self.prefix}-mint")

    def holds_protected(self, folder: str) -> bool:
        """This normalized folder is or holds the operator's home or a path no job may bind."""
        return any(p == folder or p.startswith(folder.rstrip("/") + "/")
                   for p in (self.operator_home, *self.forbidden_binds))

    def port(self, name: str) -> int:
        return self.data["ports"][name]

    def lan_ok(self, addr: str) -> bool:
        """addr (an IP) is inside one of [network] lan_cidrs."""
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(c) for c in self.data["network"]["lan_cidrs"])

    def ingress_ok(self, addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(c) for c in self.data["network"]["ingress_cidrs"])

    def __repr__(self) -> str:
        return f"Site({self.name!r}, prefix={self.prefix!r}, from {self.source})"


# ---------------------------------------------------------------- loading


def load(path: str) -> Site:
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except FileNotFoundError:
        raise SiteError(f"site config {path} not found") from None
    except tomllib.TOMLDecodeError as e:
        raise SiteError(f"{path}: {e}") from None
    return parse(doc, path)


def read_trusted(path: str | os.PathLike[str]) -> str:
    """Read site text owned by the effective user through trusted directories."""
    source = os.fspath(path)
    absolute = source if os.path.isabs(source) else os.path.join(os.getcwd(), source)
    parts = [p for p in absolute.split("/") if p and p != "."]
    if ".." in parts or not parts or source.endswith(("/", "/.")):
        raise SiteError(f"untrusted site path: {source}")
    owner = os.geteuid()
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        parent = os.open("/", dir_flags)
        try:
            for i, part in enumerate(parts):
                st = os.fstat(parent)
                if st.st_uid not in (0, owner) or st.st_mode & 0o022:
                    raise SiteError(f"untrusted site directory: {source}")
                if i == len(parts) - 1:
                    fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                    break
                child = os.open(part, dir_flags, dir_fd=parent)
                os.close(parent)
                parent = child
        finally:
            os.close(parent)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
                raise SiteError(f"untrusted site file: {source}")
            return f.read().decode("utf-8")
    except OSError as e:
        raise SiteError(f"untrusted site path {source}: {e.strerror}") from None
    except UnicodeDecodeError as e:
        raise SiteError(f"{source}: {e}") from None


def load_trusted(path: str | os.PathLike[str]) -> Site:
    return loads(read_trusted(path), os.fspath(path))


def loads(text: str, source: str = "<string>") -> Site:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise SiteError(f"{source}: {e}") from None
    return parse(doc, source)


def pointer_path(fw_root: str = FW_ROOT) -> str | None:
    """The site.toml path named by <fw_root>/SITE, or None when there is no SITE file."""
    p = os.path.join(fw_root, "SITE")
    try:
        with open(p) as f:
            text = f.read().strip()
    except FileNotFoundError:
        return None
    if not text or "\n" in text or not text.startswith("/"):
        raise SiteError(f"{p}: must hold one absolute path")
    return text


_lock = threading.Lock()
_override: Site | None = None
_cache: dict[str, Site] = {}


def locate() -> str:
    env = os.environ.get(ENV)
    if env:
        return env
    p = pointer_path()
    if p:
        return p
    raise SiteError(f"no site config: {SITE_POINTER} is missing and {ENV} is not set "
                    "(install-core writes SITE; in a checkout pass --site FILE; tests set ITEM17_SITE)")


def site() -> Site:
    """The site config for this process (lazy, cached per path)."""
    if _override is not None:
        return _override
    path = locate()
    with _lock:
        s = _cache.get(path)
        if s is None:
            s = _cache[path] = load(path)
        return s


def read_site() -> Site:
    """The site config as the file is now, for settings that apply without a restart."""
    return load(locate()) if _override is None else _override


def use(s: "Site | str | None") -> None:
    """Tests: use this Site (or the site.toml at this path) for every later site() call; None clears it."""
    global _override
    with _lock:
        _cache.clear()
        _override = load(s) if isinstance(s, str) else s


class using:
    """Context manager: `with config.using(site): ...` restores the previous override afterwards."""

    def __init__(self, s: "Site | str"):
        self.new = load(s) if isinstance(s, str) else s

    def __enter__(self) -> Site:
        global _override
        self.old = _override
        _override = self.new
        return self.new

    def __exit__(self, *exc) -> None:
        global _override
        _override = self.old
