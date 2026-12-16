"""The site package registry: adapters, compare rules, migrate records, generator plugins, templates, backup decisions.

The framework holds the core routes (telegram, anthropic, fetch, mcp) and nothing that names a site. Everything a site
adds lives in its own site package, named in site.toml:

    [site_package]
    path = "/usr/local/lib/<prefix>-site/current"          # root-owned, versioned
    entry_points = { adapters = "mysite.adapters", compare_rules = "mysite.compare", migrate = "mysite.migrate",
                     templates = "mysite.templates", backup_decisions = "mysite.backup", generators = "mysite.generators",
                     secret_patterns = "mysite.secrets", gateway_routes = "mysite.routes",
                     claude_settings = "mysite.claude" }

Each entry point is a module of the site package. What each must define:

    adapters          adapters(site) -> list[Adapter]          login and write adapters behind the gateway
    compare_rules     RULES: {class: Rule}                     the TEST compare rule per class (migrate/compare.py)
    migrate           RECORDS: dict                            what the close and the nightly check know about old units
    templates         TEMPLATES_DIR, JOBS_DIR (paths), optional installed_path(rel, site) -> str | None,
                      optional values(site) -> {NAME: str or None}: extra @NAME@ placeholders for the site's own
                      templates (install/render.py; a template using a None value is not rendered)
    backup_decisions  DECISIONS, FIXED_SOURCES, PUB_SKIPS, FIXED_EXCLUDES (backup/coverage.py)
    generators        EXTENSIONS: list of manifest/generator plugins (manifest/schema.py, manifest/generate.py)
    secret_patterns   SECRET_PATTERNS: [(regex, what) or (regex, what, uses)]   extra secret shapes for the services
                      the site uses: the gate refuses them in every Telegram content mode (gate/verbs.py) and the
                      job client's scrub removes them (stamped, install/client_stamp.py); `uses` is a subset of
                      {"gate", "scrub"} (default both). Pure: the gate imports it, so only `re`-style data, no service code.
    gateway_routes    gateway_routes(site) -> list[GatewayRoute]   routes the gate builds itself from fixed verbs and
                      agentgateway forwards with a credential it attaches (backendAuth), the way the core's telegram
                      route works; unlike an adapter route, no adapter service holds a login. Optional CLIENT_SOURCE
                      (path of a standard-library module copied into the job client as item17_client/site_gw.py; its
                      __all__ names become gw.<name>) and client_stamp(site) -> {NAME: value} (more stamp values for it).
                      Imported by the gate: builders use gate/verbs.py's Reject, Upstream and helpers, no service code.
    claude_settings   DENY: [str]                              more deny rules for the job settings every Claude
                      class loads (install/claude/job-settings*.json, install/claude_settings.py): the site's own tool
                      names (an MCP tool of a service it uses), placed after the core's tool rules
    ops_verbs         ops_verbs(site) -> list[OpsVerb]         additional fixed local operations (docs/ops.md)

Loading rules:
  - nothing is read at import; every lookup goes through the current site (`config.site()`), cached per site;
  - the package is loaded only from a path whose every component is owned by root or by the loading user and is
    writable by nobody else (group-writable only for a user private group with no other members; a root-owned
    sticky folder such as /tmp is accepted as a parent); a path that fails this is an error, never skipped;
  - the mint and the gate import only the pure argument-check modules an adapters entry point imports, never service code.

A site without [site_package] has no adapters, no compare rules, no plugins: the core works alone.
"""

from __future__ import annotations

import grp
import importlib
import os
import pwd
import re
import stat
import sys
import threading
from dataclasses import dataclass
from typing import Any, Callable

from common import config

# the routes the core itself builds (gate/verbs.py BUILDERS + fetch); every other route is the site package's (a
# gateway route or an adapter route)
CORE_ROUTES = ("telegram", "anthropic", "fetch", "mcp", "webpush", "wallet-subs", "ollama")
ENTRY_POINTS = ("adapters", "compare_rules", "migrate", "templates", "backup_decisions", "generators",
                "secret_patterns", "gateway_routes", "claude_settings", "ops_verbs")
SECRET_USES = ("gate", "scrub")
SHARED_SERVICE = "login"      # login adapters without a service of their own share <prefix>-login.service


class RegistryError(Exception):
    """The site package is missing, unsafe to load, or an entry point is malformed."""


class VerbError(Exception):
    """An adapter refused a request: `status` (400, 403, 404) and a message without secrets."""

    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status, self.msg = status, msg


@dataclass(frozen=True)
class Adapter:
    """One adapter route. The gate validates a job's request with `validate` against the class's parameters (the
    token's tctx); the adapter service validates it again; the schema turns a manifest's [routes.<route>] table into
    those parameters with `params`."""

    route: str
    verbs: tuple[str, ...]
    validate: Callable[[str, Any, dict], dict]     # (verb, args, allow) -> normalized args, or raise VerbError
    params: Callable[[dict, str], dict] | None = None   # ([routes.<route>] table, where) -> tctx; raise ManifestError
    job_verbs: tuple[str, ...] | None = None       # the verbs a manifest may grant (None: all); the rest operator-only
    response_cap: int = 262_144                    # the gate's cap on the adapter's answer
    upstream: str = "adapt"                        # a [ports] name: the shared adapter port or its own service's
    service: str = SHARED_SERVICE                  # <prefix>-<service>.service holds its login
    credential: str | None = None                  # sealed in /etc/credstore.encrypted/<prefix>-<service>/
    fixed_file: str | None = None                  # a non-secret file the route needs (a cert pin, a CA)
    extra_credentials: Callable[[dict], list[str]] | None = None   # tctx -> more sealed names (per-class keys)
    # tctx -> [(sealed name, fixed file or None)]: what a verb with a key of its own needs (newjob --check reports them)
    extra_needs: Callable[[dict], list[tuple[str, str | None]]] | None = None
    kind: str = "route"                            # "route": [routes.<route>]; "stub": named in `adapters = [...]`

    @property
    def own_service(self) -> bool:
        return self.service != SHARED_SERVICE


@dataclass(frozen=True)
class GatewayRoute:
    """One gateway route of the site package: the gate builds every upstream request itself from a fixed verb and the
    token's tctx (`build`, like gate/verbs.py telegram), agentgateway checks the token again and attaches the route's
    credential (`agw`). A manifest grants it as [routes.<route>] (`params`)."""

    route: str
    prefixes: tuple[str, ...]                      # the request paths the gate maps to this route, e.g. ("/notes/",)
    build: Callable[[Any, dict], Any]              # (gate request, tctx) -> gate.verbs.Upstream; raise verbs.Reject
    params: Callable[[dict, str], dict]            # ([routes.<route>] table, where) -> tctx; raise ManifestError
    agw: Callable[[Any, list], None] | None = None  # (agentgateway/gen.py AgwContext, manifests granting it): add routes
    upstreams: Callable[[Any], dict] | None = None  # site -> {upstream name: {"host", "tls"[, "path"]}}
    credentials: Callable[[Any], dict] | None = None   # site -> {gateway credential file: label} (newjob's messages)
    # (manifests, newjob.System) -> (ok, problems, not visible): checks of the route's own service, if it has one
    findings: Callable[[dict, Any], tuple] | None = None
    services: tuple[str, ...] = ()                 # <prefix>-<name>.service behind the route that reads the installed
    #                                                manifests at start: restarted (try-restart) after a class change
    doctor: Callable[[dict, Any], tuple | None] | None = None   # (tctx, --route-args value) -> (path, body) or None


# ---------------------------------------------------------------- path safety


def _upg_only(st: os.stat_result) -> bool:
    """A group-writable entry is acceptable only when its group is its owner's private group with no other members."""
    try:
        g = grp.getgrgid(st.st_gid)
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        return False
    return not g.gr_mem and g.gr_name == owner


def check_path(path: str, euid: int | None = None) -> None:
    """Raise RegistryError unless every component of `path` is owned by root or `euid` and writable by nobody else."""
    euid = os.geteuid() if euid is None else euid
    path = os.path.abspath(path)
    parts = path.split("/")
    for i in range(1, len(parts) + 1):
        p = "/".join(parts[:i]) or "/"
        try:
            st = os.lstat(p)
        except OSError as e:
            raise RegistryError(f"site package path {path}: {p}: {e.strerror}") from None
        if stat.S_ISLNK(st.st_mode):
            # a link is followed only when the link itself is safe; its target is checked in full
            if st.st_uid not in (0, euid):
                raise RegistryError(f"site package path {path}: {p} is a link owned by uid {st.st_uid}")
            check_path(os.path.realpath(p), euid)
            continue
        is_last = i == len(parts)
        sticky_root_dir = stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX and st.st_uid == 0 and not is_last
        if st.st_uid not in (0, euid):
            raise RegistryError(f"site package path {path}: {p} is owned by uid {st.st_uid}, not root or {euid}")
        if st.st_mode & stat.S_IWOTH and not sticky_root_dir:
            raise RegistryError(f"site package path {path}: {p} is world-writable")
        if st.st_mode & stat.S_IWGRP and not sticky_root_dir and not _upg_only(st):
            raise RegistryError(f"site package path {path}: {p} is group-writable")


def check_tree(root: str, euid: int | None = None) -> None:
    """check_path for the package root and every folder and file below it (a writable module is a writable gate).
    __pycache__ folders and compiled files (.pyc, .so) are checked too: Python imports a .pyc or an extension module
    without a source beside it. Only folders whose name starts with a dot (not importable) are skipped."""
    check_path(root, euid)
    euid = os.geteuid() if euid is None else euid
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for n in dirnames + filenames:
            p = os.path.join(dirpath, n)
            st = os.lstat(p)
            if st.st_uid not in (0, euid) or st.st_mode & stat.S_IWOTH or (st.st_mode & stat.S_IWGRP
                                                                            and not _upg_only(st)):
                raise RegistryError(f"site package {root}: {p} is writable by another user")


# ---------------------------------------------------------------- loading

_lock = threading.Lock()
_cache: dict[tuple, Any] = {}


def package(s: "config.Site | None" = None) -> tuple[str, dict[str, str]] | None:
    """(path, entry points) of the site package, or None when the site has none."""
    s = s or config.site()
    sp = s.data.get("site_package", {})
    path = sp.get("path") or ""
    if not path:
        return None
    eps = sp.get("entry_points") or {}
    for k, v in eps.items():
        if k not in ENTRY_POINTS:
            raise RegistryError(f"{s.source}: site_package.entry_points: unknown entry point {k!r}")
        if not isinstance(v, str) or not all(part.isidentifier() for part in v.split(".")):
            raise RegistryError(f"{s.source}: site_package.entry_points.{k}: a dotted module name")
    return path, dict(eps)


def module(name: str, s: "config.Site | None" = None):
    """The site package's module for entry point `name`, or None when the site names none."""
    s = s or config.site()
    pk = package(s)
    if pk is None or name not in pk[1]:
        return None
    path, eps = pk
    key = ("module", path, eps[name])
    with _lock:
        if key in _cache:
            return _cache[key]
        if not os.path.isdir(path):
            raise RegistryError(f"site package {path} not found ({s.source})")
        check_tree(path)
        if path not in sys.path:
            # appended, never prepended: a site package can never shadow a framework module
            sys.path.append(path)
        try:
            mod = importlib.import_module(eps[name])
        except ImportError as e:
            raise RegistryError(f"site package entry point {name} = {eps[name]}: {e}") from None
        mod_file = getattr(mod, "__file__", None) or ""
        if not os.path.abspath(mod_file).startswith(os.path.abspath(path).rstrip("/") + "/"):
            raise RegistryError(f"entry point {eps[name]} resolved outside the site package ({mod_file})")
        _cache[key] = mod
        return mod


def _cached(kind: str, s: "config.Site", build: Callable[[], Any]):
    key = (kind, s)          # the Site object itself: an identity key that keeps it alive
    with _lock:
        if key in _cache:
            return _cache[key]
    val = build()
    with _lock:
        _cache[key] = val
    return val


def clear(modules: bool = False) -> None:
    """Tests: forget loaded entry points; with modules=True also the imported entry-point modules (their packages
    stay in sys.modules: the caller drops those)."""
    with _lock:
        for k in [k for k in _cache if modules or k[0] != "module"]:
            del _cache[k]


# ---------------------------------------------------------------- adapters


def framework_adapters(s: "config.Site") -> list[Adapter]:
    """Adapters the framework itself ships, each on only when the site config turns it on (the Slack Socket Mode
    door: [slack_socket] class and [ports] slack_socket)."""
    from common import slack_socket
    return slack_socket.adapters(s)


def adapters(s: "config.Site | None" = None) -> dict[str, Adapter]:
    """route -> Adapter for every adapter of the site (route and stub kinds): the framework's own optional ones, then
    the site package's."""
    s = s or config.site()

    def build() -> dict[str, Adapter]:
        mod = module("adapters", s)
        fn = getattr(mod, "adapters", None) if mod is not None else None
        if mod is not None and not callable(fn):
            raise RegistryError("the adapters entry point must define adapters(site)")
        out: dict[str, Adapter] = {}
        for a in [*framework_adapters(s), *(fn(s) if fn else ())]:
            if not isinstance(a, Adapter):
                raise RegistryError(f"adapters(site) returned {type(a).__name__}, not registry.Adapter")
            if a.route in CORE_ROUTES or a.route in out or a.route in gateway_routes(s):
                raise RegistryError(f"adapter route {a.route!r} is a core route, a gateway route or listed twice")
            if a.kind not in ("route", "stub"):
                raise RegistryError(f"adapter {a.route}: kind must be route or stub")
            if a.kind == "route" and a.params is None:
                raise RegistryError(f"adapter {a.route}: a route adapter needs params")
            if a.upstream not in s.data["ports"]:
                raise RegistryError(f"adapter {a.route}: upstream {a.upstream!r} is not a [ports] name")
            out[a.route] = a
        return out

    return _cached("adapters", s, build)


def adapter(route: str, s: "config.Site | None" = None) -> Adapter | None:
    return adapters(s).get(route)


def route_adapters(s: "config.Site | None" = None) -> tuple[str, ...]:
    """Adapter routes a manifest names as [routes.<name>], in the site's order."""
    return tuple(r for r, a in adapters(s).items() if a.kind == "route")


def stub_adapters(s: "config.Site | None" = None) -> tuple[str, ...]:
    """Adapters a manifest names in `adapters = [...]` (not built yet: every verb answers 501)."""
    return tuple(r for r, a in adapters(s).items() if a.kind == "stub")


def routes(s: "config.Site | None" = None) -> tuple[str, ...]:
    """Every route name a manifest may use: the core routes, the site's gateway routes, then its adapter routes."""
    return CORE_ROUTES + tuple(gateway_routes(s)) + route_adapters(s)


# ---------------------------------------------------------------- gateway routes

ROUTE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
PREFIX_RE = re.compile(r"^/[a-z][a-z0-9-]{0,30}/?$")


def gateway_routes(s: "config.Site | None" = None) -> dict[str, GatewayRoute]:
    """route -> GatewayRoute for every gateway route of the site package, in the site's order."""
    s = s or config.site()

    def build() -> dict[str, GatewayRoute]:
        mod = module("gateway_routes", s)
        if mod is None:
            return {}
        fn = getattr(mod, "gateway_routes", None)
        if not callable(fn):
            raise RegistryError("the gateway_routes entry point must define gateway_routes(site)")
        out: dict[str, GatewayRoute] = {}
        seen_prefixes: set[str] = set()
        for g in fn(s):
            if not isinstance(g, GatewayRoute):
                raise RegistryError(f"gateway_routes(site) returned {type(g).__name__}, not registry.GatewayRoute")
            if not ROUTE_NAME_RE.fullmatch(g.route) or g.route in CORE_ROUTES or g.route in out:
                raise RegistryError(f"gateway route {g.route!r}: a new lower-case name (not a core route, not twice)")
            if not callable(g.build) or not callable(g.params):
                raise RegistryError(f"gateway route {g.route}: build and params are required")
            if not g.prefixes or not all(isinstance(p, str) and PREFIX_RE.fullmatch(p) for p in g.prefixes):
                raise RegistryError(f"gateway route {g.route}: prefixes are paths like /{g.route}/")
            core = ("/telegram", "/anthropic", "/fetch", "/mcp", "/ollama")
            for p in g.prefixes:
                if p.rstrip("/") in core or p in seen_prefixes:
                    raise RegistryError(f"gateway route {g.route}: prefix {p} is taken")
                seen_prefixes.add(p)
            out[g.route] = g
        return out

    return _cached("gateway_routes", s, build)


def gateway_route(route: str, s: "config.Site | None" = None) -> GatewayRoute | None:
    return gateway_routes(s).get(route)


def client_source(s: "config.Site | None" = None) -> str | None:
    """The site's job-client module (CLIENT_SOURCE of the gateway_routes entry point), or None."""
    mod = module("gateway_routes", s)
    src = getattr(mod, "CLIENT_SOURCE", None) if mod is not None else None
    if src is None:
        return None
    if not isinstance(src, str) or not os.path.isfile(src):
        raise RegistryError(f"gateway_routes CLIENT_SOURCE {src!r} is not a file")
    return src


def client_stamp_values(s: "config.Site | None" = None) -> dict:
    """More values for the job client's stamp (client_stamp(site) of the gateway_routes entry point), in its order."""
    s = s or config.site()
    mod = module("gateway_routes", s)
    fn = getattr(mod, "client_stamp", None) if mod is not None else None
    vals = dict(fn(s)) if callable(fn) else {}
    for k in vals:
        if not isinstance(k, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,40}", k):
            raise RegistryError(f"client_stamp: {k!r} is not an upper-case name")
    return vals


def claude_deny(s: "config.Site | None" = None) -> tuple[str, ...]:
    """The site's extra deny rules for the Claude job settings (DENY of the claude_settings entry point)."""
    mod = module("claude_settings", s)
    deny = getattr(mod, "DENY", ()) if mod is not None else ()
    if not isinstance(deny, (list, tuple)) or not all(isinstance(d, str) and d.strip() and d == d.strip()
                                                      for d in deny):
        raise RegistryError("claude_settings DENY must be a list of non-empty rule strings")
    if len(set(deny)) != len(deny):
        raise RegistryError("claude_settings DENY lists a rule twice")
    return tuple(deny)


# ---------------------------------------------------------------- the other entry points


def compare_rules(s: "config.Site | None" = None) -> dict:
    mod = module("compare_rules", s)
    return dict(getattr(mod, "RULES", {})) if mod is not None else {}


def migrate_records(s: "config.Site | None" = None) -> dict:
    mod = module("migrate", s)
    return dict(getattr(mod, "RECORDS", {})) if mod is not None else {}


def secret_patterns(s: "config.Site | None" = None, use: str = "gate") -> tuple[tuple["re.Pattern[str]", str], ...]:
    """The site's extra secret shapes for `use` ("gate" or "scrub"): ((compiled regex, what), ...), in order.
    A site without the entry point adds none; a malformed entry is an error, never skipped."""
    if use not in SECRET_USES:
        raise ValueError(f"secret_patterns: use must be one of {SECRET_USES}")
    s = s or config.site()

    def build() -> tuple:
        mod = module("secret_patterns", s)
        raw = getattr(mod, "SECRET_PATTERNS", ()) if mod is not None else ()
        if not isinstance(raw, (list, tuple)):
            raise RegistryError("SECRET_PATTERNS must be a list of (regex, what[, uses]) tuples")
        out = []
        for i, e in enumerate(raw):
            if not isinstance(e, tuple) or len(e) not in (2, 3):
                raise RegistryError(f"SECRET_PATTERNS[{i}]: a (regex, what) or (regex, what, uses) tuple")
            rx, what = e[0], e[1]
            uses = e[2] if len(e) == 3 else SECRET_USES
            if not isinstance(rx, str) or not rx or not isinstance(what, str) or not what.strip():
                raise RegistryError(f"SECRET_PATTERNS[{i}]: regex and what must be non-empty strings")
            if (not isinstance(uses, (tuple, list, set, frozenset)) or not uses
                    or any(u not in SECRET_USES for u in uses)):
                raise RegistryError(f"SECRET_PATTERNS[{i}]: uses must be a non-empty subset of {SECRET_USES}")
            try:
                c = re.compile(rx)
            except re.error as err:
                raise RegistryError(f"SECRET_PATTERNS[{i}]: bad regex: {err}") from None
            if c.search(""):
                raise RegistryError(f"SECRET_PATTERNS[{i}]: the regex matches the empty string")
            out.append((c, what, tuple(u for u in SECRET_USES if u in uses)))
        return tuple(out)

    return tuple((c, w) for c, w, u in _cached("secret_patterns", s, build) if use in u)


def backup_decisions(s: "config.Site | None" = None):
    """The backup_decisions module, or None (backup/coverage.py then uses its defaults)."""
    return module("backup_decisions", s)


def templates(s: "config.Site | None" = None):
    """The templates module, or None."""
    return module("templates", s)


def templates_dir(s: "config.Site | None" = None) -> str | None:
    mod = templates(s)
    d = getattr(mod, "TEMPLATES_DIR", None) if mod is not None else None
    return d if d and os.path.isdir(d) else None


def jobs_dir(s: "config.Site | None" = None) -> str | None:
    mod = templates(s)
    d = getattr(mod, "JOBS_DIR", None) if mod is not None else None
    return d if d and os.path.isdir(d) else None


def extensions(s: "config.Site | None" = None) -> list:
    """Manifest and generator plugins (EXTENSIONS of the generators entry point), in order."""
    s = s or config.site()

    def build() -> list:
        mod = module("generators", s)
        exts = list(getattr(mod, "EXTENSIONS", [])) if mod is not None else []
        names = set()
        for e in exts:
            n = getattr(e, "name", None)
            if not isinstance(n, str) or not n or n in names:
                raise RegistryError("every generator plugin needs a unique name")
            names.add(n)
        return exts

    return _cached("extensions", s, build)
