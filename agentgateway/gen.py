"""agentgateway config generator.

Input: the installed manifests. Output: one standalone agentgateway v1.7.0 config (the non-deprecated
`gateways` + `routes` form), bound to 127.0.0.1 only, admin and stats off, readiness on a Unix socket.

Every route:
  - jwtAuth strict, token read from `x-i17-token` (no prefix; separate from upstream Authorization),
    issuer i17-mint/homebox, audience i17-gw, local jwks.file. agentgateway
    removes the validated token before forwarding (preserveToken defaults to false; proven live).
  - authorization `require`: the route is in jwt.scope AND jwt.sub is one of the classes whose
    manifest grants the route (two independent checks: a token minted wrongly still fails here).
  - localRateLimit keyed on jwt.sub, one conditional entry per class from its manifest quota, and a
    1-per-minute fallback for anything else. Buckets are per route (not one per class across routes).
    LLM token limits (`type: tokens`) are NOT generated: tested live on v1.7.0, they never charge on a
    plain HTTP route (3 of 3 requests with 2000 reported tokens passed a 10-token bucket); they need an
    `ai` backend, which would put agentgateway in charge of provider auth and break pass-through.
  - backendAuth from files under the credentials dir (systemd LoadCredentialEncrypted=) where the
    gateway holds the provider credential. Legacy Anthropic classes forward their own Authorization.

Usage: python3 -m agentgateway.gen --manifests /etc/i17/jobs --out /etc/i17/agentgateway.yaml
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import dataclass
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import paths  # noqa: E402
from common import tokens  # noqa: E402
from common import mcp_servers  # noqa: E402
from manifest.schema import Manifest, load_dir  # noqa: E402

from common import config  # noqa: E402
from common import github_identities as github_ids  # noqa: E402


def gateway_name() -> str:
    """The listener name in the config: the site prefix."""
    return config.site().prefix


def default_upstreams() -> dict:
    """Production upstreams, from the site config. Tests override with plain-HTTP fakes:
    {"route": {"host": "127.0.0.1:N", "tls": False}}"""
    ups = {
        "anthropic": {"host": "api.anthropic.com:443", "tls": True},
        "telegram": {"host": f"127.0.0.1:{paths.TG_SHIM_PORT}", "tls": False},
        # fetch goes to adapt/fetch_shim.py, which resolves, validates every address and connects to the
        # validated IP itself (no DNS-rebinding window between a check and agentgateway's own resolve)
        "fetch": {"host": f"127.0.0.1:{paths.FETCH_SHIM_PORT}", "tls": False},
        "adapt": {"host": f"127.0.0.1:{paths.ADAPT_PORT}", "tls": False},
        # Web Push to Chrome's push service (route webpush, the approval push class only)
        "webpush": {"host": "fcm.googleapis.com:443", "tls": True},
    }
    s = config.site()
    if "wallet" in s.data["ports"]:
        # the wallet signer (docs/wallet.md), behind the wallet door and route wallet-subs
        ups["wallet"] = {"host": f"127.0.0.1:{s.port('wallet')}", "tls": False}
    # the site package's gateway routes name their own upstreams (common/registry.py GatewayRoute.upstreams)
    from common import registry
    for g in registry.gateway_routes(s).values():
        for k, v in (g.upstreams(s) if g.upstreams else {}).items():
            if k in ups:
                raise registry.RegistryError(f"gateway route {g.route}: upstream {k!r} is taken")
            ups[k] = dict(v)
    # site adapters with a service of their own: their upstream names a [ports] entry (common/registry.py)
    for a in registry.adapters(s).values():
        if a.upstream not in ups and a.upstream in s.data["ports"]:
            ups[a.upstream] = {"host": f"127.0.0.1:{s.port(a.upstream)}", "tls": False}
    return ups


def agw_credstore() -> str:
    """Where the gateway's credentials are sealed (systemd-creds)."""
    return f"/etc/credstore.encrypted/{config.site().prefix}-agw"


def agw_cred_dropin() -> str:
    """The drop-in install-core writes from what is sealed there: one LoadCredentialEncrypted=<name>:<path> each."""
    return f"/etc/systemd/system/{config.site().prefix}-agw.service.d/10-credentials.conf"


def agw_creds_dir() -> str:
    return f"/run/credentials/{config.site().prefix}-agw.service"


def __getattr__(name: str):
    lazy = {"GATEWAY": gateway_name, "DEFAULT_UPSTREAMS": default_upstreams, "AGW_CREDSTORE": agw_credstore,
            "AGW_CRED_DROPIN": agw_cred_dropin}
    if name in lazy:
        return lazy[name]()
    raise AttributeError(name)


# Credential file names under the credentials dir (one LoadCredentialEncrypted= each); a site package's gateway routes
# name their own (GatewayRoute.credentials)
CRED_FILES = {
    "telegram": "telegram-bot-token",
    "anthropic": "claude-token",
    "wallet-subs": "wallet",          # the wallet door's own sealed bearer (common/doors.py: a door's key is its name)
}

ANTHROPIC_PATHS = ["/v1/messages", "/v1/messages/count_tokens"]

_CRED_SENTINEL = "/__item17_creds__"


def _scope_cel(route: str) -> str:
    return f'jwt.scope.matches("(^| ){route}( |$)")'


def _subs_cel(classes: list[str]) -> str:
    return "jwt.sub in [" + ", ".join(json.dumps(tokens.SUB_PREFIX + c) for c in sorted(classes)) + "]"


def _jwt_policy(jwks_path: str) -> dict:
    return {
        "mode": "strict",
        "location": {"header": {"name": paths.TOKEN_HEADER}},
        "issuer": tokens.ISSUER,
        "audiences": [tokens.AUDIENCE],
        "jwks": {"file": jwks_path},
    }


def _rate_limit(ms: list[Manifest]) -> dict:
    cond = []
    for m in sorted(ms, key=lambda m: m.job_class):
        rpm = max(1, m.requests_per_minute)
        cond.append({
            "condition": f'jwt.sub == {json.dumps(m.sub)}',
            "maxTokens": rpm, "tokensPerFill": rpm, "fillInterval": "60s", "type": "requests", "key": "jwt.sub",
        })
    cond.append({"maxTokens": 1, "tokensPerFill": 1, "fillInterval": "60s", "type": "requests", "key": "jwt.sub"})
    return {"conditional": cond}


def _backend(up: dict, auth: dict | None = None) -> dict:
    b: dict = {"host": up["host"]}
    pol: dict = {}
    if up.get("tls"):
        pol["backendTLS"] = up["tls"] if isinstance(up["tls"], dict) else {}
    if auth:
        pol["backendAuth"] = auth
    if pol:
        b["policies"] = pol
    return b


def _key_file_auth(creds_dir: str, cred_file: str, header: str, prefix: str | None) -> dict:
    loc: dict = {"name": header}
    if prefix:
        loc["prefix"] = prefix
    return {"key": {"value": {"file": os.path.join(creds_dir, cred_file)}, "location": {"header": loc}}}


def _key_auth(creds_dir: str, route: str, header: str, prefix: str | None) -> dict:
    return _key_file_auth(creds_dir, CRED_FILES[route], header, prefix)


@dataclass
class AgwContext:
    """What a site package's gateway route gets to add its agentgateway routes (common/registry.py GatewayRoute.agw).
    add(name, route, manifests, matches, backend, extra_rules=(), rewrite=None) appends one route with the same JWT,
    scope, class and rate-limit policies as every core route."""

    add: Callable
    ups: dict
    creds_dir: str

    @staticmethod
    def backend(up: dict, auth: dict | None = None) -> dict:
        return _backend(up, auth)

    def key_auth(self, cred_file: str, header: str, prefix: str | None = None) -> dict:
        """backendAuth from the sealed gateway credential `cred_file` into request header `header` (with `prefix`)."""
        return _key_file_auth(self.creds_dir, cred_file, header, prefix)


def _door_route(d, GATEWAY: str, jwks_path: str, creds_dir: str, sub: str) -> dict:
    """One door (common/doors.py): every method under /<door>/, the operator's session pass only, the sealed key
    added as the door's header, /<door> taken off the path. The gate (the door's tier rows) decides each request."""
    rule = f"({_scope_cel(d.name)}) && (jwt.sub == {json.dumps(sub)})"
    return {"name": d.route, "gateways": GATEWAY, "matches": [{"path": {"pathPrefix": f"/{d.name}/"}}],
            "policies": {"jwtAuth": _jwt_policy(jwks_path), "authorization": {"rules": [{"require": rule}]},
                         "localRateLimit": {"conditional": [{"maxTokens": 120, "tokensPerFill": 120,
                                                             "fillInterval": "60s", "type": "requests",
                                                             "key": "jwt.sub"}]},
                         "urlRewrite": {"path": {"prefix": "/"}}},
            "backends": [_backend(d.upstream, _key_file_auth(creds_dir, d.cred, d.header, d.prefix or None))]}


_LOAD_GITHUB = object()


def _load_github(root: str, owner: int) -> github_ids.Identities | None:
    path = paths.GITHUB_IDENTITIES
    return github_ids.load(root + path, owner=owner) if path else None


def generate(
    manifests: dict[str, Manifest],
    *,
    port: int | None = None,
    jwks_path: str | None = None,
    creds_dir: str | None = None,
    readiness: str | None = None,
    upstreams: dict | None = None,
    doors: dict | None = None,
    root: str = "",
    owner: int = 0,
    _github=_LOAD_GITHUB,
) -> dict:
    """creds_dir: systemd puts LoadCredentialEncrypted= files in /run/credentials/<unit>/ (the value of
    $CREDENTIALS_DIRECTORY). agentgateway does not expand env vars in file paths, so the literal path
    is written (ASSUMPTION: checked against the schema only, which documents no expansion)."""
    github = _load_github(root, owner) if _github is _LOAD_GITHUB else _github
    port = paths.AGW_PORT if port is None else port
    jwks_path = paths.JWKS_PATH if jwks_path is None else jwks_path
    creds_dir = agw_creds_dir() if creds_dir is None else creds_dir
    readiness = paths.AGW_READY if readiness is None else readiness
    GATEWAY = gateway_name()
    ups = {k: dict(v) for k, v in default_upstreams().items()}
    if github is not None:
        from agentgateway import github_routes
        for name, upstream in github_routes.UPSTREAMS.items():
            if name in ups:
                raise github_ids.IdentityError(f"GitHub upstream {name}: name is taken by a site route")
            ups[name] = dict(upstream)
    for k, v in (upstreams or {}).items():
        ups.setdefault(k, {}).update(v)

    by_route: dict[str, list[Manifest]] = {}
    for m in manifests.values():
        for r in m.routes:
            by_route.setdefault(r, []).append(m)
        for a in m.adapters:
            by_route.setdefault(a, []).append(m)

    routes: list[dict] = []

    def add(name: str, route: str, ms: list[Manifest], matches: list[dict], backend: dict,
            extra_rules: list[str] = (), rewrite: dict | None = None, extra_rl: list[dict] = ()):
        rules = [_scope_cel(route), _subs_cel([m.job_class for m in ms]), *extra_rules]
        pol: dict = {
            "jwtAuth": _jwt_policy(jwks_path),
            "authorization": {"rules": [{"require": " && ".join(f"({r})" for r in rules)}]},
            "localRateLimit": _rate_limit(ms),
        }
        if extra_rl:
            pol["localRateLimit"]["conditional"] = list(extra_rl) + pol["localRateLimit"]["conditional"]
        if rewrite:
            pol["urlRewrite"] = rewrite
        routes.append({"name": name, "gateways": GATEWAY, "matches": matches, "policies": pol, "backends": [backend]})

    if "anthropic" in by_route:
        from gate.verbs import ANTHROPIC_GATEWAY_PREFIX

        ms = by_route["anthropic"]
        for managed in (False, True):
            users = [m for m in ms if m.anthropic_gateway_auth == managed]
            if not users:
                continue
            prefix = ANTHROPIC_GATEWAY_PREFIX if managed else "/anthropic"
            auth = _key_auth(creds_dir, "anthropic", "Authorization", "Bearer ") if managed else None
            for p in ANTHROPIC_PATHS:
                route_name = ("anthropic-gateway-" if managed else "anthropic-") + p.strip("/").replace("/", "-")
                add(route_name, "anthropic", users,
                    [{"path": {"exact": prefix + p}, "method": "POST"}], _backend(ups["anthropic"], auth),
                    rewrite={"path": {"full": p}})
    if "telegram" in by_route:
        ms = by_route["telegram"]
        for verb in ("sendMessage", "sendDocument"):
            users = [m for m in ms if verb in m.routes["telegram"]["verbs"]]
            if users:
                add(f"telegram-{verb}", "telegram", users,
                    [{"path": {"exact": f"/telegram/{verb}"}, "method": "POST"}],
                    _backend(ups["telegram"], _key_auth(creds_dir, "telegram", "x-telegram-bot-token", None)))
        # the Claude classes: the bot's own reaction, only for classes whose manifest lists reactions
        users = [m for m in ms if m.routes["telegram"].get("reactions")]
        if users:
            add("telegram-setMessageReaction", "telegram", users,
                [{"path": {"exact": "/telegram/setMessageReaction"}, "method": "POST"}],
                _backend(ups["telegram"], _key_auth(creds_dir, "telegram", "x-telegram-bot-token", None)))
    # the site package's gateway routes, in the site's order (common/registry.py GatewayRoute.agw)
    from common import registry
    ctx = AgwContext(add=add, ups=ups, creds_dir=creds_dir)
    for gname, g in registry.gateway_routes().items():
        if gname in by_route and g.agw is not None:
            g.agw(ctx, by_route[gname])
    if "webpush" in by_route:
        # POST only, the two path shapes Chrome's subscriptions use; the gate checked the path, the empty body and
        # the class's own VAPID Authorization. NO backendAuth: pass-through only.
        for name, prefix in (("webpush-fcm", "/fcm/send/"), ("webpush-wp", "/wp/")):
            add(name, "webpush", by_route["webpush"], [{"path": {"pathPrefix": "/webpush" + prefix}, "method": "POST"}],
                _backend(ups["webpush"]), rewrite={"path": {"prefix": prefix}})
    wallet_jobs = [m for m in by_route.get("wallet-subs", ()) if m.job_class == "wallet-subs"]
    if wallet_jobs:
        # the wallet-subs class's two fixed calls (gate/verbs.py wallet_subs) to the wallet signer, with the wallet
        # door's sealed bearer; the signer's other calls stay behind the door (the operator's session only)
        if "wallet" not in ups:
            raise ValueError("route wallet-subs needs [ports] wallet in site.toml (the wallet signer, docs/wallet.md)")
        from gate.verbs import WALLET_SUBS_VERBS
        auth = _key_auth(creds_dir, "wallet-subs", "Authorization", "Bearer ")
        for gpath, (method, path) in WALLET_SUBS_VERBS.items():
            add(gpath.strip("/").replace("/", "-"), "wallet-subs", wallet_jobs,
                [{"path": {"exact": gpath}, "method": method}], _backend(ups["wallet"], auth),
                rewrite={"path": {"full": path}})
    if "fetch" in by_route:
        h = paths.FETCH_HOST_HEADER
        add("fetch", "fetch", by_route["fetch"],
            [{"path": {"pathPrefix": "/fetch/"}, "method": "GET"}, {"path": {"pathPrefix": "/fetch/"}, "method": "HEAD"}],
            _backend(ups["fetch"]),  # static: the fetch shim on loopback, never a dynamic target
            extra_rules=[f'request.headers["{h}"] in jwt.tctx.fetch.hosts'],
            rewrite={"path": {"prefix": "/"}})
    if "mcp" in by_route:
        # the Claude classes: one route per MCP server some class names. The gate checks the server and each tool against the
        # token's tctx; agentgateway checks again that the class's token names this server.
        users: dict[str, list[Manifest]] = {}
        for m in by_route["mcp"]:
            for srv in m.routes["mcp"]["servers"]:
                users.setdefault(srv, []).append(m)
        for srv in sorted(users):
            spec = dict(mcp_servers.MCP_SERVERS[srv])
            auth = None
            if "oauth" in spec:
                spec = {"host": f"127.0.0.1:{spec['oauth']['port']}",
                        "tls": {"root": os.path.join(paths.OAUTH_ETC, f"{srv}.pem")}, "path": "/mcp"}
                auth = _key_file_auth(creds_dir, f"mcp-hop-{srv}", paths.HOP_HEADER_NAME, None)
            else:
                spec.update((upstreams or {}).get(f"mcp-{srv}", {}))
                config.check_mcp_credential(spec.get("cred"), f"mcp.servers.{srv}.credential")
                if spec.get("cred"):
                    auth = _key_file_auth(creds_dir, spec["cred"], "Authorization", "Bearer ")
            add(f"mcp-{srv}", "mcp", users[srv], [{"path": {"exact": f"/mcp/{srv}"}, "method": "POST"}],
                _backend(spec, auth), extra_rules=[f'"{srv}" in jwt.tctx.mcp.servers'],
                rewrite={"path": {"full": spec.get("path", "/mcp")}})
    specs = registry.adapters()
    gws = registry.gateway_routes()
    if github is not None:
        taken = github_routes.NAMES & (set(by_route) | set(gws) | set(specs))
        if taken:
            raise github_ids.IdentityError(f"GitHub lane names conflict with site routes: {', '.join(sorted(taken))}")
    for a in sorted(r for r in by_route if r not in registry.CORE_ROUTES and r not in gws):
        # the site package's adapters (common/registry.py): the shared login-adapter port, or the adapter's own
        # service ([ports] <upstream>). No backendAuth: the adapter holds its own login, sealed for its service,
        # never for agentgateway.
        spec = specs.get(a)
        up = ups[spec.upstream] if spec is not None else ups["adapt"]
        add(f"adapt-{a}", a, by_route[a], [{"path": {"pathPrefix": f"/{a}/"}, "method": "POST"}], _backend(up))
    if doors:
        from common import doors as doorsmod
        taken = set(by_route) | set(gws) | set(registry.CORE_ROUTES)
        if github is not None:
            taken |= github_routes.NAMES
        sub = doorsmod.subject()
        for name in sorted(doors):
            if name in taken:
                raise doorsmod.DoorError(f"door {name}: the name is taken by a route of the same name")
            if github is not None and doors[name].cred in (github_ids.CLASSIC_CREDENTIAL, github_ids.MACHINE_CREDENTIAL):
                raise doorsmod.DoorError(f"door {name}: the credential name is reserved for a GitHub lane")
            routes.append(_door_route(doors[name], GATEWAY, jwks_path, creds_dir, sub))
    if github is not None:
        taken = github_routes.ROUTE_NAMES.intersection(r["name"] for r in routes)
        if taken:
            raise github_ids.IdentityError(f"GitHub gateway route names are taken: {', '.join(sorted(taken))}")
        routes.extend(github_routes.build(github, GATEWAY, ups, jwks_path, creds_dir))

    cfg: dict = {
        "config": {
            "adminAddr": "off",
            "statsAddr": "off",
            "readinessAddr": readiness,
            "enableIpv6": False,
            # Without this agentgateway generates a session key and WRITES it into the config file
            # when the file is writable (seen live, v1.7.0). We use no agentgateway MCP sessions.
            "session": {"key": "disabled"},
        },
        "gateways": {GATEWAY: {"port": port, "bindAddress": "127.0.0.1"}},
        "routes": routes,
    }
    return cfg


def _cred_files_in(cfg: dict) -> set[str]:
    out = set()
    for r in cfg["routes"]:
        for b in r.get("backends", []):
            key = b.get("policies", {}).get("backendAuth", {}).get("key", {})
            f = key.get("value", {}).get("file") if isinstance(key, dict) else None
            if f and f.startswith(_CRED_SENTINEL + "/"):
                out.add(f[len(_CRED_SENTINEL) + 1:])
    return out


def required_credentials(manifests: dict[str, Manifest], *, root: str = "", owner: int = 0,
                         _github=_LOAD_GITHUB) -> dict[str, dict[str, list[str]]]:
    """Sealed gateway credentials and the routes and identities that need each.

    Manifest routes are derived from generate(); GitHub Basic files are derived at startup from the same sealed
    credentials that its API routes use, and need no individual sealed files.
    """
    from common import registry
    inv = {v: k for k, v in CRED_FILES.items()}
    s = config.site()
    for g in registry.gateway_routes(s).values():
        inv.update(g.credentials(s) if g.credentials else {})
    inv.update({spec["cred"]: f"mcp/{srv}" for srv, spec in mcp_servers.MCP_SERVERS.items() if spec.get("cred")})
    inv.update({f"mcp-hop-{srv}": f"mcp/{srv}" for srv, spec in mcp_servers.MCP_SERVERS.items() if "oauth" in spec})
    out: dict[str, dict[str, set]] = {}
    for cls, m in manifests.items():
        for name in _cred_files_in(generate({cls: m}, creds_dir=_CRED_SENTINEL, _github=None)):
            e = out.setdefault(name, {"routes": set(), "classes": set()})
            e["routes"].add(inv.get(name, "?"))
            e["classes"].add(cls)
    github = _load_github(root, owner) if _github is _LOAD_GITHUB else _github
    if github is not None:
        from agentgateway import github_routes
        for lane in github_routes.lanes(github):
            e = out.setdefault(lane.credential, {"routes": set(), "classes": set()})
            e["routes"].add(lane.name)
            if lane.machine:
                e["classes"].update(github_ids.session_class(user) for user in github.machine.users)
            else:
                e["classes"].update(github_ids.session_class(user) for user in github.users)
                e["classes"].update(cls for cls, grant in github.units.items() if lane.kind in grant.tctx["lanes"])
    return {n: {"routes": sorted(e["routes"]), "classes": sorted(e["classes"])} for n, e in sorted(out.items())}


def render(cfg: dict) -> str:
    """JSON is valid YAML; agentgateway reads it as its YAML config."""
    return generated_header() + "\n" + json.dumps(cfg, indent=2) + "\n"


def generated_header() -> str:
    return f"# Generated by agentgateway/gen.py from {paths.MANIFEST_DIR}. Do not edit."


def core_credentials(manifests: dict[str, Manifest], *, root: str = "", owner: int = 0) -> set[str]:
    """Sealed gateway credentials that belong to the core routes and the classes, not to a door."""
    return _core_credentials(required_credentials(manifests, root=root, owner=owner))


def _core_credentials(required: dict) -> set[str]:
    oauth_creds = {name for srv, spec in mcp_servers.MCP_SERVERS.items() if "oauth" in spec
                   for name in (f"oauth-{srv}", f"mcp-hop-{srv}")}
    return set(CRED_FILES.values()) | set(required) | oauth_creds


def generate_checked(manifests: dict[str, Manifest], *, root: str = "", owner: int = 0, leaving: tuple = (),
                     **kw) -> tuple[dict | None, list[str]]:
    """The config with installed doors and GitHub lanes, or None and the reasons it must not be written.
    Refuses missing sealed credentials or tier rows, unclaimed sealed credentials, and hand edits.
    `leaving`: the key of a door being removed (its route goes first, its key last)."""
    from common import doors as doorsmod
    ds, bad = doorsmod.load_all(root)
    try:
        github = _load_github(root, owner)
        required = required_credentials(manifests, _github=github)
        cfg = generate(manifests, doors=ds, _github=github, **kw)
    except (config.SiteError, doorsmod.DoorError, github_ids.IdentityError) as e:
        return None, bad + [str(e)]
    probs = bad + doorsmod.problems(ds, _core_credentials(required) | set(leaving), root, owner)
    if github is not None:
        for name in (github_ids.CLASSIC_CREDENTIAL, github_ids.MACHINE_CREDENTIAL):
            if name in required and not os.path.isfile(os.path.join(doorsmod.cred_dir(root), name)):
                probs.append(f"GitHub: no sealed credential {doorsmod.cred_dir()}/{name}")
    why = doorsmod.edited(root)
    if why:
        extra = sorted(set(doorsmod.live_routes(root)) - {r["name"] for r in cfg["routes"]})
        probs.insert(0, why + (f"; routes not from a door or a class: {', '.join(extra)}" if extra else ""))
    return (None, probs) if probs else (cfg, [])


def write_checked(manifests: dict[str, Manifest], *, root: str = "", owner: int = 0, leaving: tuple = (),
                  **kw) -> list[str]:
    """Write the config and its record (common/doors.py record_path) only when generate_checked finds nothing;
    otherwise write nothing, so agentgateway keeps the last good config. Returns the problems."""
    from common import doors as doorsmod
    cfg, probs = generate_checked(manifests, root=root, owner=owner, leaving=leaving, **kw)
    if probs:
        return probs
    text = render(cfg).encode()
    out = doorsmod.gateway_config(root)
    rec = doorsmod.record_path(out)
    for path, data in ((out, text), (rec, (hashlib.sha256(text).hexdigest() + "\n").encode())):
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    return []


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agentgateway-gen")
    ap.add_argument("--manifests", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--jwks", default=None)
    ap.add_argument("--creds-dir", default=None)
    ap.add_argument("--root", default="", help="prefix for installed inputs (not paths in the generated config)")
    ap.add_argument("--doors", action="store_true",
                    help="include the doors and write the site's config only when every door has its sealed key and "
                         "tier rows, every sealed key has a door, and the live config is the one last generated")
    a = ap.parse_args(argv)
    ms = load_dir(a.manifests or a.root + paths.MANIFEST_DIR)
    if a.doors:
        probs = write_checked(ms, root=a.root, port=a.port, jwks_path=a.jwks, creds_dir=a.creds_dir)
        for p in probs:
            print(f"refused: {p}", file=sys.stderr)
        if probs:
            print(f"{paths.AGW_CONFIG} not written; agentgateway keeps the last good config", file=sys.stderr)
            return 1
        print(f"wrote {paths.AGW_CONFIG}")
        return 0
    if not a.out:
        ap.error("--out is required without --doors")
    try:
        cfg = generate(ms, root=a.root, port=a.port, jwks_path=a.jwks, creds_dir=a.creds_dir)
    except github_ids.IdentityError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    tmp = a.out + ".tmp"
    with open(tmp, "w") as f:
        f.write(render(cfg))
    os.replace(tmp, a.out)
    print(f"wrote {a.out}: {len(cfg['routes'])} routes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
