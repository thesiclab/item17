"""Gateway routes for the GitHub identity file, independent of job manifests.

The existing loopback listener is reachable only from Gate (nft). Gate checks the
request itself, including Git operations and GraphQL targets, before forwarding.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from agentgateway import gen
from common import github_identities as identities, paths, tokens

NAMES = frozenset(("github", "github-machine"))
UPSTREAMS = {
    "github-api": {"host": "api.github.com:443", "tls": True},
    "github-git": {"host": "github.com:443", "tls": True},
}
GIT_CREDENTIALS = {
    "github-git": identities.CLASSIC_CREDENTIAL,
    "github-machine-git": identities.MACHINE_CREDENTIAL,
}
ROUTE_NAMES = frozenset((*GIT_CREDENTIALS, "github-api", "github-graphql", "github-machine-api", "github-machine-graphql"))
_WRITES = ("POST", "PUT", "PATCH", "DELETE")
_RATE = 120


@dataclass(frozen=True)
class Lane:
    name: str
    kind: str
    upstream: str
    credential: str
    match: dict
    rewrite: dict
    methods: tuple[str, ...]

    @property
    def machine(self) -> bool:
        return self.credential == identities.MACHINE_CREDENTIAL


def lanes(ids: identities.Identities):
    classic, machine = identities.CLASSIC_CREDENTIAL, identities.MACHINE_CREDENTIAL
    yield Lane("github-graphql", "graphql", "github-api", classic,
               {"exact": "/github/api/graphql"}, {"full": "/graphql"}, ("POST",))
    yield Lane("github-api", "api", "github-api", classic,
               {"pathPrefix": "/github/api/"}, {"prefix": "/"}, ("GET", "HEAD", *_WRITES))
    yield Lane("github-git", "git", "github-git", classic,
               {"pathPrefix": "/github/git/"}, {"prefix": "/"}, ("GET", "POST"))
    if ids.machine is not None:
        repo, git = f"/repos/{ids.machine.owner}/", f"/{ids.machine.owner}/"
        yield Lane("github-machine-graphql", "graphql", "github-api", machine,
                   {"exact": "/github-machine/api/graphql"}, {"full": "/graphql"}, ("POST",))
        yield Lane("github-machine-api", "api", "github-api", machine,
                   {"pathPrefix": "/github-machine/api" + repo}, {"prefix": repo}, _WRITES)
        yield Lane("github-machine-git", "git", "github-git", machine,
                   {"pathPrefix": "/github-machine/git" + git}, {"prefix": git}, ("GET", "POST"))


def _authorized(ids: identities.Identities, lane: Lane) -> str:
    # Pair each subject with its exact unit; listing these claims independently would allow mismatched pairs.
    users = ids.machine.users if lane.machine else ids.users
    session_classes = [identities.session_class(user) for user in users]
    rule = []
    if session_classes:
        rule.append(f"({gen._subs_cel(session_classes)} && jwt.req_wl == {json.dumps(identities.SESSION_UNIT)})")
    if not lane.machine:
        for cls, grant in sorted(ids.units.items()):
            if lane.kind in grant.tctx["lanes"]:
                rule.append(f"(jwt.sub == {json.dumps(tokens.SUB_PREFIX + cls)} && "
                            f"jwt.req_wl == {json.dumps(grant.unit)} && "
                            f"{json.dumps(lane.kind)} in jwt.tctx.github.lanes)")
    need = f"({gen._scope_cel(identities.SCOPE)}) && ({' || '.join(rule) or 'false'})"
    if lane.name == "github-api":
        # Even if a prefix match is selected instead of the exact GraphQL route, REST-only grants cannot use it.
        need += ' && request.path != "/github/api/graphql"'
    return need


def build(ids: identities.Identities, gateway: str, upstreams: dict, jwks_path: str, creds_dir: str) -> list[dict]:
    routes = []
    for lane in lanes(ids):
        up = upstreams[lane.upstream]
        if lane.kind == "git":
            target = paths.GITHUB_MACHINE_BASIC if lane.machine else paths.GITHUB_BASIC
            auth = gen._key_file_auth(os.path.dirname(target), os.path.basename(target), "Authorization", "Basic ")
        else:
            auth = gen._key_file_auth(creds_dir, lane.credential, "Authorization", "Bearer ")
        routes.append({
            "name": lane.name,
            "gateways": gateway,
            "matches": [{"path": lane.match, "method": method} for method in lane.methods],
            "policies": {
                "jwtAuth": gen._jwt_policy(jwks_path),
                "authorization": {"rules": [{"require": _authorized(ids, lane)}]},
                "localRateLimit": {"conditional": [{"maxTokens": _RATE, "tokensPerFill": _RATE,
                                                     "fillInterval": "60s", "type": "requests", "key": "jwt.sub"}]},
                "urlRewrite": {"authority": {"full": up["host"]}, "path": lane.rewrite},
            },
            "backends": [gen._backend(up, auth)],
        })
    return routes
