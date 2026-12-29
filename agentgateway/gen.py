"""Build the independently authenticated gateway hop from installed door rows."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import doors as catalog, paths, tokens, workload  # noqa: E402
from manifest.schema import Manifest, ManifestError, ManifestIndex, load_dir  # noqa: E402

# The gate's validate_path, so both hops read a path the same way.
VALID_PATH = (f'request.path.matches({json.dumps(f"^{catalog.PATH_RE.pattern}$")}) && '
              f'!request.path.matches({json.dumps(r"//|/[.][.]?(/|$)")})')


def _backend(door: catalog.Door, creds_dir: str) -> dict:
    auth = door.auth
    policies = {}
    host = door.upstream
    if not host.startswith("unix:"):
        origin = urlsplit(host)
        host = f"{origin.netloc}:443" if origin.port is None else origin.netloc
        if door.address:
            host = f"{door.address}:{origin.port or 443}"
        if origin.scheme == "https":
            # At a fixed address the certificate must still be for the upstream's name.
            policies["backendTLS"] = {"hostname": origin.hostname} if door.address else {}
    if auth.type != "none":
        if auth.type == "query":
            location = {"queryParameter": {"name": auth.param}}
        else:
            header = {"name": auth.header}
            if auth.prefix:
                header["prefix"] = auth.prefix
            location = {"header": header}
        policies["backendAuth"] = {"key": {"value": {"file": os.path.join(creds_dir, auth.credential)},
                                            "location": location}}
    backend = {"host": host}
    if policies:
        backend["policies"] = policies
    return backend


def _row_path(name: str, row: catalog.DoorRow) -> str:
    """The same match as DoorRow.matches, on the path that still starts with the door name."""
    path = f"/{name}{row.path}"
    if row.pattern is not None:
        regex = "/".join("[^/]+" if s == "*" else re.escape(s) for s in path.split("/"))
        return f'request.path.matches({json.dumps(f"^{regex}$")})'
    same = f"request.path == {json.dumps(path)}"
    if row.exact is not None:
        return same
    within = f'({same} || request.path.startsWith({json.dumps(path.rstrip("/") + "/")}))'
    if row.contains is None:
        return within
    regex = f"^/{name}.*(?i:{'|'.join(re.escape(w) for w in row.contains)})"  # only behind the door's name
    return f'({within} && request.path.matches({json.dumps(regex)}))'


def _job_audience(door: catalog.Door, manifests: dict[str, Manifest], units_by_class: dict[str, list[str]]) -> dict:
    rules = {}
    for name, manifest in sorted(manifests.items()):
        row_units: dict[str, list[str]] = {}
        for unit in units_by_class.get(name, ()):
            grant = manifest.tctx_for(unit).get(door.name)
            if grant is None:
                continue
            try:
                rows = door.allowed_rows(manifest.job_class, grant["rows"])
            except catalog.DoorError:
                # An old manifest can refer to a removed row. Never widen it to all rows.
                continue
            for row in rows:
                row_units.setdefault(row.id, []).append(unit)
        sub = tokens.sub_prefix() + name
        for row_id, units in row_units.items():
            rules.setdefault(row_id, []).append(
                f'(jwt.sub == {json.dumps(sub)} && jwt.uid == {manifest.uid} && jwt.req_wl in {json.dumps(units)})')
    return rules


def generate(manifests: dict[str, Manifest], *, doors: dict[str, catalog.Door] | None = None,
             port: int | None = None, jwks_path: str | None = None, creds_dir: str | None = None,
             readiness: str | None = None) -> dict:
    """A door's route checks the pass against its rows before its fixed backend can attach any sealed credential."""
    prefix = paths.PREFIX
    if creds_dir is None:
        creds_dir = f"/run/credentials/{prefix}-agw.service"
    jwt = {"mode": "strict", "location": {"header": {"name": paths.TOKEN_HEADER}},
           "issuer": tokens.issuer(), "audiences": [tokens.audience()],
           "jwks": {"file": jwks_path if jwks_path is not None else paths.JWKS_PATH}}
    routes = []
    ids = set()
    units_by_class: dict[str, list[str]] = {}
    for unit, manifest in sorted(ManifestIndex(manifests).by_unit.items()):
        units_by_class.setdefault(manifest.job_class, []).append(unit)
    for name, door in sorted((doors or {}).items()):
        remove = [paths.TOKEN_HEADER, "x-item17-approval"]  # gitleaks:allow (header names)
        context_header = f"x-{prefix}-door-context"
        caller_header = f"x-{prefix}-door-caller"
        auth_header = (door.auth.header or "").lower()
        if auth_header in (*remove, context_header, caller_header):
            raise catalog.DoorError(f"door {name}: auth.header conflicts with an Item 17 header")
        if not door.upstream.startswith("unix:"):
            remove += [context_header, caller_header]
        if auth_header:
            remove.append(auth_header)
        backend = _backend(door, creds_dir)
        rewrite = {"path": {"prefix": "/"}}
        if door.address or door.upstream.startswith("http:"):
            # The gateway sets Host by itself only when it looks up a name.
            rewrite["authority"] = {"full": urlsplit(door.upstream).netloc}
        subjects = _job_audience(door, manifests, units_by_class)
        version = tokens.door_version(door)
        key = json.dumps(name)
        scope = json.dumps(f"(^| ){name}( |$)")
        rows = []
        for row in door.rows:
            if row.id in ids:
                raise catalog.DoorError(f"duplicate installed door row {row.id}")
            ids.add(row.id)
            allowed = subjects.get(row.id, [])
            if row.allows(None):
                allowed = [*allowed, f'(jwt.sub == {json.dumps(catalog.subject())} && '
                           f'jwt.req_wl == {json.dumps(catalog.SESSION_UNIT)} && jwt.uid > 0)']
            if "workloads" in row.users:
                allowed = [*allowed, f'(jwt.sub.startsWith({json.dumps(tokens.sub_prefix() + workload.PREFIX)}) && '
                           f'jwt.req_wl == {json.dumps(workload.UNIT)} && jwt.uid > 0)']
            if allowed:
                stricter = "".join(f'!(request.method in {json.dumps(s.methods)} && {_row_path(name, s)}) && '
                                   for s in door.rows if row in door.overridden(s))
                rows.append(f'(request.method in {json.dumps(row.methods)} && {_row_path(name, row)} && {stricter}'
                            f'({" || ".join(allowed)}) && {json.dumps(row.id)} in jwt.tctx[{key}].rows)')
        condition = (f'{VALID_PATH} && jwt.scope.matches({scope}) && jwt.drev[{key}] == {json.dumps(version)} && '
                     f'({" || ".join(rows)})') if rows else "false"
        routes.append({"name": name, "gateways": prefix, "matches": [{"path": {"pathPrefix": f"/{name}"}}],
                       "policies": {"jwtAuth": jwt, "authorization": {"rules": [{"require": condition}]},
                                    "requestHeaderModifier": {"remove": remove},
                                    "urlRewrite": rewrite},
                       "backends": [backend]})
    return {"config": {"adminAddr": "off", "statsAddr": "off", "enableIpv6": False,
                       "readinessAddr": paths.AGW_READY if readiness is None else readiness,
                       "session": {"key": "disabled"}},
            "gateways": {prefix: {"port": paths.AGW_PORT if port is None else port, "bindAddress": "127.0.0.1"}},
            "routes": routes}


def render(cfg: dict) -> str:
    return "# Generated from installed Item 17 door files and class manifests. Do not edit.\n" + json.dumps(cfg, indent=2) + "\n"


def _record(text: bytes) -> bytes:
    return (hashlib.sha256(text).hexdigest() + "\n").encode()


def _installed_config(manifests: dict[str, Manifest], root: str, owner: int, **kwargs) -> dict:
    definitions = catalog.load_dir(catalog.doors_dir(root), trusted=owner == 0)
    for name in sorted({d.auth.credential for d in definitions.values() if d.auth.credential}):
        if not (Path(catalog.cred_dir(root)) / name).is_file():
            raise catalog.DoorError(f"missing sealed gateway credential: {name}")
    return generate(manifests, doors=definitions, **kwargs)


def generate_checked(manifests: dict[str, Manifest], *, root: str = "", owner: int = 0,
                     **kwargs) -> tuple[dict | None, list[str]]:
    try:
        out = Path(root + paths.AGW_CONFIG)
        record = Path(catalog.record_path(str(out)))
        if (out.exists() or record.exists()) and (not out.is_file() or not record.is_file()
                                                  or _record(out.read_bytes()) != record.read_bytes()):
            raise catalog.DoorError("gateway config differs from its generated record")
        return _installed_config(manifests, root, owner, **kwargs), []
    except (OSError, ValueError) as e:
        return None, [str(e)]


def _write(path: str, data: bytes) -> None:
    with NamedTemporaryFile(dir=os.path.dirname(path) or ".", delete=False) as f:
        tmp = f.name
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def write_checked(manifests: dict[str, Manifest], *, root: str = "", owner: int = 0, **kwargs) -> list[str]:
    cfg, errors = generate_checked(manifests, root=root, owner=owner, **kwargs)
    if cfg is not None:
        out = root + paths.AGW_CONFIG
        data = render(cfg).encode()
        _write(out, data)
        _write(catalog.record_path(out), _record(data))
    return errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agentgateway-gen")
    ap.add_argument("--manifests")
    ap.add_argument("--out", help="write a candidate config instead of replacing the installed config")
    ap.add_argument("--port", type=int)
    ap.add_argument("--jwks")
    ap.add_argument("--creds-dir")
    ap.add_argument("--root", default="", help="prefix for installed inputs")
    a = ap.parse_args(argv)
    try:
        manifests = load_dir(a.manifests or a.root + paths.MANIFEST_DIR)
        args = {"port": a.port, "jwks_path": a.jwks, "creds_dir": a.creds_dir}
        owner = os.geteuid() if a.root else 0
        if a.out:
            cfg = _installed_config(manifests, a.root, owner, **args)
            _write(a.out, render(cfg).encode())
        else:
            problems = write_checked(manifests, root=a.root, owner=owner, **args)
            if problems:
                raise catalog.DoorError("; ".join(problems))
    except (OSError, ValueError, ManifestError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
