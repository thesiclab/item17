"""Enroll a public OAuth client and keep its refresh grant out of the gateway."""
from __future__ import annotations

import dataclasses

import argparse
import base64
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import resource
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

from common import config, paths


class OAuthError(Exception):
    """A fixed, operator-safe error; never include remote response data."""


MAX_ANSWER = 64 * 1024
ENDPOINTS = {"authorize": "authorization_endpoint", "token": "token_endpoint", "register": "registration_endpoint"}
CALLBACK_PATH = "/callback"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# A redirect or environment proxy must not change the destination of a credential.
DIRECT = build_opener(ProxyHandler({}), NoRedirect())


def _json_request(url, body=None, content_type=None):
    headers = {"Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    try:
        with DIRECT.open(Request(url, body, headers), timeout=15) as response:
            data = response.read(MAX_ANSWER + 1)
        obj = json.loads(data) if len(data) <= MAX_ANSWER else None
    except HTTPError as exc:
        exc.close()
        raise OAuthError("OAuth request failed") from None
    except (OSError, HTTPException, ValueError, RecursionError):
        raise OAuthError("OAuth request failed") from None
    if not isinstance(obj, dict) or "error" in obj:
        raise OAuthError("invalid OAuth answer")
    return obj


def discover(oauth: dict) -> dict[str, str]:
    issuer = oauth["issuer"]
    meta = {}
    if not ENDPOINTS.keys() <= oauth.keys():
        parts = urlsplit(issuer)
        meta = _json_request(f"{parts.scheme}://{parts.netloc}/.well-known/oauth-authorization-server"
                             + parts.path.rstrip("/"))
        if meta.get("issuer") != issuer:
            raise OAuthError("OAuth metadata issuer mismatch")
        if "code_challenge_methods_supported" in meta:
            methods = meta["code_challenge_methods_supported"]
            if not isinstance(methods, list) or "S256" not in methods:
                raise OAuthError("issuer does not offer S256 PKCE")
    try:
        return {key: config._oauth_url(oauth.get(key, meta.get(field)), f"OAuth {key} endpoint")
                for key, field in ENDPOINTS.items()}
    except config.SiteError:
        raise OAuthError("missing or invalid OAuth endpoint") from None


def _identifier(value) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[!-~]{1,4096}", value))


def register(url: str, redirect: str, client_name: str) -> str:
    requested = {"client_name": client_name, "redirect_uris": [redirect], "token_endpoint_auth_method": "none",
                 "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}
    answer = _json_request(url, json.dumps(requested).encode(), "application/json")
    if (not _identifier(answer.get("client_id")) or "client_secret" in answer
            or any(answer.get(k, requested[k]) != requested[k] for k in ("redirect_uris", "token_endpoint_auth_method"))
            or any(not isinstance(answer.get(k, requested[k]), list)
                   or not all(item in answer.get(k, requested[k]) for item in requested[k])
                   for k in ("grant_types", "response_types"))):
        raise OAuthError("registration is not for the requested public client")
    return answer["client_id"]


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def authorization_url(endpoint: str, client_id: str, redirect: str, oauth: dict, state: str, challenge: str) -> str:
    fields = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect,
              "resource": oauth["resource"], "state": state, "code_challenge": challenge,
              "code_challenge_method": "S256"}
    query = urlsplit(endpoint).query
    if (fields.keys() | {"scope"}) & parse_qs(query, keep_blank_values=True).keys():
        raise OAuthError("authorization endpoint query conflicts with OAuth parameters")
    if oauth["scope"]:
        fields["scope"] = oauth["scope"]
    return endpoint.split("?", 1)[0] + "?" + (query + "&" if query else "") + urlencode(fields)


def callback_code(query: str, state: str, issuer: str) -> str:
    try:
        args = parse_qs(query, keep_blank_values=True, max_num_fields=16)
    except ValueError:
        raise OAuthError("invalid OAuth callback") from None
    states = args.get("state", [])
    if len(states) != 1 or not states[0].isascii() or not secrets.compare_digest(states[0], state):
        raise OAuthError("OAuth callback state mismatch")
    if "iss" in args and args["iss"] != [issuer]:
        raise OAuthError("OAuth callback issuer mismatch")
    codes = args.get("code", [])
    if "error" in args or len(codes) != 1 or not _identifier(codes[0]):
        raise OAuthError("authorization did not return a code")
    return codes[0]


def receive_code(oauth: dict, url_for, state: str, show=print, timeout=300) -> str:
    host = f"127.0.0.1:{oauth['callback_port']}"
    result = []

    class Callback(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def log_message(self, *args):
            pass

        def do_GET(self):
            path, _, query = self.path.partition("?")
            try:
                if self.headers.get_all("Host") != [host] or path != CALLBACK_PATH:
                    raise OAuthError("invalid callback target")
                result.append(callback_code(query, state, oauth["issuer"]))
            except OAuthError:
                status, message = 400, b"Callback refused. Return to the trusted terminal.\n"
            else:
                status, message = 200, b"Code received. Return to the trusted terminal.\n"
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(message)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(message)

    class CallbackServer(HTTPServer):
        def handle_error(self, request, client_address):
            pass

    with CallbackServer(("127.0.0.1", oauth["callback_port"]), Callback) as server:
        show(url_for("http://" + host + CALLBACK_PATH))
        deadline = time.monotonic() + timeout
        while not result and (remaining := deadline - time.monotonic()) > 0:
            server.timeout = remaining
            server.handle_request()
    if not result:
        raise OAuthError("OAuth callback timed out")
    return result[0]


@dataclass(repr=False)
class Grant:
    issuer: str
    upstream: str
    resource: str
    scope: str
    client_id: str
    endpoints: dict[str, str]
    refresh_token: str

    def check(self, oauth, upstream):
        if ((self.issuer, self.upstream, self.resource, self.scope) !=
                (oauth["issuer"], upstream, oauth["resource"], oauth["scope"])
                or any(self.endpoints[key] != oauth[key] for key in ENDPOINTS if key in oauth)):
            raise OAuthError("OAuth settings changed; enroll again")


def _write(path: Path, data: bytes, mode: int = 0o600, owner=None):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            if owner is not None:
                os.fchown(f.fileno(), *owner)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


class GrantStore:
    def __init__(self, directory: Path, key: bytes, identity: str):
        if len(key) != 32:
            raise OAuthError("invalid OAuth wrap key")
        self.file = directory / "grant"
        self.aead = AESGCM(key)
        self.aad = f"mcp-oauth:v1:{identity}".encode()

    def load(self) -> Grant:
        try:
            with self.file.open("rb") as f:
                data = f.read(MAX_ANSWER + 1)
            if len(data) > MAX_ANSWER:
                raise ValueError
            return Grant(**json.loads(self.aead.decrypt(data[:12], data[12:], self.aad)))
        except (OSError, InvalidTag, ValueError, TypeError, RecursionError):
            raise OAuthError("sealed OAuth grant could not be read") from None

    def save(self, grant: Grant, owner=None):
        nonce = secrets.token_bytes(12)
        data = json.dumps(asdict(grant), separators=(",", ":")).encode()
        if len(data) + 28 > MAX_ANSWER:  # nonce and authentication tag
            raise OAuthError("sealed OAuth grant exceeds its size limit")
        sealed = self.aead.encrypt(nonce, data, self.aad)
        try:
            _write(self.file, nonce + sealed, owner=owner)
        except OSError:
            raise OAuthError("sealed OAuth grant could not be saved") from None


def _exchange(endpoint, fields, previous=None):
    answer = _json_request(endpoint, urlencode(fields).encode(), "application/x-www-form-urlencoded")
    access = answer.get("access_token")
    refresh = answer.get("refresh_token", previous)
    life = answer.get("expires_in")
    kind = answer.get("token_type")
    if (not isinstance(access, str) or not re.fullmatch(r"[A-Za-z0-9._~+/\-]{1,8192}=*", access)
            or not _identifier(refresh) or type(life) is not int or life <= 0
            or not isinstance(kind, str) or kind.lower() != "bearer"):
        raise OAuthError("invalid OAuth token answer")
    return access, refresh, min(life, 86400)


class TokenManager:
    """Serialize refreshes and persist a rotated grant before releasing the access token. A failed refresh is never
    retried in the same call; the next request tries again (an error names no credential)."""

    def __init__(self, store: GrantStore, oauth: dict, upstream: str):
        self.store = store
        self.grant = store.load()
        self.grant.check(oauth, upstream)
        self.lock = threading.Lock()
        self.access = None
        self.expires = 0.0

    def invalidate(self, rejected: str) -> None:
        """Discard only the bearer the resource server rejected (a 401), so the next request refreshes."""
        with self.lock:
            if self.access == rejected:
                self.access, self.expires = None, 0.0

    def bearer(self) -> str:
        with self.lock:
            started = time.monotonic()
            if self.access is not None and started < self.expires:
                return self.access
            self.access = None
            grant = self.grant
            fields = {"grant_type": "refresh_token", "client_id": grant.client_id,
                      "refresh_token": grant.refresh_token, "resource": grant.resource}
            if grant.scope:
                fields["scope"] = grant.scope
            access, refresh, life = _exchange(grant.endpoints["token"], fields, grant.refresh_token)
            if refresh != grant.refresh_token:
                rotated = dataclasses.replace(grant, refresh_token=refresh)
                self.store.save(rotated)      # saved before the new access token is used; memory follows the disk
                self.grant = rotated
            if time.monotonic() >= started + life:
                raise OAuthError("OAuth access token expired during refresh")
            self.access, self.expires = access, started + life - min(30, life / 2)
            return access


def server_spec(name: str) -> dict:
    spec = config.site().data["mcp"]["servers"].get(name, {})
    if "oauth" not in spec:
        raise OAuthError("not a configured OAuth MCP server")
    return spec


def upstream_url(spec: dict) -> str:
    return f"https://{spec['host']}{spec['path']}"


def _credential(path: Path, name: str, create) -> bytes:
    if path.exists():
        args = ["decrypt", str(path), "-"]
        data = None
    else:
        args = ["encrypt", "-", "-"]
        data = create()
    try:
        out = subprocess.run(["systemd-creds", f"--name={name}", *args], input=data if data is not None else b"",
                             capture_output=True, check=True).stdout
        if data is not None:
            _write(path, out)
    except (OSError, subprocess.CalledProcessError):
        raise OAuthError("could not open or provision a systemd credential") from None
    return out if data is None else data


def _local_tls(directory: Path, cert: Path):
    def private_key():
        return ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    key = serialization.load_pem_private_key(_credential(directory / "tls-key", "tls-key", private_key), None)
    if not cert.exists():
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
               .not_valid_after(now + timedelta(days=3650))
               .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), False)
               .sign(key, hashes.SHA256()))
        _write(cert, crt.public_bytes(serialization.Encoding.PEM), 0o644)


def lock_grant(directory: Path):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise OAuthError("OAuth grant is in use; stop the relay before enrolling") from None
    return fd


def enroll(name: str, show):
    s = config.site()
    spec = server_spec(name)
    oauth = spec["oauth"]
    agw = pwd.getpwnam(f"{s.prefix}-agw")
    owner = agw.pw_uid, agw.pw_gid
    directory = Path(paths.OAUTH_CREDSTORE) / f"oauth-{name}"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_dir = directory / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    lock = lock_grant(state_dir)
    try:
        os.chown(state_dir, *owner)
        endpoints = discover(oauth)
        redirect = f"http://127.0.0.1:{oauth['callback_port']}{CALLBACK_PATH}"
        client_id = register(endpoints["register"], redirect, f"{s.prefix} MCP {name}")
        verifier, challenge = pkce()
        state = secrets.token_urlsafe(32)
        code = receive_code(oauth, lambda uri: authorization_url(endpoints["authorize"], client_id, uri, oauth,
                                                                 state, challenge), state, show)
        _, refresh, _ = _exchange(endpoints["token"], {"grant_type": "authorization_code", "code": code,
                                                       "client_id": client_id, "redirect_uri": redirect,
                                                       "code_verifier": verifier, "resource": oauth["resource"]})
        etc = Path(paths.OAUTH_ETC)
        etc.mkdir(mode=0o755, exist_ok=True)
        _local_tls(directory, etc / f"{name}.pem")
        hop = f"mcp-hop-{name}"
        _credential(directory.parent / hop, hop, lambda: secrets.token_urlsafe(32).encode())
        key = _credential(directory / "wrap", "wrap", lambda: AESGCM.generate_key(bit_length=256))
        GrantStore(state_dir, key, f"{s.prefix}/{name}").save(
            Grant(oauth["issuer"], upstream_url(spec), oauth["resource"], oauth["scope"], client_id, endpoints, refresh),
            owner=owner)
    finally:
        os.close(lock)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m agentgateway.oauth_mcp")
    parser.add_argument("command", choices=["enroll"])
    parser.add_argument("server")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.exit(1, "OAuth enrolment requires root; the operator can use sudo from a trusted terminal.\n")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        enroll(args.server, lambda url: print(url, flush=True))
    except (OAuthError, config.SiteError) as exc:
        parser.exit(1, f"refused: {exc}\n")
    except (KeyError, OSError, ValueError):
        parser.exit(1, "refused: could not set up local OAuth state or callback\n")
    print("OAuth grant sealed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
