"""Ed25519 JWTs shaped as OAuth Transaction Tokens (draft-ietf-oauth-transaction-tokens-11).

One module for signing keys, the public JWKS, minting, verifying, refresh and narrow.
Uses only the system python3-cryptography and python3-jwt.

Claims:
  iss     <prefix>-mint/<site name>                 (site config, common/config.py)
  sub     spiffe://<site name>/job/<class>
  req_wl  the systemd unit that asked (requesting workload)
  txn     invocation id of that unit start (random when unknown)
  aud     <prefix>-gw
  scope   space-separated route names (OAuth convention)
  tctx    per-route parameters (topics, channels, hosts, caps)
  uid     the job's uid; the gate checks it against SO_PEERCRED
  iat, exp, jti
  rat     "refresh anchor": iat of the first token in this chain; refresh never extends past
          rat + max_lifetime (the token spec does not cap refresh chains; we cap them)
  act     only on narrowed tokens: {"sub", "jti", ["act"]} chain of parents (RFC 8693 style)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

TYP = "txntoken+jwt"
DEFAULT_TTL = 900
MAX_TTL = 3600
DEFAULT_MAX_LIFETIME = 8 * 3600
LEEWAY = 5
MAX_TOKEN_LENGTH = 16 * 1024


def issuer() -> str:
    """<prefix>-mint/<site name> (site config)."""
    from common import config
    return config.site().issuer


def audience() -> str:
    from common import config
    return config.site().audience


def sub_prefix() -> str:
    """spiffe://<site name>/job/"""
    from common import config
    return config.site().sub_prefix


_LAZY = {"ISSUER": issuer, "AUDIENCE": audience, "SUB_PREFIX": sub_prefix}


def __getattr__(name: str):
    # tokens.ISSUER etc. still read as attributes, computed from the site config when asked for
    if name in _LAZY:
        return _LAZY[name]()
    raise AttributeError(name)


class TokenError(Exception):
    """Any reason a token is refused. The message is safe to log (no token material)."""


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# ---------------------------------------------------------------- keys


def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def key_to_pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def load_private_key(path: str) -> Ed25519PrivateKey:
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise TokenError(f"signing key {path} is readable by group/other (mode {oct(st.st_mode & 0o777)})")
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TokenError("signing key is not Ed25519")
    return key


def write_private_key(path: str, key: Ed25519PrivateKey) -> None:
    """Write a new key with 0600 from the first byte (O_EXCL: never overwrite a key)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key_to_pem(key))


def public_raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def kid_for(pub: Ed25519PublicKey) -> str:
    """RFC 7638 JWK thumbprint (members crv, kty, x in lexicographic order)."""
    x = _b64u(public_raw(pub))
    canon = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": x}, separators=(",", ":"), sort_keys=True)
    return _b64u(hashlib.sha256(canon.encode()).digest())


def jwk_for(pub: Ed25519PublicKey) -> dict:
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64u(public_raw(pub)), "kid": kid_for(pub), "alg": "EdDSA", "use": "sig"}


def jwks_json(pubs: list[Ed25519PublicKey]) -> str:
    return json.dumps({"keys": [jwk_for(p) for p in pubs]}, indent=2, sort_keys=True) + "\n"


def write_jwks(path: str, pubs: list[Ed25519PublicKey]) -> None:
    """Atomic replace, 0644 (public material)."""
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(jwks_json(pubs))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


class KeySet:
    """Public keys for verification, loaded from a JWKS document."""

    def __init__(self, keys: dict[str, Ed25519PublicKey]):
        self.keys = keys

    @classmethod
    def from_jwks(cls, doc: str | dict) -> "KeySet":
        if isinstance(doc, str):
            doc = json.loads(doc)
        out: dict[str, Ed25519PublicKey] = {}
        for k in doc.get("keys", []):
            if k.get("kty") != "OKP" or k.get("crv") != "Ed25519":
                continue
            x = k["x"]
            raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
            pub = Ed25519PublicKey.from_public_bytes(raw)
            kid = k.get("kid") or kid_for(pub)
            out[kid] = pub
        if not out:
            raise TokenError("JWKS holds no Ed25519 keys")
        return cls(out)

    @classmethod
    def from_file(cls, path: str) -> "KeySet":
        with open(path) as f:
            return cls.from_jwks(f.read())


class Signer:
    def __init__(self, key: Ed25519PrivateKey, issuer: str | None = None):
        self.key = key
        self.kid = kid_for(key.public_key())
        self.issuer = issuer if issuer is not None else globals()["issuer"]()

    def sign(self, claims: dict) -> str:
        token = jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": self.kid, "typ": TYP})
        if len(token) > MAX_TOKEN_LENGTH:
            raise TokenError("encoded token exceeds size limit")
        return token

    def keyset(self) -> KeySet:
        return KeySet({self.kid: self.key.public_key()})


# ---------------------------------------------------------------- claims


@dataclass
class MintRequest:
    job_class: str
    unit: str
    uid: int
    scope: list[str]
    tctx: dict
    ttl: int = DEFAULT_TTL
    txn: str | None = None
    max_lifetime: int = DEFAULT_MAX_LIFETIME
    door_versions: dict[str, str] | None = None


def _clamp_ttl(ttl: int) -> int:
    if not isinstance(ttl, int) or ttl <= 0:
        raise TokenError("ttl must be a positive integer")
    return min(ttl, MAX_TTL)


def build_claims(req: MintRequest, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else now
    ttl = _clamp_ttl(req.ttl)
    for s in req.scope:
        if not s or " " in s:
            raise TokenError(f"bad scope entry {s!r}")
    return {
        "iss": issuer(),
        "sub": sub_prefix() + req.job_class,
        "req_wl": req.unit,
        "txn": req.txn or secrets.token_hex(16),
        "aud": audience(),
        "scope": " ".join(sorted(set(req.scope))),
        "tctx": req.tctx,
        "drev": req.door_versions or {},
        "uid": int(req.uid),
        "iat": now,
        "exp": now + ttl,
        "rat": now,
        "mlt": int(req.max_lifetime),
        "jti": secrets.token_hex(12),
    }


def verify(token: str, keyset: KeySet, now: float | None = None, audience: str | None = None) -> dict:
    """Verify signature (by kid), iss, aud, exp, iat. Returns claims or raises TokenError."""
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > MAX_TOKEN_LENGTH:
        raise TokenError("malformed token")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as e:
        raise TokenError(f"malformed header: {type(e).__name__}") from None
    if header.get("alg") != "EdDSA":
        raise TokenError("alg must be EdDSA")
    kid = header.get("kid")
    pub = keyset.keys.get(kid) if isinstance(kid, str) else None
    if pub is None:
        raise TokenError("unknown kid")
    if audience is None:
        audience = globals()["audience"]()
    opts = {"require": ["exp", "iat", "iss", "aud", "sub"], "verify_exp": now is None, "verify_iat": now is None}
    try:
        claims = jwt.decode(
            token, pub, algorithms=["EdDSA"], audience=audience, issuer=issuer(), options=opts, leeway=LEEWAY
        )
    except jwt.ExpiredSignatureError:
        raise TokenError("expired") from None
    except (jwt.PyJWTError, TypeError, OverflowError) as e:
        raise TokenError(f"invalid: {type(e).__name__}") from None
    if type(claims["exp"]) is not int or type(claims["iat"]) is not int:
        raise TokenError("token timestamps must be integers")
    if now is not None:
        if claims["exp"] + LEEWAY < now:
            raise TokenError("expired")
        if claims["iat"] - LEEWAY > now:
            raise TokenError("issued in the future")
    if not isinstance(claims["sub"], str) or not claims["sub"].startswith(sub_prefix()) or not job_class(claims):
        raise TokenError("sub is not an identity of this site")
    if type(claims.get("uid")) is not int or claims["uid"] <= 0:
        raise TokenError("invalid uid claim")
    if not isinstance(claims.get("req_wl"), str) or not claims["req_wl"]:
        raise TokenError("invalid unit claim")
    if (not isinstance(claims.get("tctx"), dict) or not isinstance(claims.get("scope"), str)
            or not isinstance(claims.get("drev"), dict)):
        raise TokenError("scope/context malformed")
    names = scopes(claims)
    if claims["tctx"].keys() != names or claims["drev"].keys() != names:
        raise TokenError("scope/context mismatch")
    for name, entry in claims["tctx"].items():
        if (not isinstance(entry, dict) or entry.keys() != {"rows", "params"}
                or not isinstance(entry["rows"], list) or not entry["rows"]
                or not all(isinstance(row, str) for row in entry["rows"])
                or not isinstance(entry["params"], dict) or not isinstance(claims["drev"][name], str)):
            raise TokenError("invalid door context")
    return claims


def job_class(claims: dict) -> str:
    return claims["sub"][len(sub_prefix()):]


def scopes(claims: dict) -> set[str]:
    return set(claims.get("scope", "").split())


def door_version(door) -> str:
    """Bind a pass to the same door policy at the gate and at the rendered gateway."""
    auth = door.auth
    policy = [door.name, door.upstream, [auth.type, auth.credential, auth.header, auth.prefix, auth.param],
              sorted(door.users),
              sorted((r.id, sorted(r.methods), r.exact, r.prefix, r.tier, None if r.users is None else sorted(r.users),
                      # Only when set, so other doors keep their version. A pattern starts with /, rules with {.
                      *([] if r.pattern is None else [r.pattern]),
                      *([] if r.rules is None else [json.dumps(r.rules, sort_keys=True)]),
                      *([] if r.contains is None else [sorted(r.contains)]))
                     for r in door.rows)]
    if door.address is not None:
        policy.append(door.address)
    if door.enrollment_id is not None:
        policy.append(door.enrollment_id)
    return hashlib.sha256(json.dumps(policy, separators=(",", ":")).encode()).hexdigest()


def door_context(door, job_class: str | None, grant: dict) -> dict:
    return {"rows": [r.id for r in door.allowed_rows(job_class, grant["rows"])], "params": grant["params"]}


def job_grant(manifest, unit: str, catalog: dict) -> tuple[dict, dict]:
    from common.doors import DoorError

    context, versions = {}, {}
    for name, grant in manifest.tctx_for(unit).items():
        door = catalog.get(name)
        if door is None:
            continue
        try:
            entry = door_context(door, manifest.job_class, grant)
        except DoorError:
            # A previously installed manifest may outlive a removed row or audience.
            continue
        if entry["rows"]:
            context[name] = entry
            versions[name] = door_version(door)
    return context, versions


def refreshed_claims(old: dict, now: int | None = None, ttl: int | None = None, scope: list[str] | None = None,
                     tctx: dict | None = None, max_lifetime: int | None = None,
                     door_versions: dict[str, str] | None = None) -> dict:
    """Same identity and transaction; new iat/exp/jti, never past rat + mlt."""
    now = int(time.time()) if now is None else now
    ttl = _clamp_ttl(ttl or (old["exp"] - old["iat"]))
    mlt = int(old.get("mlt", DEFAULT_MAX_LIFETIME))
    if max_lifetime is not None:
        mlt = min(mlt, int(max_lifetime))
    limit = int(old.get("rat", old["iat"])) + mlt
    if now >= limit:
        raise TokenError("refresh chain reached its maximum lifetime")
    new = dict(old)
    if scope is not None:
        for s in scope:
            if not s or " " in s:
                raise TokenError(f"bad scope entry {s!r}")
        new["scope"] = " ".join(sorted(set(scope)))
    if tctx is not None:
        new["tctx"] = tctx
    if door_versions is not None:
        new["drev"] = door_versions
    new["mlt"] = mlt
    new["iat"] = now
    new["exp"] = min(now + ttl, limit)
    new["jti"] = secrets.token_hex(12)
    return new


def check_narrowed_fits(claims: dict, tctx: dict, versions: dict[str, str]) -> None:
    for name in scopes(claims):
        have = claims["tctx"][name]
        current = tctx.get(name)
        if (current is None or not set(have["rows"]) <= set(current["rows"])
                or not same_params(have["params"], current["params"])
                or claims["drev"][name] != versions[name]):
            raise TokenError("narrowed pass no longer fits the current grant")


def same_params(a: dict, b: dict) -> bool:
    # Python equality conflates booleans and integers in nested TOML/JSON data.
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def narrowed_claims(parent: dict, scope: list[str], tctx: dict | None, ttl: int | None, now: int | None = None) -> dict:
    """Narrow door and row grants; adapter params remain opaque and unchanged."""
    now = int(time.time()) if now is None else now
    want = set(scope)
    if not want <= scopes(parent):
        raise TokenError("narrow: scope is not a subset of the parent")
    changes = tctx or {}
    if not changes.keys() <= want:
        raise TokenError("narrow: context names a door outside the requested scope")
    new_tctx = {}
    for name in sorted(want):
        before = parent["tctx"][name]
        change = changes.get(name, {})
        if not isinstance(change, dict) or change.keys() - {"rows", "params"}:
            raise TokenError("narrow: invalid door context")
        rows = change.get("rows", before["rows"])
        if (not isinstance(rows, list) or not rows or not all(isinstance(row, str) for row in rows)
                or not set(rows) <= set(before["rows"])):
            raise TokenError("narrow: requested rows are not a nonempty subset of the parent")
        if "params" in change and not same_params(change["params"], before["params"]):
            raise TokenError("narrow: door params cannot be changed")
        new_tctx[name] = {"rows": sorted(set(rows)), "params": before["params"]}
    remaining = parent["exp"] - now
    if remaining <= 0:
        raise TokenError("narrow: parent expired")
    ttl = min(_clamp_ttl(ttl or remaining), remaining)
    act = {"sub": parent["sub"], "jti": parent.get("jti")}
    if "act" in parent:
        act["act"] = parent["act"]
    new = dict(parent)
    new.update(
        scope=" ".join(sorted(want)),
        tctx=new_tctx,
        drev={name: parent["drev"][name] for name in want},
        iat=now,
        exp=now + ttl,
        jti=secrets.token_hex(12),
        act=act,
        rat=now,
        mlt=min(int(parent.get("mlt", DEFAULT_MAX_LIFETIME)), int(parent.get("rat", parent["iat"])) + int(parent.get("mlt", DEFAULT_MAX_LIFETIME)) - now),
    )
    return new
