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
    pub = keyset.keys.get(kid)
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
    except jwt.PyJWTError as e:
        raise TokenError(f"invalid: {type(e).__name__}") from None
    if now is not None:
        if claims["exp"] + LEEWAY < now:
            raise TokenError("expired")
        if claims["iat"] - LEEWAY > now:
            raise TokenError("issued in the future")
    if not str(claims.get("sub", "")).startswith(sub_prefix()):
        raise TokenError("sub is not a job of this site")
    if not isinstance(claims.get("uid"), int):
        raise TokenError("uid claim missing")
    if not isinstance(claims.get("tctx", {}), dict) or not isinstance(claims.get("scope", ""), str):
        raise TokenError("scope/tctx malformed")
    return claims


def job_class(claims: dict) -> str:
    return claims["sub"][len(sub_prefix()):]


def scopes(claims: dict) -> set[str]:
    return set(claims.get("scope", "").split())


def refreshed_claims(old: dict, now: int | None = None, ttl: int | None = None, scope: list[str] | None = None,
                     tctx: dict | None = None, max_lifetime: int | None = None) -> dict:
    """Same txn, sub, act; new iat/exp/jti. Never past rat + mlt.

    scope and tctx, when given, replace the old token's: the mint passes the grant of the class as installed now, so
    a manifest that withdrew a host, topic or tool takes effect at the next refresh, not at the end of the chain.
    max_lifetime, when given, can only shorten the chain."""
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
    new["mlt"] = mlt
    new["iat"] = now
    new["exp"] = min(now + ttl, limit)
    new["jti"] = secrets.token_hex(12)
    return new


def check_narrowed_fits(claims: dict, scope: list[str], tctx: dict) -> None:
    """A narrowed token (one with act) must still be no wider than the grant scope/tctx: its scope a subset and its
    tctx no wider. Raises TokenError otherwise."""
    have = scopes(claims)
    if not have <= set(scope):
        raise TokenError("narrow: the class no longer has every route of this token")
    _subset(claims.get("tctx", {}), {k: v for k, v in tctx.items() if k in have}, "tctx")


def _subset(child: Any, parent: Any, path: str) -> None:
    """child must be no wider than parent. Lists: subset, never emptied. Caps (keys named max_*): a positive integer <=.
    Dicts: recurse, no new keys. Every other scalar (ids, topics, modes): equal."""
    if isinstance(parent, dict):
        if not isinstance(child, dict):
            raise TokenError(f"narrow: {path} must be an object")
        for k, v in child.items():
            if k not in parent:
                raise TokenError(f"narrow: {path}.{k} is not in the parent")
            _subset(v, parent[k], f"{path}.{k}")
    elif isinstance(parent, list):
        if not isinstance(child, list) or not all(c in parent for c in child):
            raise TokenError(f"narrow: {path} is not a subset of the parent")
        # Some verbs read an empty list as "no limit" (anthropic.models), so emptying a list could widen it.
        # A helper that needs none of a route's values drops the route from its scope instead.
        if parent and not child:
            raise TokenError(f"narrow: {path} may not be emptied (drop the route from the scope instead)")
    elif isinstance(parent, bool) or isinstance(child, bool):
        if child != parent:
            raise TokenError(f"narrow: {path} must equal the parent")
    elif isinstance(parent, (int, float)) and path.rsplit(".", 1)[-1].startswith("max_"):
        # A cap of 0 can read as "use the default" (the gate's response cap), which is wider: a cap stays positive.
        if not isinstance(child, int) or child > parent or child <= 0:
            raise TokenError(f"narrow: {path} must be a positive integer no larger than the parent")
    elif child != parent:
        raise TokenError(f"narrow: {path} must equal the parent")


def narrowed_claims(parent: dict, scope: list[str], tctx: dict | None, ttl: int | None, now: int | None = None) -> dict:
    """Strict subset of the parent: scope subset, tctx no wider, exp no later. Same txn; parent in act."""
    now = int(time.time()) if now is None else now
    pscopes = scopes(parent)
    want = set(scope)
    if not want <= pscopes:
        raise TokenError("narrow: scope is not a subset of the parent")
    ptctx = {k: v for k, v in parent.get("tctx", {}).items() if k in want}
    if tctx is None:
        new_tctx = ptctx
    else:
        _subset(tctx, ptctx, "tctx")
        # start from the parent's values for the kept routes; restated keys override (already checked
        # to be no wider), unstated keys inherit
        new_tctx = {}
        for k in want:
            if k in ptctx:
                base = dict(ptctx[k]) if isinstance(ptctx[k], dict) else ptctx[k]
                if k in tctx and isinstance(base, dict):
                    base.update(tctx[k])
                elif k in tctx:
                    base = tctx[k]
                new_tctx[k] = base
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
        iat=now,
        exp=now + ttl,
        jti=secrets.token_hex(12),
        act=act,
        rat=now,
        mlt=min(int(parent.get("mlt", DEFAULT_MAX_LIFETIME)), int(parent.get("rat", parent["iat"])) + int(parent.get("mlt", DEFAULT_MAX_LIFETIME)) - now),
    )
    return new
