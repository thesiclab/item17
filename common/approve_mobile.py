"""The host side of the Item 17 phone relay's byte-level contract."""

import hashlib
import ipaddress
import re
import secrets
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from common import approve_canon as canon, approve_enroll as enroll, approve_verify as av

DEFAULT_RELAY = "https://item17-relay.thesiclab.ai"
PAIR_LIFE = 600
AUTH_LIFE = 60
RELAY_LIMIT = 40 * 1024  # fits in a single bounded gate socket line
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
HTTP_KEYS = frozenset("v kind actor actor_id method path body_sha256 iat jti".split())
PROTECTED = canon.b64u_encode(b'{"alg":"ES256"}')


def relay_origin(value):
    try:
        url = urlsplit(value)
        host = url.hostname
        if (not host or url.path or url.query or url.fragment or url.username is not None or url.port == 0
                or url.geturl() != value or not value.isascii() or any(c.isspace() for c in value)
                or not re.fullmatch(r"[a-z0-9.:-]+", host)):
            raise ValueError
        if url.scheme == "https":
            return value
        if url.scheme == "http" and (host == "localhost" or ipaddress.ip_address(host).is_private):
            return value
    except ValueError:
        pass
    raise ValueError("Expected an HTTPS relay origin (HTTP only for private development hosts)")


def b64hash(data):
    return canon.b64u_encode(hashlib.sha256(data).digest())


def public_bytes(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def spki(value):
    raw = canon.b64u_decode(value)
    if not av.spki_matches_alg(raw, av.ALG_ES256):
        raise ValueError("expected P-256 SPKI")
    return raw


def sign_jws(key, payload):
    prefix = f"{PROTECTED}.{canon.b64u_encode(canon.canonical(payload))}"
    sig = key.sign(prefix.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(sig)
    return prefix + "." + canon.b64u_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def authorization(key, actor, actor_id, method, path, raw, now):
    payload = {"v": 1, "kind": "http", "actor": actor, "actor_id": actor_id, "method": method, "path": path,
               "body_sha256": b64hash(raw), "iat": now, "jti": str(uuid4())}
    return "Item17 " + sign_jws(key, payload)


def command_jws(header):
    if not isinstance(header, str) or not header.startswith("Item17 ") or len(header) > 2048:
        raise ValueError("invalid authorization")
    protected, payload, signature = header[7:].split(".")
    if canon.parse(canon.b64u_decode(protected)) != {"alg": "ES256"}:
        raise ValueError("invalid JWS header")
    fields = canon.parse(canon.b64u_decode(payload))
    sig = canon.b64u_decode(signature)
    if (not isinstance(fields, dict) or fields.keys() != HTTP_KEYS or type(fields["v"]) is not int
            or fields["v"] != 1 or fields["actor"] != "device" or fields["kind"] != "http"
            or type(fields["iat"]) is not int or not isinstance(fields["actor_id"], str)
            or not av.HEX64_RE.fullmatch(fields["actor_id"]) or not isinstance(fields["jti"], str)
            or not UUID.fullmatch(fields["jti"]) or len(sig) != 64):
        raise ValueError("invalid HTTP proof")
    return fields, f"{protected}.{payload}".encode("ascii"), utils.encode_dss_signature(
        int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))


def pairing_offer(relay, host_spki):
    return {"v": 1, "kind": "item17-pair", "relay": relay_origin(relay), "host_spki": host_spki,
            "host_id": hashlib.sha256(spki(host_spki)).hexdigest(), "pair_id": str(uuid4()),
            "code": secrets.token_urlsafe(16)}


def read_claim(offer, claim):
    if (not isinstance(claim, dict) or claim.keys() != {"pair_id", "device_id", "transport_spki", "approval_spki",
                                                       "enrollment_signature"}
            or claim["pair_id"] != offer["pair_id"]):
        raise ValueError("invalid pairing claim")
    transport = spki(claim["transport_spki"])
    approval = spki(claim["approval_spki"])
    device_id = hashlib.sha256(transport).hexdigest()
    if (device_id != claim["device_id"] or transport == approval
            or offer["host_id"] in (device_id, hashlib.sha256(approval).hexdigest())):
        raise ValueError("invalid pairing keys")
    signature = av._b64u(claim["enrollment_signature"], 11, 96)
    av.verify_signature(av.ALG_ES256, approval, av.enroll_challenge(offer["code"]), signature)
    transcript = dict(host_id=offer["host_id"], device_id=device_id,
                      approval_spki=claim["approval_spki"], transport_spki=claim["transport_spki"])
    fingerprint = hashlib.sha256(canon.canonical(transcript)).hexdigest()
    new = enroll.NewCredential(b64hash(approval), av.ALG_ES256, approval, hashlib.sha256(approval).hexdigest(),
                               "", False, False, "mobile")
    return new, fingerprint
