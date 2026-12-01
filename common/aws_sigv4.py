"""AWS Signature Version 4 for the AWS login adapter (adapt/aws_ebs.py). Standard library only.

One function signs one request: sign(method, url, headers, body, creds, region, service, now) returns the headers to
send (the caller's headers plus x-amz-date, x-amz-content-sha256, x-amz-security-token when the credentials are a
session, and authorization). Nothing here reads a credential from disk or the environment, and nothing is logged.

Reference: the AWS General Reference, "Create a signed AWS API request" (canonical request, string to sign, signing
key, signature). tests/test_aws_ebs.py checks this module against the published get-vanilla test vector.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import urllib.parse

ALGORITHM = "AWS4-HMAC-SHA256"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _uri_encode(s: str | bytes, keep_slash: bool) -> str:
    return urllib.parse.quote(s, safe="/~" if keep_slash else "~")


def canonical_query(query: str) -> str:
    """The canonical query string of a URI query. Percent escapes are decoded to their OCTETS (never through text,
    so an escaped byte that is not UTF-8 stays that byte) and every name and value encoded again; a literal '+' stays
    a plus (URI query rules, not form rules)."""
    pairs = []
    for part in query.split("&"):
        if part:
            k, _, v = part.partition("=")
            pairs.append((urllib.parse.unquote_to_bytes(k), urllib.parse.unquote_to_bytes(v)))
    enc = sorted((_uri_encode(k, False), _uri_encode(v, False)) for k, v in pairs)
    return "&".join(f"{k}={v}" for k, v in enc)


def signing_key(secret: str, date: str, region: str, service: str) -> bytes:
    k = _hmac(("AWS4" + secret).encode("utf-8"), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    return _hmac(k, "aws4_request")


def sign(method: str, url: str, headers: dict, body: bytes, creds: dict, region: str, service: str,
         now: _dt.datetime | None = None, content_sha256_header: bool = True) -> dict:
    """Signed headers for one request. `creds`: {"AccessKeyId", "SecretAccessKey", optional "SessionToken"}.
    `headers` must not hold authorization, x-amz-date, x-amz-content-sha256 or x-amz-security-token, nor one name
    twice in any case (ValueError); host is added from the URL when missing. `now` must carry a time zone; it is
    converted to UTC."""
    u = urllib.parse.urlsplit(url)
    if now is None:
        now = _dt.datetime.now(_dt.timezone.utc)
    elif now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("sign: now must carry a time zone")
    now = now.astimezone(_dt.timezone.utc)
    seen = set()
    for k in headers:
        lk = str(k).lower().strip()
        if lk in seen:
            raise ValueError(f"sign: header {lk} given twice")
        if lk in ("authorization", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"):
            raise ValueError(f"sign: header {lk} is set by the signer")
        seen.add(lk)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    payload_hash = _sha256_hex(body or b"")
    out = {k: v for k, v in headers.items()}
    lower = {k.lower() for k in out}
    if "host" not in lower:
        out["host"] = u.netloc
    out["x-amz-date"] = amz_date
    if content_sha256_header:
        out["x-amz-content-sha256"] = payload_hash
    if creds.get("SessionToken"):
        out["x-amz-security-token"] = creds["SessionToken"]
    canon = {}
    for k, v in out.items():
        canon[k.lower().strip()] = " ".join(str(v).strip().split())
    signed = ";".join(sorted(canon))
    canonical_headers = "".join(f"{k}:{canon[k]}\n" for k in sorted(canon))
    canonical_request = "\n".join([
        method.upper(),
        _uri_encode(u.path or "/", True),
        canonical_query(u.query),
        canonical_headers,
        signed,
        payload_hash,
    ])
    scope = f"{date}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([ALGORITHM, amz_date, scope, _sha256_hex(canonical_request.encode("utf-8"))])
    sig = hmac.new(signing_key(creds["SecretAccessKey"], date, region, service), string_to_sign.encode("utf-8"),
                   hashlib.sha256).hexdigest()
    out["authorization"] = (f"{ALGORITHM} Credential={creds['AccessKeyId']}/{scope}, SignedHeaders={signed}, "
                            f"Signature={sig}")
    return out
