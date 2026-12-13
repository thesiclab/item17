"""x402 v2, the paying side only, `exact` scheme on EVM with EIP-3009 (specs/x402-specification-v2.md,
specs/transports-v2/http.md, specs/schemes/exact/scheme_exact_evm.md in x402-foundation/x402).

The server answers 402 with a base64 JSON `PAYMENT-REQUIRED` header; the client signs a TransferWithAuthorization
for one of its `accepts` and repeats the request with a base64 JSON `PAYMENT-SIGNATURE` header.
"""

from __future__ import annotations

import base64
import json
import secrets

from wallet import evm

TWA_TYPE = ("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,"
            "bytes32 nonce)")


class X402Error(ValueError):
    pass


def b64json(obj) -> str:
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()


def unb64json(text: str):
    try:
        return json.loads(base64.b64decode(text.strip(), validate=False))
    except (ValueError, TypeError):
        raise X402Error("PAYMENT-REQUIRED is not base64 JSON") from None


def required(headers: dict, body: bytes) -> dict:
    """The PaymentRequired object of a 402 answer (header first, the JSON body as the v1-style fallback)."""
    h = {k.lower(): v for k, v in headers.items()}
    if "payment-required" in h:
        doc = unb64json(h["payment-required"])
    else:
        try:
            doc = json.loads(body)
        except ValueError:
            raise X402Error("402 without a PAYMENT-REQUIRED header") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("accepts"), list):
        raise X402Error("PaymentRequired has no accepts list")
    return doc


def pick(doc: dict, network: str, token: str) -> dict:
    """The first `exact` offer on our network in our token, paid by EIP-3009 (the default transfer method)."""
    for a in doc["accepts"]:
        if not isinstance(a, dict):
            continue
        extra = a.get("extra") or {}
        if a.get("scheme") == "exact" and a.get("network") == network and evm.is_address(a.get("asset", "")) \
                and evm.checksum(a["asset"]) == token and extra.get("assetTransferMethod", "eip3009") == "eip3009" \
                and extra.get("paymentFlow", "authorization") == "authorization" and evm.is_address(a.get("payTo", "")):
            try:
                if int(a["amount"]) <= 0:
                    continue
            except (KeyError, ValueError, TypeError):
                continue
            return a
    raise X402Error(f"no offer we can pay: exact, {network}, token {token}, EIP-3009")


def authorization_digest(domain_sep: bytes, auth: dict) -> bytes:
    s = evm.struct_hash(TWA_TYPE, ["address", "address", "uint256", "uint256", "uint256", "bytes32"],
                        [auth["from"], auth["to"], int(auth["value"]), int(auth["validAfter"]),
                         int(auth["validBefore"]), auth["nonce"]])
    return evm.eip712_digest(domain_sep, s)


def payment(doc: dict, offer: dict, key: evm.Key, chain_id: int, now: int, valid_seconds: int,
            onchain_domain: bytes) -> tuple[str, dict]:
    """(PAYMENT-SIGNATURE header value, authorization). The token's EIP-712 domain built from the offer's
    `extra.name`/`extra.version` must equal the one the token contract reports, or nothing is signed."""
    extra = offer.get("extra") or {}
    name, version = extra.get("name"), extra.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise X402Error("offer has no token name/version for EIP-712")
    dsep = evm.domain_separator(name, version, chain_id, evm.checksum(offer["asset"]))
    if dsep != onchain_domain:
        raise X402Error("the offer's token name/version do not match the token contract's EIP-712 domain")
    timeout = offer.get("maxTimeoutSeconds")
    valid = min(valid_seconds, int(timeout)) if isinstance(timeout, int) and timeout > 0 else valid_seconds
    auth = {"from": key.address, "to": evm.checksum(offer["payTo"]), "value": str(int(offer["amount"])),
            "validAfter": str(max(0, now - 60)), "validBefore": str(now + valid),
            "nonce": evm.tohex(secrets.token_bytes(32))}
    sig = key.sign(authorization_digest(dsep, auth))
    body = {"x402Version": 2, "accepted": offer, "payload": {"signature": evm.tohex(sig), "authorization": auth}}
    if isinstance(doc.get("resource"), dict):
        body["resource"] = doc["resource"]
    if isinstance(doc.get("extensions"), dict):
        body["extensions"] = doc["extensions"]
    return b64json(body), auth
