"""Canonical JSON for approvals (docs/approve.md). The one implementation: the approval service, its executor, the
doors and the session hook all use this file. Standard library only, no I/O.

canonical(x) is bytes: UTF-8, keys sorted by code point, separators "," and ":", no whitespace, integers only
(-2**53 < n < 2**53; whether a bool is acceptable where an int is meant is each reader's check), no floats, no NaN,
strings with ensure_ascii=False. parse(b) is the strict reader: it refuses invalid UTF-8, a byte order mark, duplicate keys,
floats, exponents, NaN/Infinity, integers out of range, lone surrogates and nesting deeper than MAX_DEPTH.
parse_canonical(b) also refuses any bytes that are not exactly canonical(parse(b)).

Every refusal is CanonError (a ValueError). Callers turn it into a refusal reason; nothing here proceeds on doubt.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re

VERSION = 1

INT_MAX = 2 ** 53          # exclusive bounds: -INT_MAX < n < INT_MAX
MAX_DEPTH = 32             # deeper nesting is refused before Python recursion limits matter

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
B64U_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class CanonError(ValueError):
    pass


# ------------------------------------------------------------------ writing


def _check_value(x, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise CanonError("nested too deep")
    if x is None or isinstance(x, bool):
        return
    if isinstance(x, int):
        if not -INT_MAX < x < INT_MAX:
            raise CanonError("integer out of range")
        return
    if isinstance(x, float):
        raise CanonError("floats are not allowed")
    if isinstance(x, str):
        _check_str(x)
        return
    if isinstance(x, (list, tuple)):
        for v in x:
            _check_value(v, depth + 1)
        return
    if isinstance(x, dict):
        for k, v in x.items():
            if not isinstance(k, str):
                raise CanonError("object keys must be strings")
            _check_str(k)
            _check_value(v, depth + 1)
        return
    raise CanonError(f"type {type(x).__name__} is not JSON")


def _check_str(s: str) -> None:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonError("string is not valid Unicode (lone surrogate)") from None


def canonical(x) -> bytes:
    """The canonical bytes of a JSON value. Raises CanonError for anything outside the profile."""
    _check_value(x, 0)
    try:
        s = json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as e:
        raise CanonError(f"not canonical JSON: {type(e).__name__}") from None
    return s.encode("utf-8")


# ------------------------------------------------------------------ reading


def _no_float(s: str):
    raise CanonError("floats are not allowed")


def _no_constant(s: str):
    raise CanonError(f"{s} is not allowed")


def _int(s: str) -> int:
    n = int(s)
    if not -INT_MAX < n < INT_MAX:
        raise CanonError("integer out of range")
    return n


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise CanonError("duplicate key")
        out[k] = v
    return out


def _depth_ok(x, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise CanonError("nested too deep")
    if isinstance(x, dict):
        for k, v in x.items():
            _check_str(k)
            _depth_ok(v, depth + 1)
    elif isinstance(x, list):
        for v in x:
            _depth_ok(v, depth + 1)
    elif isinstance(x, str):
        _check_str(x)


def parse(b: bytes):
    """Strict JSON reader (any spacing allowed; see parse_canonical for the exact form)."""
    if not isinstance(b, (bytes, bytearray)):
        raise CanonError("bytes expected")
    try:
        text = bytes(b).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise CanonError("not UTF-8") from None
    if text.startswith("﻿"):
        raise CanonError("byte order mark")
    # a cheap guard before the recursive parser: the bracket count bounds the depth
    if text.count("[") + text.count("{") > 100000:
        raise CanonError("too many containers")
    try:
        x = json.loads(text, object_pairs_hook=_pairs, parse_float=_no_float, parse_int=_int,
                       parse_constant=_no_constant)
    except CanonError:
        raise
    except (ValueError, RecursionError, TypeError) as e:
        raise CanonError(f"not JSON: {type(e).__name__}") from None
    _depth_ok(x)
    return x


def parse_canonical(b: bytes):
    """parse(b), refused unless b is exactly the canonical bytes of what it parses to."""
    x = parse(b)
    if canonical(x) != bytes(b):
        raise CanonError("not in canonical form")
    return x


# ------------------------------------------------------------------ small shared helpers


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(bytes(b)).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    """base64url without padding, refused unless it re-encodes to the same text (no padding, no stray bits)."""
    if not isinstance(s, str) or not B64U_RE.fullmatch(s) or len(s) % 4 == 1:
        raise CanonError("not base64url without padding")
    try:
        out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, TypeError):
        raise CanonError("not base64url without padding") from None
    if b64u_encode(out) != s:
        raise CanonError("base64url is not in canonical form")
    return out
