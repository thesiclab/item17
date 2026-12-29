"""EVM primitives for the wallet door (docs/wallet.md): Keccak-256, RLP, ABI encoding, secp256k1 keys, EIP-712
hashing, EIP-1559 transactions and a JSON-RPC client.

Standard library plus `cryptography` (already a framework dependency). Signing uses OpenSSL through `cryptography`;
the pure-Python point arithmetic below is used only for public work (address recovery, the recovery id), never with
a private key.
"""

from __future__ import annotations

import http.client
import json
import re
import secrets
import time
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature

# ---------------------------------------------------------------- Keccak-256 (the pre-SHA-3 padding Ethereum uses)
_RC = (0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
       0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
       0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_M = (1 << 64) - 1


def _rotl(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def _permute(a: list) -> None:
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            a[i] ^= d[i % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(a[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= rc


def keccak(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    msg.extend(b"\x00" * (-len(msg) % rate))
    msg[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        _permute(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))


def selector(signature: str) -> bytes:
    return keccak(signature.encode())[:4]


# ---------------------------------------------------------------- hex and addresses
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def unhex(s: str) -> bytes:
    s = s[2:] if s.startswith(("0x", "0X")) else s
    return bytes.fromhex(s)


def tohex(b: bytes) -> str:
    return "0x" + b.hex()


def checksum(addr: str) -> str:
    """EIP-55 mixed-case form; raises ValueError on anything but 20 hex bytes."""
    if not isinstance(addr, str) or not ADDR_RE.fullmatch(addr):
        raise ValueError(f"not an address: {addr!r}")
    low = addr[2:].lower()
    h = keccak(low.encode()).hex()
    return "0x" + "".join(ch.upper() if int(h[i], 16) >= 8 else ch for i, ch in enumerate(low))


def is_address(addr) -> bool:
    return isinstance(addr, str) and bool(ADDR_RE.fullmatch(addr))


# ---------------------------------------------------------------- RLP
def _rlp_len(n: int, base: int) -> bytes:
    if n < 56:
        return bytes([base + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(b)]) + b


def rlp(item) -> bytes:
    if isinstance(item, int):
        item = item.to_bytes((item.bit_length() + 7) // 8, "big") if item else b""
    if isinstance(item, (bytes, bytearray)):
        if len(item) == 1 and item[0] < 0x80:
            return bytes(item)
        return _rlp_len(len(item), 0x80) + bytes(item)
    body = b"".join(rlp(x) for x in item)
    return _rlp_len(len(body), 0xC0) + body


# ---------------------------------------------------------------- ABI encoding
def _split(s: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    if cur:
        out.append(cur)
    return out


def _parse(t: str):
    """('tuple', [types]) | ('array', inner, length|None) | ('base', name)."""
    t = t.strip()
    m = re.fullmatch(r"(.*)\[(\d*)\]", t)
    if m:
        return ("array", _parse(m.group(1)), int(m.group(2)) if m.group(2) else None)
    if t.startswith("("):
        return ("tuple", [_parse(x) for x in _split(t[1:-1])])
    return ("base", t)


def _dynamic(p) -> bool:
    if p[0] == "base":
        return p[1] in ("bytes", "string")
    if p[0] == "array":
        return p[2] is None or _dynamic(p[1])
    return any(_dynamic(x) for x in p[1])


def _word(n: int) -> bytes:
    return (n % (1 << 256)).to_bytes(32, "big")


def _enc(p, v) -> bytes:
    if p[0] == "base":
        name = p[1]
        if name == "address":
            return b"\x00" * 12 + unhex(checksum(v) if isinstance(v, str) else tohex(v))
        if name == "bool":
            return _word(1 if v else 0)
        if name.startswith("uint") or name.startswith("int"):
            v = int(v)
            bits = int(name.lstrip("uint") or 256)
            if name.startswith("uint") and not 0 <= v < (1 << bits):
                raise ValueError(f"{name} out of range: {v}")
            return _word(v)
        if name in ("bytes", "string"):
            b = v.encode() if isinstance(v, str) and name == "string" else (unhex(v) if isinstance(v, str) else v)
            return _word(len(b)) + b + b"\x00" * (-len(b) % 32)
        m = re.fullmatch(r"bytes(\d+)", name)
        if m:
            b = unhex(v) if isinstance(v, str) else v
            if len(b) != int(m.group(1)):
                raise ValueError(f"{name} needs {m.group(1)} bytes")
            return b + b"\x00" * (32 - len(b))
        raise ValueError(f"unsupported ABI type {name}")
    if p[0] == "array":
        items = list(v)
        body = _enc_seq([p[1]] * len(items), items)
        return (_word(len(items)) + body) if p[2] is None else body
    return _enc_seq(p[1], list(v))


def _enc_seq(ps: list, vs: list) -> bytes:
    if len(ps) != len(vs):
        raise ValueError("ABI arity mismatch")
    heads, tails = [], b""
    head_len = sum(32 if _dynamic(p) else len(_enc(p, v)) for p, v in zip(ps, vs))
    for p, v in zip(ps, vs):
        if _dynamic(p):
            heads.append(_word(head_len + len(tails)))
            tails += _enc(p, v)
        else:
            heads.append(_enc(p, v))
    return b"".join(heads) + tails


def abi_encode(types: list[str], values: list) -> bytes:
    return _enc_seq([_parse(t) for t in types], values)


def calldata(signature: str, *args) -> bytes:
    """selector(signature) + the encoded args; the types come from the signature."""
    types = _split(signature[signature.index("(") + 1:-1])
    return selector(signature) + abi_encode(types, list(args))


def words(data: bytes) -> list[int]:
    return [int.from_bytes(data[i:i + 32], "big") for i in range(0, len(data) - len(data) % 32, 32)]


def abi_decode_string(data: bytes) -> str:
    """One ABI-encoded string or bytes return value."""
    off = int.from_bytes(data[:32], "big")
    n = int.from_bytes(data[off:off + 32], "big")
    return data[off + 32: off + 32 + n].decode()


def word_address(w: int) -> str:
    return checksum(tohex(w.to_bytes(32, "big")[12:]))


# ---------------------------------------------------------------- secp256k1
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, _P) % _P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return x, (lam * (a[0] - x) - a[1]) % _P


def _mul(k: int, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def _pub_address(pt) -> str:
    return checksum(tohex(keccak(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[12:]))


def recover(digest: bytes, sig: bytes) -> str:
    """The address that signed `digest`: sig is r(32) s(32) v(1), v in 0/1/27/28. Public data only."""
    if len(sig) != 65:
        raise ValueError("signature must be 65 bytes")
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    v = v - 27 if v >= 27 else v
    if v not in (0, 1) or not (0 < r < _N and 0 < s <= _N // 2):
        raise ValueError("bad signature values")
    y2 = (pow(r, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if y * y % _P != y2:
        raise ValueError("bad signature: r is not on the curve")
    if y % 2 != v:
        y = _P - y
    e = int.from_bytes(digest, "big")
    ri = pow(r, -1, _N)
    q = _add(_mul(s * ri % _N, (r, y)), _mul((-e * ri) % _N, _G))
    if q is None:
        raise ValueError("bad signature")
    return _pub_address(q)


class Key:
    """A secp256k1 private key. `repr` never shows it."""

    def __init__(self, secret: bytes):
        n = int.from_bytes(secret, "big")
        if len(secret) != 32 or not 0 < n < _N:
            raise ValueError("a key is 32 bytes in 1..n-1")
        self._k = ec.derive_private_key(n, ec.SECP256K1())
        nums = self._k.public_key().public_numbers()
        self.address = _pub_address((nums.x, nums.y))

    @classmethod
    def new(cls) -> "Key":
        while True:
            b = secrets.token_bytes(32)
            if 0 < int.from_bytes(b, "big") < _N:
                return cls(b)

    @classmethod
    def from_hex(cls, text: str) -> "Key":
        return cls(unhex(text.strip()))

    def secret_hex(self) -> str:
        """For sealing only (mint), never printed."""
        return f"{self._k.private_numbers().private_value:064x}"

    def __repr__(self) -> str:
        return f"Key({self.address})"

    def sign(self, digest: bytes) -> bytes:
        """65 bytes r s v (v = 27/28), low s, over a 32-byte digest."""
        if len(digest) != 32:
            raise ValueError("digest must be 32 bytes")
        r, s = decode_dss_signature(self._k.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
        if s > _N // 2:
            s = _N - s
        base = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        for v in (27, 28):
            if recover(digest, base + bytes([v])) == self.address:
                return base + bytes([v])
        raise ValueError("could not find the recovery id")


# ---------------------------------------------------------------- EIP-712 (fixed struct types)
def typehash(t: str) -> bytes:
    return keccak(t.encode())


def struct_hash(type_string: str, types: list[str], values: list) -> bytes:
    return keccak(typehash(type_string) + abi_encode(types, values))


def eip712_digest(domain_sep: bytes, struct: bytes) -> bytes:
    return keccak(b"\x19\x01" + domain_sep + struct)


def domain_separator(name: str | None, version: str | None, chain_id: int, contract: str) -> bytes:
    if name is None:
        return struct_hash("EIP712Domain(uint256 chainId,address verifyingContract)",
                           ["uint256", "address"], [chain_id, contract])
    return struct_hash("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
                       ["bytes32", "bytes32", "uint256", "address"],
                       [keccak(name.encode()), keccak(version.encode()), chain_id, contract])


# ---------------------------------------------------------------- JSON-RPC
def without_address(text: str, url: str) -> str:
    """`text` with every URL, and the parts of `url` that name the host or can hold a key, taken out in any case.
    Characters outside ASCII become codes, so that any output can print it."""
    u = urllib.parse.urlsplit(url)
    parts = {u.hostname, u.username, u.password, *u.path.split("/"), *re.split("[&=]", u.query)} - {None, ""}
    parts |= {urllib.parse.unquote(s) for s in parts}
    # One pass, the longest part first, so that a marker is never searched again. A URL is looked for only where a word
    # starts, which keeps a long word fast, and right after a part that can end inside a word.
    url_re = r"\w+://\S+"
    found = "|".join([rf"(?<!\w){url_re}", *(re.escape(s) + (f"(?:{url_re})?" if re.search(r"\W", s) else "")
                                            for s in sorted(parts, key=len, reverse=True))])
    text = re.sub(found, lambda m: "<address>" if "://" in m[0] else "<hidden>", text, flags=re.IGNORECASE)
    return text.encode("ascii", "backslashreplace").decode()


class RpcError(RuntimeError):
    def __init__(self, message: str, data: str | None = None):
        super().__init__(message)
        self.data = data


def number(answer, field: str | None = None, default: str | None = None) -> int:
    """The hex number in an RPC's answer, or in one field of it."""
    if field:
        answer = answer.get(field, default) if isinstance(answer, dict) else None
    if not isinstance(answer, str) or not re.fullmatch("0x[0-9a-fA-F]{1,64}", answer):
        raise RpcError("the RPC's answer is not a number")
    return int(answer, 16)


class Rpc:
    def __init__(self, url: str, timeout: float = 30.0):
        self.url = url
        self.timeout = timeout
        self._id = 0

    def call(self, method: str, *params):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": list(params)}).encode()
        try:
            # Public RPCs behind Cloudflare (the Base Sepolia default) refuse urllib's default User-Agent (error 1010).
            req = urllib.request.Request(
                self.url, body, {"content-type": "application/json", "user-agent": "item17-wallet/1"})
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                answer = r.read()
        except (ValueError, http.client.InvalidURL):
            raise OSError("the RPC address, or one it redirects to, is not a valid URL") from None
        except (OSError, http.client.HTTPException) as e:
            raise OSError(without_address(str(e), self.url)) from None
        try:
            out = json.loads(answer)
        except (ValueError, RecursionError):
            raise RpcError("the RPC's answer is not JSON") from None
        e = out.get("error") if isinstance(out, dict) else None
        if e is not None:
            if not isinstance(e, dict):
                e = {"message": e}
            raise RpcError(without_address(str(e.get("message", e)), self.url), e.get("data"))
        if not isinstance(out, dict) or "result" not in out:
            raise RpcError("the RPC's answer has no result")
        return out["result"]

    def chain_id(self) -> int:
        return number(self.call("eth_chainId"))

    def eth_call(self, to: str, data: bytes, sender: str | None = None) -> bytes:
        tx = {"to": to, "data": tohex(data)}
        if sender:
            tx["from"] = sender
        out = self.call("eth_call", tx, "latest")
        try:
            return unhex(out)
        except (ValueError, AttributeError):
            raise RpcError("the RPC's answer is not hex data") from None

    def balance(self, addr: str) -> int:
        return number(self.call("eth_getBalance", addr, "latest"))

    def token_balance(self, token: str, addr: str) -> int:
        w = words(self.eth_call(token, calldata("balanceOf(address)", addr)))
        if not w:
            raise RpcError("the RPC's answer has no token balance")
        return w[0]

    def block_time(self) -> int:
        return number(self.call("eth_getBlockByNumber", "latest", False), "timestamp")

    def receipt(self, tx_hash: str, wait: float = 120.0) -> dict:
        end = time.monotonic() + wait
        while True:
            r = self.call("eth_getTransactionReceipt", tx_hash)
            if r is not None:
                return r
            if time.monotonic() > end:
                raise RpcError(f"no receipt for {tx_hash} after {wait:.0f}s")
            time.sleep(0.5)


class TxFailed(RuntimeError):
    pass


def send_tx(rpc: Rpc, key: Key, to: str | None, data: bytes = b"", value: int = 0, gas: int | None = None,
            chain_id: int | None = None) -> dict:
    """Sign an EIP-1559 transaction with `key`, send it once (never retried), wait for the receipt. Raises TxFailed
    (with the revert data when the node gives it) if the estimate or the transaction fails."""
    chain_id = chain_id or rpc.chain_id()
    tx = {"from": key.address, "data": tohex(data), "value": hex(value)}
    if to:
        tx["to"] = to
    if gas is None:
        try:
            estimate = rpc.call("eth_estimateGas", tx)
        except RpcError as e:
            raise TxFailed(without_address(f"{e} {e.data or ''}".strip(), rpc.url)) from None
        gas = int(number(estimate) * 1.25) + 10_000
    nonce = number(rpc.call("eth_getTransactionCount", key.address, "pending"))
    base = number(rpc.call("eth_getBlockByNumber", "latest", False), "baseFeePerGas", "0x0")
    try:
        tip = number(rpc.call("eth_maxPriorityFeePerGas"))
    except RpcError:
        tip = 1_000_000
    fee = 2 * base + tip
    fields = [chain_id, nonce, tip, fee, gas, unhex(to) if to else b"", value, data, []]
    sig = key.sign(keccak(b"\x02" + rlp(fields)))
    raw = b"\x02" + rlp(fields + [sig[64] - 27, int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")])
    rpc.call("eth_sendRawTransaction", tohex(raw))
    h = tohex(keccak(raw))
    rc = rpc.receipt(h)
    if number(rc, "status") != 1:
        raise TxFailed(f"transaction {h} reverted")
    return {**rc, "transactionHash": h}
