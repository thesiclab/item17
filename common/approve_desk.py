"""Build a desk approval from a direct FIDO assertion and the touch service's Ed25519 key."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import selectors
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

from common import approve_canon as canon

DESK_PREFIX = b"item17-approve-desk/v1\n"
SAS_DESK_PREFIX = b"item17-sas-desk/v1\n"
FIDO_TOKEN = "/usr/bin/fido2-token"
FIDO_ASSERT = "/usr/bin/fido2-assert"
OPENSSL = "/usr/bin/openssl"
_DEVICE = re.compile(rb"/dev/hidraw[0-9]{1,3}")
_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
_OUTPUT_MAX = 64 * 1024


class DeskError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def client_data(challenge: bytes, origin: str) -> bytes:
    obj = {"type": "webauthn.get", "challenge": canon.b64u_encode(challenge), "origin": origin,
           "crossOrigin": False, "item17_desk": True}
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def desk_message(credential_id_raw: bytes, authenticator_data: bytes, client_data_json: bytes) -> bytes:
    signed = authenticator_data + hashlib.sha256(client_data_json).digest()
    return DESK_PREFIX + hashlib.sha256(credential_id_raw).digest() + hashlib.sha256(signed).digest()


def prf_message(credential_id: bytes, authdata: bytes, client_data_json: bytes, factor: bytes) -> bytes:
    """The desk signature covers a digest, never the factor itself."""
    return SAS_DESK_PREFIX + desk_message(credential_id, authdata, client_data_json) + hashlib.sha256(factor).digest()


def _capture(run, argv, data, timeout, overflow):
    """Drain both pipes while run handles stdin and the child timeout. Never spool unbounded tool output."""
    with ThreadPoolExecutor(max_workers=1) as worker, ExitStack() as files, selectors.DefaultSelector() as sel:
        writers, buffers = [], []
        for _ in range(2):
            r, w = os.pipe()
            files.callback(os.close, r)
            writers.append(files.enter_context(os.fdopen(w, "wb", buffering=0)))
            buffers.append(bytearray())
            sel.register(r, selectors.EVENT_READ, buffers[-1])

        def invoke():
            try:
                return run(argv, input=data, stdout=writers[0], stderr=writers[1], env=_ENV,
                           timeout=timeout, check=False)
            finally:
                for w in writers:
                    w.close()

        deadline = time.monotonic() + timeout
        job = worker.submit(invoke)
        left = _OUTPUT_MAX
        while sel.get_map():
            events = sel.select(max(0, deadline - time.monotonic()))
            if not events:
                raise DeskError("timeout")
            for key, _ in events:
                chunk = os.read(key.fd, min(8192, left + 1))
                if len(chunk) > left:
                    raise DeskError(overflow)
                if chunk:
                    key.data.extend(chunk)
                    left -= len(chunk)
                else:
                    sel.unregister(key.fd)
        result = job.result()
        # An injected runner may return its bytes instead of writing the supplied descriptors.
        stdout = result.stdout if result.stdout is not None else bytes(buffers[0])
        stderr = result.stderr if result.stderr is not None else bytes(buffers[1])
        if len(stdout) + len(stderr) > _OUTPUT_MAX:
            raise DeskError(overflow)
        return result.returncode, stdout, stderr


TOUCH_TIMEOUTS = {"FIDO_ERR_ACTION_TIMEOUT", "FIDO_ERR_USER_ACTION_TIMEOUT"}


def _tool(argv, data, timeout, run, *, assertion=False, overflow="bad_output", confidential=False):
    try:
        code, out, err = _capture(run, argv, data, timeout, overflow)
    except subprocess.TimeoutExpired:
        raise DeskError("timeout") from None
    except OSError:
        raise DeskError("tool_failed") from None
    if code:
        if assertion and re.search(rb"\b(?:fido_err_no_credentials|no credentials)\b", err, re.IGNORECASE):
            raise DeskError("no_credential")
        if confidential:
            # A factor operation must never expose a device/utility diagnostic containing its output.
            if re.search(rb"\bFIDO_ERR_(?:ACTION_TIMEOUT|USER_ACTION_TIMEOUT)\b", err):
                raise DeskError("timeout")
            raise DeskError("tool_failed")
        e = DeskError("tool_failed")
        # libfido2 error names only (e.g. FIDO_ERR_PIN_REQUIRED): never key material or free text.
        e.detail = b" ".join(sorted(set(re.findall(rb"\bFIDO_ERR_[A-Z0-9_]{1,40}\b", err)))[:3]).decode("ascii")
        # The key's own touch wait ran out (CTAP2 ACTION_TIMEOUT, CTAP2.1 USER_ACTION_TIMEOUT; names as in
        # libfido2): nobody touched, the same as our own subprocess deadline, never a tool failure.
        if e.detail and set(e.detail.split()) <= TOUCH_TIMEOUTS:
            t = DeskError("timeout"); t.detail = e.detail
            raise t
        if not e.detail:  # the tool's own short message (e.g. "fido2-assert: input error"), letters and words only
            first = err.split(b"\n", 1)[0].strip()
            if re.fullmatch(rb"[A-Za-z0-9_ :.,()-]{1,100}", first) and not re.search(rb"[A-Za-z0-9]{20,}", first):
                e.detail = first.decode("ascii")
        raise e
    return out


def list_devices(run=subprocess.run) -> list[str]:
    out = _tool([FIDO_TOKEN, "-L"], b"", 10, run)
    devices = set()
    for line in out.splitlines():
        path, colon, _ = line.partition(b":")
        if colon and _DEVICE.fullmatch(path):
            devices.add(path.decode("ascii"))
    return sorted(devices)


def _authdata(value: bytes) -> bytes:
    if len(value) == 37:  # A tool may return the bare assertion instead of the libfido2 CBOR wrapper.
        return value
    # Definite-length CBOR byte string of length 37, including legal non-minimal length encodings.
    widths = {0x58: 1, 0x59: 2, 0x5a: 4, 0x5b: 8}
    width = widths.get(value[0]) if value else None
    if width is None or len(value) != 1 + width + 37 or int.from_bytes(value[1:1 + width], "big") != 37:
        raise DeskError("bad_output")
    return value[1 + width:]


def get_assertion(device: str, rp_id: str, client_data_hash: bytes, credential_id_raw: bytes, timeout_s: int,
                  run=subprocess.run) -> tuple[bytes, bytes]:
    if not isinstance(device, str) or not _DEVICE.fullmatch(os.fsencode(device)):
        raise DeskError("no_device")
    rp = rp_id.encode("utf-8")
    if not rp or any(c in rp for c in (b"\0", b"\n", b"\r")) or len(client_data_hash) != 32 or not credential_id_raw:
        raise DeskError("bad_output")
    h = base64.b64encode(client_data_hash)
    data = b"\n".join((h, rp, base64.b64encode(credential_id_raw), b""))
    out = _tool([FIDO_ASSERT, "-G", "-t", "up=true", device], data, timeout_s, run,
                assertion=True)
    lines = out.removesuffix(b"\n").split(b"\n")
    if len(lines) not in (4, 5) or lines[:2] != [h, rp]:
        raise DeskError("bad_output")
    try:
        ad = _authdata(base64.b64decode(lines[2], validate=True))
        sig = base64.b64decode(lines[3], validate=True)
        if len(lines) == 5:
            base64.b64decode(lines[4], validate=True)
    except ValueError:
        raise DeskError("bad_output") from None
    if not sig:
        raise DeskError("bad_output")
    return ad, sig


def get_prf_assertion(device: str, rp_id: str, client_data_hash: bytes, credential_id_raw: bytes,
                      timeout_s: int = 30, run=subprocess.run, *, executable: str | None = None
                      ) -> tuple[bytes, bytes, bytes]:
    """Evaluate hmac-secret on the presence-only desk key. The plaintext result stays in the pipes and memory."""
    from common import approve_verify as av
    from sasmode.factors import hmac_secret_salt

    if not isinstance(device, str) or not _DEVICE.fullmatch(os.fsencode(device)):
        raise DeskError("no_device")
    rp = rp_id.encode("ascii")
    if not rp or any(c in rp for c in (b"\0", b"\n", b"\r")) or len(client_data_hash) != 32 or not credential_id_raw:
        raise DeskError("bad_output")
    h = base64.b64encode(client_data_hash)
    data = b"\n".join((h, rp, base64.b64encode(credential_id_raw), base64.b64encode(hmac_secret_salt()), b""))
    # Omit uv and pin options; some keys reject explicit false and the PRF secret depends on UV.
    out = _tool([executable or FIDO_ASSERT, "-G", "-h", "-t", "up=true", device], data, timeout_s, run,
                assertion=True, confidential=True)
    lines = out.removesuffix(b"\n").split(b"\n")
    if len(lines) != 5 or lines[:2] != [h, rp]:
        raise DeskError("bad_output")
    try:
        ad, signature, factor = (base64.b64decode(line, validate=True) for line in lines[2:])
        # libfido2 returns a definite-length CBOR byte string. Keep the signed extension bytes intact.
        if len(ad) < 2 or ad[0] != 0x58 or ad[1] != len(ad) - 2:
            raise DeskError("bad_output")
        ad = ad[2:]
        flags, _ = av.check_authenticator_data(ad, rp_id, require_uv=False, require_hmac_secret=True)
    except (ValueError, av.Refused):
        raise DeskError("bad_output") from None
    if flags & (av.FLAG_UV | av.FLAG_BE) or not signature or len(factor) != 32:
        raise DeskError("bad_output")
    return ad, signature, factor


def sas_proof(challenge: bytes, rp_id: str, origin: str, credential_id: str, key_path: str, *,
              timeout_s: int = 30, run=subprocess.run) -> dict:
    try:
        cid = canon.b64u_decode(credential_id)
    except canon.CanonError:
        raise DeskError("bad_output") from None
    if len(challenge) != 32 or not 1 <= len(cid) <= 767:
        raise DeskError("bad_output")
    cdj = client_data(challenge, origin)
    digest = hashlib.sha256(cdj).digest()
    for device in list_devices(run):
        try:
            ad, sig, factor = get_prf_assertion(device, rp_id, digest, cid, timeout_s, run)
        except DeskError as e:
            if e.reason == "no_credential":
                continue
            raise
        desk_sig = desk_sign(prf_message(cid, ad, cdj, factor), key_path, run)
        enc = canon.b64u_encode
        return {"kind": "desk", "assertion": {"credential_id": credential_id, "authenticator_data": enc(ad),
                "client_data_json": enc(cdj), "signature": enc(sig), "user_handle": None},
                "prf": enc(factor), "desk_sig": enc(desk_sig)}
    raise DeskError("no_credential")


def desk_sign(message: bytes, key_path: str, run=subprocess.run) -> bytes:
    if not os.path.isabs(key_path) or b"\0" in os.fsencode(key_path):
        raise DeskError("tool_failed")
    try:
        with tempfile.NamedTemporaryFile() as src:
            src.write(message)
            src.flush()
            sig = _tool([OPENSSL, "pkeyutl", "-sign", "-rawin", "-inkey", key_path, "-in", src.name], b"", 10,
                        run, overflow="tool_failed")
    except OSError:
        raise DeskError("tool_failed") from None
    if len(sig) != 64:
        raise DeskError("tool_failed")
    return sig


def desk_proof(record_b64u: str, rp_id: str, origin: str, desk_credentials: list[tuple[str, str]],
               key_path: str, timeout_s: int = 30, device: str | None = None, run=subprocess.run) -> dict:
    from common import approve_verify as av

    try:
        raw = canon.b64u_decode(record_b64u)
        record = canon.parse(raw)
        challenge = av.challenge_of(record)
        if not isinstance(record, dict) or challenge != hashlib.sha256(av.CHALLENGE_PREFIX + raw).digest():
            raise DeskError("bad_output")
        creds = [(cid, canon.b64u_decode(cid)) for cid, _ in desk_credentials]
    except canon.CanonError:
        raise DeskError("bad_output") from None

    return _sign_challenge(challenge, rp_id, origin, creds, key_path, timeout_s, device, run)


def _record_challenge(record_b64u: str) -> bytes:
    from common import approve_verify as av

    try:
        raw = canon.b64u_decode(record_b64u)
        record = canon.parse(raw)
        challenge = av.challenge_of(record)
        if not isinstance(record, dict) or challenge != hashlib.sha256(av.CHALLENGE_PREFIX + raw).digest():
            raise DeskError("bad_output")
    except canon.CanonError:
        raise DeskError("bad_output") from None
    return challenge


def desk_proof_batch(records_b64u: list[str], rp_id: str, origin: str, desk_credentials: list[tuple[str, str]],
                     key_path: str, timeout_s: int = 30, device: str | None = None, run=subprocess.run) -> dict:
    """One touch for several records (docs/approve-push.md): the key signs approve_verify.batch_challenge of the
    records' challenges, in the order given. Returns the desk proof plus "batch": the member challenges (base64url),
    which every member's envelope carries so the executor can recompute what was signed."""
    from common import approve_verify as av

    if not isinstance(records_b64u, list) or not 1 <= len(records_b64u) <= av.BATCH_MAX:
        raise DeskError("bad_output")
    chals = [_record_challenge(r) for r in records_b64u]
    if len(set(chals)) != len(chals):
        raise DeskError("bad_output")
    try:
        creds = [(cid, canon.b64u_decode(cid)) for cid, _ in desk_credentials]
    except canon.CanonError:
        raise DeskError("bad_output") from None
    proof = _sign_challenge(av.batch_challenge(chals), rp_id, origin, creds, key_path, timeout_s, device, run)
    proof["batch"] = [canon.b64u_encode(c) for c in chals]
    return proof


def _sign_challenge(challenge: bytes, rp_id: str, origin: str, creds: list, key_path: str, timeout_s: int,
                    device: str | None, run) -> dict:
    cdj = client_data(challenge, origin)
    h = hashlib.sha256(cdj).digest()
    devices = list_devices(run) if device is None else [device]
    if not devices:
        raise DeskError("no_device")
    for path in devices:
        for cid, cid_raw in creds:
            try:
                ad, sig = get_assertion(path, rp_id, h, cid_raw, timeout_s, run)
            except DeskError as e:
                if e.reason == "no_credential":
                    continue
                raise
            desk_sig = desk_sign(desk_message(cid_raw, ad, cdj), key_path, run)
            encode = canon.b64u_encode
            return {"kind": "desk", "assertion": {"credential_id": cid, "authenticator_data": encode(ad),
                    "client_data_json": encode(cdj), "signature": encode(sig), "user_handle": None},
                    "desk_sig": encode(desk_sig)}
    raise DeskError("no_credential")
