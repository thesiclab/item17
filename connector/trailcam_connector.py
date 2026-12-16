#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""trailcam-connector: the tap-only YubiKey connector on the operator's own computer (docs/approve.md, The YubiKey
connector). Standard library plus openssl and fido2-tools; no Item 17 import: it is copied to that computer alone.

The agent and Trailcam run on the approval host (over SSH); the enrolled desk YubiKey is plugged into the computer
in front of the operator. This service lets that key sign Item 17 requests. It shows nothing and decides nothing:
Trailcam's Item 17 pop-up shows the request (read from the approval service), the key blinks, one touch signs.

Loop (systemd --user service, adapt/approve_connector.py is the other end):
  1. one signed POST https://<rp_id>/api/connector/poll: {"key": a FIDO key is plugged in (fido2-token -L)};
  2. the answer may carry one job from the approval host's touch service: the SHA-256 of the client data it built,
     the enrolled credential ids, and an hmac-secret salt (null for desk proofs). The connector asks the key
     (fido2-assert -G -t up=true, presence only, the same call the touch service makes for a key plugged into the
     approval host; -h with a salt when one is asked) and returns the raw assertion in one signed POST
     /api/connector/answer. The approval host checks it against the enrolled key and co-signs; the connector never
     makes or sees a whole proof. Nobody touched (the key's ~30 s wait ran out): poll again at once.

Auth: TLS to the rp_id against the system CA store (the approval page's public certificate), optionally reached at
a fixed address; each call signed with this connector's own Ed25519 key (~/.config/trailcam-connector/key.pem,
0600), enrolled once on the approval host in /etc/<prefix>/approve/connectors.json (the handshake). The key only
authenticates the relay; the touch on the enrolled YubiKey approves. The computer's address must be one of the
approval page's `[approve] operator_devices`.

  ~/.config/trailcam-connector/config.json  {"v": 1, "origin": "https://<rp_id>", "name": "<this computer>",
                                             "address": "<the page's IPv4>" (optional)}
  trailcam_connector.py              the service
  trailcam_connector.py --keygen     make key.pem if missing (0600); print the enrolment line and its fingerprint
  trailcam_connector.py --public     print the enrolment line and its fingerprint
  trailcam_connector.py --check      the config, the key, one signed poll (shows the answer); never asks the YubiKey
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".config", "trailcam-connector")
SIG_PREFIX = b"item17-approve-connector/v1\n"     # must equal adapt/approve_connector.SIG_PREFIX (tests check)
ENROL_TAG = "trailcam-connector-v1"
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
ORIGIN_RE = re.compile(r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$")
IPV4_RE = re.compile(r"^(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}$")
JOB_RE = re.compile(r"^[0-9a-f]{32}$")
B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
DEVICE_RE = re.compile(r"^/dev/hidraw[0-9]{1,3}$")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
OPENSSL, FIDO_TOKEN, FIDO_ASSERT = "/usr/bin/openssl", "/usr/bin/fido2-token", "/usr/bin/fido2-assert"
TOUCH_TIMEOUT_S = 35        # fido2-assert's own wait for the touch is about 30 s; this is the subprocess deadline
TOUCH_TIMEOUTS = {"FIDO_ERR_ACTION_TIMEOUT", "FIDO_ERR_USER_ACTION_TIMEOUT"}
HTTP_TIMEOUT_S = 15
ANSWER_MAX = 64 * 1024
ERROR_SLEEP_S = 10
POLL_DEFAULT_S = 2


class ConnectorError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


def log(ev: str, **f) -> None:
    sys.stdout.write(json.dumps({"t": int(time.time()), "svc": "trailcam-connector", "ev": ev, **f},
                                sort_keys=True) + "\n")
    sys.stdout.flush()


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    if not isinstance(s, str) or not B64U_RE.fullmatch(s) or len(s) % 4 == 1:
        raise ConnectorError("bad_shape")
    out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(out) != s:
        raise ConnectorError("bad_shape")
    return out


def canonical(x) -> bytes:
    """The same bytes as common/approve_canon.canonical for the values this connector signs (tests compare)."""
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def run(argv: list, data: bytes = b"", timeout: float = 10) -> tuple[int, bytes, bytes]:
    try:
        p = subprocess.run(argv, input=data, capture_output=True, env=ENV, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ConnectorError("timeout") from None
    except OSError:
        raise ConnectorError("tool_missing", os.path.basename(argv[0])) from None
    return p.returncode, p.stdout[:65536], p.stderr[:65536]


# ------------------------------------------------------------------ config and key

def load_config(config_dir: str = CONFIG_DIR) -> dict:
    with open(os.path.join(config_dir, "config.json"), "rb") as f:
        c = json.loads(f.read(16384).decode("utf-8"))
    if not isinstance(c, dict) or c.get("v") != 1 or set(c) - {"v", "origin", "name", "address"} or \
            not isinstance(c.get("origin"), str) or not ORIGIN_RE.fullmatch(c["origin"]) or \
            not isinstance(c.get("name"), str) or not NAME_RE.fullmatch(c["name"]) or \
            not (c.get("address") is None or (isinstance(c["address"], str) and IPV4_RE.fullmatch(c["address"]))):
        raise ConnectorError("config", "config.json: v 1, origin https://<rp_id>, name <host>, address <IPv4> (optional)")
    return {"origin": c["origin"], "rp_id": ORIGIN_RE.fullmatch(c["origin"]).group(1), "name": c["name"],
            "address": c.get("address"), "key": os.path.join(config_dir, "key.pem")}


def check_key_file(path: str) -> None:
    st = os.stat(path, follow_symlinks=False)
    if not os.path.isfile(path) or os.path.islink(path) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ConnectorError("key", f"{path} must be this user's plain file, mode 0600")


def keygen(path: str, runner=run) -> bool:
    """Make the Ed25519 key if it is missing (0600 from the start). False when it existed already."""
    if os.path.lexists(path):
        return False
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    old = os.umask(0o077)
    try:
        rc, _out, err = runner([OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", path])
    finally:
        os.umask(old)
    if rc:
        raise ConnectorError("keygen", err.decode("ascii", "replace")[:120])
    os.chmod(path, 0o600)
    return True


def public_spki(path: str, runner=run) -> bytes:
    rc, out, _err = runner([OPENSSL, "pkey", "-in", path, "-pubout", "-outform", "DER"])
    if rc or len(out) != 44 or not out.startswith(SPKI_ED25519_PREFIX):
        raise ConnectorError("key", "not an Ed25519 private key")
    return out


def enrolment_line(name: str, spki: bytes) -> str:
    return f"{ENROL_TAG} {name} {b64u(spki)}"


def fingerprint(spki: bytes) -> str:
    h = hashlib.sha256(spki).hexdigest()[:16]
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


def sign(path: str, message: bytes, runner=run) -> bytes:
    with tempfile.NamedTemporaryFile(dir=os.environ.get("XDG_RUNTIME_DIR") or None) as src:
        src.write(message)
        src.flush()
        rc, out, _err = runner([OPENSSL, "pkeyutl", "-sign", "-rawin", "-inkey", path, "-in", src.name])
    if rc or len(out) != 64:
        raise ConnectorError("sign_failed")
    return out


def signed_message(op: str, name: str, t: int, nonce: str, payload) -> bytes:
    return SIG_PREFIX + op.encode("ascii") + b"\n" + canonical(
        {"connector": name, "nonce": nonce, "payload": payload, "t": t})


def envelope(cfg: dict, op: str, payload: dict, runner=run, clock=time.time) -> dict:
    t, nonce = int(clock()), b64u(secrets.token_bytes(16))
    sig = sign(cfg["key"], signed_message(op, cfg["name"], t, nonce, payload), runner)
    return {"connector": cfg["name"], "t": t, "nonce": nonce, "payload": payload, "sig": b64u(sig)}


# ------------------------------------------------------------------ the key

def devices(runner=run) -> list[str]:
    """Every FIDO key plugged in (fido2-token -L), by device path."""
    try:
        rc, out, _ = runner([FIDO_TOKEN, "-L"], timeout=10)
    except ConnectorError:
        return []
    if rc:
        return []
    return sorted({ln.split(":", 1)[0] for ln in out.decode("ascii", "replace").splitlines()
                   if DEVICE_RE.fullmatch(ln.split(":", 1)[0])})


def _authdata(value: bytes) -> bytes:
    """fido2-assert prints the authenticator data CBOR-encoded: one definite-length byte string, nothing after it."""
    width = {0x58: 1, 0x59: 2}.get(value[0]) if value else None
    if width is None or len(value) < 1 + width + 37 or \
            int.from_bytes(value[1:1 + width], "big") != len(value) - 1 - width:
        raise ConnectorError("bad_output")
    return value[1 + width:]


def assert_once(device: str, rp_id: str, cdh: bytes, cred_raw: bytes, salt: bytes | None, runner=run
                ) -> tuple[bytes, bytes, bytes | None]:
    """fido2-assert -G -t up=true [-h] <device>: one touch, presence only (no uv option: a YubiKey without built-in
    UV refuses any). With salt: the hmac-secret output too (Sas Mode On)."""
    if not DEVICE_RE.fullmatch(device) or len(cdh) != 32 or not cred_raw or (salt is not None and len(salt) != 32):
        raise ConnectorError("bad_shape")
    h, rp = base64.b64encode(cdh), rp_id.encode("ascii")
    lines_in = [h, rp, base64.b64encode(cred_raw)] + ([base64.b64encode(salt)] if salt else [])
    argv = [FIDO_ASSERT, "-G"] + (["-h"] if salt else []) + ["-t", "up=true", device]
    rc, out, err = runner(argv, b"\n".join(lines_in + [b""]), TOUCH_TIMEOUT_S)
    if rc:
        if re.search(rb"\b(?:fido_err_no_credentials|no credentials)\b", err, re.IGNORECASE):
            raise ConnectorError("no_credential")
        detail = b" ".join(sorted(set(re.findall(rb"\bFIDO_ERR_[A-Z0-9_]{1,40}\b", err)))[:3]).decode("ascii")
        if detail and set(detail.split()) <= TOUCH_TIMEOUTS:
            raise ConnectorError("timeout", detail)
        raise ConnectorError("tool_failed", detail)
    lines = out.removesuffix(b"\n").split(b"\n")
    want = 5 if salt else (4, 5)
    if (len(lines) != want if salt else len(lines) not in want) or lines[:2] != [h, rp]:
        raise ConnectorError("bad_output")
    try:
        ad = _authdata(base64.b64decode(lines[2], validate=True))
        sig = base64.b64decode(lines[3], validate=True)
        hm = base64.b64decode(lines[4], validate=True) if salt else None
    except ValueError:
        raise ConnectorError("bad_output") from None
    if not sig or (salt and len(hm) != 32):
        raise ConnectorError("bad_output")
    return ad, sig, hm


def check_job(j) -> dict | None:
    if not isinstance(j, dict) or set(j) != {"job", "client_data_hash", "credentials", "hmac_salt", "until"} or \
            not isinstance(j["job"], str) or not JOB_RE.fullmatch(j["job"]) or \
            not isinstance(j["credentials"], list) or not 1 <= len(j["credentials"]) <= 8:
        return None
    return j


def touch(job: dict, rp_id: str, runner=run) -> dict:
    """The key's assertion for the job, on the first plugged-in key that holds one of the enrolled credentials."""
    cdh = b64u_decode(job["client_data_hash"])
    salt = b64u_decode(job["hmac_salt"]) if job["hmac_salt"] is not None else None
    found = devices(runner)
    if not found:
        raise ConnectorError("no_device")
    for dev in found:
        for cid in job["credentials"]:
            try:
                ad, sig, hm = assert_once(dev, rp_id, cdh, b64u_decode(cid), salt, runner)
            except ConnectorError as e:
                if e.reason == "no_credential":
                    continue
                raise
            return {"job": job["job"], "credential_id": cid, "authenticator_data": b64u(ad), "signature": b64u(sig),
                    "hmac": b64u(hm) if hm is not None else None}
    raise ConnectorError("no_credential")


# ------------------------------------------------------------------ the approval host

class _Conn(http.client.HTTPSConnection):
    """HTTPS to the rp_id's certificate, optionally at a fixed address (TLS still checks the name)."""

    def __init__(self, cfg: dict):
        super().__init__(cfg["rp_id"], 443, timeout=HTTP_TIMEOUT_S, context=ssl.create_default_context())
        self.address = cfg["address"]

    def connect(self):
        if self.address is None:
            return super().connect()
        sock = socket.create_connection((self.address, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class Api:
    def __init__(self, cfg: dict, runner=run, clock=time.time, conn=None):
        self.cfg, self.runner, self.clock = cfg, runner, clock
        self.conn = conn or (lambda: _Conn(cfg))

    def call(self, op: str, path: str, payload: dict) -> dict:
        body = json.dumps(envelope(self.cfg, op, payload, self.runner, self.clock), separators=(",", ":")).encode()
        c = self.conn()
        try:
            c.request("POST", path, body=body, headers={"Content-Type": "application/json",
                                                        "Origin": self.cfg["origin"],
                                                        "Content-Length": str(len(body))})
            r = c.getresponse()
            raw = r.read(ANSWER_MAX + 1)
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise ConnectorError("unreachable", type(e).__name__) from None
        finally:
            c.close()
        if len(raw) > ANSWER_MAX:
            raise ConnectorError("answer_too_big")
        try:
            a = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ConnectorError("bad_answer", f"HTTP {r.status}") from None
        if not isinstance(a, dict):
            raise ConnectorError("bad_answer", f"HTTP {r.status}")
        return a

    def poll(self, key: bool) -> dict:
        return self.call("connector_poll", "/api/connector/poll", {"key": key})

    def answer(self, parts: dict) -> dict:
        return self.call("connector_answer", "/api/connector/answer", parts)


def once(cfg: dict, api: Api, runner=run) -> float:
    """One poll and, when a job came, one touch. Returns the seconds to wait before the next poll."""
    a = api.poll(bool(devices(runner)))
    if a.get("ok") is not True:
        log("poll_refused", reason=str(a.get("reason") or a.get("error") or "?")[:40])
        return ERROR_SLEEP_S
    job = check_job(a.get("job"))
    if job is None:
        p = a.get("poll_s")
        return p if isinstance(p, int) and 1 <= p <= 30 else POLL_DEFAULT_S
    try:
        parts = touch(job, cfg["rp_id"], runner)
    except ConnectorError as e:
        if e.reason != "timeout":
            log("touch_failed", job=job["job"][:8], reason=e.reason, detail=e.detail[:80])
            return ERROR_SLEEP_S if e.reason in ("no_credential", "tool_failed") else POLL_DEFAULT_S
        return 0
    r = api.answer(parts)
    log("touched", job=job["job"][:8], ok=r.get("ok") is True, reason=str(r.get("reason") or "")[:40])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="trailcam-connector: tap-only YubiKey connector for Item 17")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--keygen", action="store_true")
    g.add_argument("--public", action="store_true")
    g.add_argument("--check", action="store_true")
    ap.add_argument("--config-dir", default=CONFIG_DIR)
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config_dir)
        if a.keygen:
            keygen(cfg["key"])
        check_key_file(cfg["key"])
        spki = public_spki(cfg["key"])
        if a.keygen or a.public:
            print(enrolment_line(cfg["name"], spki))
            print("fingerprint", fingerprint(spki))
            return 0
        api = Api(cfg)
        if a.check:
            print("fingerprint", fingerprint(spki), "keys plugged in:", len(devices()))
            ans = api.poll(bool(devices()))
            print(json.dumps(ans, sort_keys=True))
            return 0 if ans.get("ok") is True else 1
    except (ConnectorError, OSError, ValueError) as e:
        print(f"trailcam-connector: {getattr(e, 'reason', type(e).__name__)} {getattr(e, 'detail', '')}".rstrip(),
              file=sys.stderr)
        return 2
    log("start", name=cfg["name"], fingerprint=fingerprint(spki))
    while True:
        try:
            wait = once(cfg, api)
        except ConnectorError as e:
            log("error", reason=e.reason, detail=e.detail[:80])
            wait = ERROR_SLEEP_S
        time.sleep(wait)


if __name__ == "__main__":
    sys.exit(main())
