# SPDX-License-Identifier: Apache-2.0
"""Internal entry point for the isolated Sas SSH signing unit. No private data on its pipes."""
from __future__ import annotations

import base64
import hashlib
from ipaddress import IPv4Network
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

KEYGEN = "/usr/bin/ssh-keygen"
CREDENTIAL = "ssh-user-ca"
PUBLIC_LIMIT = 1024
CERT_LIMIT = 8192
SERIAL_MAX = 2**64 - 2
BACKDATE = 60
MAX_VALIDITY = 3600
PRINCIPAL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}")
KEY_ID = re.compile(r"sas:[0-9a-f]{16}:[0-9a-f]{64}")
_KEY = b"ssh-ed25519"
CERT_TYPE = _KEY + b"-cert-v01@openssh.com"


def _string(value):
    return len(value).to_bytes(4, "big") + value


_KEY_HEADER = _string(_KEY) + (32).to_bytes(4, "big")


def public_key(line: bytes) -> tuple[bytes, bytes]:
    """Return the canonical public line (no comment) and the SSH wire key."""
    line = line.removesuffix(b"\n")
    if any(c < 32 and c != 9 or c == 127 for c in line):
        raise ValueError("invalid public key")
    fields = line.split(None, 2)
    if len(fields) < 2 or fields[0] != _KEY:
        raise ValueError("expected Ed25519 public key")
    blob = base64.b64decode(fields[1], validate=True)
    if (len(blob) != len(_KEY_HEADER) + 32 or not blob.startswith(_KEY_HEADER)
            or base64.b64encode(blob) != fields[1]):
        raise ValueError("invalid Ed25519 key")
    return _KEY + b" " + fields[1] + b"\n", blob


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def sources(values) -> str:
    if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= 2:
        raise ValueError("expected one or two IPv4 sources")
    for value in values:
        if not isinstance(value, str) or not value.endswith("/32") or str(IPv4Network(value)) != value:
            raise ValueError("expected a canonical IPv4 /32")
    if len(set(values)) != len(values):
        raise ValueError("duplicate source")
    return ",".join(values)


def certificate(raw: bytes, client: bytes, ca_pin: str) -> bytes:
    """Check the identity and signing key in the returned OpenSSH certificate."""
    line = raw.removesuffix(b"\n")
    fields = line.split(None, 2)
    if len(raw) > CERT_LIMIT or len(line.splitlines()) != 1 or len(fields) < 2 or fields[0] != CERT_TYPE:
        raise ValueError("invalid certificate output")
    blob = base64.b64decode(fields[1], validate=True)
    offset = 0

    def skip(count):
        nonlocal offset
        offset += count
        if offset > len(blob):
            raise ValueError("truncated certificate")

    def take_string():
        start = offset
        skip(4)
        count = int.from_bytes(blob[start:offset], "big")
        start = offset
        skip(count)
        return blob[start:offset]

    if take_string() != CERT_TYPE:
        raise ValueError("wrong certificate type")
    take_string()  # nonce
    if take_string() != client[-32:]:
        raise ValueError("wrong certified key")
    skip(8)  # serial
    if blob[offset:offset + 4] != b"\0\0\0\1":
        raise ValueError("expected user certificate")
    skip(4)
    take_string()  # key id
    take_string()  # principals
    skip(16)  # validity
    for _ in range(3):
        take_string()  # critical options, extensions, reserved
    if fingerprint(take_string()) != ca_pin or not take_string() or offset != len(blob):
        raise ValueError("wrong signing key or invalid signature field")
    return CERT_TYPE + b" " + fields[1] + b"\n"


def sign_one(args, stdin, stdout, credentials):
    principal, key_id, serial, start, end, allowed, pin = args
    if not PRINCIPAL.fullmatch(principal) or not KEY_ID.fullmatch(key_id):
        raise ValueError("invalid principal or key id")
    serial, start, end = int(serial), int(start), int(end)
    if not 1 <= serial <= SERIAL_MAX or not BACKDATE < end - start <= MAX_VALIDITY:
        raise ValueError("invalid serial or validity")
    validity = ":".join(time.strftime("%Y%m%d%H%M%SZ", time.gmtime(t)) for t in (start, end))
    allowed = sources(allowed.split(","))
    raw = stdin.read(PUBLIC_LIMIT + 1)
    pub, client = public_key(raw)
    if raw != pub or fingerprint(client) == pin:
        raise ValueError("expected a fresh canonical public key")

    credential = Path(credentials) / CREDENTIAL
    quiet = dict(stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    identity = subprocess.run([KEYGEN, "-y", "-f", str(credential)], stdout=subprocess.PIPE,
                              timeout=10, **quiet).stdout
    if fingerprint(public_key(identity)[1]) != pin:
        raise ValueError("credential does not match the CA pin")
    with tempfile.TemporaryDirectory(prefix="sas-ssh-sign-") as work:
        target = Path(work) / "client.pub"
        target.write_bytes(pub)
        subprocess.run([KEYGEN, "-q", "-s", str(credential), "-I", key_id, "-z", str(serial),
                        "-n", principal, "-V", validity, "-O", "clear", "-O", "permit-pty",
                        "-O", "source-address=" + allowed, str(target)],
                       stdout=subprocess.DEVNULL, timeout=30, **quiet)
        with target.with_name("client-cert.pub").open("rb") as result:
            stdout.write(certificate(result.read(CERT_LIMIT + 1), client, pin))


def main():
    credentials = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if os.geteuid() != 0 or not os.path.isabs(credentials) or len(sys.argv) != 8:
        return 1
    try:
        sign_one(sys.argv[1:], sys.stdin.buffer, sys.stdout.buffer, credentials)
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
