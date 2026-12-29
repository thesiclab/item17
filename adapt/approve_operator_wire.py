"""The local wire to the Sas Mode approval actor: one JSON line each way over a root-owned Unix socket.

Lock up and sas/off use it to turn Sas Mode off. The socket path follows the site prefix (common/paths.py
SAS_APPROVAL_SOCKET); the actor must be root (SO_PEERCRED), or nothing is sent.
"""
from __future__ import annotations

import json
import socket
import struct
import time

from common import paths

MAX_PACKET = 16 * 1024
TIMEOUT = 300  # a touch ceremony plus the actor's own start


def peer_uid(conn: socket.socket) -> int:
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def _pairs(pairs):
    doc = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError("duplicate field")
        doc[key] = value
    return doc


def _invalid(_):
    raise ValueError("invalid number")


def send(conn: socket.socket, doc: dict, limit: int = MAX_PACKET) -> None:
    raw = json.dumps(doc, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(raw) > limit:
        raise ValueError("approval message too large")
    conn.sendall(raw + b"\n")
    conn.shutdown(socket.SHUT_WR)


def receive(conn: socket.socket, timeout: int) -> dict:
    end = time.monotonic() + timeout
    data = bytearray()
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError("approval message timeout")
        conn.settimeout(left)
        chunk = conn.recv(MAX_PACKET + 2 - len(data))
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > MAX_PACKET + 1:
            raise ValueError("approval message too large")
    if not data.endswith(b"\n") or b"\n" in data[:-1]:
        raise ValueError("approval message framing")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_float=_invalid, parse_constant=_invalid)
    if not isinstance(doc, dict):
        raise ValueError("approval message shape")
    return doc


def exchange(path: str, request: dict, *, expected_uid: int = 0, timeout: int = TIMEOUT,
             limit: int = MAX_PACKET) -> dict:
    """limit: the longest request to send. The answer always stops at MAX_PACKET."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        if peer_uid(conn) != expected_uid:
            raise PermissionError("untrusted approval actor")
        send(conn, request, limit)
        return receive(conn, timeout)


def lock_up(path: str | None = None, *, expected_uid: int = 0) -> None:
    """Turn Sas Mode off. FileNotFoundError: no Sas Mode actor is installed (nothing to turn off)."""
    off(path, expected_uid=expected_uid)


def off(path: str | None = None, *, expected_uid: int = 0) -> None:
    """Ask a live actor to turn off; propagate FileNotFoundError when there is no actor socket."""
    answer = exchange(path or paths.SAS_APPROVAL_SOCKET, {"v": 1, "op": "off", "body": {}},
                      expected_uid=expected_uid, timeout=45)
    if answer != {"v": 1, "ok": True}:
        raise ValueError("Sas Mode Off refused")
