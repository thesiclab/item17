# SPDX-License-Identifier: Apache-2.0
"""Atomically publish and verify the root-owned, boot-bound Sas lease."""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from common import paths
from sasmode.lease import MAX_MINUTES

MAX_LEASE_SECONDS = MAX_MINUTES * 60
NS = 10**9
_BOOT = Path("/proc/sys/kernel/random/boot_id")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_FIELDS = {"schema_version", "boot_id", "generation", "mode", "deadline", "heartbeat"}
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def boottime_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def root_directory(path) -> int:
    """Return an owned fd, refusing writable or symlinked components from / down."""
    p = Path(path)
    if not p.is_absolute() or p.anchor != "/" or ".." in p.parts:
        raise ValueError("expected an absolute path")
    fd = os.open("/", _DIR_FLAGS)
    try:
        for part in (*p.parts[1:], None):
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise PermissionError("directory is not root-controlled")
            if part is None:
                return fd
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise


def _read_file(path, limit: int) -> bytes:
    p = Path(path)
    directory = root_directory(p.parent)
    try:
        fd = os.open(p.name, _FILE_FLAGS, dir_fd=directory)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(fd)
            if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o7022:
                raise PermissionError("file is not root-controlled")
            raw = file.read(limit + 1)
    finally:
        os.close(directory)
    if len(raw) > limit:
        raise ValueError("file too large")
    return raw


def boot_id() -> str:
    try:
        value = _BOOT.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        value = _read_file(paths.SAS_BOOT_ID, 40).decode("ascii").strip()
    if not _UUID.fullmatch(value):
        raise ValueError("invalid boot id")
    return value


def publish(path, data: bytes) -> None:
    """Replace a public root file without exposing partial contents."""
    p = Path(path)
    directory = root_directory(p.parent)
    tmp = ".sas-" + secrets.token_hex(12)
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as file:
                os.fchmod(fd, 0o644)
                file.write(data)
                file.flush()
                os.fsync(fd)
            os.replace(tmp, p.name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(tmp, dir_fd=directory)
            except FileNotFoundError:
                pass
        os.fsync(directory)
    finally:
        os.close(directory)


@dataclass(frozen=True)
class Status:
    generation: int
    mode: str
    deadline: int | None
    heartbeat: int
    boot_id: str
    schema_version: int = 2

    def __post_init__(self):
        if (type(self.schema_version) is not int or self.schema_version != 2
                or not isinstance(self.boot_id, str) or not _UUID.fullmatch(self.boot_id)
                or type(self.generation) is not int or not 0 <= self.generation < 2**64
                or type(self.heartbeat) is not int or not 0 <= self.heartbeat < 2**63):
            raise ValueError("invalid lease header")
        if self.mode == "off" and self.deadline is None:
            return
        if (self.mode != "sas" or type(self.deadline) is not int
                or not self.heartbeat < self.deadline < 2**63
                or self.deadline - self.heartbeat > MAX_LEASE_SECONDS * NS):
            raise ValueError("invalid lease mode or deadline")


def write_status(value: Status, path=None) -> None:
    if os.geteuid() != 0 or value.boot_id != boot_id():
        raise PermissionError("not the lease publisher for this boot")
    raw = json.dumps(asdict(value), separators=(",", ":"), sort_keys=True).encode("ascii")
    publish(path if path is not None else paths.SAS_STATUS, raw + b"\n")


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate lease field")
    return result


def read_status(path=None, *, now_ns: int | None = None) -> Status | None:
    """Missing, stale, expired or untrusted state provides no authorization."""
    try:
        raw = _read_file(path if path is not None else paths.SAS_STATUS, 512)
        fields = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(fields, dict) or fields.keys() != _FIELDS:
            return None
        lease = Status(**fields)
        if lease.boot_id != boot_id():
            return None
        now = boottime_ns() if now_ns is None else now_ns
        if 0 <= now - lease.heartbeat < 30 * NS and (lease.deadline is None or now < lease.deadline):
            return lease
    except (OSError, ValueError, RecursionError):
        return None
    return None


def operator_status(*, clock=boottime_ns, wall=time.time, path=None) -> dict:
    now = clock()
    lease = read_status(path, now_ns=now)
    if lease is None or lease.mode != "sas":
        return {"on": False, "until": None}
    return {"on": True, "until": int(wall() + (lease.deadline - now) / NS)}
