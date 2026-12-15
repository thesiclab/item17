# SPDX-License-Identifier: Apache-2.0
"""Root-only command log. A failed write or fsync refuses the launch."""
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import stat
import time

from common import paths
from sasmode.status import root_directory


def log_command(command, ident, generation, path=None):
    record = json.dumps({"at": int(time.time()), "generation": generation, "uid": ident.uid,
                         "pid": ident.pid, "command": command}, separators=(",", ":")).encode("ascii")
    target = Path(path if path is not None else paths.SAS_COMMAND_LOG)
    directory = root_directory(target.parent)
    try:
        fd = os.open(target.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
        with os.fdopen(fd, "ab") as out:
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or stat.S_IMODE(meta.st_mode) != 0o600:
                raise PermissionError("command log is not private to root")
            out.write(record + b"\n")
            out.flush()
            os.fsync(fd)
        os.fsync(directory)
    finally:
        os.close(directory)


def open_root_directory(path, *, private=False):
    """Open a root-controlled directory, optionally requiring mode 0700."""
    fd = root_directory(path)
    try:
        if private and stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            raise PermissionError("directory is not private to root")
    except BaseException:
        os.close(fd)
        raise
    return fd


_AUDIT_RECORD_MAX = 4096
AUDIT_BYTES_MAX = 8 * 1024 * 1024


@dataclass(frozen=True)
class AuditEvent:
    time_ns: int
    activation_id: str
    uid: int
    unit: str
    item: str
    outcome: str


class DurableAudit:
    """Append bounded read metadata to a private log before delivering a value."""

    def __init__(self, directory=None, *, max_bytes=AUDIT_BYTES_MAX):
        if type(max_bytes) is not int or not 0 < max_bytes <= AUDIT_BYTES_MAX:
            raise ValueError("invalid read audit capacity")
        self.directory = directory if directory is not None else paths.SAS_AUDIT_DIR
        self.max_bytes = max_bytes

    def record(self, event: AuditEvent) -> None:
        # Construction of AuditEvent is the allowlist: no value, reason, or request body.
        record = {"time_ns": event.time_ns, "activation_id": event.activation_id, "uid": event.uid,
                  "unit": event.unit, "item": event.item, "outcome": event.outcome}
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode("ascii")
        if len(data) > _AUDIT_RECORD_MAX:
            raise OSError("read audit record too large")
        directory = open_root_directory(self.directory, private=True)
        try:
            flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open("reads.jsonl", flags, 0o600, dir_fd=directory)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size + len(data) > self.max_bytes):
                    raise OSError("read audit file is unsafe or full")
                if info.st_size and os.pread(fd, 1, info.st_size - 1) != b"\n":
                    raise OSError("previous read audit record is incomplete")
                if os.write(fd, data) != len(data):
                    raise OSError("incomplete read audit write")
                os.fsync(fd)
                os.fsync(directory)
            finally:
                os.close(fd)
        finally:
            os.close(directory)
