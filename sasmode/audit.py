# SPDX-License-Identifier: Apache-2.0
"""Root-only command log. A failed write or fsync refuses the launch."""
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
