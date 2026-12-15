# SPDX-License-Identifier: Apache-2.0
"""Best-effort On and Off events, independent of lease state and heartbeat writes."""
from __future__ import annotations

import os
from pathlib import Path
import re
import tempfile

from common import paths
from sasmode import status
from sasmode.audit import open_root_directory

ON = "sas"
OFF = "off"
ALERT_KIND = "sas-mode"
TTL_SECONDS = 900
_EVENT = re.compile(r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.([0-9]{19})\.(sas|off)")


def _order(name):
    when, _, mode = name.rpartition(".")
    return when, mode == OFF  # On precedes Off if the clock ties.


def publish(mode, *, directory=None, clock=status.boottime_ns):
    if mode not in (ON, OFF):
        raise ValueError("invalid Sas Mode transition")
    boot, now = status.boot_id(), clock()
    name = f"{boot}.{now:019d}.{mode}"
    fd = open_root_directory(paths.SAS_EVENTS if directory is None else directory)
    try:
        flags = os.O_WRONLY | os.O_CLOEXEC | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            os.close(os.open(name, flags, 0o644, dir_fd=fd))
        except FileExistsError:
            pass
        for old in os.listdir(fd):
            event = _EVENT.fullmatch(old)
            if event and (event[1] != boot or now - int(event[2]) >= TTL_SECONDS * status.NS):
                try:
                    os.unlink(old, dir_fd=fd)
                except FileNotFoundError:
                    pass
    finally:
        os.close(fd)


class Outbox:
    """Each receiver checkpoints before delivery, favoring a missed alert over a replay."""

    def __init__(self, cursor, *, directory=None, clock=status.boottime_ns):
        self.cursor = Path(cursor)
        self.directory = paths.SAS_EVENTS if directory is None else directory
        self.clock = clock
        try:
            with self.cursor.open("rb") as source:
                name = source.read(80).decode("ascii")
        except (FileNotFoundError, UnicodeDecodeError):
            name = ""
        self.last = name if _EVENT.fullmatch(name) else ""

    def _advance(self, name):
        with tempfile.NamedTemporaryFile(dir=self.cursor.parent, delete=False) as out:
            temporary = Path(out.name)
            try:
                out.write(name.encode("ascii"))
                out.close()
                temporary.replace(self.cursor)
            finally:
                temporary.unlink(missing_ok=True)
        self.last = name

    def drain(self, deliver):
        try:
            fd = open_root_directory(self.directory)
        except FileNotFoundError:
            return
        try:
            names = sorted(os.listdir(fd), key=_order)
        finally:
            os.close(fd)
        boot, now = status.boot_id(), self.clock()
        last = _order(self.last)
        for name in names:
            event = _EVENT.fullmatch(name)
            if event is None or event[1] != boot:
                continue
            if self.last.startswith(boot + ".") and _order(name) <= last:
                continue
            age = now - int(event[2])
            if age >= 0:
                self._advance(name)
                if age < TTL_SECONDS * status.NS:
                    deliver(event[3])
