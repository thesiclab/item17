"""Local operator and simulation boundaries shared by the two desk commands (approve-enroll, approve-master-set)."""

import os
import stat
import subprocess
import sys
import termios
import time

from common import approve_canon as canon
from common import approve_enroll as enroll
from common import approve_verify as av
from common import paths


class ToolError(Exception):
    pass


class DeskTool:
    def __init__(self):
        self.owner = os.geteuid()
        self.root = os.environ.get("ROOT", "")
        self.simulate = os.environ.get("SIMULATE") == "1"
        if "SIMULATE" in os.environ and not self.simulate:
            raise ToolError("SIMULATE must be 1 or unset")
        if self.simulate:
            if (os.path.dirname(self.root) != "/tmp" or os.path.realpath(self.root) != self.root
                    or not os.path.isdir(self.root)):
                raise ToolError("simulation requires a private ROOT immediately under /tmp")
            st = os.stat(self.root)
            if st.st_uid != self.owner or stat.S_IMODE(st.st_mode) != 0o700:
                raise ToolError("unsafe simulation ROOT owner or mode")
            enroll.OWNER_UID, enroll.OWNER_GID = self.owner, os.getegid()
        elif "ROOT" in os.environ or self.owner != 0 or not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ToolError("live operation requires root, a terminal, and no ROOT override")

    def path(self, absolute):
        path = self.root + absolute
        if self.simulate and os.path.realpath(path) != path:
            raise ToolError("refusing a non-canonical simulation path")
        return path

    def binary(self, name):
        path = self.path(f"/bin/{name}") if self.simulate else f"/usr/bin/{name}"
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise ToolError(f"missing executable: {name}")
        return path

    def confirm(self):
        if input("Go ahead? [y/N] ").strip().lower() not in ("y", "yes"):
            raise ToolError("declined; no change")

    def backup(self, path, mode):
        try:
            old = av.read_checked(path, self.owner, av.STATE_FILE_MAX)
        except av.FileCheck as e:
            if e.missing:
                return
            raise ToolError("unsafe undo source") from None
        # All desk writers hold the executor lock. Never replace an existing undo.
        undo = f"{path}.before-{time.time_ns()}"
        if os.path.lexists(undo):
            raise ToolError("undo name exists")
        enroll.atomic_json(undo, canon.parse_canonical(old), mode)
        print(f"Undo saved: {undo}", flush=True)

    def alert(self, counter):
        """One journal line per alert (`logger -t <prefix>-approve`): the approval service's log, read by the site's
        own alerting if it has one."""
        subprocess.run([self.binary("logger"), "-t", f"{paths.PREFIX}-approve", f"alert {counter}"], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
                       env={})

    def read_secret(self, prompt: str) -> str:
        """Ask for a secret with the echo off, as approve-master-set does. Under SIMULATE=1 with a non-tty stdin
        plain input() is used (the test hook; the constructor's live checks refuse it outside a simulation).
        Never from argv or the environment."""
        if self.simulate and not sys.stdin.isatty():
            return input(prompt)
        fd = sys.stdin.fileno()
        original = termios.tcgetattr(fd)
        quiet = original.copy()
        quiet[3] &= ~termios.ECHO
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, quiet)
            return input(prompt)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, original)
            print()
