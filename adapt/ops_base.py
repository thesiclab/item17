"""Owned operands and bounded execution shared by the fixed operations."""
from __future__ import annotations

import contextlib
import grp
import os
import pwd
import secrets
import selectors
import stat
import subprocess
import time
from dataclasses import dataclass
from typing import Callable

from common import config

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
OUTPUT_MAX = 4 << 20
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refusal(Exception):
    def __init__(self, text, code=64, reason="bad_shape"):
        super().__init__(text)
        self.text, self.code, self.reason = text, code, reason


@dataclass
class Plan:
    rows: list[str]
    facts: dict
    summary: list[str]
    execute: Callable[[], tuple[int, bytes, bytes]]
    house_lock: bool = False


class Context(contextlib.AbstractContextManager):
    def __init__(self, caller, uid, pid, unit, root="", owner=0, *, request=None, now=None, site=None, lane=None):
        self.site = site or config.site()
        self.caller, self.uid, self.pid, self.unit = caller, uid, pid, unit
        self.lane = lane if lane is not None else self.site.v("ops", "callers").get(caller)
        self.protected_users = frozenset(("root", self.site.operator, *self.site.v("ops", "protected_users"),
                                          *self.site.v("ops", "callers")))
        self.root, self.owner = os.fspath(root), owner
        self.now = int(time.time()) if now is None else now
        self.request = request or (time.strftime("q%Y%m%d%H%M%S-", time.gmtime(self.now)) + secrets.token_hex(4))
        self.stack = contextlib.ExitStack()
        self.output_cap, self.cut = OUTPUT_MAX, 0

    def __exit__(self, *exc):
        return self.stack.__exit__(*exc)

    def path(self, path):
        return self.root + path

    def open(self, path, flags=os.O_RDONLY, *, trusted_parents=False):
        if not path.startswith("/") or path.startswith("//") or os.path.normpath(path) != path:
            raise Refusal("use a normalized absolute path")
        if flags & (os.O_CREAT | os.O_TRUNC):
            raise ValueError("open acquires existing operands without changing them")
        parts = path[1:].split("/") if path != "/" else ["."]
        try:
            parent = os.open(self.root or "/", DIRECTORY)
            try:
                for i, part in enumerate(parts):
                    if trusted_parents:
                        st = os.fstat(parent)
                        if st.st_uid != self.owner or st.st_mode & 0o022:
                            raise Refusal("use root-owned, non-writable parent directories", 77, "unsafe_parent")
                    if i == len(parts) - 1:
                        fd = os.open(part, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
                        self.stack.callback(os.close, fd)
                        if stat.S_ISLNK(os.fstat(fd).st_mode):
                            raise Refusal("use a path without symlinks")
                        return fd
                    child = os.open(part, DIRECTORY, dir_fd=parent)
                    os.close(parent)
                    parent = child
            finally:
                os.close(parent)
        except FileNotFoundError:
            raise
        except OSError as e:
            raise Refusal("use an accessible path without symlinks") from e

    @staticmethod
    def user(name):
        try:
            return pwd.getpwnam(name)
        except KeyError:
            raise Refusal("use an existing eligible user") from None

    @staticmethod
    def group(name):
        try:
            return grp.getgrnam(name)
        except KeyError:
            raise Refusal("use an existing eligible group") from None

    def run(self, argv, *, stdin=b"", pass_fds=(), env=None, timeout=300):
        """Drain both output pipes without allocating past the combined output cap."""
        if not argv or not os.path.isabs(argv[0]):
            raise ValueError("fixed commands require absolute executables")
        out, err = bytearray(), bytearray()
        pending = memoryview(stdin)
        remaining = self.output_cap
        deadline = None if timeout is None else time.monotonic() + timeout
        with subprocess.Popen(argv, env=ENV if env is None else env, cwd="/", pass_fds=pass_fds, umask=0o077,
                              stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child, selectors.DefaultSelector() as sel:
            sel.register(child.stdout, selectors.EVENT_READ, out)
            sel.register(child.stderr, selectors.EVENT_READ, err)
            if stdin:
                sel.register(child.stdin, selectors.EVENT_WRITE)
            try:
                while sel.get_map():
                    left = None if deadline is None else deadline - time.monotonic()
                    if left is not None and left <= 0:
                        raise subprocess.TimeoutExpired(argv, timeout)
                    for key, event in sel.select(left):
                        if event == selectors.EVENT_WRITE:
                            try:
                                pending = pending[os.write(key.fd, pending[:4096]):]
                            except BrokenPipeError:
                                pending = pending[len(pending):]
                            if pending:
                                continue
                        else:
                            chunk = os.read(key.fd, 65536)
                            if chunk:
                                size = min(remaining, len(chunk))
                                key.data.extend(memoryview(chunk)[:size])
                                remaining -= size
                                self.cut += len(chunk) - size
                                continue
                        sel.unregister(key.fileobj)
                        key.fileobj.close()
                code = child.wait(None if deadline is None else max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                child.kill()
                return 124, bytes(out), bytes(err) + b"\noperation timed out\n"
        return code if code >= 0 else 128 - code, bytes(out), bytes(err)
