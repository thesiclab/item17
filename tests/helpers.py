"""Shared test fixtures: fake keys, manifests and a scriptable PeerInspector."""

from __future__ import annotations

import io
import os
import shutil
import tempfile
from unittest.mock import patch

from common import tokens
from common.log import Log
from common.peer import PeerError, PeerIdentity, PeerInspector, unit_from_cgroup
from manifest.schema import ManifestIndex, load_dir

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "tests", "fixtures", "manifests")


def quiet_log(name="test") -> Log:
    return Log(name, stream=io.StringIO())


def example_index() -> ManifestIndex:
    return ManifestIndex(load_dir(EXAMPLES))


def uid_of_examples(user: str):
    for m in load_dir(EXAMPLES).values():
        if m.user == user:
            return m.uid
    return None


class FakeInspector(PeerInspector):
    """Scriptable kernel view.

    pid, uid: what SO_PEERCRED reports
    cgroup:   /proc/<pid>/cgroup text
    pidfd_source: SO_PEERPIDFD | pidfd_open | none
    exits_during_check: the process dies between accept and the cgroup check (pid reuse window)
    fd_pid: what the pidfd's fdinfo says (defaults to pid)
    """

    def __init__(self, pid=4242, uid=0, gid=0, cgroup="0::/system.slice/tbx-job-scores.service\n",
                 pidfd_source="SO_PEERPIDFD", exits_during_check=False, fd_pid=None, exe=None):
        self.pid, self.uid, self.gid = pid, uid, gid
        self.cg = cgroup
        self.src = pidfd_source
        self.exits = exits_during_check
        self.fd_pid = pid if fd_pid is None else fd_pid
        self.exe_path = exe
        self.closed = []
        self._read = False

    def credentials(self, sock):
        return self.pid, self.uid, self.gid

    def pidfd(self, sock, pid):
        return (None, "none") if self.src == "none" else (99, self.src)

    def pidfd_pid(self, pidfd):
        if self.exits and self._read:
            return -1
        return self.fd_pid

    def alive(self, pidfd):
        return not (self.exits and self._read)

    def cgroup(self, pid):
        self._read = True
        return self.cg

    def exe(self, pid):
        return self.exe_path

    def close(self, fd):
        self.closed.append(fd)


class TmpDir:
    def __enter__(self):
        self.path = tempfile.mkdtemp(prefix="tbxfw-")
        return self.path

    def __exit__(self, *a):
        shutil.rmtree(self.path, ignore_errors=True)


def root_owned_fixture(directory):
    """Simulate a root-owned temporary fixture; keep its real file types and permission bits."""
    fstat = os.fstat
    directory = os.path.realpath(directory)

    def checked(fd):
        st = fstat(fd)
        path = os.readlink(f"/proc/self/fd/{fd}")
        if path == directory or path.startswith(directory + "/"):
            return os.stat_result((*st[:4], 0, *st[5:]))
        if directory.startswith(path.rstrip("/") + "/"):
            return os.stat_result((st.st_mode & ~0o022, *st[1:4], 0, *st[5:]))
        return st

    return patch("common.root_files.os.fstat", side_effect=checked)


def signer() -> tokens.Signer:
    return tokens.Signer(tokens.generate_key())


def addr(unit="tbx-job-scores.service", nonce="1a2b3c4d5e6f7a8b", cred="run-token") -> bytes:
    return b"\0" + nonce.encode() + b"/unit/" + unit.encode() + b"/" + cred.encode()


__all__ = ["FakeInspector", "TmpDir", "signer", "addr", "example_index", "uid_of_examples", "quiet_log",
           "PeerIdentity", "PeerError", "unit_from_cgroup", "EXAMPLES", "ROOT"]


def rendered(rel: str) -> str:
    """A unit, nft or sysusers file as install-core writes it for the test site: templates/ rendered by
    install/render.py (rel: the rendered repo path, e.g. install/units/tbx-login.service)."""
    from install import render
    return render.render()[rel]
