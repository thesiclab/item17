"""Kernel identity of a Unix-socket peer: SO_PEERCRED, SO_PEERPIDFD, cgroup, systemd peer address.

Everything the mint and gate learn about a caller comes through a `PeerInspector`, so tests can
substitute a fake one and simulate spoofed addresses, foreign cgroups and pid reuse.
"""

from __future__ import annotations

import os
import re
import select
import socket
import struct
import sys
import time
from dataclasses import dataclass

SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)  # Linux >= 6.5; Python 3.12 lacks the constant

# systemd LoadCredential socket peer address: "\0" + RANDOM + "/unit/" + UNIT + "/" + CREDENTIAL_ID
_ADDR_RE = re.compile(rb"^\x00([0-9a-f]{1,64})/unit/([A-Za-z0-9:_.@\\-]{1,250})/([A-Za-z0-9_.\-]{1,64})\Z")
_UNIT_RE = re.compile(r"^[A-Za-z0-9:_.\\-]+(@[A-Za-z0-9:_.\\-]*)?\.service\Z")


class PeerError(Exception):
    pass


@dataclass(frozen=True)
class SystemdAddress:
    nonce: str
    unit: str
    credential: str


def parse_systemd_address(addr) -> SystemdAddress:
    """Parse the abstract peer address systemd binds before connecting. Anyone can bind any
    abstract name, so this is a CLAIM, never authentication."""
    if isinstance(addr, str):
        addr = addr.encode("utf-8", "surrogateescape")
    if not isinstance(addr, (bytes, bytearray)):
        raise PeerError("peer address is not an abstract socket name")
    m = _ADDR_RE.fullmatch(bytes(addr))
    if not m:
        raise PeerError("peer address is not a systemd credential address")
    unit = m.group(2).decode()
    if not _UNIT_RE.fullmatch(unit):
        raise PeerError(f"unit name {unit!r} is not a service")
    return SystemdAddress(m.group(1).decode(), unit, m.group(3).decode())


def unit_from_cgroup(text: str) -> str | None:
    """Return the service unit a process is in, from /proc/<pid>/cgroup (cgroup v2 '0::' line).
    Takes the LAST path component ending in .service, so templated and nested slices
    (system.slice/system-foo.slice/foo@x.service, app.slice/...) work and sub-cgroups under a
    Delegate=yes service do not mislead it."""
    for line in text.splitlines():
        if line.startswith("0::"):
            parts = [p for p in line[3:].split("/") if p]
            for p in reversed(parts):
                if p.endswith(".service"):
                    return p
                if p.endswith(".slice") or p.endswith(".scope"):
                    # a scope (login session, tmux, systemd-run --scope) is not a service
                    if p.endswith(".scope"):
                        return None
            return None
    return None


@dataclass
class PeerIdentity:
    pid: int
    uid: int
    gid: int
    pidfd: int | None  # pinned process handle, or None when unavailable
    pidfd_source: str  # "SO_PEERPIDFD", "pidfd_open" or "none"


class PeerInspector:
    """Real kernel lookups. Override in tests."""

    def credentials(self, sock: socket.socket) -> tuple[int, int, int]:
        raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return pid, uid, gid

    def pidfd(self, sock: socket.socket, pid: int) -> tuple[int | None, str]:
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD, 4)
            fd = struct.unpack("i", raw)[0]
            if fd >= 0:
                return fd, "SO_PEERPIDFD"
        except OSError:
            pass
        try:
            return os.pidfd_open(pid), "pidfd_open"
        except (OSError, AttributeError):
            return None, "none"

    def pidfd_pid(self, pidfd: int) -> int | None:
        """The pid a pidfd refers to, from /proc/self/fdinfo (-1 or None once reaped)."""
        try:
            with open(f"/proc/self/fdinfo/{pidfd}") as f:
                for line in f:
                    if line.startswith("Pid:"):
                        return int(line.split()[1])
        except OSError:
            return None
        return None

    def alive(self, pidfd: int) -> bool:
        """A pidfd polls readable once the process exits."""
        p = select.poll()
        p.register(pidfd, select.POLLIN)
        return not p.poll(0)

    def cgroup(self, pid: int) -> str:
        with open(f"/proc/{pid}/cgroup") as f:
            return f.read()

    def terminal(self, pid: int) -> tuple[int, int, int, int]:
        """Return the session ID, controlling terminal, group and tty foreground group."""
        with open(f"/proc/{pid}/stat", "rb") as stream:
            fields = stream.read().rsplit(b")", 1)[-1].split()
        try:
            return int(fields[3]), int(fields[4]), int(fields[2]), int(fields[5])
        except (ValueError, IndexError):
            raise OSError("cannot read peer terminal identity") from None

    def exe(self, pid: int) -> str | None:
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return None

    def close(self, fd: int | None) -> None:
        if fd is not None and fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    # ---- composite

    def identify(self, sock: socket.socket) -> PeerIdentity:
        pid, uid, gid = self.credentials(sock)
        fd, src = self.pidfd(sock, pid)
        return PeerIdentity(pid, uid, gid, fd, src)

    def cgroup_unit_pinned(self, ident: PeerIdentity) -> str | None:
        """Read the peer's cgroup, then prove the pid still names the same live process.
        Order matters: read first, then check the pinned pidfd is alive and still maps to
        the pid. If the process exited (and the pid could have been reused) we refuse."""
        if ident.pidfd is None:
            raise PeerError("no pidfd: cannot pin the peer process")
        if ident.pidfd_source == "SO_PEERPIDFD":
            fd_pid = self.pidfd_pid(ident.pidfd)
            if fd_pid != ident.pid:
                raise PeerError(f"pidfd names pid {fd_pid}, SO_PEERCRED said {ident.pid}")
        try:
            text = self.cgroup(ident.pid)
        except OSError as e:
            raise PeerError(f"cannot read cgroup of pid {ident.pid}: {e.strerror}") from None
        if not self.alive(ident.pidfd):
            raise PeerError(f"peer pid {ident.pid} exited before the check finished (possible pid reuse)")
        if ident.pidfd_source == "SO_PEERPIDFD" and self.pidfd_pid(ident.pidfd) != ident.pid:
            raise PeerError("pidfd no longer maps to the peer pid")
        return unit_from_cgroup(text)


def peer_uid(sock: socket.socket) -> int:
    raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)[1]


def _proc_addr(host: str, port: int) -> str:
    """An address as /proc/net/tcp prints it: the IPv4 bytes in host order as hex, then the port as hex."""
    packed = socket.inet_aton(host)
    return f"{int.from_bytes(packed, sys.byteorder):08X}:{port:04X}"


def accepting_uid(sock: socket.socket, table: str = "/proc/self/net/tcp", wait: float = 2.0) -> int | None:
    """The owner uid of the socket at the other end of this connected loopback TCP socket, from the kernel's table
    of sockets in this network namespace. Once the listening process has accepted the connection the kernel shows the
    accepting process's uid. Before accept, what it shows depends on the kernel: some show uid 0 (the queued socket has
    no owner yet), others already show the uid that owns the listening socket. Either way a queued connection never
    shows a uid other than root or the listener's owner, so a squatter cannot pass for another user by not accepting.
    This waits (up to `wait` seconds) while the entry shows 0 and returns the first non-zero uid; it returns 0 when
    the entry still shows 0 at the deadline, None when the connection is not in the table at all. The caller compares
    the result to the one uid it trusts (Gate._send: agw_uid), which is never 0, so 0 and None are both refusals."""
    lhost, lport = sock.getsockname()[:2]
    rhost, rport = sock.getpeername()[:2]
    want_local, want_rem = _proc_addr(rhost, rport), _proc_addr(lhost, lport)
    deadline = time.monotonic() + wait
    seen = None
    while True:
        with open(table) as f:
            next(f, None)
            for line in f:
                c = line.split()
                if len(c) > 7 and c[1] == want_local and c[2] == want_rem:
                    seen = int(c[7])
                    break
        if seen or time.monotonic() >= deadline:
            return seen
        time.sleep(0.002)
