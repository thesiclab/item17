# SPDX-License-Identifier: Apache-2.0
"""One foreground root shell command per authenticated local connection."""
from __future__ import annotations

import os
from array import array
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import config, paths  # noqa: E402
from common.peer import PeerInspector, peer_uid  # noqa: E402
from sasmode import access, audit, status  # noqa: E402
from sasmode.peer import foreground, in_session  # noqa: E402
from sasmode.service import ready  # noqa: E402

MAX_TIMEOUT = 300
COMMAND_LIMIT = 8192
INPUT_LIMIT = 65536
OUTPUT_LIMIT = 8 * 1024 * 1024
_CHUNK = 16384
_HEADER = struct.Struct("!II")
_CREDENTIALS = struct.Struct("3i")
_REQUEST_LIMIT = _HEADER.size + COMMAND_LIMIT + INPUT_LIMIT


def _validate(command, timeout, data):
    if not (1 <= timeout <= MAX_TIMEOUT and 0 < len(command) <= COMMAND_LIMIT
            and b"\0" not in command and len(data) <= INPUT_LIMIT):
        raise ValueError("invalid command, input or timeout")


def call(command: str, timeout: int, data: bytes, output, *, path=None) -> int:
    """Return the command's exit status; an incomplete/refused request raises."""
    command = command.encode("utf-8")
    _validate(command, timeout, data)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(5)
        conn.connect(path if path is not None else paths.SAS_COMMAND_SOCKET)
        if peer_uid(conn) != 0:
            raise PermissionError("untrusted root runner")
        conn.sendmsg([_HEADER.pack(timeout, len(command)), command, data])
        conn.settimeout(timeout + 5)
        while True:
            packet, _, flags, _ = conn.recvmsg(_CHUNK + 1)
            if packet[:1] == b"O" and not flags & socket.MSG_TRUNC:
                output.write(packet[1:])
                output.flush()
            elif len(packet) == 2 and packet[0] == ord("X") and not flags & socket.MSG_TRUNC:
                return packet[1]
            else:
                raise PermissionError("root runner refused or disconnected")


def _request(conn, ident):
    conn.settimeout(2)
    raw, ancillary, flags, _ = conn.recvmsg(_REQUEST_LIMIT, socket.CMSG_SPACE(_CREDENTIALS.size))
    # recvmsg may have installed SCM_RIGHTS fds even when MSG_CTRUNC is set.
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds = array("i")
            fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
            for fd in fds:
                os.close(fd)
    if (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(raw) < _HEADER.size
            or ancillary != [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                              _CREDENTIALS.pack(ident.pid, ident.uid, ident.gid))]):
        raise PermissionError("invalid request sender or size")
    timeout, length = _HEADER.unpack_from(raw)
    if length > len(raw) - _HEADER.size:
        raise ValueError("incomplete command")
    end = _HEADER.size + length
    command, data = raw[_HEADER.size:end], raw[end:]
    _validate(command, timeout, data)
    return command.decode("utf-8"), timeout, data


def _run(conn, command, data, *, deadline, clock, active) -> int:
    """Bound the run by boottime, output and the live client; reap its process group."""
    site = config.site()
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
           "USER": "root", "LOGNAME": "root", "LANG": "C.UTF-8"}
    if site.v("sas", "ssh_certificates"):
        names = paths.table(site)
        env[names["SAS_SSH_ENV"]] = names["SAS_SSH_CONFIG"]
    fd = os.memfd_create("sas-stdin", os.MFD_CLOEXEC)
    with os.fdopen(fd, "w+b") as stdin:
        stdin.write(data)
        stdin.seek(0)
        proc = subprocess.Popen(["/bin/bash", "-c", command], stdin=stdin, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, cwd="/", start_new_session=True,
                                env=env)
    try:
        poller = select.poll()
        poller.register(conn, select.POLLIN)
        stdout = proc.stdout.fileno()
        poller.register(stdout, select.POLLIN)
        sent = 0
        while True:
            remaining = deadline - clock()
            if remaining <= 0 or not active():
                return 124
            if proc.stdout.closed:
                # The shell may close stdout before exiting. Keep polling the client.
                child = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if child is not None:
                    return child.si_status if child.si_code == os.CLD_EXITED else 128 + child.si_status
            for source, _ in poller.poll(min(250, (remaining + 999_999) // 1_000_000)):
                if source == conn.fileno():
                    raise ConnectionError("root command client disconnected or sent extra data")
                chunk = os.read(stdout, min(_CHUNK, OUTPUT_LIMIT - sent + 1))
                if not chunk:
                    poller.unregister(stdout)
                    proc.stdout.close()
                    continue
                sent += len(chunk)
                if sent > OUTPUT_LIMIT:
                    return 125
                conn.sendmsg([b"O", chunk])
    finally:
        # Keep the direct child unreaped until the group is signalled. This
        # prevents its numeric group id being recycled before killpg.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.stdout.close()
        proc.wait()


def handle(conn, operator_uid, *, inspector=None, clock=status.boottime_ns,
           lease_path=None, log_path=None, runner=_run):
    inspector = inspector if inspector is not None else PeerInspector()
    ident = access.interactive_peer(conn, operator_uid=operator_uid, inspector=inspector)
    if ident is None:
        return
    try:
        try:
            command, timeout, data = _request(conn, ident)
        except (OSError, ValueError):
            return
        now = clock()
        lease = status.read_status(lease_path, now_ns=now)
        if lease is None or lease.mode != "sas":
            return

        def active():
            current = status.read_status(lease_path, now_ns=clock())
            return (current is not None and current.mode == "sas" and current.generation == lease.generation
                    and foreground(ident.pid) and in_session(ident, inspector))

        if not active():
            return
        audit.log_command(command, ident, lease.generation, log_path)
        # active() checks the signed lease every poll; the command timeout is independent of renewal.
        deadline = now + timeout * status.NS
        if deadline <= clock() or not active():
            return
        try:
            conn.settimeout(1)
            code = runner(conn, command, data, deadline=deadline, clock=clock, active=active)
            conn.sendall(bytes((ord("X"), code)))
        except (BrokenPipeError, ConnectionError, TimeoutError):
            pass
    finally:
        inspector.close(ident.pidfd)


def main(*, stop=False):
    if os.geteuid() != 0:
        raise PermissionError("Sas Mode runner requires root")
    site = config.site()
    ssh_enabled = site.v("sas", "ssh_certificates")
    if stop:
        if ssh_enabled:
            from sasmode import ssh_lease

            ssh_lease.stop(site)
        return
    uid = access.site_operator_uid()
    if uid == 0:
        raise ValueError("Sas Mode requires a non-root operator")
    os.umask(0o077)
    path = paths.SAS_COMMAND_SOCKET
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        server.bind(path)
        try:
            os.chmod(path, 0o666)  # verified uid, cgroup and pidfd decide admission
            server.listen(8)
            ready()
            if ssh_enabled:
                from sasmode import ssh_lease

                threading.Thread(target=ssh_lease.run, args=(site, uid), name="sas-ssh", daemon=True).start()
            while True:
                conn, _ = server.accept()
                with conn:
                    handle(conn, uid)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    main(stop=sys.argv[1:] == ["revoke-ssh"])
