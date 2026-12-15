# SPDX-License-Identifier: Apache-2.0
"""Serialize vault reads against one boot-time lease and its revocation boundary."""
from __future__ import annotations

import array
import base64
from dataclasses import dataclass
import json
import os
import select
import signal
import re
import socket
import struct
import subprocess
import sys
import threading
import time

from common.peer import PeerInspector
from common.session_scope import is_session_scope
from sasmode import access, read_wire as wire, status
from sasmode.audit import AuditEvent
from sasmode.providers import CleanupFailure, ProviderFailure

ACTIVATION_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
_LAUNCH = """
import os, sys, time
permit, deadline = map(int, sys.argv[1:3])
if os.read(permit, 1) != b'\\x01' or time.clock_gettime_ns(time.CLOCK_BOOTTIME) >= deadline:
    os._exit(125)
os.close(permit)
os.execv(sys.argv[3], sys.argv[3:])
"""
_CREDS = struct.Struct("3i")
_RESOLUTION_ERRORS = {"unknown_vault", "not_in_vault", "ambiguous_item"}


class LeaseRefused(Exception):
    pass


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= wire.TEXT_LIMIT and value.isprintable()


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate request field")
    return obj


def _request(packet):
    msg = json.loads(packet.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(msg, dict) or type(msg.get("v")) is not int:
        raise ValueError("invalid vault request")
    if msg["v"] == 2 and msg.get("op") == "note":
        if (msg.keys() != {"v", "op", "reason", "item", "value"}
                or not all(_text(msg[k]) for k in ("reason", "item")) or not isinstance(msg["value"], str)):
            raise ValueError("invalid vault note")
        value = base64.b64decode(msg["value"], validate=True)
        if not 0 < len(value) <= wire.VALUE_LIMIT:
            raise ValueError("invalid vault note value")
        return "note", (value,)
    if msg["v"] == 2 and msg.get("op") == "read":
        fields = {"v", "op", "reason", "item", "field", "reply_key"}
        if (not fields <= msg.keys() <= fields | {"vault"}
                or not all(_text(msg[k]) for k in ("reason", "item", "field"))
                or msg["field"].startswith("-") or ("vault" in msg and not _text(msg["vault"]))
                or not isinstance(msg["reply_key"], str) or not re.fullmatch(r"[0-9a-f]{64}", msg["reply_key"])):
            raise ValueError("invalid vault read")
        return "read", (msg["item"], msg["reason"], msg["field"], msg.get("vault"), None, bytes.fromhex(msg["reply_key"]))
    fields = {"v", "op", "reason", "item", "field", "command"}
    if (len(packet) > wire.EXEC_REQUEST_LIMIT or not fields <= msg.keys() <= fields | {"vault"}
            or msg["v"] != 3 or msg["op"] != "exec"
            or not all(_text(msg[k]) for k in ("reason", "item", "field"))
            or msg["field"].startswith("-") or ("vault" in msg and not _text(msg["vault"]))):
        raise ValueError("invalid vault exec request")
    command = msg["command"]
    if (not isinstance(command, list) or not 0 < len(command) <= 128
            or any(not isinstance(arg, str) or "\0" in arg for arg in command)
            or not os.path.isabs(command[0])):
        raise ValueError("invalid vault command")
    for arg in command:
        os.fsencode(arg)
    return "exec", (msg["item"], msg["reason"], msg["field"], msg.get("vault"), command)


def _foreground(ident, inspector):
    pid, fd = ident.pid, ident.pidfd
    cgroups = [s[3:] for s in inspector.cgroup(pid).splitlines() if s.startswith("0::")]
    sid, tty, group, foreground = inspector.terminal(pid)
    if (len(cgroups) != 1 or not is_session_scope(cgroups[0], ident.uid)
            or sid <= 0 or tty == 0 or group <= 0 or group != foreground
            or not inspector.alive(fd) or inspector.pidfd_pid(fd) != pid):
        raise LeaseRefused()
    return cgroups[0], sid, tty


def capture_session(conn, uid):
    """Bind a local Sas On request to the kernel identity of its foreground terminal."""
    inspector = PeerInspector()
    ident = access.interactive_peer(conn, operator_uid=uid, inspector=inspector) if conn is not None else None
    if ident is None:
        raise LeaseRefused()
    try:
        return _foreground(ident, inspector)
    finally:
        inspector.close(ident.pidfd)


class ReadPeer:
    """Pin the connected interactive peer, then authenticate the packet's actual sender."""

    def __init__(self, conn, uid, inspector, *, session=None):
        self.conn, self.uid, self.inspector, self.session = conn, uid, inspector, session

    def __enter__(self):
        if (self.conn.family != socket.AF_UNIX
                or self.conn.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET):
            raise LeaseRefused()
        self.ident = access.interactive_peer(self.conn, operator_uid=self.uid, inspector=self.inspector)
        if self.ident is None:
            raise LeaseRefused()
        return self

    def __exit__(self, *_):
        self.inspector.close(self.ident.pidfd)

    def verify(self):
        if self.session is None or _foreground(self.ident, self.inspector) != self.session:
            raise LeaseRefused()
        self.unit = self.session[0].rsplit("/", 1)[-1]

    def receive(self):
        # SO_PASSCRED is set on the listener before bind. Close any returned
        # rights even when rejecting a truncated or otherwise invalid message.
        packet, ancillary, flags, _ = self.conn.recvmsg(
            wire.REQUEST_LIMIT, socket.CMSG_SPACE(_CREDS.size), socket.MSG_CMSG_CLOEXEC)
        sender = []
        invalid = False
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(data) == _CREDS.size:
                sender.append(_CREDS.unpack(data))
            else:
                invalid = True
                if level == socket.SOL_SOCKET and kind in (socket.SCM_RIGHTS, getattr(socket, "SCM_PIDFD", 4)):
                    fds = array.array("i")
                    fds.frombytes(data[:len(data) // fds.itemsize * fds.itemsize])
                    for fd in fds:
                        self.inspector.close(fd)
        ident = self.ident
        if (invalid or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not packet
                or sender != [(ident.pid, ident.uid, ident.gid)]):
            raise LeaseRefused()
        return packet


@dataclass
class _Gate:
    broker: Broker
    peer: ReadPeer | None = None

    @property
    def deadline(self):
        return self.broker.deadline

    def _check(self):
        self.broker._check()
        if self.peer is not None:
            self.peer.verify()
            self.broker._check()

    def checkpoint(self):
        with self.broker._lock:
            self._check()

    def dispatch(self, start_child, kill_child):
        # Register a blocked launcher; the provider rechecks before releasing it.
        with self.broker._lock:
            self._check()
            if self.broker._child is not None:
                raise LeaseRefused()
            child = start_child()
            self.broker._child = child, kill_child
            return child

    def retire_child(self, child):
        with self.broker._lock:
            registered, kill = self.broker._child
            if registered is not child:
                raise LeaseRefused()
            try:
                kill(child)
            finally:
                self.broker._child = None

    def write(self, fd, data):
        with self.broker._lock:
            self._check()
            return os.write(fd, data)

    def send(self, conn, *buffers):
        with self.broker._lock:
            self._check()
            conn.sendmsg(buffers, [], socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)


def _kill_job(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _run_command(gate, conn, account, command, value):
    # All descendants stay in the lease service cgroup for systemd teardown.
    reader, permit = os.pipe2(os.O_CLOEXEC)
    try:
        with os.fdopen(permit, 'wb', buffering=0) as release:
            launcher = (sys.executable, '-I', '-S', '-c', _LAUNCH, str(reader), str(gate.deadline), *command)
            child = gate.dispatch(lambda: subprocess.Popen(
                launcher, executable='/proc/self/exe', pass_fds=(reader,), stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, bufsize=0, cwd='/',
                user=account.pw_uid, group=account.pw_gid, extra_groups=(), start_new_session=True,
                env={'PATH': '/usr/bin:/bin', 'HOME': account.pw_dir, 'LANG': 'C.UTF-8'}), _kill_job)
            try:
                os.close(reader)
                reader = None
                gate.write(release.fileno(), b'\x01')
                with child.stdin as stream:
                    fd = stream.fileno()
                    os.set_blocking(fd, False)
                    remaining = memoryview(value)
                    while remaining:
                        gate.checkpoint()
                        disconnected, writable, _ = select.select((conn,), (fd,), (), 0.05)
                        if disconnected:
                            raise LeaseRefused()
                        if not writable:
                            continue
                        try:
                            remaining = remaining[gate.write(fd, remaining):]
                        except BlockingIOError:
                            continue
                while True:
                    gate.checkpoint()
                    result = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if result is not None:
                        return result.si_status if result.si_code == os.CLD_EXITED else 128 + result.si_status
                    if select.select((conn,), (), (), 0.05)[0]:
                        raise LeaseRefused()
            finally:
                try:
                    gate.retire_child(child)
                finally:
                    child.stdin.close()
                    child.wait()
    finally:
        if reader is not None:
            os.close(reader)


class Broker:
    """A one-shot lease, not a server; the controller owns sockets and teardown."""

    def __init__(self, provider, audit, served, *, activation_id, uid, vaults, default, deadline,
                 account=None, session=None, clock=status.boottime_ns, inspector=None):
        if not ACTIVATION_ID.fullmatch(activation_id) or uid <= 0:
            raise LeaseRefused()
        self.deadline, self._clock = deadline, clock
        self._id, self._uid = activation_id, uid
        self._account, self._approved_session = account, session
        self._vaults, self._default = vaults, default
        self._provider, self._audit, self._served = provider, audit, served
        self._inspector = inspector if inspector is not None else PeerInspector()
        self._lock = threading.Condition()
        self._revoked = False
        self._busy = False
        self._session = self._connection = self._child = None

    def _check(self):
        if not self._revoked and self._clock() >= self.deadline:
            self._revoke()
        if self._revoked:
            raise LeaseRefused()

    def activate(self, load_credential):
        with self._lock:
            self._check()
            if self._busy or self._session is not None:
                raise LeaseRefused()
            self._busy = True
        try:
            session = self._provider.open(_Gate(self), load_credential)
            with self._lock:
                self._session = session
                if self._revoked:
                    session.revoke()
                self._check()
        except BaseException:
            self.off()
            raise
        finally:
            with self._lock:
                self._finish()

    def active(self):
        with self._lock:
            try:
                self._check()
            except LeaseRefused:
                return False
            return self._session is not None

    def _finish(self):
        self._busy = False
        if self._revoked and self._session is not None:
            session, self._session = self._session, None
            session.close()
        self._lock.notify_all()

    def _revoke(self):
        if self._revoked:
            return
        self._revoked = True
        self._lock.notify_all()
        try:
            if self._connection is not None:
                try:
                    self._connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            if self._child is not None:
                child, kill = self._child
                kill(child)
        finally:
            try:
                if self._session is not None:
                    self._session.revoke()
            finally:
                if not self._busy:
                    self._finish()

    def off(self):
        with self._lock:
            self._revoke()

    def serve_connection(self, conn):
        with conn:
            with self._lock:
                while True:
                    try:
                        self._check()
                    except LeaseRefused:
                        return
                    if self._session is None:
                        return
                    if not self._busy:
                        self._busy, self._connection = True, conn
                        break
                    self._lock.wait(0.1)
            try:
                conn.settimeout(2)
                with ReadPeer(conn, self._uid, self._inspector, session=self._approved_session) as peer:
                    gate = _Gate(self, peer)
                    packet = peer.receive()
                    gate.checkpoint()
                    try:
                        op, args = _request(packet)
                    except (ValueError, RecursionError):
                        self._record(gate, "", "bad_request")
                        gate.send(conn, wire.ERROR_TAG, b"bad_request")
                        return
                    if op == "note":
                        self._remember(gate, args[0])
                        gate.send(conn, wire.NOTED)
                    else:
                        self._read(gate, conn, *args)
            except (OSError, LeaseRefused):
                pass
            finally:
                with self._lock:
                    self._connection = None
                    self._finish()

    def _audit_failed(self, gate):
        try:
            gate.send(self._connection, wire.ERROR_TAG, b"audit_error")
        finally:
            self.off()
        raise LeaseRefused()

    def _record(self, gate, item, outcome):
        try:
            self._audit.record(AuditEvent(time.time_ns(), self._id, self._uid, gate.peer.unit, item, outcome))
        except Exception:
            self._audit_failed(gate)

    def _remember(self, gate, value):
        try:
            self._served.add(value)
        except Exception:
            self._audit_failed(gate)

    def _read(self, gate, conn, item, reason, field, vault, command, reply_key=None):
        self._record(gate, "", "started")
        audit_item = ""
        try:
            gate.checkpoint()
            name = self._default if vault is None else vault
            if name not in self._vaults:
                raise ProviderFailure("unknown_vault")
            selected = self._session.resolve(gate, self._vaults[name], item)
            if not _text(selected.title):
                raise ProviderFailure()
            audit_item = selected.title
            gate.checkpoint()
            value = self._session.read(gate, selected, field, reason)
            if not isinstance(value, bytes) or len(value) > wire.VALUE_LIMIT:
                raise ProviderFailure()
            outcome = "value_ready" if value and value != b"\n" else "empty_value"
        except (OSError, LeaseRefused):
            self._record(gate, audit_item, "cancelled")
            return
        except ProviderFailure as exc:
            outcome = exc.code if exc.code in _RESOLUTION_ERRORS else "provider_error"
        except CleanupFailure:
            self.off()
            raise LeaseRefused() from None
        self._record(gate, audit_item, outcome)
        if outcome != "value_ready":
            gate.send(conn, wire.ERROR_TAG, outcome.encode("ascii"))
            return
        self._remember(gate, value)
        if reply_key is not None:
            gate.send(conn, wire.seal_value(reply_key, value, self.deadline))
            return
        try:
            code = _run_command(gate, conn, self._account, command, value)
        except OSError:
            self._record(gate, audit_item, "exec_error")
            gate.send(conn, wire.ERROR_TAG, b"exec_error")
        else:
            self._record(gate, audit_item, "executed")
            gate.send(conn, wire.EXIT_TAG, bytes((code,)))
