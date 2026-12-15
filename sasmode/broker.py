# SPDX-License-Identifier: Apache-2.0
"""Serialize vault reads against one boot-time lease and its revocation boundary."""
from __future__ import annotations

import array
import base64
import binascii
from dataclasses import dataclass
import json
import re
import socket
import struct
import threading
import time

from common.peer import PeerInspector
from common.session_scope import is_session_scope
from sasmode import access, read_wire as wire, status
from sasmode.audit import AuditEvent
from sasmode.providers import CleanupFailure, ProviderFailure

ACTIVATION_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
_REPLY_KEY = re.compile(r"[0-9a-f]{64}")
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
    if not isinstance(msg, dict) or type(msg.get("v")) is not int or msg["v"] != 2:
        raise ValueError("invalid request version")
    if not _text(msg.get("reason")) or not _text(msg.get("item")):
        raise ValueError("invalid read description")
    if msg.get("op") == "note":
        if msg.keys() != {"v", "op", "reason", "item", "value"} or not isinstance(msg["value"], str):
            raise ValueError("invalid note")
        try:
            value = base64.b64decode(msg["value"], validate=True)
        except binascii.Error:
            raise ValueError("invalid note encoding") from None
        if not 0 < len(value) <= wire.VALUE_LIMIT:
            raise ValueError("invalid note size")
        return "note", msg["item"], value
    fields = {"v", "op", "reason", "item", "field", "reply_key"}
    if msg.get("op") != "read" or not fields <= msg.keys() <= fields | {"vault"}:
        raise ValueError("invalid read fields")
    field, key = msg["field"], msg["reply_key"]
    if (not _text(field) or field.startswith("-") or ("vault" in msg and not _text(msg["vault"]))
            or not isinstance(key, str) or not _REPLY_KEY.fullmatch(key)):
        raise ValueError("invalid read request")
    return "read", msg["item"], (msg["reason"], field, msg.get("vault"), bytes.fromhex(key))


class ReadPeer:
    """Pin the connected interactive peer, then authenticate the packet's actual sender."""

    def __init__(self, conn, uid, inspector):
        self.conn, self.uid, self.inspector = conn, uid, inspector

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
        pid, fd = self.ident.pid, self.ident.pidfd
        cgroups = [s[3:] for s in self.inspector.cgroup(pid).splitlines() if s.startswith("0::")]
        if (len(cgroups) != 1 or not is_session_scope(cgroups[0], self.uid)
                or not self.inspector.alive(fd) or self.inspector.pidfd_pid(fd) != pid):
            raise LeaseRefused()
        self.unit = cgroups[0].rsplit("/", 1)[-1]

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

    def send(self, conn, *buffers):
        with self.broker._lock:
            self._check()
            conn.sendmsg(buffers, [], socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)


class Broker:
    """A one-shot lease, not a server; the controller owns sockets and teardown."""

    def __init__(self, provider, audit, served, *, activation_id, uid, vaults, default, deadline,
                 clock=status.boottime_ns, inspector=None):
        if not ACTIVATION_ID.fullmatch(activation_id) or uid <= 0:
            raise LeaseRefused()
        self.deadline, self._clock = deadline, clock
        self._id, self._uid = activation_id, uid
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
                with ReadPeer(conn, self._uid, self._inspector) as peer:
                    gate = _Gate(self, peer)
                    packet = peer.receive()
                    gate.checkpoint()
                    try:
                        op, item, args = _request(packet)
                    except (ValueError, RecursionError):
                        self._record(gate, "", "bad_request")
                        gate.send(conn, wire.ERROR_TAG, b"bad_request")
                        return
                    if op == "note":
                        self._record(gate, item, "noted")
                        self._remember(gate, args)
                        gate.send(conn, wire.NOTED)
                    else:
                        self._read(gate, conn, item, *args)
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

    def _read(self, gate, conn, item, reason, field, vault, key):
        self._record(gate, item, "started")
        try:
            gate.checkpoint()
            name = self._default if vault is None else vault
            if name not in self._vaults:
                raise ProviderFailure("unknown_vault")
            selected = self._session.resolve(gate, self._vaults[name], item)
            if not _text(selected.title):
                raise ProviderFailure()
            item = selected.title
            gate.checkpoint()
            value = self._session.read(gate, selected, field, reason)
            if not isinstance(value, bytes) or len(value) > wire.VALUE_LIMIT:
                raise ProviderFailure()
            outcome = "value_ready" if value and value != b"\n" else "empty_value"
        except (OSError, LeaseRefused):
            self._record(gate, item, "cancelled")
            return
        except ProviderFailure as exc:
            outcome = exc.code if exc.code in _RESOLUTION_ERRORS else "provider_error"
        except CleanupFailure:
            self.off()
            raise LeaseRefused() from None
        self._record(gate, item, outcome)
        if outcome == "value_ready":
            self._remember(gate, value)
            gate.send(conn, wire.seal_value(key, value, self.deadline))
        else:
            gate.send(conn, wire.ERROR_TAG, outcome.encode("ascii"))
