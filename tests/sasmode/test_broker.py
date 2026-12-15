# SPDX-License-Identifier: Apache-2.0
import os
import socket
import struct
import threading
from types import SimpleNamespace
import unittest

from common.peer import PeerIdentity
from sasmode import read_wire, status
from sasmode.broker import Broker, LeaseRefused
from sasmode.providers import Item, ProviderFailure

_UID = 1234
_SCOPE = "item17-operator-11111111-2222-3333-4444-555555555555.scope"
_VALUE = b"vault-value-for-test"


class Inspector:
    group = f"0::/user.slice/user-{_UID}.slice/user@{_UID}.service/{_SCOPE}\n"

    def credentials(self, conn):
        return (os.getpid(), _UID, _UID)

    def identify(self, conn):
        return PeerIdentity(*self.credentials(conn), 42, "SO_PEERPIDFD")

    def alive(self, fd):
        return True

    def pidfd_pid(self, fd):
        return os.getpid()

    def cgroup(self, pid):
        return self.group

    def close(self, fd):
        pass


class PacketSocket:
    """Simulate the test uid's SCM_CREDENTIALS without requiring setuid."""

    def __init__(self, conn, *, sender=None):
        self.conn, self.sender = conn, sender

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.conn.close()

    def recvmsg(self, *args):
        data, ancillary, flags, addr = self.conn.recvmsg(*args)
        sender = self.sender if self.sender is not None else os.getpid()
        return (data, [(level, kind, struct.pack("3i", sender, _UID, _UID)
                        if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS else raw)
                       for level, kind, raw in ancillary], flags, addr)


class Provider:
    def __init__(self):
        self.started = threading.Event()
        self.released = threading.Event()
        self.closed = threading.Event()
        self.pause = False
        self.fail = False
        self.lookups = []

    def open(self, gate, load_credential):
        gate.checkpoint()
        load_credential()
        return self

    def resolve(self, gate, vault, item):
        self.lookups.append(vault)
        return Item(vault, "internal-id", item)

    def read(self, gate, item, field, reason):
        if self.fail:
            raise ProviderFailure()
        if not self.pause:
            return _VALUE
        child = gate.dispatch(object, lambda _: self.released.set())
        self.started.set()
        try:
            if not self.released.wait(3):
                raise AssertionError("read remained live after revocation")
            gate.checkpoint()
            return _VALUE
        finally:
            gate.retire_child(child)

    def revoke(self):
        pass

    def close(self):
        self.closed.set()


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.time = 100 * status.NS
        self.deadline = self.time + 12 * status.NS
        self.provider = Provider()
        self.inspector = Inspector()
        self.audit = []
        self.served = []
        self.broker = Broker(self.provider, SimpleNamespace(record=self.audit.append),
                             SimpleNamespace(add=self.served.append), activation_id="activation-1", uid=_UID,
                             vaults={"work": "fixed-vault-id"}, default="work", deadline=self.deadline,
                             inspector=self.inspector, clock=lambda: self.time)
        self.addCleanup(self.broker.off)
        self.broker.activate(lambda: b"fixture credential")

    def request(self, packet, *, sender=None):
        client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        client.settimeout(3)
        self.addCleanup(client.close)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        client.send(packet)
        worker = threading.Thread(target=self.broker.serve_connection, args=(PacketSocket(server, sender=sender),))
        worker.start()
        self.addCleanup(worker.join, 4)
        return client

    def test_read_and_note_use_wire_and_audit_metadata(self):
        packet, key = read_wire.encode_read_request("purpose", "demo item", "field")
        reply = self.request(packet).recv(read_wire.REPLY_LIMIT)
        self.assertEqual(read_wire.open_value(reply, key, clock=lambda: self.time), _VALUE)
        with self.assertRaises(ValueError):
            read_wire.open_value(reply, bytes(32), clock=lambda: self.time)
        self.assertEqual(self.provider.lookups, ["fixed-vault-id"])
        self.assertEqual([(e.unit, e.item, e.outcome) for e in self.audit],
                         [(_SCOPE, "demo item", "started"), (_SCOPE, "demo item", "value_ready")])
        note = b"a value from an ordinary door"
        self.assertEqual(self.request(read_wire.encode_note_request("purpose", "demo item", note)).recv(20),
                         read_wire.NOTED)
        self.assertEqual(self.served, [_VALUE, note])

    def test_unknown_vault_provider_failure_and_bad_shape(self):
        packet, _ = read_wire.encode_read_request("purpose", "demo", "field", vault="outside")
        self.assertEqual(self.request(packet).recv(64), read_wire.ERROR_TAG + b"unknown_vault")
        self.assertEqual(self.provider.lookups, [])
        self.provider.fail = True
        packet, _ = read_wire.encode_read_request("purpose", "demo", "field")
        self.assertEqual(self.request(packet).recv(64), read_wire.ERROR_TAG + b"provider_error")
        self.assertEqual(self.request(b'{"v":2,"v":2}').recv(64), read_wire.ERROR_TAG + b"bad_request")
        self.assertEqual(self.served, [])

    def test_foreign_scope_and_packet_sender_are_never_audited_or_served(self):
        packet, _ = read_wire.encode_read_request("purpose", "demo", "field")
        self.assertEqual(self.request(packet, sender=os.getpid() + 1).recv(64), b"")
        self.inspector.group = "0::/outside.scope\n"
        client = self.request(packet)
        try:
            self.assertEqual(client.recv(64), b"")
        except ConnectionResetError:
            pass  # rejected before reading the queued packet
        self.assertFalse(self.audit)

    def test_provider_activation_failure_cannot_leave_a_session(self):
        self.broker.off()
        self.broker = Broker(self.provider, None, None, activation_id="activation-2", uid=_UID,
                             vaults={}, default="", deadline=self.deadline, clock=lambda: self.time)

        def wrong_factor():
            raise ValueError("invalid fixture factor")

        with self.assertRaises(ValueError):
            self.broker.activate(wrong_factor)
        self.assertFalse(self.broker.active())
        with self.assertRaises(LeaseRefused):
            self.broker.activate(lambda: b"different credential")

    def _interrupted_read(self, stop):
        self.provider.pause = True
        self.addCleanup(self.provider.released.set)
        packet, _ = read_wire.encode_read_request("purpose", "demo", "field")
        client = self.request(packet)
        self.assertTrue(self.provider.started.wait(3))
        stop()
        self.assertEqual(client.recv(64), b"")
        self.assertTrue(self.provider.closed.wait(3))
        self.assertEqual(self.served, [])
        self.assertFalse(self.broker.active())

    def test_off_cuts_an_inflight_read_and_retires_the_child(self):
        self._interrupted_read(self.broker.off)

    def test_boottime_expiry_cuts_an_inflight_read(self):
        def expire():
            self.time = self.deadline
            self.assertFalse(self.broker.active())

        self._interrupted_read(expire)
