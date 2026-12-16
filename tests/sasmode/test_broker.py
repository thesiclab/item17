# SPDX-License-Identifier: Apache-2.0
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from common import approve_canon as canon, config, paths, tiers
from common.peer import PeerIdentity
from common.approve_verify import read_checked
from sasmode import read_wire, status
from sasmode.broker import Broker, LeaseRefused
from sasmode.providers import Item, ProviderFailure
from tests.test_tiers import seeded

_UID = 1234
_SCOPE = "item17-operator-11111111-2222-3333-4444-555555555555.scope"
_VALUE = b"vault-value-for-test"


def _packet(item='demo', **kwargs):
    return read_wire.encode_exec_request('purpose', item, 'field', ['/bin/true'], **kwargs)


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

    def terminal(self, pid):
        return 11, 19, 4, 4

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
        return Item(vault, "internal-id", "Resolved title")

    def field(self, gate, item, selector):
        return selector

    def read_id(self, gate, item, field, reason):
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
        site = config.parse({'schema': 1, 'site': {'name': 'box'},
                             'vault': {'vaults': {'work': 'pass:fixed-vault-id'}},
                             'sas': {'vault_provider': 'pass', 'vaults': ['work'], 'provider_sha256': 'a' * 64}})
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(config.using(site))
        self.enterContext(patch.object(paths, 'VAULT_ETC', str(self.root)))
        self.enterContext(patch.object(paths, 'TIERS', str(self.root / 'tiers.json')))
        self.enterContext(patch('adapt.vault_policy.verify.read_checked',
                                side_effect=lambda path, owner, limit: read_checked(path, os.geteuid(), limit)))
        self.catalog = seeded()[0]
        self.enterContext(patch.object(tiers, 'read', return_value=self.catalog))
        self.write_policy()
        self.provider = Provider()
        # The launcher also checks the real boot clock.
        self.time = status.boottime_ns()
        self.deadline = self.time + 12 * status.NS
        self.inspector = Inspector()
        self.audit = []
        self.served = []
        account = SimpleNamespace(pw_uid=_UID if os.geteuid() == 0 else os.geteuid(),
                                  pw_gid=_UID if os.geteuid() == 0 else os.getegid(), pw_dir='/')
        if os.geteuid() != 0:
            spawn = subprocess.Popen

            def unprivileged(*args, user, group, extra_groups, **kwargs):
                self.assertEqual((user, group, extra_groups), (os.getuid(), os.getgid(), ()))
                return spawn(*args, **kwargs)

            self.enterContext(patch('sasmode.broker.subprocess.Popen', side_effect=unprivileged))
        self.broker = Broker(self.provider, SimpleNamespace(record=self.audit.append),
                             SimpleNamespace(add=self.served.append), activation_id="activation-1", uid=_UID,
                             vaults={"work": "fixed-vault-id"}, default="work", deadline=self.deadline,
                             account=account, session=(self.inspector.group.splitlines()[0][3:], 11, 19),
                             inspector=self.inspector, clock=lambda: self.time)
        self.addCleanup(self.broker.off)
        self.broker.activate(lambda: b"fixture credential")

    def write_policy(self, *, protected=(), retired=(), fields=('field',), deliver='pipe'):
        (self.root / 'auth.json').write_bytes(canon.canonical(dict(v=1, key_provider='env',
                                                                  protected=list(protected), retired=list(retired))))
        entry = dict(vault='work', item='demo', item_id='internal-id', fields=list(fields), row='vault-read',
                     deliver=deliver, needed_by='test', decided='operator')
        (self.root / 'keep.json').write_bytes(canon.canonical(dict(v=1, items=[entry])))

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

    def test_exec_delivers_value_only_to_command_stdin_and_audits_resolved_title(self):
        cmd = [sys.executable, '-I', '-c',
               f'import os,sys; sys.exit(42 if os.getuid() != 0 and sys.stdin.buffer.read() == {_VALUE!r} '
               f'and {_VALUE!r} not in os.environb.values() else 43)']
        packet = read_wire.encode_exec_request('purpose', 'demo item', 'field', cmd)
        reply = self.request(packet).recv(read_wire.EXEC_REPLY_LIMIT)
        self.assertEqual(reply, read_wire.EXIT_TAG + bytes((42,)))
        self.assertEqual(self.provider.lookups, ['fixed-vault-id'])
        self.assertEqual([(e.unit, e.item, e.outcome) for e in self.audit],
                         [(_SCOPE, '', 'started'), (_SCOPE, 'Resolved title', 'value_ready'),
                          (_SCOPE, 'Resolved title', 'executed')])
        self.assertEqual(self.served, [_VALUE])

    def test_value_reply_is_not_an_admitted_operation(self):
        # Check protocol admission only; do not send a value-returning request to a broker.
        from sasmode.broker import _request

        with self.assertRaises(ValueError):
            _request(b'{"v":2,"op":"read","reason":"fixture","item":"demo","field":"field",'
                     b'"reply_key":"' + b'0' * 64 + b'"}')

    def test_broker_refuses_policy_exclusions_before_value_read(self):
        protected = dict(provider='pass', vault_id='fixed-vault-id', item_id='internal-id')
        with patch.object(self.provider, 'read_id', side_effect=ProviderFailure()) as read:
            for policy, reason in ((dict(protected=[protected]), b'not_exportable'),
                                   (dict(retired=[protected]), b'not_exportable'),
                                   (dict(fields=['other']), b'not_listed'),
                                   (dict(deliver='door-only'), b'touch_required')):
                with self.subTest(reason=reason):
                    self.write_policy(**policy)
                    self.assertEqual(self.request(_packet()).recv(64), read_wire.ERROR_TAG + reason)
            self.write_policy()
            tiers.row(self.catalog, 'vault-read').update(fixed=True, tier='touch')
            self.assertEqual(self.request(_packet()).recv(64), read_wire.ERROR_TAG + b'touch_required')
            (self.root / 'auth.json').unlink()
            self.assertEqual(self.request(_packet()).recv(64), read_wire.ERROR_TAG + b'bad_config')
            read.assert_not_called()

    def test_door_note_feeds_the_sweep_without_reading_a_value(self):
        door_value = b'x' * read_wire.VALUE_LIMIT
        note = read_wire.encode_note_request('purpose', 'door item', door_value)
        self.assertEqual(self.request(note).recv(64), read_wire.NOTED)
        self.assertEqual(self.served, [door_value])
        self.assertEqual(self.provider.lookups, [])

    def test_unknown_vault_provider_failure_and_bad_shape(self):
        packet = _packet(vault='outside')
        self.assertEqual(self.request(packet).recv(64), read_wire.ERROR_TAG + b"unknown_vault")
        self.assertEqual(self.provider.lookups, [])
        self.provider.fail = True
        packet = _packet()
        self.assertEqual(self.request(packet).recv(64), read_wire.ERROR_TAG + b"provider_error")
        self.assertEqual(self.request(b'{"v":2,"v":2}').recv(64), read_wire.ERROR_TAG + b"bad_request")
        self.assertEqual(self.served, [])

    def test_foreign_scope_and_packet_sender_are_never_audited_or_served(self):
        packet = _packet()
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

    def test_renew_does_not_reopen_provider_or_interrupt_inflight_read(self):
        self.provider.pause = True
        self.addCleanup(self.provider.released.set)
        with self.request(_packet()) as client:
            self.assertTrue(self.provider.started.wait(3))
            unit = self.inspector.group.splitlines()[0][3:]
            with self.assertRaises(LeaseRefused):
                self.broker.renew_deadline((unit, 22, 19), self.deadline + status.NS,
                                           lambda: self.fail("a second session cannot move the timer"))
            with patch.object(self.broker._audit, "record", side_effect=BlockingIOError):
                with self.assertRaises(LeaseRefused):
                    self.broker.renew_deadline((unit, 11, 19), self.deadline + status.NS,
                                               lambda: self.fail("timer changed without audit"))
            self.assertTrue(self.broker.active())
            self.broker.renew_deadline((unit, 11, 19), self.deadline + 30 * status.NS, lambda: None)
            self.time = self.deadline + status.NS
            self.provider.released.set()
            self.assertEqual(client.recv(read_wire.EXEC_REPLY_LIMIT), read_wire.EXIT_TAG + b"\0")
            self.assertTrue(self.broker.active())
            self.assertFalse(self.provider.closed.is_set())

    def _interrupted_read(self, stop):
        self.provider.pause = True
        self.addCleanup(self.provider.released.set)
        packet = _packet()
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
