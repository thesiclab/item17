# SPDX-License-Identifier: Apache-2.0
"""Offline invariants for the Sas review findings; use only fixture inputs."""
import contextlib
import hashlib
import os
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cli.main import parser
from common import config, paths
from sasmode import events, read_wire, service, vault_lease
from sasmode.factors import SystemdTPM
from sasmode.providers.runtime import _pinned_executable
from tests.sasmode import test_broker


class BrokerReviewTests(unittest.TestCase):
    def test_exec_cli_accepts_a_command(self):
        cli = parser().parse_args(['vault', 'get', '--reason', 'test', 'demo', '--exec', '/bin/true'])
        self.assertEqual(cli.command, ['/bin/true'])

    def test_incomplete_exec_is_refused_before_provider_access(self):
        from sasmode.broker import _request

        packet = b'{"v":3,"op":"exec","reason":"demo","item":"item","field":"password"}'
        with self.assertRaises(ValueError):
            _request(packet)

    def test_outside_approved_foreground_session_is_not_admitted(self):
        from sasmode.broker import ReadPeer, LeaseRefused

        inspector = test_broker.Inspector()
        with socket.socket() as conn:
            peer = ReadPeer(conn, test_broker._UID, inspector)
            peer.ident = inspector.identify(conn)
            peer.session = (inspector.group.splitlines()[0][3:], 11, 19)
            for terminal in ((11, 19, 3, 4), (12, 19, 4, 4)):
                with self.subTest(terminal=terminal):
                    inspector.terminal = lambda pid: terminal
                    with self.assertRaises(LeaseRefused):
                        peer.verify()

    def test_unresolved_selector_is_never_audit_metadata(self):
        from sasmode.broker import Broker

        records = []
        broker = Broker(None, SimpleNamespace(record=records.append), None,
                        activation_id='fixture', uid=20001, vaults={}, default='', deadline=1)
        gate = Mock(peer=SimpleNamespace(unit='fixture.scope'))
        broker._read(gate, None, 'plain test marker', 'purpose', 'field', 'unknown', None)
        gate.send.assert_called_once_with(None, read_wire.ERROR_TAG, b'unknown_vault')
        self.assertEqual([(event.item, event.outcome) for event in records],
                         [('', 'started'), ('', 'unknown_vault')])


class RuntimeReviewTests(unittest.TestCase):
    def test_script_provider_refused_without_execution(self):
        data = b'#!/bin/sh\n# fixture only\n'
        with tempfile.TemporaryDirectory(dir='.') as work:
            path = Path(work) / 'provider'
            path.write_bytes(data)
            path.chmod(0o500)
            original = os.fstat
            def owned(fd):
                meta = original(fd)
                return SimpleNamespace(st_uid=0, st_mode=meta.st_mode)
            with (patch('sasmode.providers.runtime.open_root_directory', side_effect=lambda p: os.open(p, os.O_RDONLY)),
                  patch('sasmode.providers.runtime.os.fstat', side_effect=owned)):
                try:
                    fd = _pinned_executable(str(path), hashlib.sha256(data).hexdigest())
                except OSError as exc:
                    self.assertIn('ELF', str(exc))
                else:
                    os.close(fd)
                    self.fail('a script was accepted as a pinned provider')

    def test_recovery_is_a_public_terminal_command(self):
        self.assertEqual(parser().parse_args(['sas', 'recover']).sas_action, 'recover')

    def test_pcr_change_refuses_before_decrypting_the_sealed_share(self):
        blob = b'benign sealed fixture'
        pin = hashlib.sha256(blob).digest()
        site = config.loads('schema=1\n[site]\nname="fixture"\n[sas]\ntpm_pcrs="7+14"\n')
        with config.using(site), patch.object(SystemdTPM, '_run', return_value=b'x' * 32) as decrypt:
            from inspect import signature
            from sasmode.envelope import EnvelopeError

            # On the original interface, the sealed pin was the only binding.
            params = signature(SystemdTPM.from_site).parameters
            policy = {'enrolled_pcrs': (7,)} if 'enrolled_pcrs' in params else {}
            with self.assertRaises(EnvelopeError):
                SystemdTPM.from_site(pin, **policy).unseal_blob(blob)
            decrypt.assert_not_called()

    def test_disconnected_activation_cannot_publish_readiness(self):
        with tempfile.TemporaryDirectory(dir='.') as work, contextlib.ExitStack() as stack:
            cli, srv = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(srv)
            cli.close()
            stack.enter_context(patch.object(paths, 'SAS_RUN_DIR', work))
            announce = stack.enter_context(patch.object(events, 'publish'))
            ready = stack.enter_context(patch.object(service, 'ready'))
            lease = SimpleNamespace(refresh=Mock(return_value=True))
            with self.assertRaises(OSError):
                vault_lease._serve_reads(SimpleNamespace(active=lambda: True), lease, None, None, srv)
            announce.assert_not_called()
            ready.assert_not_called()
            lease.refresh.assert_not_called()
            self.assertFalse((Path(work) / vault_lease._COMMITTED).exists())
