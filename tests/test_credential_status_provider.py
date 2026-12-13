# SPDX-License-Identifier: Apache-2.0
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cli import credential_status, native
from client.credential_status import observation, provider


REPO = Path(__file__).resolve().parents[1]
PROVIDER = REPO / 'install/credential-status/provider.py'
SECOND = 1_000_000_000
NOW = 100 * SECOND
BOOT_ID = '01234567-89ab-cdef-0123-456789abcdef'


class SasLeaseTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory(dir=REPO)))
        self.lease = directory / 'status.json'
        boot_file = directory / 'boot-id'
        boot_file.write_text(BOOT_ID + '\n', encoding='ascii')
        self.read = provider(str(PROVIDER))
        self.enterContext(patch.dict(self.read.__globals__, BOOT_ID_PATH=boot_file))
        self.clock = self.enterContext(patch('time.clock_gettime_ns', return_value=NOW))
        # Emulate root ownership without needing root or trusting the checkout's ancestors.
        self.parents = self.enterContext(patch.object(Path, 'lstat', return_value=SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_uid=0)))
        fstat = os.fstat
        self.enterContext(patch.object(os, 'fstat', side_effect=lambda fd: SimpleNamespace(
            st_mode=fstat(fd).st_mode, st_uid=0)))

    def lease_text(self, **changes):
        record = dict(schema_version=2, boot_id=BOOT_ID, generation=1, mode='sas',
                      heartbeat=NOW - SECOND, deadline=NOW + 8 * SECOND)
        return json.dumps(record | changes)

    def sample(self):
        return observation(lambda: self.read(self.lease))

    def assert_locked(self):
        result = self.sample()
        self.assertEqual(result, {'mode': 'locked', 'seconds_left': None, 'valid_for_ms': 5000})

    def test_no_lease_is_locked(self):
        self.assert_locked()

    def test_active_lease_caps_reply_at_expiry_and_is_reread(self):
        self.lease.write_text(self.lease_text(deadline=NOW + SECOND + 250_000_000))
        self.assertEqual(self.sample(), {'mode': 'active', 'seconds_left': 2, 'valid_for_ms': 1250})
        self.lease.unlink()
        self.assert_locked()

    def test_lease_expires_at_boottime_deadline(self):
        self.lease.write_text(self.lease_text(deadline=NOW + SECOND))
        self.clock.return_value += SECOND
        self.assert_locked()

    def test_malformed_or_unverified_lease_is_locked(self):
        for text in ('not JSON', self.lease_text()[:-1] + ', "mode":"sas"}',
                     self.lease_text(schema_version=2.0), self.lease_text(generation=True),
                     self.lease_text(boot_id='00000000-0000-0000-0000-000000000000'),
                     self.lease_text(heartbeat=NOW - 30 * SECOND), self.lease_text(heartbeat=NOW + 1),
                     self.lease_text(mode='item32', deadline=None)):
            with self.subTest(text=text):
                self.lease.write_text(text)
                self.assert_locked()

    def test_unreadable_lease_is_locked(self):
        self.lease.write_text(self.lease_text())
        with patch.object(os, 'open', side_effect=PermissionError):
            self.assert_locked()

    def test_untrusted_lease_is_locked(self):
        self.lease.write_text(self.lease_text())
        self.lease.chmod(0o664)
        self.assert_locked()
        self.lease.chmod(0o644)
        with patch.object(self.parents.return_value, 'st_uid', 2222):
            self.assert_locked()
        original = self.lease.with_suffix('.original')
        self.lease.rename(original)
        self.lease.symlink_to(original)
        self.assert_locked()


class NativeStatusStageTests(unittest.TestCase):
    def test_stage_socket_uses_explicit_operators_primary_group(self):
        users = {'agent': SimpleNamespace(pw_uid=2101, pw_gid=3102)}
        groups = {3102: SimpleNamespace(gr_name='operator-primary')}
        self.enterContext(patch.object(native.pwd, 'getpwnam', side_effect=users.__getitem__))
        self.enterContext(patch.object(native.grp, 'getgrgid', side_effect=groups.__getitem__))
        self.enterContext(patch.object(native, 'read_gateway', return_value=b'test gateway payload'))
        self.enterContext(patch.dict(os.environ, SUDO_UID='9999', SUDO_GID='9998'))
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=REPO)))

        def stage(bundle, root, simulate, lock_fd):
            dest = Path(bundle.write(str(root)))
            status_unit = dest / 'payload/etc/systemd/system/trailcam-credential-status.socket'
            self.assertIn('SocketGroup=3102\nSocketMode=0660\n', status_unit.read_text())
            staged_provider = dest / 'payload' / credential_status.LIB.lstrip('/') / 'provider.py'
            read = provider(str(staged_provider))
            self.assertEqual(read.__globals__['LEASE_PATH'], Path('/srv/pub/trailcam-mode/status.json'))
            result = subprocess.run(['bash', str(dest / 'run.sh')], input='n\n', text=True,
                                    capture_output=True, timeout=5,
                                    env=dict(native.ENV, SIMULATE='1', ROOT=str(root)))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('Enable the socket for agent (primary group 3102).', result.stdout)
            return result.returncode

        with patch.object(native, 'run_bundle', side_effect=stage):
            self.assertEqual(native.main(['install', '--operator', 'agent', '--gateway', 'gateway',
                                          '--simulate', '--root', str(root)], repo=REPO), 0)
