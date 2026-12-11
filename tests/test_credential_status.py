import json
import multiprocessing
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from cli import credential_status as installer
from client.credential_status import observation, provider, serve
from common import config


class CredentialStatus(unittest.TestCase):
    def test_one_sample_per_connection_including_failure(self):
        with tempfile.TemporaryDirectory() as root, socket.socket(socket.AF_UNIX) as listener:
            endpoint = root + '/status.sock'
            listener.bind(endpoint)
            listener.listen()
            def samples():
                yield {'mode': 'active', 'seconds_left': 7, 'valid_for_ms': 1000}
                yield None
                yield {'mode': 'locked', 'seconds_left': None, 'valid_for_ms': 1000}
                time.sleep(10)  # The reader's sample deadline interrupts a stuck adapter.
                raise OSError('authority unavailable')
            process = multiprocessing.get_context('fork').Process(target=serve, args=(listener, samples().__next__))
            process.start()
            try:
                for expected in [('active', 7), None, ('locked', None), None]:
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(1)
                        client.connect(endpoint)
                        # Do not send anything, including EOF. A request-reading service hangs here.
                        with client.makefile('rb') as stream:
                            wire = stream.read(257)
                        if expected is None:
                            self.assertEqual(wire, b'')
                        else:
                            data = json.loads(wire)
                            self.assertEqual((data['mode'], data['seconds_left']), expected)
                            self.assertTrue(0 < data['valid_for_ms'] <= 1000)
            finally:
                process.terminate()
                process.join(2)

    def test_expiry_during_sampling_and_bad_countdowns_make_no_claim(self):
        with patch('time.clock_gettime_ns', side_effect=[0, 60_000_000]):
            self.assertIsNone(observation(lambda: {'mode': 'active', 'seconds_left': 1, 'valid_for_ms': 60}))
        for mode, remaining in [('locked', 1), ('active', True), ('active', 0), ('active', 86401), ('other', None)]:
            self.assertIsNone(observation(lambda: {'mode': mode, 'seconds_left': remaining, 'valid_for_ms': 1000}))

    def test_fresh_reader_has_no_authority_until_operator_supplies_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'provider.py'
            self.assertIsNone(observation(provider(str(path))))
            path.write_text("def read_observation(): return {'mode':'locked','seconds_left':None,'valid_for_ms':1000}\n")
            self.assertEqual(observation(provider(str(path)))['mode'], 'locked')

    def test_simulated_fresh_install_refusal_and_undo(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            root.mkdir()
            source = Path(tmp) / 'provider.py'
            source.write_text('def read_observation(): return None\n')
            bundle = installer.build(config.load(str(repo / 'examples/site.toml')), repo, source, 1001)
            dest = Path(bundle.write(str(Path(tmp) / 'out')))
            env = dict(os.environ, SIMULATE='1', ROOT=str(root))
            def run(path):
                return subprocess.run(['bash', path, '--yes'], env=env, text=True, capture_output=True)
            applied = run(dest / 'run.sh')
            self.assertEqual(applied.returncode, 0, applied.stdout + applied.stderr)
            unit = root / 'etc/systemd/system/trailcam-credential-status.socket'
            self.assertIn('SocketGroup=1001\n', unit.read_text())
            undo, = root.rglob('undo-*.sh')
            self.assertNotEqual(run(dest / 'run.sh').returncode, 0)
            original = unit.read_bytes()
            unit.write_text('different operator-owned unit')
            self.assertNotEqual(run(undo).returncode, 0)
            self.assertEqual(unit.read_text(), 'different operator-owned unit')
            unit.write_bytes(original)
            lib = root / installer.LIB.lstrip('/')
            previous = Path(tmp) / 'moved-lib'
            lib.rename(previous)
            lib.symlink_to(previous, target_is_directory=True)
            self.assertNotEqual(run(undo).returncode, 0)
            self.assertTrue((previous / 'provider.py').is_file())
            lib.unlink()
            previous.rename(lib)
            removed = run(undo)
            self.assertEqual(removed.returncode, 0, removed.stdout + removed.stderr)
            self.assertFalse(unit.exists())
            self.assertFalse((root / installer.LIB.lstrip('/')).exists())
