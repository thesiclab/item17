import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from adapt import upgrade
from common import approve_canon as canon, door
from common.config import site
from install import render
from tests.helpers import quiet_log

NOW = 1893456000  # Tuesday, 00:00 UTC
Q = 'q20300101000000-01234567'


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = Path(__file__).resolve().parents[1] / 'examples/upgrade/config.json'
        self.cfg = json.loads(render.fill(path.read_text(), site(), str(path)))
        for name in ('proposals_dir', 'reports_dir'):
            folder = self.root / name
            folder.mkdir()
            self.cfg[name] = str(folder)
        self.creds = self.root / 'creds'
        self.creds.mkdir()
        self.state = self.root / 'state'
        self.state.mkdir()
        self.cfg['known_hosts'] = str(self.root / 'known_hosts')
        Path(self.cfg['known_hosts']).touch()
        self.cfg['hosts']['host2']['gate'] = True
        for host in self.cfg['hosts']:
            (self.creds / ('gate-key-' + host)).touch()
        self.now = NOW
        self.api = Mock()
        self.api.park.return_value = {'verdict': 'park', 'tier': 'touch', 'request': Q, 'link': 'https://example.com/approve'}
        self.api.status.return_value = {'state': 'granted'}
        self.api.use.return_value = {'ok': True}
        self.sender = Mock()
        self.sender.send_message.side_effect = iter(range(1, 100))
        self.run = Mock(side_effect=self.gate)
        self.adapter = self.restart()

    def restart(self):
        return upgrade.Adapter(upgrade.validate_config(self.cfg, 'i17'), self.state, self.creds, 'i17', self.sender,
                               api=self.api, run=self.run, now=lambda: self.now, owners=(os.getuid(), os.getuid()),
                               log=quiet_log('upgrade'))

    def gate(self, argv, **kwargs):
        _, rid, pkg, *_ = argv[-1].split()
        if pkg == 'broken-tool':
            return SimpleNamespace(returncode=2, stdout=f'RESULT {rid} failed test=skip undo=none\n', stderr='')
        return SimpleNamespace(returncode=0, stdout=f'RESULT {rid} ok test=pass undo=none\n', stderr='')

    def add(self, host='host1', package='example-tool', proposed=None, reported=None):
        report_id = canon.sha256_hex(f'{host}/{package}'.encode())
        report = {'id': report_id, 'item': package, 'hosts': [host], 'apt_package': package,
                  'from': '1.0', 'to': '2.0', 'risk': 'low', 'could_fail': [{'what': 'Warm\x1b restart'},
                  {'what': '-----BEGIN PRIVATE KEY-----'}, {'what': 'May need a reboot'}]}
        report.update(reported or {})
        report_path = Path(self.cfg['reports_dir']) / (report_id + '.json')
        data = canon.canonical(report)
        report_path.write_bytes(data)
        p = {'v': 1, 'item': package, 'label': package, 'host': host, 'tier': 1, 'verb': 'apt-upgrade',
             'args': [package, '2.0'], 'test': None, 'from': '1.0', 'to': '2.0', 'report': report_id,
             'report_sha256': canon.sha256_hex(data), 'risk': 'low', 'created': NOW - 60, 'not_after': NOW + 3600,
             'line': None, 'page': str(report_path.with_suffix('.html'))}
        p.update(proposed or {})
        data = canon.canonical(p)
        pid = canon.sha256_hex(data)
        (Path(self.cfg['proposals_dir']) / (pid + '.json')).write_bytes(data)
        return pid, report_path

    def records(self):
        return {r['proposal']: r for f in (self.state / 'runs').glob('*.json') for r in [json.loads(f.read_bytes())]}

    def test_one_grant_key_per_host_and_failure_isolated(self):
        bad, _ = self.add(package='broken-tool')
        # Select one following proposal by digest, the order a producer encounters in a scan.
        for i in range(100):
            after, _ = self.add(package=f'other-tool-{i}')
            if after > bad:
                break
            (Path(self.cfg['proposals_dir']) / (after + '.json')).unlink()
        else:
            self.fail('no later proposal')
        other, _ = self.add('host2')
        self.adapter.scan()
        self.api.park.assert_called_once()
        self.run.assert_not_called()
        self.assertEqual(len(self.adapter.state['batches'][Q]['ids']), 3)
        self.adapter = self.restart()
        self.adapter.tick()
        self.restart().tick()
        self.api.use.assert_called_once_with(Q, self.api.park.call_args.args[2])
        r = self.records()
        self.assertEqual((r[bad]['state'], r[after]['state'], r[other]['state']), ('error', 'not_run', 'done'))
        self.assertEqual(self.run.call_count, 2)
        for call in self.run.call_args_list:
            argv = call.args[0]
            key = 'gate-key-host1' if argv[-2] == '192.0.2.10' else 'gate-key-host2'
            self.assertEqual(argv[argv.index('-i') + 1], str(self.creds / key))
            self.assertIn('StrictHostKeyChecking=yes', argv)
        msgs = self.sender.send_message.call_args_list
        self.assertEqual(sorted(c.kwargs['reply_to'] for c in msgs[3:]), [1, 2, 3])
        self.assertIn('Warm  restart', msgs[0].args[0])
        self.assertNotIn('PRIVATE KEY', msgs[0].args[0])
        self.assertTrue(all(f.stat().st_mode & 0o777 == 0o600 for f in (self.state / 'runs').glob('*.json')))

    def test_changed_report_expiration_and_blackout_refuse_dispatch(self):
        _, f = self.add()
        self.adapter.scan()
        self.cfg['windows']['refused'] = [{'days': ['tue'], 'from': '00:05', 'to': '01:00', 'why': 'blackout'}]
        self.adapter.tick()
        self.api.use.assert_not_called()
        self.cfg['windows']['refused'] = []
        f.write_bytes(b'{}')
        self.adapter.tick()
        self.assertNotIn(Q, self.adapter.state['batches'])
        self.add(package='fresh-tool')
        self.adapter.scan()
        self.now += 3600
        self.adapter.tick()
        self.api.use.assert_not_called()
        self.run.assert_not_called()

    def test_missing_identity_cannot_fill_the_batch(self):
        (self.creds / 'gate-key-host1').unlink()
        for i in range(upgrade.BATCH_MAX):
            self.add(package=f'example-tool-{i}')
        pid, _ = self.add('host2')
        self.adapter.scan()
        self.adapter.tick()
        self.assertEqual({key: r['state'] for key, r in self.records().items()}, {pid: 'done'})
        self.run.assert_called_once()

    def test_lost_spend_reply_never_replayed(self):
        pid, _ = self.add()
        self.adapter.scan()
        self.api.use.side_effect = door.ParkUnavailable('reply lost')
        self.adapter.tick()
        self.restart().tick()
        self.api.use.assert_called_once()
        self.run.assert_not_called()
        self.assertEqual(self.records()[pid]['state'], 'not_run')

    def test_timeout_leaves_unknown_result_without_retry(self):
        pid, _ = self.add()
        self.adapter.scan()
        self.run.side_effect = subprocess.TimeoutExpired('ssh', 1)
        self.adapter.tick()
        self.restart().tick()
        self.run.assert_called_once()
        self.assertEqual(self.records()[pid]['reason'], 'ssh timed out; outcome unknown')

    def test_denied_verb_wrong_package_and_weak_report_never_park(self):
        self.add(package='normal-tool', proposed={'args': ['normal-tool', '2.0;id']})
        self.add(package='other-tool', reported={'apt_package': 'different-tool'})
        self.add(package='weak-tool', reported={'risk': None})
        self.adapter.scan()
        self.api.park.assert_not_called()
        self.assertIn('Not approved for automatic execution',
                      self.sender.send_message.call_args.args[0])

    def test_non_touch_decision_never_spends(self):
        self.add()
        self.api.park.return_value = {'verdict': 'run', 'tier': 'free'}
        self.adapter.scan()
        self.adapter.tick()
        self.api.use.assert_not_called()
        self.run.assert_not_called()

    def test_config_rejects_unknown_keys_wrong_types_and_bad_window(self):
        for cfg, reason in [(dict(self.cfg, extra=True), 'config_keys'), (dict(self.cfg, chat_id=True), 'chat_id'),
                            (dict(self.cfg, topic='negative'), 'topic'),
                            (dict(self.cfg, report_url='http://example.com/{report}'), 'report_url'),
                            (dict(self.cfg, windows={'tz': 'UTC', 'refused': [
                                {'days': ['mon'], 'from': '15:00', 'to': '14:00', 'why': 'blackout'}]}), 'window_range')]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                upgrade.validate_config(cfg, 'i17')
