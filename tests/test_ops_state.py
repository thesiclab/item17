"""Offline tests of the ops socket, live tiers and durable runner."""
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from adapt import ops, ops_protocol, ops_verbs
from adapt.ops_base import Plan, Refusal
from adapt.ops_state import Service
from cli.ops_door import build
from common import approve_canon as canon, config, door, tiers
from common.log import Log

REPO = Path(__file__).resolve().parents[1]
SITE = '''schema = 1
[site]
name = "fixture"
prefix = "demo"
[ops]
enabled = true
callers = { worker = "agent", requester = "requester" }
'''


class OpsState(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the root service's umask, whatever the developer's
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.site = config.loads(SITE)
        self.now = 1704067200
        self.revision = 0
        self.ran = []
        self.alerts = []
        self.park = Mock()
        self.park.status.return_value = {'state': 'granted'}
        self.park.use.return_value = {'ok': True}
        self.park.park.side_effect = self.park_reply
        self.users = {20001: 'worker', 20002: 'requester'}
        self.service = Service(self.park, self.root, os.getuid(), site=self.site, clock=lambda: self.now,
                               prepare=self.prepare, caller_uids=lambda: self.users, alert=self.alerts.append,
                               journal=Log('demo-ops', io.StringIO()))
        self.store = self.service.store
        for path in (self.store.state, *(self.store.state / n for n in ('requests', 'results')),
                     self.store.payloads, self.store.secrets, self.store.path('OPS_LOG'),
                     self.service.approval_state / 'exec'):
            path.mkdir(parents=True, mode=0o700, exist_ok=True)
        install = self.store.path('INSTALL_LOCK')
        install.parent.mkdir(mode=0o755)
        install.parent.chmod(0o755)
        for path in (install, self.store.state / 'lock', self.store.state / 'runner.lock'):
            path.touch(mode=0o600)
        self.tier_path = self.store.path('TIERS')
        self.tier_path.parent.mkdir(parents=True)
        templates = REPO / 'templates/approve'
        self.policy = tiers.seed(json.loads((templates / 'tiers-catalog.json').read_text()),
                                 json.loads((templates / 'tiers-answers.json').read_text()))
        self.set_tier('root-delete-root-files', 'touch')
        self.expiry = self.enter_patch(patch('adapt.ops_system.expire_temp_rules'))

    def enter_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def set_tier(self, row, tier):
        entry = tiers.row(self.policy, row)
        if tier is None:
            self.policy['rows'].remove(entry)
        else:
            entry['tier'] = tier
        self.tier_path.write_bytes(tiers.dumps(self.policy))

    def park_reply(self, name, rows, digest, summary):
        rid = f'q20240101000000-{self.park.park.call_count:08x}'
        row = tiers.row(self.policy, rows[0])
        if row and row['tier'] == 'free':
            return {'verdict': 'run', 'tier': 'free'}
        tier = 'window' if row and row['tier'] == 'window' else 'touch'
        return {'verdict': 'park', 'tier': tier, 'request': rid, 'reason': 'approval_needed'}

    def prepare(self, ctx, verb, args, body):
        rows = {'rm-data': 'root-delete-root-files', 'host-facts': 'root-reads', 'disk': 'root-disks',
                'cred-decrypt': 'root-cred-decrypt', 'cred-seal': 'root-cred-seal'}

        def execute():
            if verb == 'rm-data':
                self.assertEqual(self.store.request(ctx.request)['state'], 'running')
                with self.assertRaises(BlockingIOError), self.store.lock('install'):
                    pass
            self.ran.append((verb, ctx.request))
            return 0, b'checked\n', b''

        return Plan([rows[verb]], {'revision': self.revision}, ['Check the fixture'], execute, verb == 'rm-data')

    def call(self, verb, *args, uid=20001, body=b''):
        with self.service.context(self.users[uid], uid, 42) as ctx:
            return self.service.call(ctx, verb, list(args), body)

    def parked(self, verb='rm-data', **kw):
        msg, code, _, _ = self.call(verb, **kw)
        self.assertEqual(code, 75)
        return msg['request']

    def test_free_asks_approval_and_fails_closed_and_invalid_tiers_refuse(self):
        self.set_tier('root-reads', 'free')
        self.assertEqual(self.call('host-facts')[1:], (0, b'checked\n', b''))
        self.park.park.assert_called_once()
        self.park.park.side_effect = door.ParkUnavailable('offline')
        with self.assertRaises(Refusal) as error:
            self.call('host-facts')
        self.assertEqual((error.exception.code, error.exception.reason), (69, 'park_unavailable'))
        self.park.park.side_effect = None
        self.park.park.return_value = {'verdict': 'refused', 'reason': 'denied'}
        with self.assertRaises(Refusal) as error:
            self.call('host-facts')
        self.assertEqual((error.exception.code, error.exception.reason), (77, 'denied'))
        self.assertEqual([v for v, _ in self.ran], ['host-facts'])
        self.tier_path.write_bytes(b'bad tiers')
        with self.assertRaises(Refusal) as error:
            self.call('status')
        self.assertEqual(error.exception.reason, 'tiers_unreadable')

    def test_use_is_bound_and_attempted_once_under_install_lock(self):
        rid = self.parked()
        bound = self.park.park.call_args.args[2]
        with self.store.lock('install'):
            self.service.tick()
        self.park.use.assert_not_called()

        def use(request, digest):
            self.assertEqual((request, digest), (rid, bound))
            self.assertEqual(self.store.request(rid)['state'], 'running')
            return {'ok': True}

        self.park.use.side_effect = use
        self.service.tick()
        self.service.tick()
        self.assertEqual(self.ran, [('rm-data', rid)])
        self.park.use.assert_called_once()
        self.assertEqual(self.call('result', rid)[1:], (0, b'checked\n', b''))

    def test_changed_facts_changed_tier_and_reassigned_caller_never_spend(self):
        stale = self.parked()
        self.revision += 1
        self.service.tick()
        moved = self.parked()
        self.set_tier('root-delete-root-files', 'window')
        self.service.tick()
        removed = self.parked()
        self.users[20001] = 'other'
        self.service.tick()
        self.assertEqual([self.store.request(rid)['state'] for rid in (stale, moved, removed)],
                         ['stale', 'stale', 'refused'])
        self.assertEqual(self.ran, [])
        self.park.use.assert_not_called()

    def test_expiry_missing_payload_and_startup_unknown(self):
        running, lost, expired = (self.parked() for _ in range(3))
        record = self.store.request(running)
        self.store.save(dict(record, state='running'))
        self.store.file('payload', lost).unlink()
        deadline = self.store.request(expired)['not_after']
        self.park.status.return_value = {'state': 'parked'}
        self.service.tick(startup=True)
        self.assertEqual(self.store.request(running)['state'], 'unknown')
        self.assertEqual(self.store.request(lost)['note'], 'payload lost at reboot')
        self.now = deadline - 1
        self.service.tick()
        self.assertTrue(self.store.file('payload', expired).exists())
        self.now = deadline
        self.service.tick()
        self.assertEqual(self.store.request(expired)['state'], 'expired')
        self.assertFalse(self.store.file('payload', expired).exists())
        self.park.use.assert_not_called()
        self.assertEqual(self.alerts, [{'ops_unknown_state': 1}])

    def test_ambiguous_use_is_not_repeated_and_approval_outage_is_69(self):
        rid = self.parked()
        self.park.use.side_effect = door.ParkUnavailable('lost reply')
        self.service.tick()
        self.service.tick(startup=True)
        self.park.use.assert_called_once()
        self.assertEqual(self.ran, [])
        self.assertEqual(self.store.request(rid)['state'], 'refused')
        self.park.park.side_effect = door.ParkUnavailable('offline')
        with self.assertRaises(Refusal) as error:
            self.call('rm-data')
        self.assertEqual(error.exception.code, 69)

    def test_requester_disk_requires_touch_and_cannot_access_other_requests(self):
        self.set_tier('root-disks', 'window')
        self.park.park.side_effect = None
        self.park.park.return_value = {'verdict': 'park', 'tier': 'touch', 'reason': 'fixed_row',
                                       'request': 'q20240101000000-00000001'}
        rid = self.parked('disk', uid=20002)
        self.assertEqual(self.park.park.call_args.args[1], ['root-disks', 'root-requester-disk'])
        for verb in ('status', 'cancel', 'result'):
            for request in (rid, 'q20240101000000-000000ff'):
                with self.assertRaises(Refusal) as error:
                    self.call(verb, request)
                self.assertEqual(error.exception.reason, 'not_eligible')
        self.assertEqual(self.call('cancel', rid, uid=20002)[2], b'cancelled\n')
        self.park.cancel.assert_called_once_with(rid)
        self.assertFalse(self.store.file('payload', rid).exists())
        self.assertNotIn(rid.encode(), self.call('history')[2])

    def test_closed_local_window_refuses_after_the_gate_says_run(self):
        self.set_tier('root-delete-root-files', 'window')
        self.park.park.side_effect = None
        self.park.park.return_value = {'verdict': 'run', 'tier': 'window'}
        with self.assertRaises(Refusal) as error:
            self.call('rm-data')
        self.assertEqual(error.exception.reason, 'window_closed')
        self.assertEqual(self.ran, [])

    def test_missing_row_and_one_shot_result(self):
        self.set_tier('root-cred-decrypt', None)
        self.park.park.side_effect = None
        self.park.park.return_value = {'verdict': 'park', 'tier': 'touch', 'reason': 'not_in_catalog',
                                       'request': 'q20240101000000-00000001'}
        rid = self.parked('cred-decrypt')
        self.service.tick()
        self.assertEqual(self.call('result', rid)[2], b'checked\n')
        with self.assertRaises(Refusal) as error:
            self.call('result', rid)
        self.assertEqual(error.exception.reason, 'gone')
        records = [canon.parse_canonical(line[:-1]) for line in self.service.audit.read(uid=20001, n=30)]
        self.assertTrue(any(r['verb'] == 'cred-decrypt' and r['verdict'] == 'run' for r in records))
        self.assertTrue(all(r['out_sha256'] is None for r in records))

    def test_peer_table_comes_from_config_and_cannot_be_overridden_on_wire(self):
        lookup = {'worker': 20001, 'requester': 20002, 'demo-ops': 901}
        self.service.caller_uids = lambda: ops_verbs.caller_uids(
            self.site, lambda name: SimpleNamespace(pw_uid=lookup[name]))
        for uid, fields, expected in ((20001, {}, 0), (20002, {}, 0), (20002, {'table': 'agent'}, 64),
                                       (9999, {}, 70)):
            with self.subTest(uid=uid, fields=fields):
                client, server = socket.socketpair()
                with client, server:
                    client.sendall(canon.canonical(dict(v=1, verb='verbs', argv=[], stdin_len=0, **fields)) + b'\n')
                    client.shutdown(socket.SHUT_WR)
                    inspector = Mock()
                    inspector.identify.return_value = SimpleNamespace(uid=uid, pid=42, pidfd=None)
                    inspector.cgroup_unit_pinned.return_value = None
                    self.assertEqual(ops.serve_one(server, self.service, inspector=inspector), expected)
                    with client.makefile('rb') as source:
                        out, err = io.BytesIO(), io.BytesIO()
                        self.assertEqual(ops_protocol.receive(source, out, err, 'ops'), expected)
                    if expected == 0:
                        table = json.loads(out.getvalue())
                        self.assertIn('disk', table)
                        self.assertEqual('host-facts' in table, uid == 20001)
        self.assertEqual(self.alerts, [{'ops_not_caller': 1}])

    def test_installer_simulates_and_undo_removes_only_the_rendered_files(self):
        fixture = self.root / 'simulation'
        fixture.mkdir()
        bundle = Path(build(self.site, REPO).write(str(self.root / 'build')))
        env = dict(os.environ, ROOT=str(fixture), SIMULATE='1')

        def run(script):
            result = subprocess.run(['bash', str(script), '--yes'], env=env, capture_output=True, text=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        run(bundle / 'run.sh')
        unit = fixture / 'etc/systemd/system/demo-ops.socket'
        self.assertIn('ListenStream=/run/demo-ops/ops.sock', unit.read_text())
        self.assertIn('ExecStart=/usr/bin/python3 -IB /usr/local/lib/demo-fw/adapt/ops.py runner',
                      unit.with_name('demo-ops-runner.service').read_text())
        undo, = fixture.rglob('undo-install-ops-*.sh')
        run(undo)
        self.assertFalse(unit.exists())
        self.assertTrue(undo.is_file())
