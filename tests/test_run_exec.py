from __future__ import annotations

import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from adapt import run_exec as rx, run_local, run_wire as wire
from common import approve_canon as canon, config, script_lint as lint, tiers, upgrade_verbs


PLAN = f'{wire.PLAN_BEGIN}\ninstall demo\n{wire.PLAN_END}\n'
NOW = 1787000000
REQUEST = 'q20260817120000-aaaaaaaa'


class FakeUnits:
    def __init__(self):
        self.calls = []
        self.sockets = []
        self.runner = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for server in self.sockets:
            server.close()

    def run_wait(self, unit, props, argv, timeout):
        self.calls.append(('plan', unit, props, argv))
        log = next(p.removeprefix('StandardOutput=append:') for p in props if p.startswith('StandardOutput=append:'))
        Path(log).write_text('ok loaded\n' + PLAN + rx.STOP)
        return 126

    def start(self, unit):
        self.calls.append(('watch', unit))
        run = unit.split('@')[1].removesuffix('.service')
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.runner.run_dir(run) / 'ctl.sock'))
        self.sockets.append(server)
        rx.atomic(self.runner.run_dir(run) / 'watch.ready', b'')
        return True

    def start_transient(self, unit, props, argv):
        self.calls.append(('apply', unit, props, argv))
        return True

    def show(self, unit):
        return {'ActiveState': 'active', 'Id': unit, 'Names': unit, 'LoadState': 'loaded'}

    def stop(self, unit):
        self.calls.append(('stop', unit))
        return True


class Runner(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the checks refuse group-writable trees
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = temp.name
        self.sysd = FakeUnits()
        self.addCleanup(self.sysd.__exit__)
        site = config.loads('schema = 1\n[site]\nname = "runner-test"\n[scripts]\nenabled = true\n')
        self.r = rx.Executor(site, base=self.tmp, sysd=self.sysd, owner=os.geteuid(), review_uid=os.geteuid(), clock=lambda: NOW)
        self.sysd.runner = self.r
        self.r.state.mkdir(parents=True, mode=0o700)
        gate = self.r.approve / 'gate'
        (gate / 'grants').mkdir(parents=True)
        gate.chmod(0o755)
        (gate / 'grants').chmod(0o755)
        (self.r.approve / 'exec').mkdir(mode=0o700)
        rx.atomic(self.r.approve / 'exec' / 'lock', b'')
        self.tpath = self.r.fs(self.r.names['TIERS'])
        self.tpath.parent.mkdir(parents=True, exist_ok=True)
        self.pub = self.r.fs(self.r.names['RUN_REVIEW_PUB'])
        (self.pub / 'bundles').mkdir(parents=True)
        (self.pub / 'reviews').mkdir()
        (self.r.fs(self.r.names['RUN_PUB']) / 'runs').mkdir(parents=True)
        self.r.fs(self.r.names['RUN_INSTALL_DIR']).mkdir(parents=True)
        self.write_tiers()

    def write_tiers(self, **changes):
        rows = []
        for verb, action in wire.ACTIONS.items():
            rows.append(dict(id=action, area='scripts', action=verb, what='reviewed scripts',
                             tier=changes.get(verb, wire.MINIMUM[verb]), set_by='operator', fixed=False,
                             count_14d=None, history=[]))
        rx.atomic(self.tpath, tiers.dumps({'v': 1, 'rows': sorted(rows, key=lambda r: r['id'])}), 0o644)

    def bundle(self):
        disk = {'script.sh': b'#!/bin/bash\nexit 126\n', 'undo.sh': b'#!/bin/bash\nexit 126\n'}
        meta = dict(v=1, host=self.r.site.name, author=self.r.site.operator, name='demo', kind='update',
                    prompts=1, run_max_s=120, wait_human_s=0, installs=[], generated=[], framework=None,
                    rerun_of=None, created=NOW, files=[dict(path=p, size=len(b), sha256=canon.sha256_hex(b), mode='0755')
                    for p, b in disk.items()])
        disk['bundle.json'] = canon.canonical(meta)
        bid = canon.sha256_hex(disk['bundle.json'])
        folder = self.pub / 'bundles' / bid
        lint.bind_snapshot(disk, folder)
        att = dict(v=1, bundle=bid, model='claude-review', family='claude', verdict='pass', risk='low', what=[],
                   findings=[], root_exec=[], plan_covers_installs=True, undo_reviewed=True, made=NOW,
                   lint=dict(version=lint.LINT_VERSION, ok=True, rules_failed=[]), fw_tar_sha256=None, fw_files=None,
                   fw_base_sha256=None, diff_sha256=None)
        rx.atomic(self.pub / 'reviews' / (bid + '.json'), canon.canonical(att), 0o644)
        return bid, folder

    def call(self, verb, **h):
        lines, rc = self.r.handle(dict(v=1, verb=verb, **h))
        return wire.parse_reply(('\n'.join(lines) + '\n').encode(), h.get('run')), rc

    def plan(self):
        bid, folder = self.bundle()
        run = upgrade_verbs.make_run_id(NOW, bid)
        reply, rc = self.call('plan', run=run, snapshot_dir=str(folder)[len(self.tmp):])
        self.assertEqual(rc, 0, reply)
        return run, wire.parse_plan(reply).facts, folder

    def grant(self, run, facts, verb='apply', **overrides):
        want = wire.binding(verb, facts | {'run': run}) if verb != 'keep' else wire.keep_binding(run)
        row = dict(v=1, request=REQUEST, action=wire.ACTIONS[verb], args_sha256=want, door='scripts',
                   granted=NOW - 5, used=NOW - 1, not_after=NOW + 300, by='desk', proof='desk') | overrides
        self.r.put(self.r.approve / 'gate' / 'grants' / (REQUEST + '.json'), row, 0o644)

    def test_proof_bound_to_private_plan_and_durably_spent(self):
        run, facts, folder = self.plan()
        (folder / 'script.sh').write_bytes(b'user replacement')
        rec = self.r.record(run)
        self.grant(run, facts, used=None)
        self.assertEqual(self.call('apply', run=run, request=REQUEST)[0].outcome, 'refused')
        self.grant(run, facts, args_sha256='0' * 64)
        self.assertEqual(self.call('apply', run=run, request=REQUEST)[0].outcome, 'refused')
        self.assertEqual([c[0] for c in self.sysd.calls], ['plan'])
        self.grant(run, facts)
        self.assertEqual(self.call('apply', run=run, request=REQUEST)[0].outcome, 'started')
        self.assertNotEqual((self.r.run_dir(run) / 'b' / 'script.sh').read_bytes(), b'user replacement')
        with self.assertRaisesRegex(rx.Refuse, 'already started'):
            self.r._authorize('apply', rec, REQUEST)
        started = [c for c in self.sysd.calls if c[0] == 'apply'][0]
        self.assertIn('PrivateNetwork=yes', started[2])
        self.assertTrue(any(p.startswith('BindReadOnlyPaths=') and ':/run/bundle' in p for p in started[2]))
        self.assertTrue(any(p.endswith(':/run/script-ctl/sock') for p in started[2]))
        self.assertNotIn('ReadWritePaths=/etc', started[2])

    def test_lockup_and_fixed_minimum_refuse(self):
        run, facts, _ = self.plan()
        self.write_tiers(apply='free')
        self.assertEqual(self.call('apply', run=run, request=None)[0].outcome, 'refused')
        self.grant(run, facts)
        self.r.put(self.r.approve / 'gate' / 'lockup.json', dict(v=1, at=NOW - 5, by='operator'), 0o644)
        self.assertEqual(self.call('apply', run=run, request=REQUEST)[0].outcome, 'refused')
        self.assertEqual([c[0] for c in self.sysd.calls], ['plan'])

    def test_window_and_touch_keep_not_inherited_from_adapter(self):
        run, facts, _ = self.plan()
        rec = self.r.record(run)
        with self.assertRaisesRegex(rx.Refuse, 'window is closed'):
            self.r._authorize('undo', rec, None)
        window = dict(v=1, opened=NOW-2, not_after=NOW+180, by='desk', proof='desk', request=REQUEST,
                      record_b64u=canon.b64u_encode(canon.canonical(dict(kind='window-open', request=REQUEST))),
                      credential_id='transport')
        self.r.put(self.r.approve / 'gate' / 'window.json', window, 0o644)
        self.r._authorize('undo', rec, None)
        rec['state'] = 'test_failed'
        self.r.save(rec)
        self.r.set_marker('blocked', {'run': run})
        self.write_tiers(keep='touch')
        self.assertEqual(self.call('keep', run=run, request=None)[0].outcome, 'refused')
        self.grant(run, facts, verb='keep')
        self.assertEqual(self.call('keep', run=run, request=REQUEST)[0].outcome, 'ok')
        self.assertIsNone(self.r.marker('blocked'))

    def test_failed_test_blocks_and_saves_only_the_bound_reviewed_undo(self):
        run, facts, folder = self.plan()
        self.grant(run, facts)
        self.assertEqual(self.call('apply', run=run, request=REQUEST)[0].outcome, 'started')
        rd = self.r.run_dir(run)
        staged = rd / 'stage' / f'undo-demo-{run}'
        rx.atomic(staged.with_suffix('.sh'), (folder / 'undo.sh').read_bytes(), 0o700)
        rx.atomic(staged.with_suffix('.env'), b'UNDO_FOO=bar\n')
        rec = self.r.record(run)
        _, meta = self.r._validate_copy(rec)
        result = f'RESULT {run} test-failed-stopped test=fail undo=manual\n'
        final = self.r.finish(rec, meta, {'ExecMainCode': '1', 'ExecMainStatus': '5'}, PLAN + rx.PROMPT + result, 'yes')
        self.assertEqual(final['state'], 'test_failed')
        status = wire.parse_status(self.call('status', run=run, offset=0)[0], 0)
        self.assertEqual(status['blocked'], run)
        self.assertEqual(status['undo'], canon.sha256_hex((folder / 'undo.sh').read_bytes()))
        pending = self.call('undo_plan', orig=run)[0]
        self.assertEqual(wire.parse_plan(pending).facts['orig'], run)
        # A different saved environment is not a basis for a newly prepared undo.
        rx.atomic(rd / 'undo' / 'undo.env', b'UNDO_FOO=changed\n')
        self.assertEqual(self.call('undo_plan', orig=run)[0].outcome, 'refused')

    def test_protected_drift_latches_even_with_successful_result(self):
        run, facts, _ = self.plan()
        self.grant(run, facts)
        self.assertEqual(self.call('apply', run=run, request=REQUEST)[0].outcome, 'started')
        self.r.fs('/etc/passwd').write_text('changed\n')
        text = PLAN + rx.PROMPT + f'\nRESULT {run} ok test=skip undo=none\n'
        rec = self.r.record(run)
        _, meta = self.r._validate_copy(rec)
        self.r.finish(rec, meta, {'ExecMainCode': '1', 'ExecMainStatus': '0'}, text, 'yes')
        self.assertEqual(self.r.record(run)['state'], 'violation')
        self.assertEqual(self.r.marker('latched'), {'run': run, 'reason': 'protected_changed'})
        self.assertIsNone(self.r.record(run)['saved_undo'])


class Protocol(unittest.TestCase):
    def roundtrip(self, expected_uid, payload):
        server, client = socket.socketpair()
        with server, client:
            seen = []

            def run():
                run_local.serve(server, expected_uid, lambda: self)

            def handle(h):
                seen.append(h)
                return [rx.result()], 0

            self.handle = handle
            thread = threading.Thread(target=run)
            thread.start()
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            client.settimeout(2)
            with client.makefile('rb') as fh:
                answer = wire.parse_reply(fh.read())
            thread.join(2)
            return seen, answer

    def test_closed_peer_and_exact_single_frame(self):
        payload = b'{"v":1,"verb":"test"}\n'
        seen, answer = self.roundtrip(os.geteuid() + 1, payload)
        self.assertEqual((seen, answer.outcome), ([], 'refused'))
        seen, answer = self.roundtrip(os.geteuid(), payload + b'body')
        self.assertEqual((seen, answer.outcome), ([], 'refused'))
        seen, answer = self.roundtrip(os.geteuid(), payload)
        self.assertEqual((seen, answer.outcome), ([dict(v=1, verb='test')], 'ok'))

    def test_drift_fail_lines_and_incomplete_block_withhold_confirmation(self):
        digest = canon.sha256_hex(PLAN.encode())
        self.assertEqual(rx.decide_answer(PLAN, digest), 'yes')
        self.assertEqual(rx.decide_answer('fail\tbroken\n' + PLAN, digest), 'checks_failed')
        self.assertEqual(rx.decide_answer(PLAN.replace('install', 'remove'), digest), 'plan_changed')
        self.assertEqual(rx.decide_answer(PLAN.rstrip('\n'), digest), 'plan_changed')
        self.assertEqual(rx.decide_answer(PLAN + PLAN, digest), 'plan_changed')
