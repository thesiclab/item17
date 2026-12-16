"""The vault front (docs/vault.md): the door's policy on a real keep list, tier list and grant database, its two
providers against fake CLIs, the operator's client and the Sas masked runner."""

from __future__ import annotations

import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
import uuid
from unittest import mock

from adapt import sas_exec, vault_front, vault_policy as vp
from adapt.vault_door import SAS_ONLY, Caller, Service, Store
from adapt.vault_providers import Providers
from adapt.vault_types import Item, VaultError
from common import approve_canon as canon, config, tiers
from tests import TESTBOX_SITE
from tests.test_tiers import seeded

RID = 'q20261204101010-01234567'
VALUE = b'only-deliver-to-authorized-client'
OPERATOR_UID = 1001
SITE_EXTRA = '''
[vault]
vaults = { personal = "pass:P1", work = "op:W1" }
default = "work"

[sas]
vault_provider = "pass"
vaults = ["personal"]
provider_sha256 = "%s"
''' % ('a' * 64)


def vault_site():
    return config.loads(Path(TESTBOX_SITE).read_text() + SITE_EXTRA, TESTBOX_SITE)


class SiteCase(unittest.TestCase):
    def setUp(self):
        ctx = config.using(vault_site())
        ctx.__enter__()
        self.addCleanup(ctx.__exit__)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


class Door(SiteCase):
    def setUp(self):
        super().setUp()
        self.keep, self.tiers, self.cfg_file = self.root / 'keep', self.root / 'tiers', self.root / 'auth'
        self.guard = self.root / 'guard'
        self.guard.write_text('{"mode":"enforce","allow":["/a/*.scope"]}')
        doc = seeded()[0]
        self.tiers.write_bytes(tiers.dumps(doc))
        self.write_keep()
        self.auth = {'v': 1, 'key_provider': 'env',
                     'protected': [{'provider': 'op', 'vault_id': 'W1', 'item_id': 'login-key'}],
                     'retired': [{'provider': 'pass', 'vault_id': 'P1', 'item_id': 'old-key'}]}
        self.cfg_file.write_bytes(canon.canonical(self.auth))
        cfg, protected = vp.config_file(self.cfg_file, os.geteuid())
        self.p = Caller(OPERATOR_UID, 123, 'work.scope', '/a/work.scope', 'worker')
        self.gate, self.backend = mock.Mock(), mock.Mock()
        self.events, self.alerts = [], []
        self.svc = Service(cfg, protected, self.backend, Store(self.root / 'state'), mock.Mock(append=self.events.append),
                           gate=self.gate, keep_file=self.keep, tiers_file=self.tiers, guard_file=self.guard,
                           owner=os.geteuid(), alert=self.alerts.append, clock=lambda: 1000, self_uid=999,
                           operator_uid=OPERATOR_UID)
        self.sas = mock.Mock(return_value=True)
        skip = mock.patch.object(Service, '_skip_touch', return_value=False)
        skip.start()
        self.addCleanup(skip.stop)
        self.item = Item('op', 'W1', 'api-id', 'api key')
        self.backend.resolve.return_value = self.item
        self.backend.field.side_effect = lambda vault, item, field: 'fid-1'
        self.backend.read.return_value = VALUE
        self.gate.park.return_value = {'verdict': 'run', 'tier': 'free'}
        self.m = {'v': 1, 'op': 'read', 'vault': 'work', 'item': 'api key', 'field': 'credential', 'reason': 'test'}

    def write_keep(self, **row):
        entry = dict(vault='work', item='api key', item_id='api-id', fields=['fid-1'], row='vault-read',
                     deliver='pipe', needed_by='a test', decided='operator')
        entry.update(row)
        self.keep.write_bytes(canon.canonical({'v': 1, 'items': [entry]}))

    def ask(self, **fields):
        return self.svc.handle(self.p, dict(self.m, **fields), sas_peer=self.sas)

    def park(self, tier='window'):
        self.gate.park.return_value = {'verdict': 'park', 'tier': tier, 'request': RID}
        self.assertEqual(self.ask()[0], {'ok': False, 'parked': RID, 'tier': tier})
        return self.gate.park.call_args.args[2]

    def test_a_listed_read_in_sas_mode(self):
        self.assertEqual(self.ask(), ({'ok': True, 'bytes': len(VALUE)}, VALUE))
        self.assertEqual(self.gate.park.call_args.args[:2], ('vault', ['vault-read']))
        self.assertEqual(self.events[-1]['verdict'], 'run')

    def test_value_reads_are_sas_only_even_with_an_approved_grant(self):
        h = self.park()
        self.gate.status.return_value = {'state': 'granted'}
        for peer in (None, mock.Mock(return_value=False)):
            with self.subTest(peer=peer):
                reply = self.svc.handle(self.p, dict(self.m, request=RID), sas_peer=peer)
                self.assertEqual(reply, ({'ok': False, 'reason': 'sas_only', 'text': SAS_ONLY}, b''))
        self.gate.use.assert_not_called()
        self.assertEqual(self.ask(request=RID)[1], VALUE)  # the grant was never spent outside Sas Mode
        self.gate.use.assert_called_once_with(RID, h)

    def test_other_uids_and_unguarded_units_are_refused(self):
        self.assertEqual(self.svc.handle(Caller(1002, 1, 'w.scope', '/a/w.scope', 'x'), self.m)[0]['reason'],
                         'caller_refused')
        # outside Sas Mode the guard decides; a unit it does not allow is refused before anything else
        other = Caller(OPERATOR_UID, 1, 'w.scope', '/other/w.scope', 'x')
        self.assertEqual(self.svc.handle(other, dict(v=1, op='status'))[0]['reason'], 'caller_refused')
        self.guard.chmod(0o666)  # a writable policy fails closed
        self.assertEqual(self.svc.handle(self.p, dict(v=1, op='status'))[0]['reason'], 'caller_refused')
        self.backend.resolve.assert_not_called()

    def test_protected_items_are_never_exported(self):
        self.park()
        self.gate.status.return_value = {'state': 'granted'}
        for ident in (('op', 'W1', 'login-key'), ('pass', 'P1', 'old-key')):
            vault = 'work' if ident[0] == 'op' else 'personal'
            self.backend.resolve.return_value = Item(*ident, 'renamed')
            reply = self.ask(vault=vault, item='renamed', request=RID)
            self.assertEqual(reply, ({'ok': False, 'reason': 'not_exportable'}, b''))
        self.gate.use.assert_not_called()
        self.backend.read.assert_not_called()

    def test_unlisted_items_and_fields_are_refused_before_the_gate(self):
        self.backend.field.side_effect = lambda vault, item, field: 'other-field'
        self.assertEqual(self.ask()[0]['reason'], 'not_listed')
        self.backend.resolve.return_value = Item('op', 'W1', 'unlisted', 'x')
        self.assertEqual(self.ask()[0]['reason'], 'not_listed')
        self.gate.park.assert_not_called()

    def test_an_item_from_another_vault_is_bad_config(self):
        self.backend.resolve.return_value = Item('pass', 'P1', 'api-id', 'api key')
        self.assertEqual(self.ask()[0]['reason'], 'bad_config')

    def test_grant_binds_the_field_id(self):
        self.park()
        self.gate.status.return_value = {'state': 'granted'}
        self.write_keep(fields=['fid-1', 'fid-2'])
        self.backend.field.side_effect = lambda vault, item, field: 'fid-2'
        self.assertEqual(self.ask(request=RID)[0]['reason'], 'grant_mismatch')
        self.gate.use.assert_not_called()

    def test_door_only_items_need_a_touch(self):
        self.write_keep(deliver='door-only')
        self.gate.park.return_value = {'verdict': 'park', 'tier': 'window', 'request': RID}
        self.assertEqual(self.ask()[0]['reason'], 'not_eligible')
        self.gate.cancel.assert_called_once_with(RID)

    def test_a_parked_create_refuses_a_substituted_value(self):
        self.gate.park.return_value = {'verdict': 'park', 'tier': 'window', 'request': RID}
        message = dict(v=1, op='put', vault='work', title='fixture', reason='test', bytes=20)
        self.assertEqual(self.svc.handle(self.p, message, b'A' * 20)[0]['parked'], RID)
        self.assertEqual(self.svc.handle(self.p, dict(message, request=RID), b'B' * 20)[0]['reason'], 'grant_mismatch')
        self.backend.put.assert_not_called()

    def test_registry_change_needs_a_restart(self):
        digest = vp.digest(self.cfg_file, os.geteuid())
        self.svc.config_file, self.svc.config_digest = self.cfg_file, digest
        self.assertTrue(self.ask()[0]['ok'])
        original = self.cfg_file.read_bytes()
        self.cfg_file.write_bytes(canon.canonical(dict(self.auth, retired=[])))
        self.assertEqual(self.ask()[0]['reason'], 'restart_required')
        self.cfg_file.write_bytes(original)
        self.assertEqual(self.ask()[0]['reason'], 'restart_required')  # latched until a restart

    def test_a_parked_list_binds_the_provider_vault(self):
        self.gate.park.return_value = {'verdict': 'park', 'tier': 'window', 'request': RID}
        self.svc.handle(self.p, dict(v=1, op='list', vault='work', reason='r'))
        self.assertIn('W1', self.gate.park.call_args.args[3][0])

    def test_unknown_vault(self):
        self.assertEqual(self.ask(vault='nope')[0]['reason'], 'unknown_vault')

    def test_keep_check_reports_missing_once_a_day(self):
        checker = Caller(999, 5, 'x.service', f'/system.slice/{config.site().prefix}-vault-keep-check.service', 'c')
        self.backend.ids.return_value = set()
        self.assertEqual(self.svc.handle(checker, dict(v=1, op='keep-check'))[0], {'ok': True, 'bytes': 0, 'missing': 1})
        self.svc.handle(checker, dict(v=1, op='keep-check'))
        self.assertEqual(self.alerts.count({'keep_missing': 1}), 1)
        self.assertEqual(self.svc.handle(checker, self.m)[0]['reason'], 'caller_refused')

    def test_keep_list_refuses_rows_not_in_the_tier_list(self):
        self.write_keep(row='vault-keep-unknown')
        self.assertEqual(self.ask()[0]['reason'], 'bad_config')


def fake_cli(path, script):
    path.write_text('#!/bin/sh\n' + script)
    path.chmod(0o755)
    return str(path)


class Provider(SiteCase):
    def setUp(self):
        super().setUp()
        creds = self.root / 'creds'
        creds.mkdir()
        for name in ('vault-pass-token', 'vault-pass-key', 'vault-op-token'):
            (creds / name).write_text(f'{name}-secret\n')
        self.log = self.root / 'log'
        self.creds = creds

    def providers(self, *, op='', passcli=''):
        return Providers({'key_provider': 'env'}, self.root, self.creds,
                         pass_cli=fake_cli(self.root / 'pass-cli', passcli or 'exit 1\n'),
                         op=fake_cli(self.root / 'op', op or 'exit 1\n'), exe_owner=os.geteuid())

    def test_one_password_reads_by_field_id_and_puts_with_read_back(self):
        script = f'''echo "$OP_SERVICE_ACCOUNT_TOKEN $*" >>{self.log}
case "$1 $2" in
"item list") echo '[{{"id":"i1","title":"API key","vault":{{"id":"W1"}}}}]' ;;
"item get") echo '{{"id":"i1","vault":{{"id":"W1"}},"fields":[{{"id":"f1","label":"credential","value":"s3cret"}}]}}' ;;
*) exit 3 ;;
esac
'''
        prov = self.providers(op=script)
        item = prov.resolve('work', 'api key')
        self.assertEqual(item, Item('op', 'W1', 'i1', 'API key'))
        self.assertEqual(prov.field('work', item, 'credential'), 'f1')
        self.assertEqual(prov.read('work', item, 'f1', 'r'), b's3cret\n')
        self.assertIn('vault-op-token-secret item get i1 --vault W1', self.log.read_text())
        with self.assertRaises(VaultError) as e:
            prov.read('personal', item, 'f1', 'r')
        self.assertEqual(e.exception.reason, 'grant_mismatch')
        self.assertEqual(prov.list('work', 'r', exclude={('op', 'W1', 'i1')}), b'')
        with self.assertRaises(VaultError) as e:
            prov.put('work', 'API key', b'x' * 20, 'r')
        self.assertEqual(e.exception.reason, 'already_exists')

    def test_proton_pass_logs_in_once_and_reads_by_share_and_item_id(self):
        script = f'''echo "$PROTON_PASS_PERSONAL_ACCESS_TOKEN|$PROTON_PASS_ENCRYPTION_KEY|$*" >>{self.log}
case "$1" in
info) [ -e {self.root}/in ] || exit 1 ;;
login) touch {self.root}/in ;;
item) if [ "$2" = list ]; then echo '{{"items":[{{"id":"p1","share_id":"P1","title":"Mail"}}]}}'; else echo pw; fi ;;
esac
'''
        prov = self.providers(passcli=script)
        prov.startup()
        item = prov.resolve('personal', 'mail')
        self.assertEqual(prov.read('personal', item, 'password', 'r'), b'pw\n')
        lines = self.log.read_text().splitlines()
        self.assertEqual(lines[1], 'vault-pass-token-secret|vault-pass-key-secret|login')
        self.assertTrue(lines[-1].endswith('|item view --share-id P1 --item-id p1 --field password'))
        self.assertTrue(lines[-1].startswith('|'))  # the access token goes only to login
        self.assertTrue(prov.status()['pass'])

    def test_provider_errors_never_carry_secrets(self):
        prov = self.providers(op='echo "token ops_ABCDEFGHIJKLMNOP leaked" >&2; exit 2\n')
        with self.assertRaises(VaultError) as e:
            prov.items('work')
        self.assertEqual(str(e.exception), 'provider_error')
        self.assertNotIn('ops_ABCDEFGHIJKLMNOP', e.exception.detail)

    def test_pass_put_is_unsupported(self):
        with self.assertRaises(VaultError) as e:
            self.providers().put('personal', 'title', b'x' * 20, 'r')
        self.assertEqual(e.exception.reason, 'unsupported_account')


class Front(SiteCase):
    LEASE = mock.Mock(generation=1, boot_id='b')

    def run_front(self, argv, *, lease=None, replies=None, stdin=None):
        calls, launched, err = [], [], io.StringIO()
        replies = list(replies or [({'ok': True, 'bytes': 2}, b'v1')])

        def call(sock, msg, data=b''):
            calls.append(msg)
            return replies.pop(0)

        with mock.patch.object(vault_front.access, 'local_status', return_value=lease), \
                mock.patch.object(vault_front, '_sas_note') as note, mock.patch('sys.stderr', err), \
                mock.patch('sys.stdout', mock.Mock(buffer=io.BytesIO())):
            def launch(pairs, command, *, lease):
                launched.append((pairs, command, lease))
                return 0

            code = vault_front.main(argv, sock='/x', call=call, launch=launch, stdin=stdin)
        return code, calls, launched, note, err.getvalue()

    def test_multiple_door_reads_feed_the_sweep_and_one_run_under_the_granting_lease(self):
        code, calls, launched, note, _ = self.run_front(
            ['get', '--exec', 'USER', 'login', 'mail', 'username', 'personal', '--exec', 'TOKEN', 'api key', '--',
             'cmd', '-x'], lease=self.LEASE, replies=[({'ok': True}, b'user'), ({'ok': True}, b'token')])
        self.assertEqual(code, 0)
        self.assertEqual(calls, [dict(v=1, op='read', reason='login', item='mail', field='username', vault='personal'),
                                 dict(v=1, op='read', reason='login', item='api key', field='credential', vault='work')])
        self.assertEqual(note.call_args_list, [mock.call(calls[0], b'user', self.LEASE),
                                               mock.call(calls[1], b'token', self.LEASE)])
        self.assertEqual(launched, [([('USER', b'user'), ('TOKEN', b'token')], ['cmd', '-x'], self.LEASE)])

    def test_named_broker_vault_cannot_skip_door_refusal_or_touch(self):
        argv = ['get', '--exec', 'X', 'review', 'fixture', 'password', 'personal', '--', 'true']
        for reply, expected in (({'ok': False, 'reason': 'not_exportable'}, 3),
                                ({'ok': False, 'reason': 'not_listed'}, 3),
                                ({'ok': False, 'parked': RID, 'tier': 'touch'}, 4)):
            with self.subTest(reply=reply):
                code, _, launched, _, _ = self.run_front(argv, lease=self.LEASE, replies=[(reply, b'')])
                self.assertEqual((code, launched), (expected, []))

    def test_named_exec_only_launches_with_values_authorized_by_the_door(self):
        code, _, launched, _, _ = self.run_front(
            ['get', '--exec', 'X', 'review', 'fixture', 'password', 'personal', '--', 'true'],
            lease=self.LEASE, replies=[({'ok': True}, b'door fixture')])
        self.assertEqual((code, launched), (0, [([('X', b'door fixture')], ['true'], self.LEASE)]))

    def test_no_value_to_stdout_in_sas_mode_and_no_exec_outside(self):
        code, calls, *_, err = self.run_front(['get', 'r', 'api key'], lease=self.LEASE)
        self.assertEqual((code, calls), (5, []))
        self.assertIn('--exec NAME', err)
        code, calls, *_ = self.run_front(['get', '--exec', 'X', 'r', 'api key', '--', 'cmd'])
        self.assertEqual((code, calls), (5, []))

    def test_outside_sas_mode_the_door_says_why(self):
        code, calls, *_, err = self.run_front(['get', 'r', 'api key'],
                                              replies=[({'ok': False, 'reason': 'sas_only', 'text': SAS_ONLY}, b'')])
        self.assertEqual(code, 3)
        self.assertIn('Sas Mode only', err)

    def test_parked_reads_name_their_request(self):
        code, *_, err = self.run_front(['get', '--exec', 'X', 'r', 'api key', '--', 'cmd'], lease=self.LEASE,
                                       replies=[({'ok': False, 'parked': RID, 'tier': 'touch'}, b'')])
        self.assertEqual(code, 4)
        self.assertIn(f'--request {RID}', err)

    def test_management_verbs(self):
        self.assertEqual(self.run_front(['list', 'work'])[1], [{'v': 1, 'op': 'list', 'vault': 'work',
                                                                'reason': 'item17 vault list'}])
        stdin = mock.Mock(isatty=lambda: False, buffer=io.BytesIO(b'a-new-secret-value-1\n'))
        _, calls, *_ = self.run_front(['put', 'r', 'New key'], stdin=stdin)
        self.assertEqual(calls, [{'v': 1, 'op': 'put', 'reason': 'r', 'title': 'New key', 'vault': 'work', 'bytes': 20}])
        self.assertEqual(self.run_front(['list', 'nope'])[0], 2)
        self.assertEqual(self.run_front(['bogus'])[0], 2)


class InstallVault(SiteCase):
    def test_simulated_install_keeps_an_edited_registry_on_undo(self):
        import subprocess
        from cli import vault_install
        from tests.helpers import ROOT
        s = config.site()
        root = self.root / 'root'
        for f in ('adapt/vault_door.py', 'adapt/vault_front.py', 'install/secret_guard.py'):
            (root / s.fw_lib.lstrip('/') / f).parent.mkdir(parents=True, exist_ok=True)
            (root / s.fw_lib.lstrip('/') / f).write_text('')
        dest = Path(vault_install.build(s, ROOT).write(str(self.root / 'out')))
        env = dict(os.environ, SIMULATE='1', ROOT=str(root))

        def run(path):
            return subprocess.run(['bash', str(path), '--yes'], env=env, text=True, capture_output=True)

        applied = run(dest / 'run.sh')
        self.assertEqual(applied.returncode, 0, applied.stdout + applied.stderr)
        unit = root / f'etc/systemd/system/{s.prefix}-vault.service'
        self.assertIn(f'ExecStart={s.python} -ISB {s.fw_lib}/adapt/vault_door.py', unit.read_text())
        keep = root / f'etc/{s.prefix}/vault/keep.json'
        auth = root / f'etc/{s.prefix}/vault/auth.json'
        # the seeds are what the door's own readers accept, and not world-readable
        self.assertEqual(vp.config_file(auth, os.geteuid())[1], frozenset())
        with mock.patch.object(vp.tiers, 'read', return_value=seeded()[0]):
            self.assertTrue(vp.Keep(keep, self.root / 'tiers', os.geteuid()).good)
        self.assertEqual({stat.S_IMODE(p.stat().st_mode) for p in (keep, auth, keep.parent)}, {0o640, 0o750})
        keep.write_text('{"items":[],"v":1,"edited":1}')
        undo, = root.rglob('undo-install-vault-*.sh')
        removed = run(undo)
        self.assertEqual(removed.returncode, 0, removed.stdout + removed.stderr)
        self.assertFalse(unit.exists())
        self.assertFalse(auth.exists())
        self.assertTrue(keep.exists())

    def test_no_vaults_no_door(self):
        from cli import vault_install
        from tests.helpers import ROOT
        with config.using(config.load(TESTBOX_SITE)) as s, self.assertRaises(ValueError):
            vault_install.build(s, ROOT)


class MaskedRunner(unittest.TestCase):
    def test_split_groups(self):
        first, names, more, command = sas_exec.split(['--exec', 'A', 'why', 'item', '--exec', 'B', 'other', 'f', 'v',
                                                      '--', 'cmd', 'arg'])
        self.assertEqual((first, names, more, command), (['why', 'item'], ['A', 'B'], [['other', 'f', 'v']],
                                                         ['cmd', 'arg']))
        for bad in (['--exec', 'A', 'x'], ['--exec', 'A', 'x', '--'], ['--exec', '1A', 'x', '--', 'c'],
                    ['--exec', 'A', 'x', '--exec', 'A', 'y', '--', 'c']):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sas_exec.split(bad)

    def test_scrub_masks_every_value_across_chunks(self):
        values = [b'hunter22', b'user']
        out, held, hidden = sas_exec.scrub(b'login user pass hunt', values)
        self.assertEqual(out, b'login ' + sas_exec.MASK + b' pass ')
        out2, *_ = sas_exec.scrub(held + b'er22 done', values, hidden, final=True)
        self.assertEqual(out2, sas_exec.MASK + b' done')

    def test_teardown_kills_only_run_scopes(self):
        from sasmode import runscope
        with tempfile.TemporaryDirectory() as tmp:
            manager = Path(runscope.user_manager(4242, tmp))
            run = manager / f'{runscope.scope_prefix()}{uuid.uuid4()}.scope'
            pane = manager / f'tmux-spawn-{uuid.uuid4()}.scope'
            for d in (run, pane):
                d.mkdir(parents=True)
                (d / 'cgroup.kill').write_bytes(b'')
            self.assertEqual(runscope.kill_run_scopes(4242, tmp), 1)
            self.assertEqual(((run / 'cgroup.kill').read_bytes(), (pane / 'cgroup.kill').read_bytes()), (b'1', b''))
            self.assertEqual(runscope.kill_run_scopes(1, tmp), 0)  # no user manager: nothing to end

    def test_the_runner_refuses_outside_its_scope(self):
        r, w = os.pipe()
        os.write(w, b'v')
        os.close(w)
        with mock.patch('sys.stderr', io.StringIO()):
            self.assertEqual(sas_exec.run([str(r), 'A', 'x.scope', '--', '1', 'boot', 'true']), 125)

    def test_runner_checks_granting_lease_after_entering_scope(self):
        unit = f'{sas_exec.runscope.scope_prefix()}{uuid.uuid4()}.scope'
        for lease in (None, mock.Mock(mode='off', generation=1, boot_id='boot'),
                      mock.Mock(mode='sas', generation=2, boot_id='boot'),
                      mock.Mock(mode='sas', generation=1, boot_id='other-boot')):
            with self.subTest(lease=lease):
                fd, writer = os.pipe()
                os.write(writer, b'fixture')
                os.close(writer)
                with (mock.patch.object(sas_exec, 'in_scope', return_value=True),
                      mock.patch('sasmode.status.read_status', return_value=lease),
                      mock.patch.object(sas_exec.os, 'isatty', return_value=False),
                      mock.patch.object(sas_exec.subprocess, 'Popen', side_effect=OSError()) as spawn,
                      mock.patch('sys.stderr', io.StringIO())):
                    self.assertEqual(sas_exec.run([str(fd), 'A', unit, '--', '1', 'boot', 'true']), 125)
                spawn.assert_not_called()

    def test_runner_passes_the_command_and_door_value_for_a_matching_live_lease(self):
        fd, writer = os.pipe()
        os.write(writer, b'fixture')
        os.close(writer)
        unit = f'{sas_exec.runscope.scope_prefix()}{uuid.uuid4()}.scope'
        lease = mock.Mock(mode='sas', generation=1, boot_id='boot')
        spawn = sas_exec.subprocess.Popen

        def start(*args, **kwargs):
            child = spawn(*args, **kwargs)
            self.addCleanup(child.stdout.close)
            self.addCleanup(child.stderr.close)
            return child

        with (mock.patch.object(sas_exec, 'in_scope', return_value=True),
              mock.patch('sasmode.status.read_status', return_value=lease),
              mock.patch.object(sas_exec.os, 'isatty', return_value=False),
              mock.patch.object(sas_exec.subprocess, 'Popen', side_effect=start),
              mock.patch.object(sas_exec.signal, 'signal')):
            self.assertEqual(sas_exec.run([str(fd), 'A', unit, '--', '1', 'boot', '/bin/sh', '-c',
                                          'test "$A" = fixture']), 0)


if __name__ == '__main__':
    unittest.main()
