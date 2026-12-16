"""Offline exercises of the fixed ops handlers. No privileges, services, or daemons required."""
import json
import os
from contextlib import ExitStack
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from adapt import (ops_access, ops_checks, ops_containers, ops_facts, ops_free, ops_logs, ops_nft,
                   ops_settings, ops_units)
from adapt.ops_base import Context, Refusal
from common import config


class OpsHandlers(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the root service's umask, whatever the developer's
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(TemporaryDirectory()))
        self.site = config.loads('''
schema = 1
[site]
name = "fixture"
prefix = "testops"
[operator]
user = "owner"
home = "/srv/homes/owner"
[ops]
enabled = true
callers = { worker = "agent" }
protected_users = ["job-reserved"]
data_roots = ["/srv/data"]
private_roots = ["/srv/data/sealed"]
network_interfaces = ["enp1s0"]
[classes]
read_everything = ["watch"]
[credentials]
raw = ["restic"]
''')
        self.ctx = stack.enter_context(Context('worker', 1533, 10, None, self.root, os.getuid(), site=self.site))
        self.accounts = {'worker': (1533, 1533), 'owner': (1555, 1555), 'root': (0, 0),
                         'job-work': (21100, 21100), 'job-reserved': (21101, 21101), 'testops-gate': (510, 510)}
        self.ctx.user = Mock(side_effect=self.account)
        self.ctx.run = Mock(return_value=(0, b'', b'diagnostic canary'))

    def account(self, name):
        try:
            uid, gid = self.accounts[name]
        except KeyError:
            raise Refusal('unknown test account') from None
        return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid)

    def put(self, path, data=b''):
        target = self.root / path.lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data if isinstance(data, bytes) else data.encode())
        return target

    def manifest(self, cls='work', *, oversight=False):
        extra = ('\n[sandbox]\nread_everything = true\nprivate_network = false\n'
                 'ip_address_allow = ["192.0.2.20/32"]\n[credentials]\nraw = ["restic"]\n') if oversight else ''
        command = ('["/usr/bin/python3", "-I", "/usr/local/lib/testops-fw/backup/run.py"]'
                   if oversight else '["/bin/true"]')
        return self.put(f'/etc/{self.site.prefix}/jobs/{cls}.toml',
                        f'schema = 1\nclass = "{cls}"\nuid = 21100\ncommand = {command}\n'
                        '[schedule]\non_calendar = ["daily"]\n' + extra)

    def test_probe_traversal_and_no_file_content_open(self):
        target = self.put('/srv/data/record', 'not for the probe')
        alias = target.with_name('alias')
        alias.symlink_to(target)
        subdir = target.parent / 'linkdir'
        subdir.symlink_to(target.parent, target_is_directory=True)
        self.assertTrue(ops_access.check('r', str(target)))
        self.assertFalse(ops_access.check('x', str(target)))
        self.assertFalse(ops_access.check('r', str(alias)))
        self.assertFalse(ops_access.check('r', str(subdir / 'record')))
        self.assertFalse(ops_access.check('r', str(target / '..' / 'record')))
        for name, path in [('root', '/srv/data'), ('worker', '/srv/data'), ('job-reserved', '/srv/data'),
                           ('job-work', '/srv/data/sealed/key'), ('job-work', '/srv/data/../data/record'),
                           ('job-work', '/proc/self/environ'), ('job-work', '/srv/database/fake')]:
            with self.subTest(name=name, path=path), self.assertRaises(Refusal):
                ops_access.prepare(self.ctx, 'access-probe', [name, 'r', path], b'')
        plan = ops_free.prepare(self.ctx, 'access-probe', ['job-work', 'r', '/srv/data/record'], b'')
        self.ctx.run.return_value = 66, b'private', b'private'
        self.assertEqual(plan.execute(), (0, b'no\n', b''))
        cmd = self.ctx.run.call_args.args[0]
        self.assertEqual(cmd[:5], ['/usr/bin/setpriv', '--reuid=21100', '--regid=21100',
                                  '--init-groups', '--no-new-privs'])
        self.assertEqual(cmd[-2:], ['r', '/srv/data/record'])
        self.ctx.run.return_value = 1, b'private', b'private'
        self.assertEqual(plan.execute(), (1, b'', b'access probe unavailable\n'))

    def test_identity_check_never_runs_manifest_or_caller_command(self):
        self.manifest()
        for args in (['work', 'shell'], ['work', 'identity', '/bin/sh'], ['../work', 'identity']):
            with self.subTest(args=args), self.assertRaises(Refusal):
                ops_free.prepare(self.ctx, 'job-exec', args, b'')
        self.ctx.run.assert_not_called()
        plan = ops_free.prepare(self.ctx, 'job-exec', ['work', 'identity'], b'')
        self.ctx.run.return_value = (0, b'21100\n', b'private')
        self.assertEqual(plan.execute(), (0, b'21100\n', b''))
        self.assertEqual(self.ctx.run.call_args.args[0][-3:], ['--', '/usr/bin/id', '-u'])
        self.ctx.run.return_value = (0, b'0\n', b'private')
        self.assertEqual(plan.execute(), (1, b'', b'job identity check failed\n'))
        self.ctx.run.reset_mock()
        self.accounts['job-work'] = (21110, 21100)
        self.assertNotEqual(plan.execute()[0], 0)
        self.ctx.run.assert_not_called()

    def test_framework_check_hides_raw_findings_and_rejects_extra_operands(self):
        for args in (['newjob', '--skeleton'], ['item16', '--path', '/tmp'], ['../thing']):
            with self.subTest(args=args), self.assertRaises(Refusal):
                ops_checks.prepare(self.ctx, 'fw-check', args, b'')
        self.ctx.run.assert_not_called()
        self.ctx.run.return_value = 1, b'/private/path', b'diagnostic canary'
        plan = ops_checks.prepare(self.ctx, 'fw-check', ['newjob'], b'')
        self.assertEqual(plan.execute(), (1, b'newjob: findings or unavailable\n', b''))
        cmd = self.ctx.run.call_args.args[0]
        self.assertEqual(cmd[-2:], ['/usr/local/lib/testops-fw/manifest/newjob.py', '--check'])

    def test_docker_metadata_drops_environment_values_and_private_mounts(self):
        info = {'Id': 'a' * 64, 'Image': 'sha256:' + 'b' * 64, 'Name': '/web', 'State': {'Running': True},
                'Config': {'Env': ['TOKEN=discard-me', 'MODE=test'], 'Cmd': ['discard-me']},
                'HostConfig': {'Binds': ['/srv/data:/data:ro', '/srv/data/sealed:/private:rw',
                                         '/srv/data/../homes/owner:/private', '/home/worker:/peer:rw']}}
        with patch.object(ops_containers, 'fetch', return_value=info):
            plan = ops_containers.prepare(self.ctx, 'containers', ['inspect', 'web'], b'')
            code, out, err = plan.execute()
            self.assertEqual((code, err), (0, b''))
            self.assertNotIn(b'discard-me', out)
            self.assertEqual(json.loads(out), {'id': 'a' * 64, 'image': 'sha256:' + 'b' * 64, 'name': 'web',
                                               'running': True, 'env_names': ['TOKEN', 'MODE'],
                                               'binds': ['/srv/data:/data:ro']})
        for args in (['inspect', '../images'], ['inspect', 'name?all=1'], ['exec', 'web'], ['ps', '/raw']):
            with self.subTest(args=args), self.assertRaises(Refusal):
                ops_containers.prepare(self.ctx, 'containers', args, b'')

    def test_journal_scope_survives_a_pattern_resembling_an_option(self):
        for args in (['user@1533.service'], ['--kernel', '--grep', 'canary'], ['one.service', '--since', '2026-02-31'],
                     ['one.service', '-n', '5', '-n', '10'], ['one.service', '--file', '/private']):
            with self.subTest(args=args), self.assertRaises(Refusal):
                ops_logs.prepare(self.ctx, 'logs', args, b'')
        self.ctx.run.assert_not_called()
        self.ctx.run.return_value = (0, b'matched peer line\n', b'private')
        plan = ops_logs.prepare(self.ctx, 'logs', ['one.service', 'two.service', '--grep', '--system'], b'')
        self.assertEqual(plan.execute(), (0, b'matched peer line\n', b''))
        cmd = self.ctx.run.call_args.args[0]
        self.assertEqual(cmd[1:4], ['--reuid=1533', '--regid=1533', '--clear-groups'])
        self.assertEqual(cmd[-4:], ['--grep=--system', '_UID=1533', '_SYSTEMD_UNIT=one.service',
                                    '_SYSTEMD_UNIT=two.service'])
        self.ctx.run.return_value = (0, b'{"PRIORITY":"3"}\n{"PRIORITY":"5"}\n', b'private')
        plan = ops_logs.prepare(self.ctx, 'logs', ['--kernel'], b'')
        self.assertEqual(plan.execute(), (0, b'visible kernel records: 2\n', b''))
        self.ctx.cut = 1
        self.assertEqual(plan.execute()[1], b'')

    def test_nft_never_applies_and_user_cannot_supply_program_text(self):
        typed = ['in', 'tcp', '192.0.2.5', '22', 'accept']
        for args, payload in [(typed, b'flush ruleset'), (typed[:2] + ['192.0.2.5/24'] + typed[3:], b''),
                              (typed[:3] + ['22;flush'] + typed[4:], b''), (typed[:4] + ['include'], b'')]:
            with self.subTest(args=args, payload=payload), self.assertRaises(Refusal):
                ops_nft.prepare(self.ctx, 'nft-try', args, payload)
        self.ctx.run.assert_not_called()
        plan = ops_nft.prepare(self.ctx, 'nft-try', typed, b'')
        self.assertEqual(plan.execute(), (0, b'rule check passed\n', b''))
        cmd = self.ctx.run.call_args.args[0]
        self.assertIn('--property=PrivateNetwork=yes', cmd)
        self.assertEqual(cmd[-4:], ['/usr/sbin/nft', '--check', '--file', '-'])
        self.assertIn(b'ip saddr 192.0.2.5/32 tcp dport 22 accept', self.ctx.run.call_args.kwargs['stdin'])

    def test_host_facts_reduces_cron_and_audit_to_safe_fields(self):
        self.ctx.run.return_value = 0, (b'TOKEN=discard-me\n0 3 * * * /bin/run bare-argument-secret\n'
                                        b'@reboot /srv/homes/owner/tool\n'), b'private error'
        plan = ops_facts.prepare(self.ctx, 'host-facts', ['crontab', 'root'], b'')
        self.assertEqual(plan.execute(), (0, b'env TOKEN (value not shown)\n'
                                          b'0 3 * * * /bin/run (+1 arguments not shown)\n@reboot ?\n', b''))
        self.ctx.run.return_value = (0, b'type=SYSCALL msg=audit(1.0:1): uid=0 comm="safe"\n'
                                     b'type=EXECVE msg=audit(1.0:1): a0="discard-me"\n'
                                     b'type=SYSCALL msg=audit(2.0:2): auid=1555 comm="private"\n'
                                     b'type=SYSCALL msg=audit(3.0:3): uid=0 comm="also-private"\n'
                                     b'type=PATH msg=audit(3.0:3): name="/srv/data/sealed/item"\n', b'')
        plan = ops_facts.prepare(self.ctx, 'host-facts', ['ausearch', 'fixture'], b'')
        self.assertEqual(plan.execute(), (0, b'1 1 SYSCALL uid=0 comm=safe\n'
                                          b'(2 private or unclassified events not shown)\n', b''))

        def truncated(*args, **kwargs):
            self.ctx.cut += 10
            return self.ctx.run.return_value

        self.ctx.run.side_effect = truncated
        self.assertEqual(plan.execute()[1], b'')

    def test_host_facts_refuses_injection_and_rechecks_disk(self):
        removable = self.put('/sys/block/sdb/removable', '1\n')
        self.put('/usr/plain')
        (self.root / 'usr/alias').symlink_to('/private')
        for args in (['ss', '--help'], ['blkid', 'sdb1'], ['getcap', '/usr/alias'], ['ausearch', '-i'],
                     ['sshd', 'user=untrusted,host=local'], ['passwd-status', 'owner'],
                     ['apt-simulate', 'install', 'package-'], ['apt-simulate', 'install', '../thing.deb'],
                     ['unit-security', 'user@1533.service'], ['unlisted-fact']):
            with self.subTest(args=args), self.assertRaises(Refusal):
                ops_facts.prepare(self.ctx, 'host-facts', args, b'')
        plan = ops_facts.prepare(self.ctx, 'host-facts', ['sfdisk', 'sdb'], b'')
        removable.write_text('0\n')
        with self.assertRaises(Refusal):
            plan.execute()
        self.ctx.run.assert_not_called()

    def test_settings_bind_interfaces_and_account_identity(self):
        for verb, args in [('sysctl', ['kernel.unprivileged_userns_clone', '1']),
                           ('sysctl', ['vm.swappiness', '101']), ('netcfg', ['reconfigure', 'eth9']),
                           ('passwd', ['expire', 'job-reserved']), ('linger', ['enable', 'testops-gate']),
                           ('broadcast', ['wall', 'one\ntwo']), ('broadcast', ['chvt', '13'])]:
            with self.subTest(verb=verb, args=args), self.assertRaises(Refusal):
                ops_settings.prepare(self.ctx, verb, args, b'')
        with patch('adapt.ops_settings.socket.if_nametoindex', side_effect=[7, 8]):
            plan = ops_settings.prepare(self.ctx, 'netcfg', ['reconfigure', 'enp1s0'], b'')
            self.assertNotEqual(plan.execute()[0], 0)
        plan = ops_settings.prepare(self.ctx, 'passwd', ['lock', 'job-work'], b'')
        self.accounts['job-work'] = (21102, 21100)
        self.assertNotEqual(plan.execute()[0], 0)
        self.ctx.run.assert_not_called()
        plan = ops_settings.prepare(self.ctx, 'broadcast', ['wall', '-premade banner'], b'')
        self.assertEqual(plan.execute(), (0, b'ok\n', b''))
        self.assertEqual(self.ctx.run.call_args.args[0], ['/usr/bin/wall', '--nobanner'])
        self.assertEqual(self.ctx.run.call_args.kwargs['stdin'], b'worker says (via testops-ops): -premade banner\n')

    def test_settings_only_change_typed_runtime_operands(self):
        for verb, args, command in (
            ('sysctl', ['vm.dirty_ratio', '50'], ['/usr/sbin/sysctl', '-w', 'vm.dirty_ratio=50']),
            ('linger', ['enable', 'job-work'], ['/usr/bin/loginctl', 'enable-linger', 'job-work']),
            ('netcfg', ['dns-flush'], ['/usr/bin/resolvectl', 'flush-caches']),
            ('passwd', ['expire', 'job-work'], ['/usr/bin/chage', '-E', '0', 'job-work']),
        ):
            with self.subTest(verb=verb):
                self.ctx.run.reset_mock()
                self.ctx.run.return_value = (0, b'private stdout', b'private stderr')
                plan = ops_settings.prepare(self.ctx, verb, args, b'')
                self.ctx.run.assert_not_called()
                self.assertEqual(plan.execute(), (0, b'ok\n', b''))
                self.assertEqual(self.ctx.run.call_args.args[0], command)

    def test_pcr_refuses_binding_created_after_plan_and_has_structured_reads(self):
        def run(argv, **_):
            if argv[0] == '/usr/bin/lsblk':
                return 0, b'{"blockdevices": []}', b''
            if argv[0] == '/usr/bin/tpm2_pcrread':
                return 0, b'16 : 0x' + b'a' * 64 + b'\n23 : 0x' + b'B' * 64 + b'\nincidental\n', b'private'
            self.fail(f'unexpected operation: {argv[0]}')
        self.ctx.run.side_effect = run
        read = ops_settings.prepare(self.ctx, 'tpm-pcr', ['read'], b'')
        self.assertEqual(read.execute(), (0, b'16 ' + b'a' * 64 + b'\n23 ' + b'b' * 64 + b'\n', b''))
        reset = ops_settings.prepare(self.ctx, 'tpm-pcr', ['reset', '16'], b'')
        header = b'\x11' * 16 + struct.pack('<IIII', 32, 16, 12, 16) + b'\x22' * 12 + b'\x00' * 4
        self.put('/etc/credstore.encrypted/fixture', header + struct.pack('<QHH', 1 << 16, 11, 1) + b'\x33' * 32)
        with self.assertRaises(Refusal) as refusal:
            reset.execute()
        self.assertEqual(refusal.exception.reason, 'pcr_bound')

    def test_units_use_manifests_and_only_reviewed_framework_pairs(self):
        self.manifest()
        self.manifest('watch', oversight=True)
        for verb, args in [('job', ['start', 'testops-job-work-shell.service']),
                           ('job', ['start', 'testops-job-work-unknown.service']),
                           ('job', ['start', 'testops-job-uninstalled.service']),
                           ('fw-service', ['disable', 'testops-nft.service']),
                           ('fw-service', ['stop', 'testops-ops.socket']),
                           ('unit-enable', ['stop', 'testops-approve-touch.service'])]:
            with self.subTest(verb=verb, args=args), self.assertRaises(Refusal):
                ops_units.prepare(self.ctx, verb, args, b'')
        self.ctx.run.assert_not_called()
        watch_path = '/etc/systemd/system/testops-job-watch.timer'
        self.put(watch_path)
        self.ctx.run.side_effect = [(0, watch_path.encode() + b'\n', b''), (0, b'', b'')]
        job = ops_units.prepare(self.ctx, 'job', ['stop', 'testops-job-watch.timer'], b'')
        self.assertIn('root-oversight-change', job.rows)
        self.assertEqual(job.execute(), (0, b'ok\n', b''))
        self.assertEqual(self.ctx.run.call_args.args[0], ['/usr/bin/systemctl', 'stop', 'testops-job-watch.timer'])
        self.ctx.run.reset_mock()
        self.ctx.run.side_effect = [(0, b'/run/systemd/transient/testops-job-watch.timer\n', b'')]
        self.assertNotEqual(job.execute()[0], 0)
        self.assertEqual(self.ctx.run.call_count, 1)
        unit = 'testops-approve-touch.service'
        path = '/etc/systemd/system/' + unit
        fixture = self.put(path)
        reviewed = ops_units.prepare(self.ctx, 'unit-enable', ['restart', unit], b'')
        self.ctx.run.reset_mock()
        self.ctx.run.side_effect = [(0, b'', b''), (0, f'FragmentPath={path}\nDropInPaths=/tmp/override.conf\n'.encode(), b'')]
        self.assertNotEqual(reviewed.execute()[0], 0)
        self.assertEqual(len(self.ctx.run.call_args_list), 2)
        fixture.chmod(0o666)
        with self.assertRaises(Refusal):
            ops_units.prepare(self.ctx, 'unit-enable', ['restart', unit], b'')
