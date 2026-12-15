"""Offline tests for fixed system operations; only fixture files are writable."""
import hashlib
import io
import json
import os
import struct
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from adapt import ops_apt_hook as hook, ops_system as system
from adapt.ops_base import Context, Refusal
from common import approve_canon, config

RID = 'q20260102030405-01234567'
OTHER = 'q20260102030500-abcdef01'


class AptHookTests(unittest.TestCase):
    def setUp(self):
        self.plan = hook.plan_from_transaction([
            'Inst curl [7.1] (8.1 Local [amd64])', 'Conf curl (8.1 Local [amd64])',
            'Conf docs (2 Local [all])', 'Remv other:i386 [1.0]',
        ], lambda name, qual, version: 'i386')
        self.head = 'VERSION 3\nAPT::Architecture=amd64\n\n'

    def test_hook_binds_install_configuration_and_removal_versions_and_architectures(self):
        actions = ('curl 7.1 amd64 none < 8.1 amd64 none /var/cache/curl.deb\n'
                   'curl 7.1 amd64 none < 8.1 amd64 none **CONFIGURE**\n'
                   'docs 2 all none = 2 all none **CONFIGURE**\n'
                   'other 1.0 i386 same > - - none **REMOVE**\n')
        self.assertIsNone(hook.check(io.StringIO(self.head + actions), self.plan))
        for line in ('curl 7.1 amd64 none < 8.2 amd64 none /var/cache/curl.deb',
                     'curl 7.1 amd64 none < 8.1 i386 same **CONFIGURE**',
                     'other 1.1 i386 same > - - none **REMOVE**',
                     'other 1.0 amd64 same > - - none **REMOVE**',
                     'docs - - none < 2 all none /var/cache/docs.deb',
                     'curl 7.1 amd64 none < 8.1 amd64 none **UNPACK**'):
            with self.subTest(line=line):
                self.assertIsNotNone(hook.check(io.StringIO(self.head + line + '\n'), self.plan))

    def test_helper_fails_closed_before_dpkg_for_protocol_and_plan_errors(self):
        script = Path(__file__).resolve().parents[1] / 'tools' / 'item17-ops-apt-hook'
        key = f'{config.site().env_prefix}_OPS_APT_PLAN'
        for header, env, expected in ((self.head, {key: json.dumps(self.plan)}, 0),
                                      ('VERSION 2\n\n', {key: json.dumps(self.plan)}, 1),
                                      ('VERSION 3\nAPT::Foo=1\n', {key: json.dumps(self.plan)}, 1),
                                      (self.head, {key: '{"inst": [], "conf": [], "remv": [4]}'}, 1),
                                      (self.head, {}, 1)):
            with self.subTest(header=header, env=env):
                result = subprocess.run([str(script)], input=header.encode(), capture_output=True,
                                        env={'ITEM17_SITE': config.site().source, **env}, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)


class SystemOperations(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the root service's umask, whatever the developer's
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.site = config.parse({
            'schema': 1,
            'site': {'name': 'fixture', 'prefix': 'demo', 'job_uid_min': 21000, 'job_uid_max': 21004},
            'operator': {'user': 'owner', 'home': '/home/owner'},
            'ops': {'enabled': True, 'callers': {'caller': 'agent', 'reviewer': 'requester'},
                    'protected_users': ['maintainer'], 'private_roots': ['/srv/private'],
                    'firewall_cidrs': ['192.0.2.0/24'], 'apt_guarded_packages': ['local-gate'],
                    'reboot_busy_units': ['local-install@*.service']},
        })
        self.ctx = stack.enter_context(Context('caller', 41001, 123, 'fixture.service', self.root, os.getuid(),
                                               request=RID, now=1000, site=self.site))
        self.ctx.user = Mock(side_effect=self.lookup_user)
        self.ctx.group = Mock(side_effect=Refusal('no such group'))
        self.ctx.run = Mock(side_effect=self.command)
        self.commands = []
        self.simulation = b''
        self.audit = b''
        self.busy_units = b''
        self.rules = []
        self.timer_status = 0
        self.disk = {'path': '/dev/sdz', 'type': 'disk', 'rm': True, 'tran': 'usb',
                     'size': 8192, 'model': 'Example stick', 'serial': 'A', 'mountpoints': [None]}

    @staticmethod
    def lookup_user(name):
        users = {'root': (0, '/root'), 'owner': (41000, '/home/owner'), 'caller': (41001, '/home/caller'),
                 'reviewer': (41002, '/home/reviewer'), 'maintainer': (41003, '/srv/maintenance')}
        if name not in users:
            raise Refusal('no such user')
        uid, home = users[name]
        return SimpleNamespace(pw_uid=uid, pw_gid=uid, pw_dir=home)

    def command(self, argv, **kwargs):
        self.commands.append((argv, kwargs))
        prefix = argv[:2]
        if prefix == [system.APT_GET, '-s']:
            return 0, self.simulation, b''
        if argv[0] == system.DPKG_QUERY:
            status = b'install ok installed\t' if '${Status}' in argv[2] else b''
            return 0, status + b'1.0\tamd64\n', b''
        if prefix == [system.UFW, 'show']:
            return 0, '\n'.join(self.rules).encode(), b''
        if prefix == [system.UFW, 'insert']:
            self.rules.append(f'ufw {" ".join(argv[3:-1])} {argv[-1]!r}')
        if prefix == [system.UFW, 'delete']:
            normalized = system._parse_ufw('ufw ' + ' '.join(argv[2:]))
            for index, line in enumerate(self.rules):
                rule = system._parse_ufw(line)
                if rule is not None and system._same_rule(normalized, rule):
                    self.rules.pop(index)
                    break
            else:
                return 1, b'', b'rule not found'
        if prefix == [system.SYSTEMCTL, 'list-units']:
            return 0, self.busy_units, b''
        if prefix == [system.AUDITCTL, '-l']:
            return 0, self.audit, b''
        if argv[0] == system.SYSTEMD_RUN:
            return self.timer_status, b'', b''
        if argv[0] == system.LSBLK:
            return 0, json.dumps({'blockdevices': [self.disk]}).encode(), b''
        return 0, b'', b''

    def file(self, path, data, mode=0o644):
        target = self.root / path.lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
        return target

    def prepare(self, verb, *argv, payload=b''):
        plan = system.prepare(self.ctx, verb, list(argv), payload)
        approve_canon.canonical(plan.facts)
        return plan

    def test_refuses_unsupported_options_and_payloads_without_probing(self):
        for verb, argv, payload in (
            ('apt', ['install', 'curl-'], b''), ('apt', ['install', 'curl.deb=1'], b''),
            ('apt', ['install', 'curl/sid'], b''), ('apt', ['upgrade', '-o'], b''),
            ('disk', ['format', '/dev/sdz1', 'ext4', 'TEST'], b''), ('disk', ['luks-format', '/dev/sdz'], b'a'),
            ('disk', ['wipe', '/dev/sdz'], b'extra'), ('kernel', ['hold', 'curl'], b''),
            ('reboot', ['--in', '61'], b''), ('kill', ['1'], b''), ('user-add', ['operator'], b''),
            ('audit-rule', ['remove', 'system-tripwire'], b''), ('undo', ['../unsafe'], b''),
            ('fw-temp-allow', ['192.0.2.0/24', '443', 'tcp', '1'], b''),
            ('firewall', ['allow-out', '192.0.2.255/31', '443', 'tcp'], b''),
        ):
            with self.subTest(verb=verb, argv=argv), self.assertRaises(Refusal):
                self.prepare(verb, *argv, payload=payload)
        self.assertFalse(self.commands)

    def test_undo_rechecks_exact_script_and_disallows_boundary_paths(self):
        path = '/usr/local/lib/demo-fw-install/undo-cleanup-20260101T030000.sh'
        base = b'#!/bin/bash\n# item17-undo: accepts --yes\n'
        self.file(path, base + b'echo old\n', 0o700)
        self.file('/usr/local/lib/demo-fw-install/undo-other-20260101T040000.sh', base, 0o700)
        plan = self.prepare('undo', 'cleanup')
        self.assertIn('other', plan.summary[1])
        self.assertFalse(plan.house_lock)
        self.file(path, base + b'echo new\n', 0o700)
        self.assertNotEqual(plan.execute()[0], 0)
        self.assertFalse(self.commands)
        plan = self.prepare('undo', 'cleanup')
        self.assertEqual(plan.execute()[0], 0)
        self.assertEqual(self.commands[-1][0], ['/bin/bash', path, '--yes'])
        self.file(path, base + b'echo "$TARGET"\n', 0o700)
        self.assertIn('root-oversight-change', self.prepare('undo', 'cleanup').rows)
        self.file(path, base + b'rm -f /etc/demo/approve/policy.json\n', 0o700)
        with self.assertRaises(Refusal):
            self.prepare('undo', 'cleanup')
        self.file(path, b'#!/bin/bash\necho hello\n', 0o700)
        with self.assertRaises(Refusal):
            self.prepare('undo', 'cleanup')

    def test_apt_binds_resolution_and_enables_hook_for_real_run(self):
        self.simulation = b'Inst linux-image-example (2.0 Local [amd64])\nConf linux-image-example (2.0 Local [amd64])\n'
        plan = self.prepare('apt', 'upgrade')
        self.assertEqual(plan.rows, ['root-apt', 'root-kernel-grub'])
        self.simulation = self.simulation.replace(b'2.0', b'2.1')
        self.assertNotEqual(plan.execute()[0], 0)
        self.assertFalse(any(cmd[0][1] == '-y' for cmd in self.commands))
        plan = self.prepare('apt', 'upgrade')
        self.assertEqual(plan.execute()[0], 0)
        argv, kwargs = self.commands[-1]
        self.assertIn('DPkg::Pre-Install-Pkgs::=/usr/local/lib/demo-fw/tools/item17-ops-apt-hook', argv)
        self.assertIn('DPkg::Tools::Options::/usr/local/lib/demo-fw/tools/item17-ops-apt-hook::Version=3', argv)
        self.assertIn('DPkg::ConfigurePending=false', argv)
        self.assertIn('--no-remove', argv)
        self.assertEqual(json.loads(kwargs['env']['DEMO_OPS_APT_PLAN'])['inst'], [['linux-image-example', '2.1', 'amd64']])

    def test_apt_refuses_indirect_or_explicit_guarded_removals(self):
        with self.assertRaises(Refusal):
            self.prepare('apt', 'remove', 'local-gate')
        self.assertFalse(self.commands)
        self.simulation = b'Inst example (1.0 Local [amd64])\nRemv local-gate [1.0]\n'
        with self.assertRaises(Refusal) as refused:
            self.prepare('apt', 'install', 'example')
        self.assertEqual(refused.exception.reason, 'guarded')

    def test_firewall_duplicate_or_ambiguously_tagged_rules_cannot_be_changed(self):
        plan = self.prepare('firewall', 'allow-in', '443', 'tcp', '192.0.2.0/25')
        rule = 'ufw allow proto tcp from 192.0.2.0/25 to any port 443'
        self.rules.append(rule)
        self.assertNotEqual(plan.execute()[0], 0)
        self.rules.append(f'{rule} comment \'demo-ops {RID}\'')
        with self.assertRaises(Refusal):
            self.prepare('firewall', 'delete', RID)
        self.assertTrue(all(argv[1] == 'show' for argv, _ in self.commands))
        self.rules.pop(0)
        self.assertEqual(self.prepare('firewall', 'delete', RID).execute()[0], 0)
        self.assertEqual(self.commands[-1][0][1:4], ['delete', 'allow', 'in'])

    def test_temp_firewall_rolls_back_on_timer_failure_and_expiry_ignores_later_rules(self):
        self.timer_status = 1
        result = self.prepare('fw-temp-allow', '192.0.2.1', '443', 'tcp', '2').execute()
        self.assertIn(b'rule removed', result[2])
        timer = next(argv for argv, _ in self.commands if argv[0] == system.SYSTEMD_RUN)
        self.assertEqual(timer[-4:], ['-m', 'adapt.ops', 'fw-expire', RID])
        self.assertIn('--working-directory=/usr/local/lib/demo-fw', timer)
        self.assertEqual(self.commands[-1][0][1], 'delete')
        self.assertEqual(self.rules, [])
        self.rules.append(f"ufw allow out to 192.0.2.2 port 443 proto tcp comment 'demo-ops TEMP {OTHER} until 1500'")
        self.assertEqual(system.expire_temp_rules(self.ctx, 1200), [])
        self.assertEqual(system.expire_temp_rules(self.ctx, 1200, only=OTHER), [OTHER])

    def test_kill_checks_protected_accounts_and_reused_pid_before_signal(self):
        def process(uid, start):
            fields = ['S', '100'] + ['0'] * 17 + [str(start)]
            self.file('/proc/130/stat', ('130 (listing worker) ' + ' '.join(fields)).encode())
            self.file('/proc/130/status', (f'Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n').encode())
            self.file('/proc/130/cgroup', b'0::/system.slice/ordinary.service\n')

        process(41003, 22)
        with self.assertRaises(Refusal):
            self.prepare('kill', '130')
        process(41004, 22)
        plan = self.prepare('kill', '130', 'HUP')
        process(41004, 23)
        with patch.object(system.os, 'pidfd_open', side_effect=lambda pid: os.open('/dev/null', os.O_RDONLY)), \
             patch.object(system.signal, 'pidfd_send_signal') as send:
            self.assertNotEqual(plan.execute()[0], 0)
            send.assert_not_called()
            self.assertEqual(self.prepare('kill', '130', 'HUP').execute()[0], 0)
            self.assertEqual(send.call_args.args[1], system.signal.SIGHUP)

    def test_job_user_uses_site_uid_range_and_does_not_execute_on_uid_race(self):
        used = {21000}
        with patch.object(system, '_used_ids', return_value=used):
            plan = self.prepare('user-add', 'job-sample')
            used.add(21001)
            self.assertNotEqual(plan.execute()[0], 0)
            self.assertFalse(self.commands)
            self.assertEqual(self.prepare('user-add', 'job-sample').execute()[0], 0)
        argv = self.commands[-1][0]
        self.assertIn('g job-sample 21002', argv)
        self.assertIn('/var/lib/sample/home /usr/sbin/nologin', argv[-1])

    def test_reboot_timer_rechecks_busy_units_and_firewall_at_fire_time(self):
        plan = self.prepare('reboot', '--in', '3')
        self.assertTrue(plan.house_lock)
        self.assertEqual(plan.execute()[0], 0)
        self.assertEqual(self.commands[-1][0][-4:], ['-m', 'adapt.ops', 'reboot-now', RID])
        self.busy_units = b'local-install@work.service loaded active running fixture\n'
        self.assertNotEqual(system.reboot_now(self.ctx)[0], 0)
        self.assertIn('local-install@*.service', self.commands[-1][0])
        self.busy_units = b''
        self.rules.append(f"ufw allow out to 192.0.2.1 port 443 proto tcp comment 'demo-ops TEMP {OTHER} until 1500'")
        self.assertNotEqual(system.reboot_now(self.ctx)[0], 0)
        self.assertFalse(any(argv == [system.SYSTEMCTL, 'reboot'] for argv, _ in self.commands))
        self.rules.clear()
        self.assertEqual(system.reboot_now(self.ctx), (0, 'rebooting'))

    def test_audit_refuses_watch_ancestors_and_writable_parents_and_checks_replacement(self):
        for path in ('/home', '/srv', '/srv/maintenance/sample', '/srv/private/child'):
            with self.assertRaises(Refusal):
                self.prepare('audit-rule', 'add', path, 'rw', 'ops-sample')
        old = self.file('/var/data/watch', b'old')
        old.parent.chmod(0o777)
        with self.assertRaises(Refusal):
            self.prepare('audit-rule', 'add', '/var/data/watch', 'rw', 'ops-sample')
        old.parent.chmod(0o755)
        plan = self.prepare('audit-rule', 'add', '/var/data/watch', 'rw', 'ops-sample')
        old.rename(old.with_name('elsewhere'))
        self.file('/var/data/watch', b'new')
        self.assertNotEqual(plan.execute()[0], 0)
        self.assertTrue(all(argv[1] == '-l' for argv, _ in self.commands))
        self.audit = b'-w /var/data/watch -p rw -k ops-sample\n'
        self.assertEqual(self.prepare('audit-rule', 'remove', 'ops-sample').execute()[0], 0)
        self.assertEqual(self.commands[-1][0], [system.AUDITCTL, '-D', '-k', 'ops-sample'])

    def test_disk_rechecks_descriptor_generation_and_mount_state(self):
        self.file('/dev/sdz', bytes(8192))
        with patch.object(system.stat, 'S_ISBLK', return_value=True), \
             patch.object(system.fcntl, 'ioctl', return_value=struct.pack('=Q', 10)) as ioctl:
            plan = self.prepare('disk', 'wipe', '/dev/sdz')
            ioctl.return_value = struct.pack('=Q', 11)
            self.assertNotEqual(plan.execute()[0], 0)
            self.assertFalse(any(argv[0] == system.WIPEFS for argv, _ in self.commands))
            self.disk['children'] = [{'type': 'part', 'mountpoints': ['/media/example']}]
            with self.assertRaises(Refusal):
                self.prepare('disk', 'wipe', '/dev/sdz')
            self.disk.pop('children')
            self.assertEqual(self.prepare('disk', 'wipe', '/dev/sdz').execute()[0], 0)
        lsblk, wipe, _ = self.commands[-3:]
        self.assertRegex(wipe[0][-1], r'^/proc/self/fd/\d+$')
        self.assertEqual(wipe[0][-1], lsblk[0][-1])
        self.assertEqual(wipe[1]['pass_fds'], lsblk[1]['pass_fds'])

    def test_disk_image_is_read_back_and_wrong_bytes_are_zeroed(self):
        target = self.file('/dev/sdz', b'x' * 8192)
        src = self.file('/home/caller/stick.img', b'approved bytes')
        self.ctx.lane = 'requester'
        pread = os.pread
        with patch.object(system, '_open_image', side_effect=lambda ctx, path: ctx.open(path)), \
             patch.object(system.stat, 'S_ISBLK', return_value=True), \
             patch.object(system.fcntl, 'ioctl', return_value=struct.pack('=Q', 10)):
            plan = self.prepare('disk', 'image', '/dev/sdz', '/home/caller/stick.img')
            self.assertIn('root-requester-disk', plan.rows)
            self.assertEqual(plan.facts['image']['sha256'], hashlib.sha256(src.read_bytes()).hexdigest())
            self.assertEqual(plan.execute()[0], 0)
            self.assertTrue(target.read_bytes().startswith(b'approved bytes'))
            reads = 0

            def changed_copy(fd, length, offset):
                nonlocal reads
                data = pread(fd, length, offset)
                if os.fstat(fd).st_ino == src.stat().st_ino:
                    reads += 1
                    if reads == 2:
                        return b'?' * len(data)
                return data

            with patch.object(system.os, 'pread', side_effect=changed_copy):
                failed = plan.execute()
        self.assertNotEqual(failed[0], 0)
        self.assertIn(b'zeroed', failed[2])
        self.assertEqual(target.read_bytes(), bytes(len(src.read_bytes())) + b'x' * (8192 - len(src.read_bytes())))

    def test_grub_requires_saved_boot_support_and_rechecks_kernel_content(self):
        version = '6.8.0-1-generic'
        kernel = f'/boot/vmlinuz-{version}'
        self.file(kernel, b'kernel bytes')
        self.file('/etc/default/grub', b'GRUB_DEFAULT=saved\n')
        config_path = '/boot/grub/grub.cfg'
        menu = (f"submenu 'Advanced options' {{\n function extra {{\n }}\n"
                f" menuentry 'Linux with Linux {version}' --class linux {{\n }}\n}}\n").encode()
        self.file(config_path, menu)
        with self.assertRaises(Refusal):
            self.prepare('kernel', 'boot-default', version)
        self.file(config_path, b'load_env\nset default="${saved_entry}"\n' + menu)
        plan = self.prepare('kernel', 'boot-default', version)
        self.file(kernel, b'other kernel bytes')
        self.assertNotEqual(plan.execute()[0], 0)
        self.assertFalse(self.commands)
        self.assertEqual(self.prepare('kernel', 'boot-default', version).execute()[0], 0)
        self.assertEqual(self.commands[-1][0][-1], f'Advanced options>Linux with Linux {version}')


if __name__ == '__main__':
    unittest.main()
