"""Offline behavior of the data and job credential operations."""
import base64
import fcntl
import hashlib
import os
import stat
import struct
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from adapt import ops_credentials as credentials, ops_data as reads, ops_data_changes as changes
from adapt.ops_base import Context, Refusal
from common import config

DASH = b"-" * 5   # PEM armour, built at run time (no key-shaped literal in the source)


class DataOperations(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the root service's umask, whatever the developer's
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.site = config.parse({
            'schema': 1,
            'site': {'name': 'fixture', 'prefix': 'demo'},
            'operator': {'user': 'owner', 'home': '/home/owner', 'protected_paths': ['/srv/data/*/guard']},
            'ops': {'enabled': True, 'callers': {'caller': 'agent'}, 'protected_users': ['reviewer'],
                    'data_roots': ['/srv/data', '/var/lib/example/home', '/etc', '/home/owner'],
                    'private_roots': ['/home/owner']},
            'credentials': {'raw': {'sample': 'test credential', 'undeclared': 'test credential'}},
        })
        self.ctx = stack.enter_context(Context('caller', 42001, 20, 'fixture.service', self.root,
                                               os.getuid(), site=self.site, now=10))
        self.ctx.user = Mock(side_effect=self.lookup_user)
        self.ctx.group = Mock(side_effect=self.lookup_group)
        self.ctx.run = Mock(side_effect=AssertionError('unexpected command'))
        self.manifest = self.file('/etc/demo/jobs/example.toml', b'''schema = 1
class = "example"
uid = 20301
command = ["/usr/bin/true"]
[helpers]
maintain = ["/usr/bin/true"]
[credentials]
raw = ["sample"]
''')
        self.seal = self.root / 'etc/credstore.encrypted/job-example/sample'
        self.seal.parent.mkdir(parents=True, mode=0o700)

    @staticmethod
    def lookup_user(name):
        ids = {'caller': (42001, 42002), 'reviewer': (42003, 42004), 'owner': (42005, 42006),
               'root': (0, 0), 'job-example': (20301, 20301)}
        if name not in ids:
            raise Refusal('unknown user')
        uid, gid = ids[name]
        return SimpleNamespace(pw_uid=uid, pw_gid=gid)

    @staticmethod
    def lookup_group(name):
        if name == 'job-shared':
            return SimpleNamespace(gr_gid=20302, gr_mem=['reviewer'])
        raise Refusal('unknown group')

    def file(self, path, data=b''):
        f = self.root / path.lstrip('/')
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        f.chmod(0o600)
        return f

    def test_peek_content_passes_no_privileged_file_descriptor_and_rechecks_gid(self):
        self.file('/home/owner/report', b'marker that must not reach the runner')
        with patch.object(self.ctx, 'open', side_effect=AssertionError('privileged open')):
            plan = reads.prepare(self.ctx, 'peek-private', ['cat', '/home/owner/report'], b'')
            self.ctx.run.side_effect = None
            self.ctx.run.return_value = (77, b'', b'not readable as the caller\n')
            self.assertEqual(plan.execute(), (77, b'', b'not readable as the caller\n'))
            cmd, = self.ctx.run.call_args.args
            self.assertEqual(cmd[:6], ['/usr/bin/setpriv', '--reuid=42001', '--regid=42002',
                                       '--clear-groups', '--no-new-privs', '--'])
            self.assertNotIn('pass_fds', self.ctx.run.call_args.kwargs)
            self.assertNotIn(b'marker', self.ctx.run.call_args.kwargs['stdin'])
            self.ctx.run.reset_mock()
            self.ctx.user.side_effect = None
            self.ctx.user.return_value = SimpleNamespace(pw_uid=42001, pw_gid=42004)
            self.assertNotEqual(plan.execute()[0], 0)
            self.ctx.run.assert_not_called()

    def test_private_and_secret_scope(self):
        for verb, op, path in (
                ('peek-private', 'stat', '/root/report'), ('peek-private', 'stat', '/home/owner/.history'),
                ('peek', 'stat', '/home/owner/report'), ('peek', 'cat', '/etc/ssh/host_private.pem'),
                ('peek', 'stat', '/var/lib/demo-approve/gate/state'),
                ('peek', 'find', '/srv/data/team/guard')):
            with self.subTest(path=path), self.assertRaises(Refusal):
                reads.prepare(self.ctx, verb, [op, path], b'')
        self.ctx.run.assert_not_called()

    def test_stat_does_not_follow_symlink_or_report_replacement(self):
        f = self.file('/srv/data/shared/report', b'report')
        plan = reads.prepare(self.ctx, 'peek', ['stat', '/srv/data/shared/report'], b'')
        self.assertIn(b'type=f', plan.execute()[1])
        f.rename(f.with_name('old'))
        self.file('/srv/data/shared/report', b'report')
        self.assertNotEqual(plan.execute()[0], 0)
        f.unlink()
        f.symlink_to(f.with_name('old'))
        with self.assertRaises(Refusal):
            reads.prepare(self.ctx, 'peek', ['stat', '/srv/data/shared/report'], b'')

    def render(self, path, op, *opts):
        with reads._open_parent(self.root, path) as (parent, name):
            return reads._render_worker(parent, name, path, op, reads._parse_options(op, list(opts)), (), False)

    def test_grep_filters_before_matching_and_does_not_traverse_links(self):
        base = '/srv/data/shared'
        self.file(base + '/readme', b'password=canary\n' + DASH + b'BEGIN PRIVATE KEY' + DASH + b'\ncanary\n'
                                   + DASH + b'END PRIVATE KEY' + DASH + b'\npublic text\n')
        excluded = self.file('/srv/outside/note', b'public text through link\n')
        self.file(base + '/private_key', b'public text from sensitive path\n')
        (self.root / base.lstrip('/') / 'escape').symlink_to(excluded.parent, target_is_directory=True)
        self.assertEqual(self.render(base, 'grep', '-r', '--fixed', 'canary'), (0, b'', b''))
        self.assertEqual(self.render(base, 'grep', '-r', '--fixed', 'public'), (0, b'public text\n', b''))
        self.assertEqual(self.render(base, 'find', '--maxdepth', '0'), (0, (base + '\n').encode(), b''))
        self.assertEqual(self.render(base + '/missing', 'test', '-e'), (1, b'', b''))

    def change(self, verb, *argv):
        return changes.prepare(self.ctx, verb, list(argv), b'')

    def test_rm_data_rejects_oversight_ancestors_and_shallow_operands(self):
        for path in ('/etc/service/state', '/home/owner/data/state', '/srv/outside/f', '/srv/data/one',
                     '/srv/data/project/guard/key', '/srv/data/project'):
            with self.subTest(path=path), self.assertRaises(Refusal):
                self.change('rm-data', path)
        with self.assertRaises(Refusal):
            self.change('acl', '/srv/data/project', 'mode', '0700')

    def test_rm_data_rejects_replacement_and_removes_symlinks_as_entries(self):
        path = '/srv/data/project/tree'
        old = self.file(path + '/file', b'same').parent
        outside = self.file('/srv/outside/keep', b'untouched')
        plan = self.change('rm-data', path)
        old.rename(old.with_name('previous'))
        new = self.file(path + '/file', b'same').parent
        (new / 'link').symlink_to(outside)
        self.assertNotEqual(plan.execute()[0], 0)
        self.assertTrue((new / 'file').exists())
        plan = self.change('rm-data', path)
        with patch.object(changes, 'mount_points', return_value=[path + '/file']):
            self.assertEqual(plan.execute()[0], 77)
        self.assertEqual(plan.execute()[0], 0)
        self.assertFalse(new.exists())
        self.assertEqual(outside.read_bytes(), b'untouched')

    def test_rm_data_restores_an_entry_swapped_at_detach(self):
        path = '/srv/data/shared/file'
        f = self.file(path, b'approved file')
        incoming = f.with_name('incoming')
        incoming.write_bytes(b'unapproved replacement')
        plan = self.change('rm-data', path)
        rename = os.rename

        def swap(src, dst, **kwargs):
            rename(f, f.with_name('old'))
            rename(incoming, f)
            return rename(src, dst, **kwargs)

        with patch.object(changes.os, 'rename', side_effect=swap):
            self.assertNotEqual(plan.execute()[0], 0)
        self.assertEqual(f.read_bytes(), b'unapproved replacement')
        self.assertEqual(f.with_name('old').read_bytes(), b'approved file')

    def test_job_reset_rechecks_all_units_and_installed_manifest(self):
        cache = self.file('/var/lib/example/home/cache/file', b'report').parent
        states = {'demo-job-example.service': b'inactive\n', 'demo-job-example-maintain.service': b'inactive\n'}
        self.ctx.run.side_effect = lambda argv, **kw: (0, states[argv[-1]], b'')
        plan = self.change('job-reset', 'example', 'cache')
        states['demo-job-example-maintain.service'] = b'active\n'
        self.assertEqual(plan.execute()[0], 77)
        self.assertTrue(cache.exists())
        states['demo-job-example-maintain.service'] = b'inactive\n'
        self.manifest.write_bytes(self.manifest.read_bytes() + b'\n# changed\n')
        self.assertNotEqual(plan.execute()[0], 0)
        self.assertEqual(self.change('job-reset', 'example', 'cache').execute()[0], 0)
        self.assertFalse(cache.exists())

    def test_shred_never_uses_a_hardlink_or_unlinks_on_failure(self):
        path = '/srv/data/shared/file'
        f = self.file(path, b'old bytes')
        alias = f.with_name('alias')
        os.link(f, alias)
        with self.assertRaises(Refusal):
            self.change('shred', path)
        alias.unlink()
        before = f.stat()

        def fail(_, *, pass_fds, **kw):
            self.assertTrue(os.path.samestat(os.fstat(pass_fds[0]), before))
            self.assertFalse(f.exists())
            return 1, b'', b''

        self.ctx.run.side_effect = fail
        self.assertNotEqual(self.change('shred', path).execute()[0], 0)
        self.assertEqual(f.read_bytes(), b'old bytes')
        self.assertEqual(list(f.parent.iterdir()), [f])
        self.ctx.run.side_effect = None
        self.ctx.run.return_value = (0, b'', b'')
        self.assertEqual(self.change('shred', path).execute()[0], 0)
        self.assertFalse(f.exists())

    def test_acl_rejects_protected_targets_and_binds_replaced_files(self):
        path = '/srv/data/shared/file'
        f = self.file(path)
        for args in [('u:reviewer:rwx',), ('g:job-shared:rwx',), ('mode', '4755'),
                     ('owner', 'root:root'), ('u:job-example:r--', '--default')]:
            with self.subTest(args=args), self.assertRaises(Refusal):
                self.change('acl', path, *args)
        plan = self.change('acl', path, 'mode', '0640')
        f.rename(f.with_name('old'))
        self.file(path)
        self.assertNotEqual(plan.execute()[0], 0)
        self.ctx.run.assert_not_called()

    @staticmethod
    def envelope(value):
        return base64.b64encode(b'0123456789ABCDEF' + struct.pack('<IIII', 32, 16, 12, 16) + b'x' * 48 + value)

    def cred(self, verb, *extra, payload=b'', name='sample'):
        return credentials.prepare(self.ctx, verb, ['example', name, *extra], payload)

    def test_check_is_offline_and_decrypt_reports_only_one_bit(self):
        self.assertEqual(self.cred('cred-check').execute(), (0, b'missing\n', b''))
        self.file('/etc/credstore.encrypted/job-example/sample', b'not an envelope')
        self.assertEqual(self.cred('cred-check').execute(), (0, b'malformed\n', b''))
        self.ctx.run.assert_not_called()
        self.seal.write_bytes(self.envelope(b'ciphertext'))
        self.assertEqual(self.cred('cred-check').execute(), (0, b'sealed\n', b''))
        for code, outcome in ((0, b'yes'), (1, b'no')):
            self.ctx.run.side_effect = None
            self.ctx.run.return_value = (code, b'private stdout', b'private stderr')
            self.assertEqual(self.cred('cred-decrypt').execute(), (0, b'decrypts: ' + outcome + b'\n', b''))
        self.manifest.chmod(0o664)
        with self.assertRaises(Refusal):
            self.cred('cred-check')

    def test_credential_targets_are_limited_to_manifest_and_safe_seals(self):
        with self.assertRaises(Refusal):
            self.cred('cred-seal', payload=b'value', name='undeclared')
        with self.assertRaises(Refusal):
            self.cred('cred-seal', '--declare', 'other', payload=b'value')
        target = self.file('/srv/outside/private', b'outside')
        self.seal.symlink_to(target)
        self.assertEqual(self.cred('cred-check').execute(), (0, b'unsafe\n', b''))
        with self.assertRaises(Refusal):
            self.cred('cred-unseal')
        self.assertEqual(target.read_bytes(), b'outside')
        self.ctx.run.assert_not_called()

    def test_seal_and_unseal_keep_ciphertext_and_do_not_expose_tool_output(self):
        initial, replacement = self.envelope(b'first ciphertext'), self.envelope(b'next ciphertext')
        self.ctx.run.side_effect = [(0, initial, b'private stderr'), (0, b'private stdout', b'private stderr'),
                                    (0, replacement, b''), (0, b'private stdout', b'private stderr')]
        first = self.cred('cred-seal', payload=b'plaintext that must not persist')
        self.assertEqual(first.execute(), (0, b'ok ' + hashlib.sha256(initial).hexdigest().encode() + b'\n', b''))
        with self.assertRaises(Refusal):
            self.cred('cred-seal', payload=b'other plaintext')
        second = self.cred('cred-seal', '--replace', payload=b'other plaintext')
        self.assertEqual(second.rows, ['root-cred-seal-replace'])
        self.assertEqual(second.execute()[0], 0)
        self.assertEqual(self.cred('cred-unseal').execute()[0], 0)
        self.assertFalse(self.seal.exists())
        keeps = {f.name.split('.')[1].split('-')[0]: (f.read_bytes(), stat.S_IMODE(f.stat().st_mode))
                 for f in self.seal.parent.iterdir()}
        self.assertEqual(keeps, {'before': (initial, 0o600), 'removed': (replacement, 0o600)})

    def test_first_seal_cannot_replace_a_concurrent_writer(self):
        concurrent = self.envelope(b'concurrent ciphertext')

        def runner(argv, **kw):
            if argv[0] == '/usr/bin/systemd-run':
                self.seal.write_bytes(concurrent)
                self.seal.chmod(0o600)
                return 0, b'private probe stdout', b''
            return 0, self.envelope(b'new ciphertext'), b''

        self.ctx.run.side_effect = runner
        plan = self.cred('cred-seal', payload=b'value')
        self.assertNotEqual(plan.execute()[0], 0)
        self.assertEqual(self.seal.read_bytes(), concurrent)
        self.assertEqual(list(self.seal.parent.iterdir()), [self.seal])

    def test_credential_writer_holds_the_class_store_lock_during_encryption(self):
        def runner(argv, **kw):
            fd = os.open(self.seal.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            return 0, self.envelope(b'ciphertext'), b''

        self.ctx.run.side_effect = runner
        self.assertEqual(self.cred('cred-seal', payload=b'value').execute()[0], 0)


if __name__ == '__main__':
    unittest.main()
