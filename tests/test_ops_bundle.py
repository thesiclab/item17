import os
import pwd
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from adapt import ops_bundle
from adapt.ops_base import Context, Refusal
from cli.script import Bundle
from common import approve_canon as canon, config, paths


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the root service's umask, whatever the developer's
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.site = config.loads('schema = 1\n[site]\nname = "offline"\n[ops]\nprivate_roots = ["/private"]\n'
                                 f'[python]\nbin = "{sys.executable}"\n')
        self.inbox = self.root / (paths.table(self.site)['OPS_STATE'].lstrip('/') + '/bundles')
        self.inbox.mkdir(mode=0o700, parents=True)
        self.bundle = Bundle('example', 'test', self.site)
        self.bundle.apply = 'touch ' + str(self.root / 'must-not-exist')
        self.bundle.add('/etc/example/demo', b'fixture data', 0o640)
        self.source = Path(self.bundle.write(str(self.root / 'stage')))
        self.argument = '/' + str(self.source.relative_to(self.root))

    def _execute(self, caller='submitter', uid=20001):
        with Context(caller, uid, 10, None, self.root, os.geteuid(), site=self.site, now=1704067200) as ctx:
            return ops_bundle.prepare(ctx, 'bundle-submit', [self.argument], b'').execute()

    def test_canonical_digest_attribution_and_no_execution(self):
        with patch.object(ops_bundle, '_collect', side_effect=lambda ctx, source, fd: ops_bundle._snapshot(source, fd)):
            code, out, err = self._execute()
            with self.assertRaisesRegex(Refusal, 'already submitted'):
                self._execute('other', 12002)
        self.assertEqual((code, err), (0, b''))
        bid = out.decode().split()[1]
        published = self.inbox / bid
        raw = (published / 'manifest.json').read_bytes()
        self.assertEqual(canon.sha256_hex(raw), bid)
        self.assertEqual(set(self.inbox.iterdir()), {published})
        self.assertEqual(stat.S_IMODE(published.stat().st_mode), 0o700)
        attribution = canon.parse_canonical((published / 'submitter.json').read_bytes())
        self.assertEqual(attribution, {'v': 1, 'at': 1704067200, 'bundle': bid, 'by': 'submitter', 'uid': 20001})
        for entry in canon.parse_canonical(raw)['files']:
            rel = entry['path']
            checked = published / 'bundle' / rel
            self.assertEqual(canon.sha256_hex(checked.read_bytes()), entry['sha256'])
            self.assertEqual(checked.read_bytes(), (self.source / rel).read_bytes())
            self.assertEqual(stat.S_IMODE(checked.stat().st_mode), entry['mode'])
        source_run = self.source / 'run.sh'
        source_run.write_text('modified later')
        self.assertIn(self.bundle.apply, (published / 'bundle/run.sh').read_text())
        self.assertFalse((self.root / 'must-not-exist').exists())

    def test_manifest_checksum_is_checked_from_the_copied_payload(self):
        (self.source / 'payload/etc/example/demo').write_bytes(b'not the hashed payload')
        with patch.object(ops_bundle, '_collect', side_effect=lambda ctx, source, fd: ops_bundle._snapshot(source, fd)):
            with self.assertRaisesRegex(Refusal, 'SHA256SUMS does not match'):
                self._execute()
        self.assertFalse(any(self.inbox.iterdir()))

    def test_untrusted_links_and_attestation_files_are_not_read_as_bundle_files(self):
        run = self.source / 'run.sh'
        origin = self.root / 'origin'
        run.rename(origin)
        for make_alias in (run.symlink_to, run.hardlink_to):
            make_alias(origin)
            with os.fdopen(os.memfd_create('bundle-test'), 'wb') as f, self.assertRaises(ValueError):
                ops_bundle._snapshot(str(self.source), f.fileno())
            run.unlink()
        origin.rename(run)
        (self.source / 'submitter.json').write_text('{"by":"operator","approved":true}')
        with os.fdopen(os.memfd_create('bundle-test'), 'wb') as f, self.assertRaisesRegex(ValueError, 'unexpected'):
            ops_bundle._snapshot(str(self.source), f.fileno())

    def test_shape_refuses_private_paths_and_stdin(self):
        with Context('submitter', 20001, 10, None, site=self.site) as ctx:
            for arg, body in [('relative', b''), ('/', b''), ('//stage', b''), ('/stage/../bundle', b''),
                              ('/home/operator/stage', b''), ('/private/a', b''), ('/stage', b'attestation')]:
                with self.subTest(arg=arg), self.assertRaises(Refusal):
                    ops_bundle.prepare(ctx, 'bundle-submit', [arg], body)

    @unittest.skipUnless(os.geteuid() == 0, 'requires root to run the reader with a different uid')
    def test_reader_has_callers_permissions(self):
        try:
            account = pwd.getpwnam('nobody')
        except KeyError:
            self.skipTest('requires an unprivileged account')
        self.root.chmod(0o755)
        payload = self.source / 'payload/etc/example/demo'
        payload.chmod(0o600)
        with self.assertRaisesRegex(Refusal, 'readable Item 17 bundle'):
            self._execute(account.pw_name, account.pw_uid)
        self.assertFalse(any(self.inbox.iterdir()))
        payload.chmod(0o644)
        code, out, _ = self._execute(account.pw_name, account.pw_uid)
        self.assertEqual(code, 0)
        bid = out.decode().split()[1]
        self.assertEqual((self.inbox / bid / 'bundle/payload/etc/example/demo').read_bytes(), b'fixture data')
