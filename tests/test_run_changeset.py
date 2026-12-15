from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from adapt import run_changeset as cs
from common import approve_canon as canon


class Changeset(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = temp.name
        self.p = Path(self.base)
        (self.p / 'etc/demo').mkdir(parents=True)
        self.roots = ('/etc/demo',)
        self.ctx = cs.Context(owner=os.geteuid())

    def file(self, where, data, mode=0o644):
        dest = self.p / where.lstrip('/')
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        dest.chmod(mode)
        return dest

    def before(self):
        return cs.capture(self.base, self.roots)

    def check(self, before):
        return cs.check(before, self.ctx, self.base)

    def test_only_exact_declared_bytes_and_mode_explain_changes(self):
        inv = self.before()
        self.file('/outside', b'ignored')
        self.file('/etc/demo/sub/approved', b'declared', 0o600)
        (self.p / 'etc/demo/sub').chmod(0o755)
        self.file('/etc/demo/runtime', b'not declared')
        self.ctx.installs['/etc/demo/sub/approved'] = (canon.sha256_hex(b'declared'), 0o600)
        self.assertEqual(self.check(inv).unreviewed, ['/etc/demo/runtime'])
        self.file('/etc/demo/sub/approved', b'declared', 0o644)
        self.assertCountEqual(self.check(inv).unreviewed, ['/etc/demo/runtime', '/etc/demo/sub', '/etc/demo/sub/approved'])

    def test_undo_bound_to_original_before_bytes_and_after_membership(self):
        self.file('/etc/demo/config', b'original')
        original = self.before()
        self.ctx.undo_before = original
        self.ctx.undo_hashes = cs.declared_before(['/etc/demo/config'], original.entries, self.base)
        self.file('/etc/demo/config', b'changed')
        added = self.file('/etc/demo/added', b'new')
        self.ctx.undo_after = self.before()
        added.unlink()
        self.file('/etc/demo/config', b'other')
        self.assertEqual(self.check(self.ctx.undo_after).unreviewed, ['/etc/demo/config'])
        self.file('/etc/demo/config', b'original')
        self.assertTrue(self.check(self.ctx.undo_after).ok)

    def test_symlinked_ancestor_is_never_scanned_or_used_for_cleanup(self):
        inv = self.before()
        cache = self.file('/etc/demo/__pycache__/file.pyc', b'generated')
        report = self.check(inv)
        self.assertIn('/etc/demo/__pycache__/file.pyc', report.pyc)
        actual = cache.parent
        actual.rename(actual.with_name('moved'))
        actual.symlink_to('moved', target_is_directory=True)
        with self.assertRaises(OSError):
            cs.remove_pyc(report.pyc, self.base)
        self.assertTrue(actual.with_name('moved').joinpath(cache.name).is_file())
        self.assertFalse(cs.capture(self.base, ('/etc/demo/__pycache__/file.pyc',)).entries)
        self.assertTrue(cs.capture(self.base, ('/etc/demo/__pycache__/file.pyc',)).errors)

    def test_incomplete_inventory_cannot_explain_changes(self):
        inv = self.before()
        path = self.p / 'inventory'
        cs.write_inventory(path, inv)
        path.write_bytes(path.read_bytes().rsplit(b'\n', 2)[0] + b'\n')
        with self.assertRaises(cs.ChangesetError):
            cs.read_inventory(path)
