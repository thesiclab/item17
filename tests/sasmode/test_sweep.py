# SPDX-License-Identifier: Apache-2.0
import json
import os
from os import fstat
import stat
import time
from types import SimpleNamespace
from unittest.mock import patch

from common import config, paths
from sasmode import served, sweep
from tests.sasmode.fixtures import LeaseFiles


class SweepTests(LeaseFiles):
    def setUp(self):
        super().setUp()
        for name in ("runtime", "pending", "home"):
            (self.root / name).mkdir(mode=0o700)
        self.home = self.root / "home"
        self.gid = os.getgid()
        self.account = SimpleNamespace(pw_uid=os.getuid(), pw_dir="/home", pw_gid=self.gid)
        self.enterContext(patch.object(paths, "SAS_SWEEP_DIR", "/pending", create=True))
        self.enterContext(patch.object(paths, "SAS_SWEEP_REPORT", "/mode/sweep.json", create=True))
        self.queue = self.enterContext(patch.object(sweep, "_start_sweep"))

    def _scan(self, matchers, since, **kwargs):
        # LeaseFiles virtualizes root ownership for trusted paths. The scan
        # must see the test uid that really owns the simulated operator files.
        with patch.object(os, "fstat", fstat):
            return sweep.sweep(matchers, since, self.account, workers=1, seconds=3,
                               unit_list=[("/home", True, False)], **kwargs)

    def test_handoff_scans_served_value_and_gate_shape_without_reporting_values(self):
        value = b"shorter joinedlongword"
        token = b"ghp_" + b"Z" * 35
        start = time.time_ns()
        log = served.Served("/runtime", since_ns=start)
        log.add(value + b"\n\n")
        log.add(value)
        log.add(b"short")
        log.close()
        self.assertNotIn(value, (self.root / "runtime" / served.FILENAME).read_bytes())
        self.assertTrue(sweep.handoff("/runtime"))
        self.assertFalse(sweep.handoff("/runtime"))
        self.queue.assert_called_once_with()
        since, matchers = sweep.take_pending()
        self.assertEqual(since, start)
        self.assertIsNone(sweep.take_pending())

        (self.home / "trace.txt").write_bytes(b'value="' + value + b'"')
        (self.home / "gate.txt").write_bytes(b"token: " + token)
        (self.home / "prefix.txt").write_bytes(b"prefix" + value)
        (self.home / token.decode()).write_bytes(value)
        # Follow neither file symlinks, binary files, nor cached directories.
        (self.home / "link.txt").symlink_to(self.home / "trace.txt")
        (self.home / "binary.log").write_bytes(b"\0" + value)
        cache = self.home / "cache"
        cache.mkdir()
        (cache / "CACHEDIR.TAG").touch()
        (cache / "secret.log").write_bytes(value)
        report = self._scan(matchers, since)
        self.assertEqual(report["values"], 2)
        self.assertEqual(report["unchecked_values"], 1)
        expected = []
        for name, rule in ((token.decode(), 'served-value'), ('trace.txt', 'served-value'),
                           ('gate.txt', 'github-token')):
            info = (self.home / name).stat()
            expected.append({'device': info.st_dev, 'inode': info.st_ino, 'rule': rule})
        expected.sort(key=lambda hit: (hit['rule'] != 'served-value', hit['device'], hit['inode'], hit['rule']))
        self.assertEqual(report["hits"], expected)
        with patch.object(sweep.pwd, "getpwnam", return_value=self.account) as lookup:
            sweep.write_report(report)
        lookup.assert_called_once_with(config.site().operator)
        target = self.root / "mode/sweep.json"
        data = target.read_bytes()
        self.assertEqual(json.loads(data)["hits"], expected)
        self.assertNotIn(value, data)
        self.assertNotIn(token, data)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(target.stat().st_uid, self.account.pw_uid)

    def test_scan_indicates_byte_cap_instead_of_claiming_complete(self):
        (self.home / "big.txt").write_bytes(b"x" * 16)
        report = self._scan([], time.time_ns(), total_cap=15)
        self.assertFalse(report["complete"])
        self.assertEqual(report["files"], 0)

    def test_short_served_marker_is_never_in_a_persisted_filename(self):
        marker = b'demoxy'
        start = time.time_ns()
        log = served.Served('/runtime', since_ns=start)
        log.add(marker)
        log.close()
        self.assertTrue(sweep.handoff('/runtime'))
        since, matchers = sweep.take_pending()
        (self.home / marker.decode()).write_bytes(b'token: ghp_' + b'Z' * 35)
        report = self._scan(matchers, since)
        self.assertEqual(len(report['hits']), 1)
        sweep.write_report(report, account=self.account)
        self.assertNotIn(marker, (self.root / 'mode/sweep.json').read_bytes())

    def test_report_is_not_group_readable(self):
        sweep.write_report({}, account=self.account)
        meta = (self.root / 'mode/sweep.json').stat()
        self.assertEqual(stat.S_IMODE(meta.st_mode), 0o600)
        self.assertEqual(meta.st_uid, self.account.pw_uid)

