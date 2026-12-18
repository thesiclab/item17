# SPDX-License-Identifier: Apache-2.0
import json
import os
import stat
from unittest.mock import patch

from sasmode import service, status
from tests.sasmode.fixtures import BOOT, LeaseFiles


class StatusTests(LeaseFiles):
    now = 100 * status.NS

    def setUp(self):
        super().setUp()
        self.off = status.Status(1, "off", None, self.now, BOOT)
        self.on = status.Status(2, "sas", self.now + 120 * status.NS, self.now, BOOT)
        status.write_status(self.on, self.path)

    def read(self, now=None):
        return status.read_status(self.path, now_ns=self.now if now is None else now)

    def test_atomic_publication_and_replace_failure(self):
        with self.file.open("rb") as old:
            status.write_status(self.off, self.path)
            self.assertEqual(json.load(old)["mode"], "sas")
        self.assertEqual(self.read(), self.off)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o644)
        with patch.object(os, "replace", side_effect=OSError), self.assertRaises(OSError):
            status.write_status(self.on, self.path)
        self.assertEqual(self.read(), self.off)
        self.assertEqual(list(self.file.parent.iterdir()), [self.file])

    def test_invalid_times_and_reboot(self):
        self.assertEqual(self.read(), self.on)
        for now in (self.now - 1, self.now + 30 * status.NS, self.on.deadline):
            with self.subTest(now=now):
                self.assertIsNone(self.read(now))
        self.boot.return_value = "00000000-0000-0000-0000-000000000000"
        self.assertIsNone(self.read())
        with self.assertRaises(ValueError):
            status.Status(2, "sas", self.now + status.MAX_LEASE_SECONDS * status.NS + 1, self.now, BOOT)

    def test_exact_fields_and_types(self):
        raw = self.file.read_bytes().strip()
        for invalid in (raw + b" " * 512, raw[:-1], raw[:-1] + b',"extra":null}',
                        raw[:-1] + b',"generation":3}', raw.replace(b'"schema_version":2', b'"schema_version":true'),
                        raw.replace(b'"sas"', b'"unknown"'), raw.replace(b'"heartbeat"', b'"other"')):
            with self.subTest(invalid=invalid[:256]):
                self.file.write_bytes(invalid)
                self.assertIsNone(self.read())

    def test_file_and_parents_must_be_root_controlled(self):
        for path in (self.root, self.file.parent, self.file):
            with self.subTest(path=path):
                old = path.stat().st_mode
                path.chmod(old | 0o020)
                self.assertIsNone(self.read())
                path.chmod(old)
                fstat = os.fstat
                target = path.stat()

                def unowned(fd):
                    fs = fstat(fd)
                    if (fs.st_dev, fs.st_ino) != (target.st_dev, target.st_ino):
                        return fs
                    fields = list(fs)
                    fields[stat.ST_UID] = 1200
                    return os.stat_result(fields)

                with patch.object(os, "fstat", side_effect=unowned):
                    self.assertIsNone(self.read())
        self.assertEqual(self.read(), self.on)

    def test_symlink_and_fifo_are_not_accepted(self):
        (self.root / "alias").symlink_to(self.file.parent)
        self.assertIsNone(status.read_status("/alias/status.json", now_ns=self.now))
        old = self.file.with_suffix(".bak")
        self.file.rename(old)
        self.file.symlink_to(old)
        self.assertIsNone(self.read())
        self.file.unlink()
        os.mkfifo(self.file)
        self.assertIsNone(self.read())
