# SPDX-License-Identifier: Apache-2.0
import json
import os
import stat
from unittest.mock import patch

from sasmode.audit import AuditEvent, DurableAudit
from tests.sasmode.fixtures import LeaseFiles


class DurableAuditTests(LeaseFiles):
    def setUp(self):
        super().setUp()
        self.event = AuditEvent(123, "activation", 1500, "read.scope", 'quoted "title"\n\N{SNOWMAN}', "value_ready")
        self.read_log = self.root / "log/reads.jsonl"

    def test_durable_append_and_full_log_preserve_records(self):
        audit = DurableAudit("/log", max_bytes=240)
        synced = []
        fsync = os.fsync

        def sync(fd):
            synced.append(stat.S_IFMT(os.fstat(fd).st_mode))
            fsync(fd)

        with patch.object(os, "fsync", side_effect=sync):
            audit.record(self.event)
        before = self.read_log.read_bytes()
        self.assertEqual(len(before.splitlines()), 1)
        self.assertEqual(synced, [stat.S_IFREG, stat.S_IFDIR])
        self.assertEqual(json.loads(before)["item"], self.event.item)
        self.assertEqual(stat.S_IMODE(self.read_log.stat().st_mode), 0o600)
        with self.assertRaisesRegex(OSError, "full"):
            audit.record(self.event)
        self.assertEqual(self.read_log.read_bytes(), before)

    def test_rejects_symlinks_and_damaged_log_without_modifying_them(self):
        audit = DurableAudit("/log")
        target = self.root / "log/target"
        target.touch(mode=0o600)
        self.read_log.symlink_to(target)
        with self.assertRaises(OSError):
            audit.record(self.event)
        self.assertEqual(target.read_bytes(), b"")
        self.read_log.unlink()
        self.read_log.touch(mode=0o600)
        self.read_log.write_bytes(b'{"interrupted":')
        with self.assertRaisesRegex(OSError, "incomplete"):
            audit.record(self.event)
        self.assertEqual(self.read_log.read_bytes(), b'{"interrupted":')

    def test_failed_sync_is_not_a_successful_audit(self):
        audit = DurableAudit("/log")
        with patch.object(os, "fsync", side_effect=OSError("storage failed")):
            with self.assertRaisesRegex(OSError, "storage failed"):
                audit.record(self.event)
