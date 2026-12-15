import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from adapt.ops_audit import ACTIVE, Audit, FIELDS
from common import approve_canon as canon


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the root service's umask, whatever the developer's
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.audit = Audit(self.folder, os.geteuid())
        self.active = self.folder / ACTIVE
        self.checkpoint = self.folder / 'checkpoint'

    def add(self, pid, at=1704067200, uid=20001, **extra):
        return self.audit.append(dict.fromkeys(FIELDS) | dict(pid=pid, uid=uid, at=at) | extra)

    def entries(self, **filters):
        return [canon.parse_canonical(line[:-1]) for line in self.audit.read(**filters)]

    def test_edit_and_cut_refuse(self):
        for pid in range(100, 103):
            self.add(pid)
        original = self.active.read_bytes()
        self.active.write_bytes(original.replace(b'"pid":101', b'"pid":201'))
        with self.assertRaisesRegex(ValueError, r'line 3: broken audit link to line 2'):
            self.audit.read()
        self.active.write_bytes(original.replace(b'"pid":102', b'"pid":202'))
        with self.assertRaisesRegex(ValueError, 'edited or cut'):
            self.add(103)
        self.active.write_bytes(original[:original.rindex(b'\n', 0, -1) + 1])
        with self.assertRaisesRegex(ValueError, 'edited or cut'):
            self.audit.read()

    def test_history_across_rotation_and_pending_prune(self):
        jan, feb = 1704067200, 1706745600
        first = self.add(10, jan, os_error='root diagnostic')
        self.add(11, jan, uid=20002)
        latest = self.add(12, feb)
        entries = self.entries(uid=20001, n=2)
        self.assertEqual([entry['pid'] for entry in entries], [10, 12])
        self.assertNotIn('os_error', entries[0])
        self.assertIn('os_error', self.entries(n=3)[0])
        with patch('adapt.ops_audit.os.unlink', side_effect=RuntimeError('power lost')):
            with self.assertRaisesRegex(RuntimeError, 'power lost'):
                self.audit.read(prune_before=feb + 1)
        self.assertEqual([e['pid'] for e in self.entries(n=10)], [12])
        self.audit.verify(latest)
        with self.assertRaisesRegex(ValueError, 'no longer in the chain'):
            self.audit.verify(first)
        self.add(13, feb + 1)
        self.assertEqual([e['pid'] for e in self.entries(n=10)], [12, 13])

    def test_recovers_first_fsynced_line_and_interrupted_rotation(self):
        jan, feb = 1704067200, 1706745600
        save = self.audit._save

        def before_final_save(d, cp):
            if cp['size']:
                raise RuntimeError('power lost')
            save(d, cp)

        with patch.object(self.audit, '_save', side_effect=before_final_save):
            with self.assertRaisesRegex(RuntimeError, 'power lost'):
                self.add(10, jan)
        first = canon.sha256_hex(self.active.read_bytes())
        self.audit.verify(first)
        with patch.object(self.audit, '_save', side_effect=RuntimeError('power lost')):
            with self.assertRaisesRegex(RuntimeError, 'power lost'):
                self.add(11, feb)
        latest = self.add(12, feb + 1)
        self.audit.verify([first, latest])
        self.assertEqual([e['pid'] for e in self.entries(n=10)], [10, 12])

    def test_recovery_refuses_partial_or_invalid_record(self):
        head = self.add(10)
        with self.active.open('ab') as out:
            out.write(b'{"prev":"' + head.encode() + b'"}\n')
        with self.assertRaisesRegex(ValueError, 'incomplete or edited'):
            self.add(11)

    def test_outside_heads_detect_a_self_consistent_rollback(self):
        old = self.add(10)
        log, checkpoint = self.active.read_bytes(), self.checkpoint.read_bytes()
        new = self.add(11)
        self.active.write_bytes(log)
        self.checkpoint.write_bytes(checkpoint)
        self.audit.verify(old)
        with self.assertRaisesRegex(ValueError, 'rolled back together'):
            self.audit.verify([new, old])
        with self.assertRaisesRegex(ValueError, 'no outside anchor'):
            self.audit.verify([])
        self.active.unlink()
        self.checkpoint.unlink()
        with self.assertRaisesRegex(ValueError, 'deleted or rolled back'):
            self.audit.verify(old)

    def test_refuses_unsafe_files_or_extra_input_fields(self):
        with self.assertRaisesRegex(ValueError, 'unexpected audit fields'):
            self.add(10, body='must not be logged')
        self.add(10)
        alias = self.folder / 'hardlink'
        alias.hardlink_to(self.active)
        with self.assertRaisesRegex(ValueError, 'links or permissions'):
            self.audit.read()
        alias.unlink()
        self.checkpoint.unlink()
        with self.assertRaisesRegex(ValueError, 'checkpoint missing'):
            self.audit.read()

    def test_verify_tool_checks_only_the_site_events_and_reports_a_cut(self):
        head = self.add(10)
        tool = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'tools/item17-ops-audit'))
        event = {'ev': 'ops_call', 'svc': 'test-ops', 'audit_head': head}

        def record(message, uid='0', unit='test-ops@2.service'):
            return json.dumps({'MESSAGE': json.dumps(message), '_UID': uid, '_SYSTEMD_UNIT': unit})

        raw = '\n'.join(['not JSON', record(event | {'audit_head': 'x'}, uid='1000'),
                         record(event | {'audit_head': 'x'}, unit='other-ops@2.service'),
                         record(event | {'svc': 'other-ops', 'audit_head': 'x'}),
                         record(event | {'ev': 'startup'}), record(event)]).encode()
        site = type('Site', (), {'prefix': 'test'})()
        with patch.object(tool['config'], 'site', return_value=site), \
                patch.object(tool['paths'], 'table', return_value={'OPS_LOG': str(self.folder)}), \
                patch.object(tool['os'], 'geteuid', return_value=0), \
                patch.dict(tool['main'].__globals__, Audit=lambda folder, owner: Audit(folder, self.audit.owner)), \
                patch.object(tool['subprocess'], 'run', return_value=subprocess.CompletedProcess([], 0, raw)), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(tool['main'](['--verify']), 0)
            self.assertIn('1 distinct retained journal head', out.getvalue())
            self.active.write_bytes(b'')
            self.assertEqual(tool['main'](['--verify']), 1)
            self.assertIn('edited or cut', err.getvalue())
