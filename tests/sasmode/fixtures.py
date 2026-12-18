# SPDX-License-Identifier: Apache-2.0
"""Run status and log I/O against an isolated synthetic root on any test uid."""
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from sasmode import status

BOOT = "11111111-2222-3333-4444-555555555555"


class LeaseFiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root.chmod(0o755)
        (self.root / "mode").mkdir(mode=0o755)
        (self.root / "log").mkdir(mode=0o700)
        self.file = self.root / "mode/status.json"
        self.path = "/mode/status.json"
        self.log = self.root / "log/commands.jsonl"
        self.log_path = "/log/commands.jsonl"
        self.boot = self.enterContext(patch.object(status, "boot_id", return_value=BOOT))
        open_file, fstat = os.open, os.fstat

        def open_root(path, flags, *args, **kwargs):
            return open_file(self.root if path == "/" else path, flags, *args, **kwargs)

        def root_owner(fd):
            fields = list(fstat(fd))
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)

        self.enterContext(patch.object(os, "open", side_effect=open_root))
        self.enterContext(patch.object(os, "fstat", side_effect=root_owner))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
