import unittest

from manifest import schema
from tools import jobctl


class JobControl(unittest.TestCase):
    def test_shell_uses_the_same_uid_and_isolated_bridge(self):
        m = schema.parse({"schema": 1, "class": "report-reader", "uid": 20042, "command": ["/bin/true"]})
        cmd = jobctl.shell_command(m)
        self.assertIn(f"--unit={m.shell_unit}", cmd)
        self.assertIn("User=job-report-reader", cmd)
        self.assertIn("PrivateNetwork=yes", cmd)
        self.assertTrue(cmd[-3].endswith("/bridge/bridge.py"))
        self.assertEqual(cmd[-2:], ["--", "/bin/bash"])
