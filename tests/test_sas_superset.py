# SPDX-License-Identifier: Apache-2.0
"""Laptop-only hook fixtures that must work with a verified Sas session too."""
import unittest
from unittest.mock import patch

from tests import test_session_gate as hook


class SasSupersetTests(hook.HookCase):
    def test_laptop_calls_still_run(self):
        fixtures = (
            hook.event("Bash", command="curl -s http://127.0.0.1:16100/github/issues"),
            hook.event("Bash", command="gh issue list"),
            hook.event("Agent", prompt="summarize the changes"),
            hook.event("Task", prompt="check the formatting"),
            hook.event("Bash", command="cat <<'BODY'\nresearch & development\nBODY"),
            hook.event("Bash", command="echo ok # research & development"),
            hook.event("Bash", command="sleep 1 &", run_in_background=True),
        )
        with patch.object(hook.sg, "_is_agent_by_name", return_value=True):
            for event in fixtures:
                with self.subTest(event=event):
                    with patch("sasmode.access.local_status", return_value=None):
                        off = self.run_hook(event)
                    with patch("sasmode.access.local_status", return_value=object()):
                        on = self.run_hook(event)
                    self.assertEqual(off, (0, ""))
                    self.assertEqual(on, off)


if __name__ == "__main__":
    unittest.main()
