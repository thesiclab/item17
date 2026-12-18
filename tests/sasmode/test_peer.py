# SPDX-License-Identifier: Apache-2.0
import unittest
from unittest.mock import Mock, mock_open, patch

from common.peer import PeerIdentity, PeerInspector
from common.session_scope import is_session_scope, operator_unit
from sasmode.access import interactive_peer
from sasmode.peer import foreground

UID = 1534
PID = 77
GID = 42
UUID = "01234567-aaaa-bbbb-cccc-001122334455"
MANAGER = f"/user.slice/user-{UID}.slice/user@{UID}.service"
SCOPE = f"{MANAGER}/item17-operator-{UUID}.scope"


def inspector_for(*, uid=UID, pid=PID, gid=GID, cgroup=SCOPE, source="SO_PEERPIDFD"):
    inspector = Mock(spec=PeerInspector)
    inspector.credentials.return_value = (pid, uid, gid)
    inspector.identify.return_value = PeerIdentity(pid, uid, gid, 34, source)
    inspector.cgroup.return_value = f"0::{cgroup}\n"
    inspector.pidfd_pid.return_value = pid
    inspector.alive.return_value = True
    return inspector


class PeerTests(unittest.TestCase):
    def test_exact_session_path(self):
        for valid in (SCOPE, f"{MANAGER}/tmux-spawn-{UUID}.scope", f"{MANAGER}/{operator_unit()}"):
            self.assertTrue(is_session_scope(valid, UID))
        for invalid in (f"{SCOPE}/child", SCOPE.replace("user.slice", "system.slice"),
                        SCOPE.replace("/item17-", "/app.slice/item17-"), SCOPE.replace(str(UID), "1"),
                        SCOPE.upper(), SCOPE.replace(UUID, "suffix")):
            with self.subTest(invalid=invalid):
                self.assertFalse(is_session_scope(invalid, UID))

    def test_foreground_checks_job_control_group(self):
        for tty, tpgid, expected in ((1, 29, True), (1, 77, False), (0, -1, True)):
            with self.subTest(tty=tty, tpgid=tpgid), patch(
                    "builtins.open", mock_open(read_data=f"77 (x ) y) S 1 29 2 {tty} {tpgid}\n".encode())):
                self.assertIs(foreground(77), expected)

    def test_scope_and_pinned_identity(self):
        conn = object()
        inspector = inspector_for()
        peer = interactive_peer(conn, operator_uid=UID, inspector=inspector)
        self.assertEqual((peer.pid, peer.uid, peer.pidfd), (PID, UID, 34))
        inspector.close.assert_not_called()
        for variant, value in (("pidfd_pid", PID + 1), ("alive", False), ("cgroup", "0::/system.slice\n")):
            with self.subTest(variant=variant):
                inspector = inspector_for()
                getattr(inspector, variant).return_value = value
                self.assertIsNone(interactive_peer(conn, operator_uid=UID, inspector=inspector))
                inspector.close.assert_called_once_with(34)

    def test_wrong_uid_and_pidfd_fallback_do_not_authorize(self):
        conn = object()
        wrong = inspector_for(uid=UID + 1)
        self.assertIsNone(interactive_peer(conn, operator_uid=UID, inspector=wrong))
        wrong.identify.assert_not_called()
        fallback = inspector_for(source="pidfd_open")
        self.assertIsNone(interactive_peer(conn, operator_uid=UID, inspector=fallback))
        fallback.close.assert_called_once_with(34)
