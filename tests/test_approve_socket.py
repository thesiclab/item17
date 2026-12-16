"""The approval service's one Unix socket (adapt/approve_gate.py serve): the kernel-named peer uid decides who may
ask what, and park, window, touch, cancel and tier loosening work end to end over it with the test credential (a
software authenticator). No TCP port is opened. common/door.py is the door's client, used here as a door would."""

from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from adapt import approve_gate as ag
from common import approve_canon as canon
from common import door, paths
from common import tiers
from tests.test_approve_gate import Base, park_msg

ME = os.geteuid()


class Socket(Base):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp(dir=self.w.root)
        self.path = os.path.join(self.dir, "approve.sock")
        self.as_role = "operator"
        self.srv = ag.serve(self.g, self.path)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def role(self, role):
        """This test process is one uid; the role a peer gets is set here, after the kernel named the peer."""
        self.as_role = role
        real = ag.Gate.role

        def role_of(gate, uid):
            self.assertEqual(uid, ME)          # the uid really came from SO_PEERCRED
            return {"door": "door", "operator": "operator", "signer": "signer"}.get(self.as_role) if \
                self.as_role else real(gate, uid)
        return mock.patch.object(ag.Gate, "role", role_of)

    def line(self, raw: bytes) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(10)
            c.connect(self.path)
            c.sendall(raw)
            with c.makefile("rb") as f:
                return canon.parse_canonical(f.readline()[:-1])

    def ask(self, op, body=None):
        return self.line(canon.canonical({"v": 1, "op": op, "body": body or {}}) + b"\n")

    def closed_at_once(self, wait=3.0) -> bool:
        """Connect and send nothing: True when the service closes the connection without waiting for a line."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(wait)
            c.connect(self.path)
            try:
                return c.recv(1) == b""
            except ConnectionResetError:
                return True
            except socket.timeout:
                return False

    def test_socket_is_0666_and_the_uid_decides(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o666)
        self.g.operator_uid = ME + 1                      # this uid is nobody to the service: closed at accept
        self.assertTrue(self.closed_at_once())
        self.g.operator_uid = ME
        self.assertEqual(self.ask("reviews")["reviews"], [])
        self.refused("not_eligible", self.ask("begin", {"request": "q20300102120000-00000000"}))   # signer only
        with mock.patch.object(ag.sas_access, "skip_touch", return_value=False):
            self.refused("not_eligible", self.line(canon.canonical(park_msg(["github-issue"])) + b"\n"))
        self.g.signer_uids = frozenset({ME})
        self.refused("not_eligible", self.ask("begin", {"request": "q20300102120000-00000000"}))    # no such
        self.g.signer_uids, self.g.door_uids = frozenset({0}), frozenset({ME})
        self.g.operator_uid = ME + 1
        self.assertEqual(self.line(canon.canonical(park_msg(["github-read"])) + b"\n"),
                         {"v": 1, "verdict": "run", "tier": "free"})
        self.refused("bad_shape", self.ask("reviews"))                     # a door speaks the door protocol only

    def test_only_the_verified_operator_can_get_sas_touch_run_from_the_door_socket(self):
        self.g.operator_uid = ME
        allowed = True

        def skip(conn, *, operator_uid):
            self.assertEqual((ag._peer_uid(conn), operator_uid), (ME, ME))
            return allowed

        with self.role("operator"), mock.patch.object(ag.sas_access, "skip_touch", side_effect=skip), \
                mock.patch.object(paths, "APPROVE_SOCKET", self.path, create=True):
            def ask(actions):
                return door.park("github", actions, "ab" * 32, ["open an issue"])

            self.assertEqual(ask(["github-issue"])["verdict"], "run")
            for actions in (["github-issue", "github-pr-merge"], ["github-pr-merge"], ["github-issue", "missing"],
                            ["missing"], ["github-read"], ["headless-claude"], ["github-issue", "headless-claude"]):
                with self.subTest(actions=actions), self.assertRaises(door.ParkRefused) as refusal:
                    ask(actions)
                self.assertEqual(refusal.exception.reason, "not_eligible")
            msg = park_msg(["github-issue"]) | {"uid": ME, "pid": os.getpid()}
            self.refused("bad_shape", self.line(canon.canonical(msg) + b"\n"))
            self.refused("not_eligible", self.g.handle_line(canon.canonical(park_msg(["github-issue"])) + b"\n", ME))
            allowed = False
            with self.assertRaises(door.ParkRefused):
                ask(["github-issue"])
        self.assertEqual(self.g.requests, {})

        self.g.operator_uid = ME + 1
        msg = canon.canonical(park_msg(["github-issue"])) + b"\n"
        with self.role("signer"), mock.patch.object(ag.sas_access, "skip_touch", return_value=True):
            self.refused("bad_shape", self.line(msg))
        with self.role("door"), mock.patch.object(ag.sas_access, "skip_touch", return_value=True):
            self.assertEqual(self.line(msg)["verdict"], "park")

    def test_oversized_and_broken_lines(self):
        with self.role("operator"):
            self.refused("too_big", self.line(b"x" * (ag.REQUEST_LINE_MAX + 10) + b"\n"))
            self.refused("bad_shape", self.line(b"not json\n"))
            self.refused("bad_shape", self.line(b'{"v":1,"op":"reviews"}\n'))
            self.refused("not_eligible", self.ask("nope"))
        with self.role("door"):
            self.refused("too_big", self.line(b"x" * (door.LINE_MAX + 10) + b"\n"))

    def test_park_touch_use_over_the_socket_with_the_door_client(self):
        with self.role("door"), mock.patch.object(paths, "APPROVE_SOCKET", self.path, create=True):
            h = door.args_sha256("github", "issue-create", {"repo": "example/repo", "title": "x"})
            a = door.park("github", ["github-issue"], h, door.summary(["open an issue on example/repo"]))
            self.assertEqual((a["verdict"], a["tier"]), ("park", "touch"))
            self.assertEqual(door.status(a["request"]), {"v": 1, "state": "parked"})
        with self.role("operator"):
            card, = self.ask("reviews")["reviews"]
            self.assertEqual((card["id"], card["tier"]), (a["request"], "touch"))
        with self.role("signer"):
            rec = canon.parse(canon.b64u_decode(self.ask("begin", {"request": a["request"]})["record_b64u"]))
            self.assertEqual(self.ask("finish", {"request": a["request"],
                                                 "assertion": self.w.key.assert_record(rec)})["state"], "sending")
        with self.role("door"), mock.patch.object(paths, "APPROVE_SOCKET", self.path, create=True):
            self.assertEqual(door.status(a["request"]), {"v": 1, "state": "granted"})
            self.assertEqual(door.use(a["request"], h), {"v": 1, "ok": True})
            with self.assertRaises(door.ParkRefused) as cm:
                door.use(a["request"], h)
            self.assertEqual(cm.exception.reason, "grant_used")

    def test_window_and_lock_up_over_the_socket(self):
        with self.role("operator"):
            rid = self.ask("window/begin")["request"]
        with self.role("signer"):
            rec = canon.parse(canon.b64u_decode(self.ask("begin", {"request": rid})["record_b64u"]))
            self.ask("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)})
        with self.role("door"):
            self.assertEqual(self.line(canon.canonical(park_msg(["headless-claude"])) + b"\n")["verdict"], "run")
        with self.role("operator"):
            self.assertIsNotNone(self.ask("state")["window"])
            self.assertTrue(self.ask("lock_up")["ok"])
            self.assertIsNone(self.ask("state")["window"])
        with self.role("door"):
            self.assertEqual(self.line(canon.canonical(park_msg(["headless-claude"])) + b"\n")["verdict"], "park")

    def test_cancel_needs_no_key(self):
        with self.role("door"):
            rid = self.line(canon.canonical(park_msg(["github-issue"])) + b"\n")["request"]
        with self.role("operator"):
            self.assertEqual(self.ask("cancel", {"request": rid})["state"], "refused")
        with self.role("door"):
            self.assertEqual(self.line(canon.canonical({"v": 1, "op": "status", "request": rid}) + b"\n"),
                             {"v": 1, "state": "refused"})

    def test_tier_loosen_takes_a_touch_tighten_is_free(self):
        with self.role("operator"):
            rid = self.ask("tier/begin", {"v": 2, "row": "github-issue", "from": "touch", "to": "window"})["request"]
        with self.role("signer"):
            rec = canon.parse(canon.b64u_decode(self.ask("begin", {"request": rid})["record_b64u"]))
            self.ask("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)})
        self.assertEqual(tiers.row(tiers.read(self.w.paths.tiers, ME), "github-issue")["tier"], "window")
        with self.role("operator"):
            self.assertTrue(self.ask("tier/begin", {"v": 2, "row": "github-issue", "from": "window",
                                                    "to": "touch"})["ok"])
        self.assertEqual(tiers.row(tiers.read(self.w.paths.tiers, ME), "github-issue")["tier"], "touch")

    def test_an_unknown_peer_gets_no_worker(self):
        with mock.patch.object(ag.Gate, "role", lambda gate, uid: None):
            self.assertTrue(self.closed_at_once())
        with self.role("operator"):
            self.assertFalse(self.closed_at_once(0.5))   # a known peer is read (until its time runs out)

    def test_workers_are_bounded_and_a_slow_line_times_out(self):
        self.srv.slots = threading.BoundedSemaphore(1)
        with self.role("operator"), mock.patch.object(ag, "REQUEST_TIME_S", 1.5):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow:
                slow.settimeout(5)
                slow.connect(self.path)
                t0 = time.monotonic()
                slow.sendall(b'{"v":1,')                       # holds the only worker, never ends its line
                time.sleep(0.3)
                self.assertTrue(self.closed_at_once())          # full: a new connection is closed at once
                for _ in range(3):                              # trickling bytes does not extend its time
                    time.sleep(0.3)
                    try:
                        slow.sendall(b" ")
                    except OSError:
                        break
                with slow.makefile("rb") as f:
                    self.assertEqual(canon.parse_canonical(f.readline()[:-1])["reason"], "too_big")
                self.assertLess(time.monotonic() - t0, 3.5)
            for _ in range(60):                                 # the slot comes back once the worker ends
                try:
                    reviews = self.ask("reviews")["reviews"]
                    break
                except (OSError, ValueError):
                    time.sleep(0.05)
            self.assertEqual(reviews, [])

    def test_no_tcp_listener(self):
        self.assertEqual(self.srv.socket.family, socket.AF_UNIX)


if __name__ == "__main__":
    unittest.main()
