"""Peer roles and signed approvals exercised over the real Unix socket."""

from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from adapt import approve_gate as ag, approve_operator_wire as wire, door_wire
from common import approve_canon as canon
from common import paths
from tests.test_approve_gate import Base, decide_msg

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
        self.refused("bad_shape", self.line(canon.canonical(decide_msg("reports-create")) + b"\n"))
        self.g.signer_uids = frozenset({ME})
        self.refused("not_eligible", self.ask("begin", {"request": "q20300102120000-00000000"}))    # no such
        self.g.signer_uids, self.g.door_uids = frozenset({0}), frozenset({ME})
        self.g.operator_uid = ME + 1
        self.assertEqual(self.line(canon.canonical(decide_msg("reports-read")) + b"\n"),
                         {"v": 1, "ok": True, "verdict": "allow"})
        self.refused("bad_shape", self.ask("reviews"))                     # a door speaks the door protocol only

    def test_oversized_and_broken_lines(self):
        with self.role("operator"):
            self.refused("too_big", self.line(b"x" * (ag.REQUEST_LINE_MAX + 10) + b"\n"))
            self.refused("bad_shape", self.line(b"not json\n"))
            self.refused("bad_shape", self.line(b'{"v":1,"op":"reviews"}\n'))
            self.refused("not_eligible", self.ask("nope"))
        with self.role("door"):
            self.refused("too_big", self.line(b"x" * (ag.LINE_MAX + 10) + b"\n"))

    def test_a_root_service_sends_a_full_size_text(self):
        text = "\n" * ag.DOC_MAX
        body = {"action": "run-script", "args_sha256": canon.sha256_hex(text.encode()), "summary": ["Run"],
                "text": text}
        with self.role("signer"):                                           # not root: the old limit
            self.refused("too_big", self.ask("root/ask", {"text": "x" * ag.REQUEST_LINE_MAX}))
        with mock.patch.object(ag, "_peer_uid", return_value=0), \
                mock.patch.object(ag.Gate, "role", lambda gate, uid: "signer"):
            rid = self.ask("root/ask", body)["request"]
            self.assertEqual(self.ask("begin", {"request": rid})["text"], text)

    def test_touch_and_one_shot_retry_over_the_socket(self):
        row, caller, digest = ("reports-create", "touch"), "session:operator", "ab" * 32
        with mock.patch.object(paths, "APPROVE_SOCKET", self.path, create=True), \
                mock.patch.object(wire, "peer_uid", return_value=0):
            with self.role("door"):
                result = door_wire.decide(row, caller, digest)
                self.assertEqual(result["verdict"], "needs_touch")
                rid = result["request"]
            with self.role("operator"):
                card, = self.ask("reviews")["reviews"]
                self.assertEqual((card["id"], card["tier"]), (rid, "touch"))
            with self.role("signer"):
                rec = canon.parse(canon.b64u_decode(self.ask("begin", {"request": rid})["record_b64u"]))
                self.assertEqual(self.ask("finish", {"request": rid,
                    "assertion": self.w.key.assert_record(rec)})["state"], "sending")
            with self.role("door"):
                with self.assertRaises(door_wire.ProtocolError):
                    door_wire.decide(row, caller, "cd" * 32, approval=rid)
                self.assertEqual(door_wire.decide(row, caller, digest, approval=rid), {"verdict": "allow"})
                with self.assertRaises(door_wire.ProtocolError):
                    door_wire.decide(row, caller, digest, approval=rid)

    def test_window_and_lock_up_over_the_socket(self):
        with self.role("operator"):
            rid = self.ask("window/begin")["request"]
        with self.role("signer"):
            rec = canon.parse(canon.b64u_decode(self.ask("begin", {"request": rid})["record_b64u"]))
            self.ask("finish", {"request": rid, "assertion": self.w.key.assert_record(rec)})
        with self.role("door"):
            self.assertEqual(self.line(canon.canonical(decide_msg("reports-window")) + b"\n")["verdict"], "allow")
        with self.role("operator"):
            self.assertIsNotNone(self.ask("state")["window"])
            self.assertTrue(self.ask("lock_up")["ok"])
            self.assertIsNone(self.ask("state")["window"])
        with self.role("door"):
            self.assertEqual(self.line(canon.canonical(decide_msg("reports-window")) + b"\n")["verdict"], "needs_window")

    def test_cancel_needs_no_key(self):
        with self.role("door"):
            rid = self.line(canon.canonical(decide_msg("reports-create")) + b"\n")["request"]
        with self.role("operator"):
            self.assertEqual(self.ask("cancel", {"request": rid})["state"], "refused")
            self.assertEqual(self.ask("status", {"request": rid})["state"], "refused")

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
