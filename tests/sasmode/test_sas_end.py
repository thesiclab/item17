# SPDX-License-Identifier: Apache-2.0
"""Exercise the Sas boundary without systemd, a privileged test user or a real root shell."""
import io
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import threading
from unittest.mock import Mock, patch

from adapt import approve_operator_wire as wire
from sasmode import elevate, service, status
from tests.sasmode.fixtures import LeaseFiles
from tests.sasmode.test_peer import GID, PID, UID, inspector_for

ROOT = Path(__file__).resolve().parents[2]


class RunnerTests(LeaseFiles):
    def setUp(self):
        super().setUp()
        self.now = 100 * status.NS
        self.lease = service.Lease(clock=lambda: self.now, path=self.path)
        self.assertTrue(self.lease.refresh())
        self.foreground = self.enterContext(patch.object(elevate, "foreground", return_value=True))

    def handle(self, peer, inspector, runner):
        return elevate.handle(peer, UID, inspector=inspector, runner=runner, clock=self.lease.clock,
                              lease_path=self.path, log_path=self.log_path)

    def request(self, *, inspector=None, command=b"id -u", runner=None):
        if inspector is None:
            inspector = inspector_for(pid=os.getpid(), gid=os.getgid())
        if runner is None:
            runner = Mock(side_effect=AssertionError("unexpected launch"))
        peer, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        credentials = elevate._CREDENTIALS
        with peer, client, patch.object(elevate, "_CREDENTIALS", wraps=credentials) as creds:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            creds.size = credentials.size
            creds.pack.side_effect = lambda pid, uid, gid: credentials.pack(pid, os.getuid(), gid)
            client.sendmsg([elevate._HEADER.pack(3, len(command)), command])
            self.handle(peer, inspector, runner)

    def test_operator_command_is_logged_before_execution(self):
        inspector = inspector_for(pid=os.getpid(), gid=os.getgid())

        def run(conn, command, data, *, deadline, clock, active):
            self.assertEqual((command, data), ("id -u", b""))
            self.assertTrue(active())
            self.assertEqual(deadline, self.now + 3 * status.NS)
            record = json.loads(self.log.read_bytes())
            self.assertEqual((record["uid"], record["command"]), (UID, "id -u"))
            self.assertEqual(self.log.stat().st_mode & 0o777, 0o600)
            conn.send(b"O0\n")
            return 0

        # Exercise the real client as well. Its root-server check is synthetic
        # when running the test unprivileged; packet delivery remains real.
        socket_path = self.root / "cmd.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            server.bind(str(socket_path))
            server.listen(1)
            server.settimeout(2)
            errors = []

            def worker():
                try:
                    conn, _ = server.accept()
                    with conn:
                        self.handle(conn, inspector, run)
                except Exception as e:
                    errors.append(e)

            output = io.BytesIO()
            credentials = elevate._CREDENTIALS
            with patch.object(elevate, "peer_uid", return_value=0), patch.object(elevate, "_CREDENTIALS", wraps=credentials) as creds:
                creds.size = credentials.size
                creds.pack.side_effect = lambda pid, uid, gid: credentials.pack(pid, os.getuid(), gid)
                thread = threading.Thread(target=worker)
                thread.start()
                try:
                    try:
                        self.assertEqual(elevate.call("id -u", 3, b"", output, path=str(socket_path)), 0)
                    except OSError:
                        if errors:
                            raise errors[0]
                        raise
                finally:
                    thread.join(3)
            self.assertEqual(errors, [])
            self.assertEqual(output.getvalue(), b"0\n")
            inspector.close.assert_called_once_with(34)

    def test_wrong_uid_scope_packet_sender_or_no_lease_refuses(self):
        for inspector in (inspector_for(uid=UID + 1), inspector_for(cgroup="/outside"), inspector_for(pid=PID, gid=GID)):
            with self.subTest(inspector=inspector):
                self.request(inspector=inspector)
        self.foreground.return_value = False
        self.request()
        self.foreground.return_value = True
        self.lease.clear()
        self.request()
        self.assertFalse(self.log.exists())

    def test_log_fsync_failure_does_not_launch(self):
        runner = Mock()
        with patch.object(os, "fsync", side_effect=OSError("disk failure")), self.assertRaises(OSError):
            self.request(runner=runner)
        runner.assert_not_called()

    def test_shell_returns_plain_output_and_status(self):
        server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with server, client:
            server.settimeout(1)
            client.settimeout(1)
            code = elevate._run(server, 'cat; printf "stderr\\n" >&2; exit 7', b"stdin\n",
                                deadline=status.boottime_ns() + status.NS,
                                clock=status.boottime_ns, active=lambda: True)
            server.shutdown(socket.SHUT_WR)
            output = bytearray()
            while packet := client.recv(1024):
                self.assertEqual(packet[:1], b"O")
                output.extend(packet[1:])
        self.assertEqual((code, output), (7, b"stdin\nstderr\n"))

    def test_fake_hour_ends_status_and_refuses_socket_and_cli(self):
        self.now += 59 * 60 * status.NS
        self.assertTrue(self.lease.refresh())
        self.assertEqual(status.read_status(self.path, now_ns=self.now).mode, "sas")
        self.now += 60 * status.NS
        self.assertFalse(status.operator_status(clock=self.lease.clock, path=self.path)["on"])
        self.request()  # the runner refuses even before teardown replaces the old record
        self.assertFalse(self.lease.refresh())
        self.assertEqual(status.read_status(self.path, now_ns=self.now).mode, "off")
        script = self.root / "trailcam-sas-root"
        template = (ROOT / "tools/@PREFIX@-sas-root").read_text()
        script.write_text(template.replace("@PY@", sys.executable).replace("@FW_LIB@", str(ROOT))
                          .replace("@PREFIX@", "trailcam"))
        err = io.StringIO()
        with patch.object(sys, "argv", [str(script), "--", "id -u"]), patch.object(sys, "stderr", err), \
                patch.object(sys, "path", sys.path.copy()), \
                patch("common.paths.SAS_COMMAND_SOCKET", str(self.root / "stopped.sock")), \
                self.assertRaises(SystemExit) as refused:
            runpy.run_path(str(script), run_name="__main__")
        self.assertEqual(refused.exception.code, 3)
        self.assertEqual(err.getvalue(), "trailcam-sas-root: unavailable or refused; requires Sas Mode On in the interactive session\n")

    def test_off_wire_rejects_nonroot_and_clears_before_acknowledging(self):
        peer = Mock()
        with patch.object(wire, "peer_uid", return_value=UID), patch.object(wire, "receive") as request:
            self.assertFalse(service._control(peer, self.lease))
            request.assert_not_called()

        def send(conn, reply):
            self.assertEqual(status.read_status(self.path, now_ns=self.now).mode, "off")
            self.assertEqual(reply, {"v": 1, "ok": True})

        with patch.object(wire, "peer_uid", return_value=0), \
                patch.object(wire, "receive", return_value={"v": 1, "op": "off", "body": {}}), \
                patch.object(wire, "send", side_effect=send) as reply:
            self.assertTrue(service._control(peer, self.lease))
            reply.assert_called_once()

    def test_running_root_command_observes_renewal_past_original_deadline(self):
        lease = self.lease
        original = lease.deadline = self.now + status.NS
        lease.refresh()

        def run(conn, command, data, *, deadline, clock, active):
            self.assertGreater(deadline, original)
            lease.deadline = original + 300 * status.NS
            self.now = original
            self.assertTrue(lease.refresh())
            self.assertTrue(active())
            return 0

        self.request(runner=run)

    def test_renew_replaces_deadline_without_replacing_generation(self):
        lease = self.lease
        orig = lease.deadline
        req = {"v": 1, "op": "renew", "body": {"terms": {"purpose": "renew", "minutes": 5,
               "generation": f"{lease.generation ^ 1:x}"}, "session": None, "factor_id": None, "factor": None}}
        with patch.object(service, "_arm_deadline", return_value="short.timer") as arm:
            self.assertEqual(service._renew(req, lease, None)["reason"], "sas_off")
            arm.assert_not_called()
            self.assertEqual(lease.deadline, orig)
            req["body"]["terms"]["generation"] = f"{lease.generation:x}"
            lease.timer = "original.timer"
            self.assertTrue(service._renew(req, lease, None)["ok"])
            deadline = self.now + 300 * status.NS
            arm.assert_called_once_with(deadline, "original.timer")
            published = status.read_status(self.path, now_ns=self.now)
            self.assertEqual((published.generation, published.deadline), (lease.generation, deadline))
            self.now = deadline
            self.assertEqual(service._renew(req, lease, None)["reason"], "sas_off")
            self.assertEqual(arm.call_count, 1)

    def test_failed_start_stops_units(self):
        self.file.unlink()  # Start without the active lease installed by RunnerTests.setUp.
        stopped = [False]

        def ctl(action, *units):
            if action == "start":
                self.assertTrue(self.lease.refresh())  # A partial start published a lease before failing.
                raise subprocess.CalledProcessError(1, "systemctl start")
            stopped[0] = units == (service.paths.SAS_UNIT,)
            self.lease.clear()

        with patch.object(service.paths, "SAS_STATUS", self.path), \
                patch.object(service, "_systemctl", side_effect=ctl), self.assertRaises(subprocess.CalledProcessError):
            service.start()
        self.assertTrue(stopped[0])
        self.assertEqual(status.read_status(self.path, now_ns=self.now).mode, "off")

    def test_teardown_publishes_off_and_stops_only_elevate(self):
        with patch("common.paths.SAS_STATUS", self.path), patch.object(service, "_systemctl") as ctl, \
                patch.object(status, "boottime_ns", self.lease.clock), \
                patch.object(service.access, "site_operator_uid", return_value=4242), \
                patch.object(service.runscope, "kill_run_scopes") as kill:
            service.teardown()
            ctl.assert_called_once_with("--no-block", "stop", service.paths.SAS_ELEVATE_UNIT)
            kill.assert_called_once_with(4242)  # the vault run scopes end with the lease
            self.assertEqual(status.read_status(self.path, now_ns=self.now).mode, "off")

    def test_off_publication_failure_withdraws_the_previous_lease(self):
        with patch.object(os, "replace", side_effect=OSError("disk failure")), self.assertRaises(OSError):
            self.lease.clear()
        self.assertIsNone(status.read_status(self.path, now_ns=self.now))
