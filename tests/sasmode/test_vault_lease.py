# SPDX-License-Identifier: Apache-2.0
from contextlib import ExitStack
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from common import config, paths
from sasmode import events, runscope, service, status, vault_lease
from sasmode.envelope import Envelope, FactorType, Metadata


class VaultLeaseTests(unittest.TestCase):
    def setUp(self):
        self.site = config.loads('''schema = 1
[site]
name = "deskbox"
[vault]
vaults = {work = "op:work-id"}
default = "work"
[sas]
vault_provider = "op"
vaults = ["work"]
provider_sha256 = "''' + "a" * 64 + '"')
        self.enterContext(config.using(self.site))
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(paths, "SAS_RUN_DIR", str(self.dir)))
        self.enterContext(patch.object(status, "boot_id", return_value="11111111-2222-3333-4444-555555555555"))

    def test_control_activation_sends_the_envelope_and_waits_for_commit(self):
        share, factor = b"t" * 32, b"f" * 32
        envelope = Envelope.seal(Metadata(paths.PREFIX, 5, "device-1", FactorType.PRF), b"test-credential", share, factor)
        control_path = str(self.dir / "control.sock")
        commands = []
        result = []
        received = []

        def activate():
            try:
                service.start("activation-1", envelope, factor)
            except Exception as exc:
                result.append(exc)

        with ExitStack() as stack:
            listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
            listener.bind(control_path)
            listener.listen(1)
            listener.settimeout(3)
            stack.enter_context(patch.object(paths, "SAS_CONTROL_SOCKET", control_path))
            stack.enter_context(patch.object(service, "_require_root"))
            stack.enter_context(patch.object(vault_lease.wire, "peer_uid", return_value=0))
            stack.enter_context(patch.object(service, "_systemctl", side_effect=lambda *cmd: commands.append(cmd)))
            stack.enter_context(patch.object(status, "operator_status", side_effect=lambda: {"on": bool(received)}))
            worker = threading.Thread(target=activate, daemon=True)
            worker.start()
            connection, _ = listener.accept()
            with connection:
                self.assertEqual(vault_lease._receive_activation(connection), ("activation-1", envelope, factor))
                self.assertEqual(commands, [("start", "--no-block", paths.SAS_UNIT)])
                received.append(True)
                connection.send(vault_lease._ACK)
            worker.join(3)
            self.assertFalse(worker.is_alive())
        self.assertEqual(result, [])
        self.assertEqual(commands[-1], ("start", paths.SAS_ELEVATE_UNIT))

    def test_teardown_kills_only_run_scopes_and_hands_off_once(self):
        uid = 1500
        cgroot = self.dir / "cgroup"
        manager = Path(runscope.user_manager(uid, root=cgroot))
        run_scope = manager / "app.slice" / (
            runscope.scope_prefix() + "11111111-2222-3333-4444-555555555555.scope")
        unrelated = manager / "normal.scope"
        for scope in (run_scope, unrelated):
            scope.mkdir(parents=True)
            (scope / "cgroup.kill").touch()
        (self.dir / vault_lease._COMMITTED).touch()
        seen = []
        kill = runscope.kill_run_scopes

        def handoff(directory):
            self.assertEqual((run_scope / "cgroup.kill").read_bytes(), b"1")
            self.assertEqual((unrelated / "cgroup.kill").read_bytes(), b"")
            seen.append(("sweep", directory))
            return True

        with (patch.object(vault_lease.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=uid)),
              patch.object(service, "_clear", side_effect=lambda *_: seen.append("clear")),
              patch.object(service, "_require_root"),
              patch.object(service, "_systemctl"),
              patch.object(runscope, "kill_run_scopes", side_effect=lambda u: kill(u, root=cgroot)),
              patch.object(vault_lease.sweep, "handoff", side_effect=handoff),
              patch.object(events, "publish", side_effect=seen.append)):
            service.teardown()
            service.teardown()
        self.assertEqual(seen, ["clear", ("sweep", str(self.dir)), events.OFF, "clear"])

    def test_readiness_requires_live_provider_and_lease(self):
        ready, read, admin = threading.Event(), socket.socket(), socket.socket()
        cli, srv = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(cli.close)
        self.addCleanup(srv.close)
        self.addCleanup(read.close)
        self.addCleanup(admin.close)
        cli.settimeout(2)
        live = False
        renewed = []
        broker = SimpleNamespace(active=lambda: live)

        def refresh():
            renewed.append(live)
            return live

        lease = SimpleNamespace(clock=status.boottime_ns, refresh=refresh)
        with (patch.object(events, "publish"), patch.object(service, "ready", side_effect=ready.set),
              patch.object(vault_lease.select, "select", side_effect=lambda *args: ([], [], []))):
            with self.assertRaises(OSError):
                vault_lease._serve_reads(broker, lease, read, admin, srv)
            self.assertFalse(ready.is_set())
            self.assertFalse(renewed)
            live = True
            # Commit and stop after one loop, modeling systemd expiry after readiness.
            def stop_after_select(*_):
                nonlocal live
                live = False
                return [], [], []

            with patch.object(vault_lease.select, "select", side_effect=stop_after_select):
                vault_lease._serve_reads(broker, lease, read, admin, srv)
            self.assertTrue(ready.is_set())
            self.assertEqual(cli.recv(64), vault_lease._ACK)
            self.assertEqual(renewed, [True])
