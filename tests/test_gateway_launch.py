"""The gateway's launcher: one command for the whole start, and a failed check leaves no gateway running.

Real processes, with a stand-in for the gateway, for the root check service and for systemd's notify socket."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from cli import layout, native
from common import config

REPO = Path(__file__).resolve().parents[1]
GATEWAY = """#!/bin/sh
echo "$1" >>"$0.log"
[ "$1" != --validate-only ] || exit "$(cat "$0.valid")"
exec sleep 30
"""


class Launch(unittest.TestCase):
    def start(self, *, pre=b"ok\n", valid=0, post=b"ok\n"):
        """Start it once. The answer: the exit status (None: the gateway runs), what it did, was it ready."""
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        gateway, log, events = folder / "gateway", folder / "gateway.log", []
        gateway.write_text(GATEWAY)
        gateway.chmod(0o755)
        Path(f"{gateway}.valid").write_text(str(valid))
        checks = self.enterContext(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        checks.bind(str(folder / "check.sock"))
        checks.listen()
        notify = self.enterContext(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        notify.bind(str(folder / "notify.sock"))
        notify.settimeout(5)

        def serve():
            for _ in range(2):
                try:
                    conn, _ = checks.accept()
                except OSError:
                    return
                with conn:
                    phase = conn.recv(16).decode().strip()
                    events.append(phase)
                    while phase == "post" and "-f" not in log.read_text().split():  # the real check waits for the port
                        time.sleep(0.01)
                    conn.sendall({"pre": pre, "post": post}[phase])

        threading.Thread(target=serve, daemon=True).start()
        process = subprocess.Popen([sys.executable, "-IB", REPO / "agentgateway/launch.py", folder / "check.sock",
                                    gateway, folder / "config"], stderr=subprocess.DEVNULL,
                                   env={"NOTIFY_SOCKET": str(folder / "notify.sock")})
        try:
            if pre == post == b"ok\n" and not valid:
                self.assertEqual(notify.recv(64), b"READY=1")
                barrier, fds, _, _ = socket.recv_fds(notify, 64, 1)
                self.assertEqual(barrier, b"BARRIER=1")
                os.close(fds[0])
                status = process.poll()
            else:
                status = process.wait(5)
                notify.setblocking(False)
                self.assertRaises(BlockingIOError, notify.recv, 64)
        finally:
            process.kill()
            process.wait()
        return status, events, log.read_text().split() if log.exists() else []

    def test_every_check_passes_and_the_gateway_runs(self):
        self.assertEqual(self.start(), (None, ["pre", "post"], ["--validate-only", "-f"]))

    def test_a_failed_check_stops_the_start(self):
        self.assertEqual(self.start(pre=b""), (1, ["pre"], []))
        self.assertEqual(self.start(valid=3), (3, ["pre"], ["--validate-only"]))
        status, events, _ = self.start(post=b"")
        self.assertEqual((status, events), (-signal.SIGKILL, ["pre", "post"]))

    def test_the_unit_has_one_command_so_credentials_are_decrypted_once(self):
        site = config.loads(layout.site_text(REPO, "nobody", "item17"))
        with config.using(site):
            unit = native.unit_text(REPO, site, "agw.service")
        commands = [line for line in unit.splitlines() if line.startswith("Exec")]
        self.assertEqual(len(commands), 1, commands)
        self.assertIn("/agentgateway/launch.py ", commands[0])


if __name__ == "__main__":
    unittest.main()
