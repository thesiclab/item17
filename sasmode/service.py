# SPDX-License-Identifier: Apache-2.0
"""Own one systemd-scoped Sas lease and its root-only control socket."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt import approve_operator_wire as wire  # noqa: E402
<<<<<<< HEAD
from common import config, paths  # noqa: E402
from sasmode import status  # noqa: E402
=======
from common import paths  # noqa: E402
from sasmode import access, runscope, status  # noqa: E402
>>>>>>> origin/dev

MAX_LEASE_NS = status.MAX_LEASE_SECONDS * status.NS
HEARTBEAT_S = 5
_START_LOCK = threading.Lock()
_transition = 0  # serializes dispatch/stop without holding a lock while a provider starts


def _require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("Sas Mode service requires root")


def _systemctl(*args: str, timeout: int = 30) -> None:
    subprocess.run(["/usr/bin/systemctl", *args], check=True, timeout=timeout)


def start(activation_id=None, envelope=None, factor=None, *, session=None, still_current=None, commit_guard=None) -> None:
    _require_root()
    if config.site().v("sas", "vault_provider"):
        from sasmode.vault_lease import start_vault

        start_vault(activation_id, envelope, factor, session=session, still_current=still_current,
                    commit_guard=commit_guard)
        return
    try:
        _systemctl("start", paths.SAS_UNIT, paths.SAS_ELEVATE_UNIT)
        if not status.operator_status()["on"]:
            raise RuntimeError("Sas Mode did not publish a live lease")
    except (OSError, RuntimeError, subprocess.SubprocessError):
        stop()
        raise


def stop() -> None:
    _require_root()
    global _transition
    with _START_LOCK:
        _transition += 1
        _systemctl("stop", paths.SAS_UNIT)


def ready() -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as conn:
            conn.sendto(b"READY=1", address)


class Lease:
    """The deadline is fixed at creation. Each refresh observes CLOCK_BOOTTIME anew."""

    def __init__(self, *, clock=status.boottime_ns, path=None):
        self.clock, self.path = clock, path
        self.deadline = clock() + MAX_LEASE_NS
        self.generation = secrets.randbits(64)
        self.boot_id = status.boot_id()

    def refresh(self) -> bool:
        now = self.clock()
        if now >= self.deadline:
            self.clear()
            return False
        status.write_status(status.Status(self.generation, "sas", self.deadline, now, self.boot_id), self.path)
        return True

    def clear(self) -> None:
        _clear(self.clock(), self.boot_id, self.generation, self.path)


def _clear(now, boot_id, generation, path=None) -> None:
    target = Path(path if path is not None else paths.SAS_STATUS)
    try:
        status.write_status(status.Status(generation, "off", None, now, boot_id), target)
    except OSError:
        # A failed status update must not leave a previous Sas record readable.
        fd = status.root_directory(target.parent)
        try:
            os.unlink(target.name, dir_fd=fd)
        finally:
            os.close(fd)
        raise


def _control(conn, lease: Lease, revoke=None) -> bool:
    """Return True to end the lease, even if the Off acknowledgement cannot be sent."""
    if wire.peer_uid(conn) != 0:
        return False
    try:
        req = wire.receive(conn, 1)
    except (OSError, ValueError, RecursionError):
        return False
    off = req == {"v": 1, "op": "off", "body": {}}
    if off:
        if revoke is not None:
            revoke()
        lease.clear()
        reply = {"v": 1, "ok": True}
    elif req == {"v": 1, "op": "status", "body": {}}:
        reply = {"v": 1, "ok": True, **status.operator_status(clock=lease.clock, path=lease.path)}
    else:
        reply = {"v": 1, "ok": False, "reason": "bad_shape"}
    try:
        conn.settimeout(1)
        wire.send(conn, reply)
    except OSError:
        pass
    return off


def serve() -> None:
    _require_root()
    os.umask(0o077)
    if config.site().v("sas", "vault_provider"):
        from sasmode.vault_lease import serve_vault

        try:
            serve_vault()
        except Exception:
            # Provider and control exceptions must not disclose their payloads.
            raise RuntimeError("Sas Mode vault service failed closed") from None
        return
    path = paths.SAS_APPROVAL_SOCKET
    directory = status.root_directory(Path(path).parent)
    try:
        os.fchmod(directory, 0o700)
    finally:
        os.close(directory)
    lease = Lease()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        try:
            status.publish(paths.SAS_BOOT_ID, (lease.boot_id + "\n").encode("ascii"))
            server.listen(8)
            next_heartbeat = 0
            while (now := lease.clock()) < lease.deadline:
                if now >= next_heartbeat:
                    if not lease.refresh():
                        return
                    if next_heartbeat == 0:
                        ready()
                    next_heartbeat = now + HEARTBEAT_S * status.NS
                delay = min(next_heartbeat, lease.deadline) - lease.clock()
                if delay <= 0:
                    continue
                server.settimeout(delay / status.NS)
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                with conn:
                    if _control(conn, lease):
                        return
        finally:
            try:
                lease.clear()
            finally:
                os.unlink(path)


def teardown() -> None:
    _require_root()
    if config.site().v("sas", "vault_provider"):
        from sasmode.vault_lease import teardown_vault

        teardown_vault()
        return
    try:
        _clear(status.boottime_ns(), status.boot_id(), secrets.randbits(64))
    finally:
        try:
            # No command started with a vault value (`item17 vault get --exec`) outlives the lease.
            runscope.kill_run_scopes(access.site_operator_uid())
        finally:
            # Don't wait inside ExecStopPost: systemd may already have queued the
            # dependent unit's stop in this transaction.
            _systemctl("--no-block", "stop", paths.SAS_ELEVATE_UNIT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("serve", "teardown"))
    if parser.parse_args().action == "serve":
        serve()
    else:
        teardown()


if __name__ == "__main__":
    # The installed script and the lease helpers must share this module instance.
    sys.modules["sasmode.service"] = sys.modules[__name__]
    main()
