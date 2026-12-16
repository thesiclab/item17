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
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt import approve_operator_wire as wire  # noqa: E402
from common import approve_canon as canon  # noqa: E402
from common import config, paths  # noqa: E402
from sasmode import access, runscope, status  # noqa: E402
from sasmode.lease import DEFAULT_MINUTES, Policy, Terms  # noqa: E402

HEARTBEAT_S = 5
_START_LOCK = threading.Lock()
_transition = 0  # serializes dispatch/stop without holding a lock while a provider starts


def policy():
    site = config.site()
    return Policy(site.v("sas", "default_minutes"), site.v("sas", "max_minutes"))


def _arm_deadline(deadline, prior=None):
    stem = f"{paths.PREFIX}-sas-deadline-{secrets.token_hex(16)}"
    timer = stem + ".timer"
    # systemd 255 cannot set Unit on a transient timer; supply its same-name service.
    subprocess.run(
        ["/usr/bin/busctl", "--system", "--timeout=5s", "call", "org.freedesktop.systemd1",
         "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit",
         "ssa(sv)a(sa(sv))", timer, "fail", "7",
         "Description", "s", "Sas Mode signed deadline",
         "PartOf", "as", "1", paths.SAS_UNIT, "BindsTo", "as", "1", paths.SAS_UNIT,
         "TimersMonotonic", "a(st)", "1", "OnBootSec",
         str((deadline + 999) // 1000), "WakeSystem", "b", "true", "AccuracyUSec", "t", "1",
         "RemainAfterElapse", "b", "false", "1", stem + ".service", "4",
         "Type", "s", "oneshot", "Conflicts", "as", "1", paths.SAS_UNIT,
         "After", "as", "1", paths.SAS_UNIT,
         "ExecStart", "a(sasb)", "1", "/usr/bin/true", "1", "/usr/bin/true", "false"],
        check=True, timeout=6)
    _systemctl("start", timer, timeout=6)
    result = subprocess.run(["/usr/bin/systemctl", "show", "--property=ActiveState,SubState", timer],
                            check=True, stdout=subprocess.PIPE, timeout=5)
    if set(result.stdout.splitlines()) != {b"ActiveState=active", b"SubState=waiting"}:
        raise OSError("Sas Mode deadline timer is not armed")
    if prior is not None:
        _systemctl("stop", prior, timeout=6)
    remaining = deadline - status.boottime_ns()
    if remaining <= 0:
        raise OSError("Sas Mode deadline expired while arming")
    _notify(f"WATCHDOG_USEC={(remaining + 999) // 1000 + 300_000_000}\nWATCHDOG=1".encode())
    return timer

def _require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("Sas Mode service requires root")


def _systemctl(*args: str, timeout: int = 30) -> None:
    subprocess.run(["/usr/bin/systemctl", *args], check=True, timeout=timeout)


def start(activation_id=None, envelope=None, factor=None, *, session=None, still_current=None, commit_guard=None,
          minutes=None) -> None:
    _require_root()
    settings = policy()
    minutes = settings.check(settings.default_minutes if minutes is None else minutes)
    if config.site().v("sas", "vault_provider"):
        from sasmode.vault_lease import start_vault

        start_vault(activation_id, envelope, factor, session=session, still_current=still_current,
                    commit_guard=commit_guard, minutes=minutes)
        return
    with _START_LOCK:
        if status.operator_status()["on"]:
            raise RuntimeError("Sas Mode is already on")
        try:
            _systemctl("start", "--no-block", paths.SAS_UNIT)
            end = time.monotonic() + 6
            while True:
                try:
                    reply = wire.exchange(paths.SAS_APPROVAL_SOCKET,
                                          {"v": 1, "op": "start", "body": {"minutes": minutes}}, timeout=25)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if time.monotonic() >= end:
                        raise TimeoutError("Sas Mode actor did not open its socket") from None
                    time.sleep(0.025)
            if reply != {"v": 1, "ok": True}:
                raise RuntimeError("Sas Mode actor refused start")
            _systemctl("start", paths.SAS_ELEVATE_UNIT)
            if not status.operator_status()["on"]:
                raise RuntimeError("Sas Mode did not publish a live lease")
        except (OSError, RuntimeError, subprocess.SubprocessError):
            _systemctl("stop", paths.SAS_UNIT)
            raise


def stop() -> None:
    _require_root()
    global _transition
    with _START_LOCK:
        _transition += 1
        _systemctl("stop", paths.SAS_UNIT)


def _notify(data):
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as conn:
            conn.sendto(data, address)


def ready() -> None:
    _notify(b"READY=1")


def renew(terms, *, session=None, factor=None, factor_id=None) -> dict:
    _require_root()
    policy().check(terms.minutes)
    with _START_LOCK:
        return wire.exchange(paths.SAS_APPROVAL_SOCKET, {"v": 1, "op": "renew",
                             "body": {"terms": terms.fields(), "session": list(session) if session else None,
                                      "factor_id": factor_id,
                                      "factor": canon.b64u_encode(factor) if factor is not None else None}}, timeout=45)

class Lease:
    """The published deadline and hard-stop timer for one generation."""

    def __init__(self, *, clock=status.boottime_ns, path=None, minutes=DEFAULT_MINUTES):
        self.clock, self.path = clock, path
        self.deadline = clock() + minutes * 60 * status.NS
        self.timer = None
        self.generation = secrets.randbits(64)
        self.boot_id = status.boot_id()

    def arm(self, deadline):
        self.timer = _arm_deadline(deadline, self.timer)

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


def _control(conn, lease: Lease, broker=None) -> bool:
    """Return True to end the lease, even if the Off acknowledgement cannot be sent."""
    if wire.peer_uid(conn) != 0:
        return False
    try:
        req = wire.receive(conn, 1)
    except (OSError, ValueError, RecursionError):
        return False
    off = req == {"v": 1, "op": "off", "body": {}}
    if off:
        if broker is not None:
            broker.off()
        lease.clear()
        reply = {"v": 1, "ok": True}
    elif req == {"v": 1, "op": "status", "body": {}}:
        reply = {"v": 1, "ok": True, **status.operator_status(clock=lease.clock, path=lease.path)}
    elif req.get("op") == "renew":
        reply = _renew(req, lease, broker)
    else:
        reply = {"v": 1, "ok": False, "reason": "bad_shape"}
    try:
        conn.settimeout(1)
        wire.send(conn, reply)
    except OSError:
        pass
    return off


def _renew(req, lease, broker):
    try:
        if req.keys() != {"v", "op", "body"} or type(req["v"]) is not int or req["v"] != 1:
            raise ValueError("invalid renewal version")
        body = req["body"]
        if not isinstance(body, dict) or body.keys() != {"terms", "session", "factor_id", "factor"}:
            raise ValueError("invalid renewal body")
        terms = Terms.parse(body["terms"])
        policy().check(terms.minutes)
        session = body["session"]
        if (terms.purpose != "renew" or ((broker is None) != (session is None))
                or (session is not None and (not isinstance(session, list) or len(session) != 3
                    or not isinstance(session[0], str) or type(session[1]) is not int or type(session[2]) is not int))
                or (broker is None and (body["factor_id"] is not None or body["factor"] is not None))):
            raise ValueError("invalid renewal terms")
    except ValueError:
        return {"v": 1, "ok": False, "reason": "bad_shape"}
    now = lease.clock()
    if terms.generation != lease.generation or now >= lease.deadline:
        return {"v": 1, "ok": False, "reason": "sas_off"}
    deadline = now + terms.minutes * 60 * status.NS
    if broker is None:
        lease.arm(deadline)
    else:
        from sasmode.broker import LeaseRefused
        from sasmode.ceremony import Registry

        if not isinstance(body["factor"], str) or len(body["factor"]) != 43:
            return {"v": 1, "ok": False, "reason": "not_eligible"}
        registry = Registry()
        try:
            registry.device_envelope(body["factor_id"]).unwrap(registry.tpm(), canon.b64u_decode(body["factor"]))
        except (ValueError, OSError, subprocess.SubprocessError):
            return {"v": 1, "ok": False, "reason": "not_eligible"}

        try:
            broker.renew_deadline(tuple(session), deadline, lambda: lease.arm(deadline))
        except LeaseRefused:
            return {"v": 1, "ok": False, "reason": "not_eligible"}
    if lease.clock() >= lease.deadline:
        raise OSError("Sas Mode expired while renewing")
    lease.deadline = deadline
    if not lease.refresh():
        raise OSError("Sas Mode renewal expired before publication")
    return {"v": 1, "ok": True}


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
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        lease = None
        try:
            server.listen(8)
            server.settimeout(8)
            conn, _ = server.accept()
            with conn:
                if wire.peer_uid(conn) != 0:
                    raise PermissionError("Sas Mode startup requires root")
                req = wire.receive(conn, 1)
                if (req.keys() != {"v", "op", "body"} or type(req["v"]) is not int or req["v"] != 1
                        or req["op"] != "start" or not isinstance(req["body"], dict)
                        or req["body"].keys() != {"minutes"}):
                    raise ValueError("invalid Sas Mode start request")
                lease = Lease(minutes=policy().check(req["body"]["minutes"]))
                lease.arm(lease.deadline)
                status.publish(paths.SAS_BOOT_ID, (lease.boot_id + "\n").encode("ascii"))
                if not lease.refresh():
                    raise OSError("Sas Mode expired before readiness")
                ready()
                conn.settimeout(1)
                wire.send(conn, {"v": 1, "ok": True})
            next_heartbeat = lease.clock() + HEARTBEAT_S * status.NS
            while (now := lease.clock()) < lease.deadline:
                if now >= next_heartbeat:
                    if not lease.refresh():
                        return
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
                if lease is not None:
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
