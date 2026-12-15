# SPDX-License-Identifier: Apache-2.0
"""The optional vault path of the public Sas lease unit."""
from contextlib import contextmanager, nullcontext, suppress
import os
from pathlib import Path
import pwd
import secrets
import select
import socket
import subprocess
import sys
import threading
import time

from adapt import approve_operator_wire as wire
from common import approve_canon as canon, config, paths
from sasmode import access, events, runscope, service, status, sweep
from sasmode.audit import DurableAudit
from sasmode.broker import ACTIVATION_ID, Broker
from sasmode.ceremony import Registry
from sasmode.envelope import MAX_ENVELOPE_SIZE, Envelope, SHARE_SIZE
from sasmode.providers import configured
from sasmode.served import Served

_READY_SECONDS = 10
_ACTIVATE_SECONDS = 210
_CONTROL_LIMIT = (MAX_ENVELOPE_SIZE * 4 + 2) // 3 + 1024
_ACK = b"sas-ready-v1"
_PREPARED = b"sas-prepared-v1"
_COMMIT = b"sas-commit-v1"
_QUEUED_READS = 8
_COMMITTED = "active-lease"


def start_vault(activation_id, envelope, factor, *, session, still_current, commit_guard):
    if (not isinstance(activation_id, str) or not ACTIVATION_ID.fullmatch(activation_id)
            or not isinstance(envelope, Envelope) or type(factor) is not bytes or len(factor) != SHARE_SIZE
            or not session):
        raise ValueError("Sas Mode needs a verified activation and operator session")
    packet = canon.canonical({"v": 1, "activation": activation_id, "session": list(session),
                              "envelope": canon.b64u_encode(envelope.encode()), "factor": canon.b64u_encode(factor)})

    def check_current():
        if service._transition != transition or (still_current is not None and not still_current()):
            raise OSError("Sas Mode activation cancelled")

    began = False
    try:
        with service._START_LOCK:
            transition = service._transition
            check_current()
            if status.operator_status()["on"]:
                raise OSError("Sas Mode is already on")
            service._systemctl("start", "--no-block", paths.SAS_UNIT)
            began = True
        expires = time.monotonic() + _READY_SECONDS
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control:
            control.settimeout(1)
            while True:
                with service._START_LOCK:
                    check_current()
                    try:
                        control.connect(paths.SAS_CONTROL_SOCKET)
                    except (FileNotFoundError, ConnectionRefusedError):
                        pass
                    else:
                        if wire.peer_uid(control) != 0 or control.send(packet) != len(packet):
                            raise OSError("Sas Mode activation not delivered")
                        break
                if time.monotonic() >= expires:
                    raise TimeoutError("Sas Mode control not ready")
                time.sleep(0.025)
            del packet
            control.settimeout(_ACTIVATE_SECONDS)
            if control.recv(len(_PREPARED) + 1) != _PREPARED:
                raise OSError("Sas Mode activation not prepared")
            with service._START_LOCK, commit_guard() if commit_guard is not None else nullcontext():
                check_current()
                control.settimeout(2)
                if control.send(_COMMIT) != len(_COMMIT) or control.recv(len(_ACK) + 1) != _ACK:
                    raise OSError("Sas Mode activation not committed")
        with service._START_LOCK:
            check_current()
            service._systemctl("start", paths.SAS_ELEVATE_UNIT)
            if not status.operator_status()["on"]:
                raise OSError("Sas Mode lease is not live")
    except (OSError, subprocess.SubprocessError):
        if began:
            with service._START_LOCK:
                if service._transition == transition:
                    service._systemctl("stop", paths.SAS_UNIT)
        raise


def _receive_activation(control):
    if wire.peer_uid(control) != 0:
        raise PermissionError("Sas Mode control requires root")
    control.settimeout(2)
    packet, _, flags, _ = control.recvmsg(_CONTROL_LIMIT)
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise ValueError("truncated Sas Mode activation")
    msg = canon.parse_canonical(packet)
    if (not isinstance(msg, dict) or msg.keys() != {"v", "activation", "envelope", "factor", "session"}
            or type(msg["v"]) is not int or msg["v"] != 1
            or not isinstance(msg["activation"], str) or not ACTIVATION_ID.fullmatch(msg["activation"])
            or not isinstance(msg["factor"], str) or len(msg["factor"]) != 43):
        raise ValueError("invalid Sas Mode activation")
    envelope = Envelope.decode(canon.b64u_decode(msg["envelope"]))
    if envelope.metadata.installation_id != paths.PREFIX:
        raise ValueError("wrong Sas Mode installation")
    session = msg["session"]
    if (not isinstance(session, list) or len(session) != 3 or not isinstance(session[0], str)
            or type(session[1]) is not int or session[1] <= 0 or type(session[2]) is not int or not session[2]):
        raise ValueError("invalid Sas Mode operator session")
    return msg["activation"], envelope, canon.b64u_decode(msg["factor"]), tuple(session)


@contextmanager
def _listener(path, *, seqpacket=True, gid=None, backlog=1):
    directory = status.root_directory(Path(path).parent)
    os.close(directory)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET if seqpacket else socket.SOCK_STREAM) as server:
        if gid is not None:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        server.bind(path)
        try:
            if gid is not None:
                os.chown(path, 0, gid)
                os.chmod(path, 0o660)
            server.listen(backlog)
            yield server
        finally:
            os.unlink(path)


def _announce(mode):
    try:
        events.publish(mode)
    except (OSError, ValueError):
        print("Sas Mode transition could not be queued", file=sys.stderr)


def _timer_armed():
    result = subprocess.run(["/usr/bin/systemctl", "show", "--property=ActiveState,SubState",
                             paths.SAS_STOP_TIMER], check=True, stdout=subprocess.PIPE, timeout=5)
    return set(result.stdout.splitlines()) == {b"ActiveState=active", b"SubState=waiting"}


def serve_vault():
    lease = service.Lease()
    if not _timer_armed():
        raise OSError("Sas Mode stop timer is not armed")
    site = config.site()
    account = pwd.getpwnam(site.operator)
    if not account.pw_uid or not account.pw_gid:
        raise ValueError("Sas Mode needs an unprivileged operator and group")
    refs = site.v("vault", "vaults")
    vaults = {name: refs[name].split(":", 1)[1] for name in site.v("sas", "vaults")}
    default = site.v("vault", "default")
    tpm = Registry().tpm()
    status.publish(paths.SAS_BOOT_ID, (lease.boot_id + "\n").encode("ascii"))
    with _listener(paths.SAS_CONTROL_SOCKET) as activation:
        activation.settimeout(_READY_SECONDS)
        control, _ = activation.accept()
    with control:
        activation_id, envelope, factor, session = _receive_activation(control)
        served = Served(paths.SAS_RUN_DIR)
        try:
            broker = Broker(configured(), DurableAudit(), served, activation_id=activation_id,
                            uid=account.pw_uid, vaults=vaults, default=default, deadline=lease.deadline,
                            account=account, session=session, clock=lease.clock)
            try:
                broker.activate(lambda: envelope.unwrap(tpm, factor))
                del envelope, factor
                with _listener(paths.SAS_READ_SOCKET, gid=account.pw_gid, backlog=_QUEUED_READS) as reader:
                    with _listener(paths.SAS_APPROVAL_SOCKET, seqpacket=False, backlog=8) as admin:
                        _serve_reads(broker, lease, reader, admin, control)
            finally:
                broker.off()
        finally:
            served.close()


def _serve_reads(broker, lease, reader, admin, control):
    def read(conn):
        try:
            broker.serve_connection(conn)
        except Exception:
            print("Sas Mode read service failed closed", file=sys.stderr)
            broker.off()

    if not broker.active():
        raise OSError("Sas Mode expired before readiness")
    control.settimeout(2)
    if control.send(_PREPARED) != len(_PREPARED) or control.recv(len(_COMMIT) + 1) != _COMMIT:
        raise OSError("Sas Mode activation cancelled before readiness")
    if not broker.active():
        raise OSError("Sas Mode expired before commit")
    # Keep even an expired lease discoverable by ExecStopPost for sweeping.
    # Mark before publication, so a stop between publication and notification cannot lose cleanup.
    with open(Path(paths.SAS_RUN_DIR) / _COMMITTED, "xb"):
        pass
    if not lease.refresh():
        raise OSError("Sas Mode expired before readiness")
    _announce(events.ON)
    service.ready()
    if control.send(_ACK) != len(_ACK):
        raise OSError("Sas Mode acknowledgement failed")
    control.close()
    heartbeat = lease.clock() + service.HEARTBEAT_S * status.NS
    workers = []
    while broker.active():
        now = lease.clock()
        if now >= heartbeat:
            if not lease.refresh():
                break
            heartbeat = now + service.HEARTBEAT_S * status.NS
        pending, _, _ = select.select((admin, reader), (), (), 0.1)
        if admin in pending:
            conn, _ = admin.accept()
            with conn:
                if service._control(conn, lease, broker.off):
                    break
        if reader in pending:
            conn, _ = reader.accept()
            workers = [worker for worker in workers if worker.is_alive()]
            if len(workers) >= 1 + _QUEUED_READS:
                conn.close()
            else:
                worker = threading.Thread(target=read, args=(conn,), daemon=True)
                worker.start()
                workers.append(worker)


def teardown_vault():
    """Systemd has stopped the service cgroup; sweep the committed lease exactly once."""
    failed = False
    try:
        service._clear(status.boottime_ns(), status.boot_id(), secrets.randbits(64))
    except OSError:
        failed = True
    try:
        runscope.kill_run_scopes(access.site_operator_uid())
    except (OSError, KeyError):
        failed = True
    try:
        service._systemctl("--no-block", "stop", paths.SAS_ELEVATE_UNIT)
    except (OSError, subprocess.SubprocessError):
        failed = True
    try:
        marker = Path(paths.SAS_RUN_DIR) / _COMMITTED
        try:
            marker.unlink()
        except FileNotFoundError:
            with suppress(FileNotFoundError):
                marker.with_name("served").unlink()
        else:
            try:
                if not sweep.handoff(paths.SAS_RUN_DIR):
                    sweep.report_failed("hand-off")
                    failed = True
            finally:
                _announce(events.OFF)
    except OSError:
        failed = True
    if failed:
        raise OSError("Sas Mode vault teardown incomplete")
