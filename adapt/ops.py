"""Root side of the Unix ops socket and its parked-request runner."""
from __future__ import annotations

import io
import os
import pwd
import socket
import sys
import time

# systemd starts the installed file with Python's isolated mode.
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

from adapt.ops_base import Refusal
from adapt.ops_protocol import frame, read_request, send_output
from adapt.ops_state import Service, decision
from adapt.ops_store import RID
from common import approve_canon as canon, config, door, peer


class ParkClient:
    """The child irreversibly becomes the door identity before opening the approval socket."""
    def __init__(self, site):
        self.account = f"{site.prefix}-ops"

    def _call(self, op, *args):
        try:
            a = pwd.getpwnam(self.account)
            if a.pw_uid == 0 or a.pw_gid == 0:
                raise KeyError(self.account)
            reader, writer = socket.socketpair()
        except (KeyError, OSError) as error:
            raise door.ParkUnavailable("ops door identity unavailable") from error
        with reader, writer:
            try:
                pid = os.fork()
            except OSError as error:
                raise door.ParkUnavailable("could not start approval client") from error
            if pid == 0:
                reader.close()
                try:
                    os.setgroups([])
                    # Only the approval socket is opened as the dedicated account.
                    os.setresgid(a.pw_gid, a.pw_gid, a.pw_gid)
                    os.setresuid(a.pw_uid, a.pw_uid, a.pw_uid)
                    try:
                        reply = {"answer": getattr(door, op)(*args)}
                    except door.ParkRefused as error:
                        reply = {"refused": error.reason}
                    writer.sendall(canon.canonical(reply) + b"\n")
                except (OSError, ValueError, door.ParkUnavailable):
                    os._exit(1)
                os._exit(0)
            writer.close()
            try:
                with reader.makefile("rb") as src:
                    data = src.readline(door.LINE_MAX + 128)
            finally:
                reader.close()
                _, status = os.waitpid(pid, 0)
        if status != 0 or not data.endswith(b"\n"):
            raise door.ParkUnavailable("approval reply unavailable")
        reply = canon.parse_canonical(data[:-1])
        if "refused" in reply:
            raise door.ParkRefused(reply["refused"])
        return reply["answer"]

    def park(self, *args):
        return self._call("park", *args)

    def status(self, *args):
        return self._call("status", *args)

    def use(self, *args):
        return self._call("use", *args)

    def cancel(self, *args):
        return self._call("cancel", *args)


class TimedInput(io.RawIOBase):
    def __init__(self, sock, seconds):
        self.sock = sock
        self.deadline = time.monotonic() + seconds

    def readable(self):
        return True

    def readinto(self, buffer):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self.sock.settimeout(left)
        return self.sock.recv_into(buffer)


def serve_one(sock, service, users=None, inspector=None):
    inspector = inspector or peer.PeerInspector()
    ident = inspector.identify(sock)
    try:
        unit = inspector.cgroup_unit_pinned(ident)
    except peer.PeerError:
        unit = None  # advisory only; SO_PEERCRED authorizes the call
    finally:
        inspector.close(ident.pidfd)
    caller = (service.caller_uids() if users is None else users).get(ident.uid)
    with service.context(caller, ident.uid, ident.pid, unit) as ctx:
        try:
            if caller is None:
                raise Refusal("not an ops caller; ask the operator", 70, "not_caller")
            with io.BufferedReader(TimedInput(sock, 10)) as source:
                try:
                    verb, argv, body = read_request(source, ctx)
                except TimeoutError:
                    raise Refusal("request did not arrive in time", reason="too_slow") from None
            msg, code, out, err = service.call(ctx, verb, argv, body)
        except Refusal as exc:
            if exc.reason == "too_big":
                service._burst("ops_oversize", 10)
            if exc.reason == "tiers_unreadable":
                service._burst("ops_tiers_unreadable", 1)
            msg, code, out, err = service.refuse(ctx, exc)
        except Exception as exc:
            # An unexpected execution or storage error never initiates another operation.
            service.journal.event("ops_internal", error=type(exc).__name__)
            msg, code, out, err = decision("refused", "internal error; check status and the journal",
                                           reason="internal"), 70, b"", b""
        sock.settimeout(60)
        try:
            frame(sock.sendall, "decision", **msg)
            if msg["verdict"] == "run":
                send_output(sock.sendall, out, err, ctx.cut, ctx.output_cap)
            frame(sock.sendall, "end", code=code)
        except OSError:
            return 70
        return code


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    timer = len(argv) == 2 and argv[0] in ("fw-expire", "reboot-now") and RID.fullmatch(argv[1])
    if os.geteuid() != 0 or not (argv in (["serve-one"], ["runner"]) or timer):
        print("use the installed ops socket or runner", file=sys.stderr)
        return 64
    site = config.site()
    if not site.v("ops", "enabled") and argv != ["serve-one"] and not timer:
        print("the ops door is disabled", file=sys.stderr)
        return 77
    service = Service(ParkClient(site), site=site)
    if timer:
        if argv[0] == "fw-expire":
            service.expire_temp(argv[1])
            return 0
        if not site.v("ops", "enabled"):
            return 77
        return service.reboot_now(argv[1])
    if argv == ["runner"]:
        with service.store.lock("runner"):
            service.tick(startup=True)
            while True:
                time.sleep(5)
                service.tick()
    with socket.socket(fileno=0) as sock:
        return serve_one(sock, service)


if __name__ == "__main__":
    sys.exit(main())
