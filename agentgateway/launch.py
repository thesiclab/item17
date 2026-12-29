"""Start the gateway as the only command of its unit: systemd decrypts every credential again for each command.

launch.py CHECK_SOCKET GATEWAY CONFIG

The two checks that need root run in the <prefix>-agw-check unit, which has no credentials. The order is: firewall
rules, configuration, gateway, who can connect. This process becomes the gateway, and systemd counts the unit as
started only after the last check passed.
"""
import os
import signal
import socket
import subprocess
import sys


def check(path: str, phase: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(60)
            conn.connect(path)
            conn.sendall(phase.encode() + b"\n")
            with conn.makefile("rb") as answer:
                return answer.read() == b"ok\n"
    except OSError:
        return False


def ready(address: str) -> None:
    """Tell systemd, and return once it has read it: it ignores a message from a process that is already gone."""
    done, held = os.pipe()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as conn:
        conn.connect("\0" + address[1:] if address.startswith("@") else address)
        conn.sendall(b"READY=1")
        socket.send_fds(conn, [b"BARRIER=1"], [held])
    os.close(held)
    os.read(done, 1)


def confirm(gateway_pid: int, check_socket: str, notify: str) -> None:
    try:
        if check(check_socket, "post"):
            return ready(notify)
        print("the check after the start failed; stopping the gateway", file=sys.stderr, flush=True)
    except OSError as e:
        print(f"systemd did not take the ready message ({e}); stopping the gateway", file=sys.stderr, flush=True)
    os.kill(gateway_pid, signal.SIGKILL)


def main(check_socket: str, gateway: str, config: str) -> None:
    notify = os.environ.pop("NOTIFY_SOCKET")
    if not check(check_socket, "pre"):
        sys.exit("the check before the start failed")
    if status := subprocess.run([gateway, "--validate-only", "-f", config]).returncode:
        sys.exit(status)
    pid = os.getpid()
    child = os.fork()
    if child == 0:
        if os.fork() == 0:      # a grandchild: systemd collects it when it ends, the gateway never sees it
            confirm(pid, check_socket, notify)
        os._exit(0)
    os.waitpid(child, 0)
    os.execv(gateway, [gateway, "-f", config])


if __name__ == "__main__":
    main(*sys.argv[1:])
