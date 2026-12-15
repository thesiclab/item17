"""One request on the systemd-accepted, UID-checked Unix socket."""
from __future__ import annotations

import os
import pwd
import socket
import sys

if __package__ in (None, ''):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adapt import run_exec
from common import approve_canon as canon, paths


def serve(sock, allowed_uid, executor_factory=run_exec.Executor):
    try:
        if run_exec.peer_uid(sock) != allowed_uid:
            raise run_exec.Refuse('peer', 'unexpected local peer')
        header = canon.parse_canonical(run_exec.read_line(sock, run_exec.HEADER_MAX, 30))
        run_exec.check_header(header)
        lines, code = executor_factory().handle(header)
    except run_exec.Refuse as exc:
        lines, code = run_exec.refusal(exc)
    except (OSError, ValueError):
        lines, code = run_exec.refusal(run_exec.Refuse('bad_shape', 'invalid local request'))
    try:
        sock.settimeout(5)
        sock.sendall(('\n'.join(lines) + '\n').encode())
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass  # a disconnected client does not unstart an accepted run
    return code


def main():
    if os.geteuid():
        return 126
    os.umask(0o077)
    allowed = pwd.getpwnam(paths.RUN_PEER_USER).pw_uid
    with socket.socket(fileno=os.dup(sys.stdin.fileno())) as sock:
        return serve(sock, allowed)


if __name__ == '__main__':
    raise SystemExit(main())
