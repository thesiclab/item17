"""item17-door: the operator's session calls a door (docs/doors.md).

    item17-door NAME METHOD PATH [< body]

Asks the mint for a door pass (only the operator's uid gets one), sends METHOD /NAME/PATH through the gate, and prints
the answer's body. The first line on stderr is always `HTTP <status>` (0 when nothing answered). Exit 0 for a 2xx
answer, 1 otherwise. The session never sees the door's key: agentgateway adds it.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import doors, paths  # noqa: E402

BODY_MAX = 1 << 20


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 60):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.unix_path)
        self.sock = s


def door_pass(path: str | None = None) -> str:
    """A fresh pass from the mint's refresh socket, or ValueError with the mint's refusal."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path or paths.REFRESH_SOCKET)
        s.sendall(b'{"op": "issue"}\n')
        data = b""
        while b"\n" not in data and len(data) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    try:
        resp = json.loads(data.split(b"\n", 1)[0])
    except ValueError:
        raise ValueError("the mint gave no answer") from None
    if not isinstance(resp, dict) or not isinstance(resp.get("token"), str):
        raise ValueError(f"no door pass: {resp.get('error') if isinstance(resp, dict) else resp}")
    return resp["token"]


def call(name: str, method: str, path: str, body: bytes = b"", content_type: str | None = None) -> tuple[int, bytes]:
    if not doors.NAME_RE.fullmatch(name) or method not in doors.METHODS or not path.startswith("/"):
        raise ValueError("usage: item17-door NAME METHOD /PATH")
    token = door_pass()
    c = UnixHTTP(paths.GATE_SOCKET)
    try:
        headers = {paths.TOKEN_HEADER: token, "Accept": "application/json"}
        if body or method in ("POST", "PUT", "PATCH"):
            headers["Content-Type"] = content_type or "application/json"
        c.request(method, f"/{name}{path}", body=body or None, headers=headers)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    name, method, path = argv
    body = b""
    if method in ("POST", "PUT", "PATCH") and not sys.stdin.isatty():
        body = sys.stdin.buffer.read(BODY_MAX + 1)
        if len(body) > BODY_MAX:
            print("HTTP 0\nbody over 1 MiB", file=sys.stderr)
            return 1
    try:
        status, out = call(name, method, path, body)
    except (OSError, ValueError, http.client.HTTPException) as e:
        print(f"HTTP 0\n{name}: {e}", file=sys.stderr)
        return 1
    print(f"HTTP {status}", file=sys.stderr)
    sys.stdout.buffer.write(out)
    sys.stdout.flush()
    return 0 if 200 <= status <= 299 else 1


if __name__ == "__main__":
    sys.exit(main())
