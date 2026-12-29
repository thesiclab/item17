"""Fake agentgateway (records requests, scripted responses) and a raw unix-socket HTTP client."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeUpstream:
    """HTTP server on 127.0.0.1:<free port>. `routes` maps path prefix -> callable(handler, body) or a
    (status, headers, body) tuple. Every request is appended to `seen`."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.seen: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(n) if n else b""
                rec = {"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                       "body": body}
                outer.seen.append(rec)
                for prefix, resp in sorted(outer.routes.items(), key=lambda kv: -len(kv[0])):
                    if self.path.startswith(prefix):
                        if callable(resp):
                            return resp(self, rec)
                        status, hdrs, data = resp
                        self.send_response(status)
                        for k, v in hdrs.items():
                            self.send_header(k, v)
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                data = json.dumps({"ok": True, "path": self.path}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Secret-Upstream", "should-not-leak")
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _do

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


def sse_responder(events: list[bytes], delay=0.01):
    def respond(h, rec):
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()
        for e in events:
            h.wfile.write(f"{len(e):x}\r\n".encode() + e + b"\r\n")
            h.wfile.flush()
            time.sleep(delay)
        h.wfile.write(b"0\r\n\r\n")
    return respond


def _unix_listening(path: str) -> bool | None:
    """True when a socket bound at `path` is listening, False when it is bound but not yet listening, None when
    /proc/net/unix cannot tell (not Linux, not readable)."""
    try:
        with open("/proc/net/unix", encoding="utf-8", errors="replace") as f:
            next(f)
            found = False
            for line in f:
                parts = line.split(None, 7)
                if len(parts) == 8 and parts[7].rstrip("\n") == path:
                    found = True
                    if int(parts[3], 16) & 0x10000:  # __SO_ACCEPTCON: listen() was called
                        return True
            return False if found else None
    except (OSError, ValueError, StopIteration):
        return None


def wait_for(path, timeout=3.0):
    """Wait until `path` exists and, when it is a Unix socket, until its server listens on it. A server binds the
    path (the file appears), sets its mode, then calls listen(); a client that connects in between gets
    ConnectionRefusedError, so the file alone is not enough (this made test_doctor_chain flaky in CI)."""
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(path):
            try:
                is_sock = stat.S_ISSOCK(os.stat(path).st_mode)
            except FileNotFoundError:
                is_sock = False
            if not is_sock or _unix_listening(os.path.abspath(path)) is not False:
                return True
        time.sleep(0.01)
    return False


def unix_http(path: str, method: str, target: str, headers: dict | None = None, body: bytes = b"",
              raw: bytes | None = None, timeout=10) -> tuple[int, dict, bytes]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(path)
    if raw is None:
        h = {"Host": "gate", "Content-Length": str(len(body))}
        h.update(headers or {})
        head = f"{method} {target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        raw = head.encode() + body
    s.sendall(raw)
    buf = b""
    while True:
        try:
            b = s.recv(65536)
        except socket.timeout:
            break
        if not b:
            break
        buf += b
    s.close()
    return parse_response(buf)


def parse_response(buf: bytes) -> tuple[int, dict, bytes]:
    if b"\r\n\r\n" not in buf:
        return 0, {}, buf
    head, body = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        k, v = ln.split(":", 1)
        hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body
