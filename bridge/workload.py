#!/usr/bin/python3 -I
"""<prefix>-workload-relay: the door entrance for Kubernetes pods (common/workload.py, docs/agent-mail.md).

Serves TLS on [kubernetes] listen. Each request carries the pod's projected service account token as
`Authorization: Bearer`. The relay trades it at the mint for a short workload pass (the mint runs TokenReview) and
forwards the request with that pass to the gate's Unix socket, as its own uid, which the gate requires for a
workload pass. The projected token never goes past the mint; the pass never goes back to the pod.
"""
from __future__ import annotations

import http.client
import http.server
import json
import os
import socket
import ssl
import sys
import threading
from contextlib import closing

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import config, doors, paths, workload  # noqa: E402

MAX_BODY = doors.MAX_BODY
# The gate drops the ones the door does not take.
REQUEST_HEADERS = ("Content-Type", "Accept", "Anthropic-Version", "Anthropic-Beta", "Git-Protocol", "Content-Encoding")


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def workload_pass(mint: str, proof: str) -> str | None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(mint)
        s.sendall(json.dumps({"op": "workload", "token": proof}).encode() + b"\n")
        with s.makefile("rb") as replies:
            reply = json.loads(replies.read(65536) or b"{}")  # to the end: then the mint has freed the slot
    return reply.get("token") if isinstance(reply.get("token"), str) else None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Per socket operation, so it ends a silent client but never a request or upload that is still moving; a
    # receive's long wait is on the gate connection, not this one.
    timeout = 30

    def setup(self):
        # The TLS handshake runs here, in this connection's own thread, so a silent client holds up nobody else.
        self.request.settimeout(self.timeout)
        if self.server.tls is not None:
            self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def log_message(self, *_):
        pass

    def refuse(self, status: int, error: str):
        data = json.dumps({"error": error, "hop": "workload-relay"}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def pieces(self, left: int):
        while left:
            chunk = self.rfile.read1(min(left, 65536))
            if not chunk:
                raise ConnectionError("the pod closed the connection during its upload")
            left -= len(chunk)
            yield chunk

    def forward(self):
        self.close_connection = True
        scheme, _, proof = (self.headers.get("Authorization") or "").partition(" ")
        length = self.headers.get("Content-Length", "0")
        if scheme.lower() != "bearer" or not proof:
            return self.refuse(401, "the pod's projected service account token is required")
        size = int(length) if length.isdigit() and not self.headers.get("Transfer-Encoding") else None
        limit = MAX_BODY
        if size is not None and size > MAX_BODY:
            limit = doors.body_limit(self.path[1:].partition("/")[0], MAX_BODY)
        if size is None or size > limit:
            return self.refuse(400, f"a request body needs a Content-Length up to {limit} bytes")
        # A larger body is never held here: it goes on piece by piece once the mint knows the pod, and the gate checks
        # the pass before reading it.
        body = self.rfile.read(size) if size <= MAX_BODY else self.pieces(size)
        try:
            with self.server.mint_slots:  # the mint refuses more at once, so the others wait here
                token = workload_pass(self.server.mint, proof)
        except (OSError, ValueError):
            return self.refuse(503, "Item 17 mint unavailable")
        if token is None:
            return self.refuse(401, "Item 17 refused this workload")
        headers = {h: v for h in REQUEST_HEADERS if (v := self.headers.get(h)) is not None}
        headers[paths.TOKEN_HEADER_NAME] = token
        if size > MAX_BODY:
            headers["Content-Length"] = str(size)
        upstream = UnixConnection(self.server.gate, timeout=600)
        try:
            upstream.request(self.command, self.path, body or None, headers)
            response = upstream.getresponse()
        except (OSError, http.client.HTTPException):
            upstream.close()
            return self.refuse(502, "Item 17 gate unavailable")
        with closing(upstream), response:
            self.send_response(response.status)
            for name in ("Content-Type", "Content-Length", "Retry-After"):
                if (value := response.getheader(name)) is not None:
                    self.send_header(name, value)
            if response.chunked:  # an answer the gate cuts off has no last chunk, here and at the pod
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            while chunk := response.read1(65536):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk) if response.chunked else chunk)
            if response.chunked:
                self.wfile.write(b"0\r\n\r\n")

    do_GET = do_POST = do_PUT = do_DELETE = forward  # the gate checks the method against the door's rows


class Relay(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # as the gate; with the default of 5, pods that call at once wait seconds to connect

    def __init__(self, address, tls: ssl.SSLContext | None, mint: str, gate: str):
        super().__init__(address, Handler)
        self.tls, self.mint, self.gate = tls, mint, gate
        self.mint_slots = threading.BoundedSemaphore(workload.MINT_REQUESTS)

    def handle_error(self, *_):
        pass  # error text from a client can hold token bytes


def main() -> int:
    k = config.site().data["kubernetes"]
    host, _, port = k["listen"].rpartition(":")
    if not host or not port.isdigit():
        print("set [kubernetes] listen = \"ip:port\" in site.toml", file=sys.stderr)
        return 2
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(k["tls_cert"], k["tls_key"])
    with Relay((host, int(port)), tls, paths.REFRESH_SOCKET, paths.GATE_SOCKET) as relay:
        relay.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
