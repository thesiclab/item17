"""Minimal, strict HTTP/1.1 request reading and response writing for the gate and bridge.

One request per connection. Limits on head size, header count and body size. Rejects anything odd
instead of guessing (obs-fold, duplicate Content-Length, both CL and TE, non-ASCII heads).
"""

from __future__ import annotations

import json
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Callable

MAX_HEAD = 32 * 1024
MAX_HEADERS = 100
TOKEN_RE = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
METHOD_RE = re.compile(r"^[A-Z]{3,7}$")
HOP_HEADERS = frozenset({"connection", "keep-alive", "proxy-connection", "proxy-authorization",
                         "proxy-authenticate", "upgrade", "te", "trailer"})

REASONS = {200: "OK", 204: "No Content", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
           404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout", 411: "Length Required",
           413: "Payload Too Large", 414: "URI Too Long", 423: "Locked", 429: "Too Many Requests", 431: "Request Header Fields Too Large",
           500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
           504: "Gateway Timeout"}


class HttpError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status
        self.msg = msg


@dataclass
class Request:
    method: str
    target: str  # raw request-target as sent
    version: str
    headers: list[tuple[str, str]] = field(default_factory=list)  # lower-cased names, order kept
    body: bytes | bytearray = b""

    def header(self, name: str) -> str | None:
        name = name.lower()
        vals = [v for k, v in self.headers if k == name]
        if len(vals) > 1:
            raise HttpError(400, f"duplicate header {name}")
        return vals[0] if vals else None

    def header_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name.lower()]

    @property
    def path(self) -> str:
        return self.target.split("?", 1)[0]

    @property
    def query(self) -> str:
        return self.target.split("?", 1)[1] if "?" in self.target else ""

    def json(self):
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            raise HttpError(400, "body is not JSON") from None


def connection_headers(headers: list[tuple[str, str]]) -> set[str]:
    return {name.strip().lower() for key, value in headers if key in ("connection", "proxy-connection")
            for name in value.split(",")}


class Reader:
    """Buffered reader over a socket that remembers bytes read past the head."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""

    def fill(self) -> bool:
        b = self.sock.recv(65536)
        if not b:
            return False
        self.buf += b
        return True

    def read_head(self) -> bytes:
        while b"\r\n\r\n" not in self.buf:
            if len(self.buf) > MAX_HEAD:
                raise HttpError(431, "request head too large")
            if not self.fill():
                raise HttpError(400, "connection closed before end of head")
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        if len(head) > MAX_HEAD:
            raise HttpError(431, "request head too large")
        return head

    def read_exact(self, n: int, seconds: float | None = None) -> bytearray:
        """`seconds` limits the whole read; without it only the socket's timeout limits each wait."""
        # Grows one buffer in place: a large body is held once and never copied per read.
        out, self.buf = bytearray(self.buf[:n]), self.buf[n:]
        wait = self.sock.gettimeout()
        end = None if seconds is None else time.monotonic() + seconds
        try:
            while len(out) < n:
                if end is not None:
                    left = end - time.monotonic()
                    if left <= 0:
                        raise HttpError(408, "upload took too long")
                    self.sock.settimeout(left if wait is None else min(wait, left))
                b = self.sock.recv(min(65536, n - len(out)))
                if not b:
                    raise HttpError(400, "connection closed mid-body")
                out += b
        except TimeoutError:
            if end is None:
                raise
            raise HttpError(408, "upload took too long") from None
        finally:
            if end is not None:
                self.sock.settimeout(wait)
        return out

    def read_line(self, limit: int = 1024) -> bytes:
        while b"\r\n" not in self.buf:
            if len(self.buf) > limit:
                raise HttpError(400, "line too long")
            if not self.fill():
                raise HttpError(400, "connection closed mid-chunk")
        line, self.buf = self.buf.split(b"\r\n", 1)
        if len(line) > limit:
            raise HttpError(400, "line too long")
        return line


def parse_head(head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError:
        raise HttpError(400, "non-ASCII request head") from None
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HttpError(400, "bad request line")
    method, target, version = parts
    if not METHOD_RE.fullmatch(method):
        raise HttpError(400, "bad method")
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HttpError(400, "bad version")
    if len(target) > 8192:
        raise HttpError(414, "target too long")
    headers = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ln[0] in " \t":
            raise HttpError(400, "obsolete line folding")
        if ":" not in ln:
            raise HttpError(400, "bad header line")
        k, v = ln.split(":", 1)
        if not TOKEN_RE.fullmatch(k.encode()):
            raise HttpError(400, "bad header name")
        v = v.strip(" \t")
        if any((ord(c) < 0x20 and c != "\t") or ord(c) == 0x7f for c in v):
            raise HttpError(400, "control character in header")
        headers.append((k.lower(), v))
        if len(headers) > MAX_HEADERS:
            raise HttpError(431, "too many headers")
    return method, target, version, headers


def read_request(sock: socket.socket, max_body: int, larger: Callable[[Request, int], float] | None = None,
                 admit: Callable[[Request], None] | None = None) -> Request:
    """`admit` gets the request head before the body is read and raises HttpError to refuse it. `larger` gets the request head and its Content-Length when that is over max_body, before the body is read, and
    returns how many seconds the whole body may take, 0 to refuse it (or raises HttpError)."""
    r = Reader(sock)
    method, target, version, headers = parse_head(r.read_head())
    req = Request(method, target, version, headers)
    if admit:
        admit(req)
    cl = req.header_all("content-length")
    te = req.header_all("transfer-encoding")
    if cl and te:
        raise HttpError(400, "both Content-Length and Transfer-Encoding")
    if len(cl) > 1:
        raise HttpError(400, "duplicate Content-Length")
    if te:
        if [t.strip().lower() for t in ",".join(te).split(",")] != ["chunked"]:
            raise HttpError(501, "only chunked transfer-encoding")
        body = bytearray()
        while True:
            line = r.read_line()
            size_s = line.split(b";", 1)[0].strip()
            if not re.fullmatch(rb"^[0-9a-fA-F]{1,8}$", size_s):
                raise HttpError(400, "bad chunk size")
            size = int(size_s, 16)
            if size == 0:
                for _ in range(MAX_HEADERS):
                    if not r.read_line():
                        break
                else:
                    raise HttpError(400, "too many trailers")
                break
            if len(body) + size > max_body:
                raise HttpError(413, "body too large")
            body.extend(r.read_exact(size))
            if r.read_exact(2) != b"\r\n":
                raise HttpError(400, "bad chunk end")
        req.body = bytes(body)
    elif cl:
        if not re.fullmatch(r"^[0-9]{1,12}$", cl[0]):
            raise HttpError(400, "bad Content-Length")
        n = int(cl[0])
        seconds = None
        if n > max_body and not (seconds := larger(req, n) if larger else 0):
            raise HttpError(413, "body too large")
        req.body = r.read_exact(n, seconds)
    return req


def response_head(status: int, headers: list[tuple[str, str]]) -> bytes:
    lines = [f"HTTP/1.1 {status} {REASONS.get(status, 'Status')}"]
    for k, v in headers:
        if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
            continue
        lines.append(f"{k}: {v}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def send_json(sock: socket.socket, status: int, obj: dict, extra: list[tuple[str, str]] | None = None) -> None:
    body = json.dumps(obj).encode()
    hdrs = [("Content-Type", "application/json"), ("Content-Length", str(len(body)))] + (extra or [])
    try:
        sock.sendall(response_head(status, hdrs) + body)
    except OSError:
        pass
