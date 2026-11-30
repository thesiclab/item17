"""Fetch shim: the fetch route's connector, closing the DNS-rebinding window (review, Finding B).

Before: the gate resolved the host and checked the addresses, then agentgateway resolved AGAIN when it
connected. A host with attacker-controlled DNS (TTL 0) could answer public to the gate and 10.x to
agentgateway: SSRF into the LAN.

Now agentgateway's fetch route is a static backend, this shim on 127.0.0.1:15130 (user i17-adapt,
nft: only i17-agw may connect). Per request it:
  1. takes the host from x-i17-fetch-host (agentgateway's CEL already required it to be in the
     token's tctx.fetch.hosts; the shim re-checks the syntax);
  2. resolves it ONCE and refuses unless EVERY address is public (common/netcheck.ip_public:
     private, loopback, link-local, CGNAT, multicast, reserved, unspecified, mapped forms);
  3. opens TCP to a validated IP itself (never re-resolves), then TLS with SNI = host and certificate
     verification against host. The addresses are tried in turn, IPv4 first, at most
     MAX_CONNECT_TRIES of them, each with its own connect timeout; every one of them passed the public check;
  4. sends GET/HEAD with Host = host and no client headers; follows NO redirect (a 3xx goes back
     with its Location so the gate validates the next hop, which comes back through this shim);
  5. caps the response body: an answer whose Content-Length is over the cap is refused before any body
     byte; otherwise the body is streamed (close-delimited) and cut at the cap, so a large file (a 40 MB
     PDF) never sits in this process's memory. The gate enforces the class's own, smaller cap.
It holds no secret.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import paths  # noqa: E402
from common.log import Log  # noqa: E402
from common.netcheck import ip_public, system_resolver  # noqa: E402

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# RFC 3986 path and query characters plus "[", "]" and "|", which real feed URLs carry unencoded in the query
# (a news site's search feed: c[]=news*). Never a space, a control character, CR/LF,
# a quote, "<", ">", a backslash or "#".
PATH_RE = re.compile(r"^/[A-Za-z0-9._~/%!$&'()*+,;=:@?\[\]|-]*$")
MAX_RESPONSE = 512 * 1024 * 1024   # hard cap; manifest/schema.py FETCH_MAX_BYTES matches
CHUNK = 64 * 1024
RESP_HEADERS = ("content-type", "last-modified", "etag", "location", "content-length")
# Some sites answer 403 to any User-Agent containing "fetch", so the shim names itself plainly: [fetch] user_agent in
# site.toml (validated there: no "fetch", printable only).
def user_agent() -> str:
    from common import config
    return config.site().v("fetch", "user_agent")


def __getattr__(name: str):
    if name == "USER_AGENT":
        return user_agent()
    raise AttributeError(name)



MAX_CONNECT_TRIES = 4      # addresses tried per request (IPv4 first)
CONNECT_TIMEOUT = 10.0     # per address; the read timeout stays `timeout`


class Refuse(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status, self.msg = status, msg


def default_connect(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def default_tls_context() -> ssl.SSLContext:
    """Verification as ssl.create_default_context(), with the ClientHello urllib sends (ALPN http/1.1 and the
    post-handshake-auth extension, as http.client builds it). Reproduced: two event sites behind a
    bot filter answered 403 to the bare context and 200 to urllib's, so the operator's own
    script read them and the class's did not. Nothing about verification changes."""
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.post_handshake_auth = True
    return ctx


class Fetcher:
    def __init__(self, resolver: Callable[[str], list[str]] = system_resolver,
                 connect: Callable[[str, int, float], socket.socket] = default_connect,
                 ssl_context: ssl.SSLContext | None = None, port: int = 443, timeout: float = 30.0,
                 max_response: int = MAX_RESPONSE, log: Log | None = None):
        self.resolver = resolver
        self.connect = connect
        self.ctx = ssl_context or default_tls_context()
        self.port = port
        self.timeout = timeout
        self.max_response = max_response
        self.log = log or Log(f"{paths.PREFIX}-fetch-shim")

    def validated_ips(self, host: str) -> list[str]:
        """Every address of host, all checked public (else Refuse), IPv4 first; at most MAX_CONNECT_TRIES."""
        if not HOST_RE.fullmatch(host or ""):
            raise Refuse(400, "bad host")
        try:
            addrs = self.resolver(host)
        except OSError:
            raise Refuse(502, "DNS failed") from None
        if not addrs:
            raise Refuse(502, "no addresses")
        bad = [a for a in addrs if not ip_public(a)]
        if bad:
            raise Refuse(403, "host resolves to a non-public address")
        v4 = [a for a in addrs if ":" not in a]
        v6 = [a for a in addrs if ":" in a]
        return (v4 + v6)[:MAX_CONNECT_TRIES]

    def validated_ip(self, host: str) -> str:
        return self.validated_ips(host)[0]

    def open(self, method: str, host: str, path: str):
        """Connect and send; returns (status, headers, response, connection). The caller streams the body
        with body_chunks() and closes the connection."""
        if method not in ("GET", "HEAD"):
            raise Refuse(405, "GET or HEAD only")
        bare = path.split("?", 1)[0]   # "//", "/../" are checked in the path only: a query may carry a URL (review)
        if not PATH_RE.fullmatch(path) or "//" in bare or "/../" in bare or bare.endswith("/.."):
            raise Refuse(400, "bad path")
        raw, ip, last = None, "", None
        for ip in self.validated_ips(host):
            try:
                raw = self.connect(ip, self.port, min(self.timeout, CONNECT_TIMEOUT))  # a validated IP, never the name
                break
            except OSError as e:
                last = e
        if raw is None:
            raise Refuse(502, f"connect failed: {type(last).__name__}") from None
        raw.settimeout(self.timeout)
        try:
            tls = self.ctx.wrap_socket(raw, server_hostname=host)  # SNI + cert check against host
        except (ssl.SSLError, OSError) as e:
            raw.close()
            raise Refuse(502, f"TLS failed: {type(e).__name__}") from None
        c = http.client.HTTPConnection(host, self.port, timeout=self.timeout)
        c.sock = tls
        try:
            c.request(method, path, headers={"Host": host, "User-Agent": user_agent(), "Accept": "*/*",
                                             "Accept-Encoding": "identity", "Connection": "close"})
            r = c.getresponse()
        except (OSError, http.client.HTTPException) as e:
            c.close()
            raise Refuse(502, f"upstream: {type(e).__name__}") from None
        length = r.getheader("content-length")
        if length is not None and length.isdigit() and int(length) > self.max_response:
            c.close()
            raise Refuse(502, "response over the cap")
        hdrs = [(h, v) for h in RESP_HEADERS if h != "content-length" for v in [r.getheader(h)] if v]
        self.log.event("fetch", host=host, ip=ip, status=r.status, length=length or "")
        return r.status, hdrs, r, c

    def body_chunks(self, method: str, r):
        """The body in chunks, at most max_response bytes; raises Refuse past the cap or on a read error."""
        if method == "HEAD":
            return
        total = 0
        while True:
            try:
                chunk = r.read1(CHUNK) if hasattr(r, "read1") else r.read(CHUNK)
            except (OSError, http.client.HTTPException) as e:
                raise Refuse(502, f"upstream: {type(e).__name__}") from None
            if not chunk:
                return
            total += len(chunk)
            if total > self.max_response:
                raise Refuse(502, "response over the cap")
            yield chunk

    def fetch(self, method: str, host: str, path: str) -> tuple[int, list[tuple[str, str]], bytes]:
        """Whole answer in memory (tests and small callers)."""
        status, hdrs, r, c = self.open(method, host, path)
        try:
            return status, hdrs, b"".join(self.body_chunks(method, r))
        finally:
            c.close()


def make_handler(fetcher: Fetcher):
    class H(BaseHTTPRequestHandler):
        server_version = "item17-fetch-shim"
        sys_version = ""

        def _reply(self, code, hdrs, body):
            self.send_response(code)
            for k, v in hdrs:
                self.send_header(k, v)
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _do(self):
            host = (self.headers.get(paths.FETCH_HOST_HEADER) or "").strip().lower()
            try:
                code, hdrs, r, c = fetcher.open(self.command, host, self.path)
            except Refuse as e:
                fetcher.log.event("refuse", host=host[:80], status=e.status, reason=e.msg)
                return self._reply(e.status, [("content-type", "application/json")],
                                   json.dumps({"error": e.msg, "hop": "fetch-shim"}).encode())
            try:
                # close-delimited body (HTTP/1.0 handler): streamed, never held whole in memory
                self.send_response(code)
                for k, v in hdrs:
                    self.send_header(k, v)
                self.send_header("connection", "close")
                self.end_headers()
                for chunk in fetcher.body_chunks(self.command, r):
                    self.wfile.write(chunk)
            except Refuse as e:
                # headers are gone already: cut the connection; the gate and the job see a short body
                fetcher.log.event("cut", host=host[:80], reason=e.msg)
                self.close_connection = True
            except OSError:
                self.close_connection = True
            finally:
                c.close()

        do_GET = do_HEAD = _do

        def do_POST(self):
            self._reply(405, [("content-type", "application/json")], b'{"error":"GET or HEAD only"}')

        def log_message(self, *a):
            pass

    return H


def serve(port: int | None = None, fetcher: Fetcher | None = None) -> ThreadingHTTPServer:
    port = paths.FETCH_SHIM_PORT if port is None else port
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(fetcher or Fetcher()))
    srv.daemon_threads = True
    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-fetch-shim")
    ap.add_argument("--port", type=int, default=paths.FETCH_SHIM_PORT)
    a = ap.parse_args(argv)
    serve(a.port).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
