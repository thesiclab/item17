"""Telegram shim: moves the bot token from a header into the URL path.

Why it exists: the Bot API wants the token IN THE PATH (https://api.telegram.org/bot<token>/<verb>),
and agentgateway v1.7.0's backendAuth can place a file credential only in a header, query parameter
or cookie (schema: AuthorizationLocation). So agentgateway injects the token as
`x-telegram-bot-token` and this shim, on 127.0.0.1:15110 as user i17-adapt, builds the real URL.
The shim holds NO secret at rest: a caller that reaches it without the header can do nothing.
Its port is held by systemd (<prefix>-adapt.socket passes the listening socket in), so while the shim
restarts no other local process can bind the port and receive the token.

Accepts only POST /telegram/sendMessage, /telegram/sendDocument and
/telegram/setMessageReaction; the body is forwarded as is (the gate already built it from fixed verbs). Never logs the token, the body or upstream response bodies.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import paths  # noqa: E402
from common.log import Log  # noqa: E402

TOKEN_RE = re.compile(r"^[0-9]{5,16}:[A-Za-z0-9_-]{6,64}$")
VERBS = ("sendMessage", "sendDocument", "setMessageReaction")
MAX_BODY = 12_000_000
PASS_HEADERS = ("content-type",)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_handler(upstream: str, log: Log, timeout: float = 30.0, *, direct: bool = False):
    open_upstream = (urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open
                     if direct else urllib.request.urlopen)

    class H(BaseHTTPRequestHandler):
        server_version = "item17-tg-shim"
        sys_version = ""

        def _send(self, code: int, obj: dict | bytes, ctype="application/json"):
            body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            verb = self.path[len("/telegram/"):] if self.path.startswith("/telegram/") else ""
            if verb not in VERBS:
                log.event("refuse", reason="path", path=self.path[:80])
                return self._send(404, {"error": "unknown verb"})
            tok = self.headers.get("x-telegram-bot-token", "")
            if not TOKEN_RE.fullmatch(tok):
                log.event("refuse", reason="no or malformed token header", verb=verb)
                return self._send(401, {"error": "missing credential"})
            try:
                n = int(self.headers.get("content-length") or "-1")
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return self._send(413 if n > MAX_BODY else 411, {"error": "body length"})
            body = self.rfile.read(n)
            hdrs = {h: self.headers[h] for h in PASS_HEADERS if self.headers.get(h)}
            req = urllib.request.Request(f"{upstream}/bot{tok}/{verb}", data=body, method="POST", headers=hdrs)
            try:
                with open_upstream(req, timeout=timeout) as r:
                    data, code, ctype = r.read(1_000_000), r.status, r.headers.get("content-type", "application/json")
            except urllib.error.HTTPError as e:
                if direct and 300 <= e.code < 400:
                    e.close()
                    return self._send(502, {"error": "telegram redirect refused"})
                data, code, ctype = e.read(1_000_000), e.code, e.headers.get("content-type", "application/json")
            except (urllib.error.URLError, OSError) as e:
                log.event("upstream_error", verb=verb, err=type(e).__name__)
                return self._send(502, {"error": "telegram unreachable"})
            log.event("sent", verb=verb, status=code, bytes=len(body))
            self._send(code, data, ctype)

        def do_GET(self):
            self._send(404, {"error": "unknown verb"})

        def log_message(self, *a):  # http.server would log the request line; never the token, but keep quiet
            pass

    return H


def inherited_listener(env=None) -> "socket.socket | None":
    """The listening socket systemd passed (socket activation: LISTEN_PID is this process, LISTEN_FDS=1, fd 3), or
    None when started without one. The port is then held by systemd for as long as the socket unit is active, also
    while this service restarts, so no other local process can take it and receive the bot token agentgateway sends
    here (review C7)."""
    env = os.environ if env is None else env
    if env.get("LISTEN_PID") != str(os.getpid()):
        return None
    if env.get("LISTEN_FDS") != "1":
        raise SystemExit("telegram shim: expected exactly one socket from systemd (LISTEN_FDS=1)")
    s = socket.socket(fileno=3)
    if s.family != socket.AF_INET or s.type != socket.SOCK_STREAM or s.getsockname()[0] != "127.0.0.1":
        raise SystemExit("telegram shim: the inherited socket is not a TCP listener on 127.0.0.1")
    return s


def serve(port: int | None = None, upstream: str = "https://api.telegram.org", log: Log | None = None,
          sock: "socket.socket | None" = None, *, direct: bool = False):
    """sock: a listening socket to serve on (from systemd); else bind 127.0.0.1:port (tests, a manual run)."""
    handler = make_handler(upstream.rstrip("/"), log or Log(f"{paths.PREFIX}-tg-shim"), direct=direct)
    if sock is not None:
        srv = ThreadingHTTPServer(sock.getsockname(), handler, bind_and_activate=False)
        srv.socket.close()
        srv.socket = sock
        srv.server_address = sock.getsockname()
    else:
        port = paths.TG_SHIM_PORT if port is None else port
        srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    srv.daemon_threads = True
    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-tg-shim")
    ap.add_argument("--port", type=int, default=paths.TG_SHIM_PORT)
    ap.add_argument("--upstream", default="https://api.telegram.org")
    ap.add_argument("--direct", action="store_true", help="do not use a proxy or follow redirects")
    a = ap.parse_args(argv)
    listener = inherited_listener()
    if a.direct and listener is None:
        ap.error("--direct requires a systemd-provided listening socket")
    serve(a.port, a.upstream, sock=listener, direct=a.direct).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
