#!/usr/bin/python3 -I
"""<prefix>-slack-socket: the Slack Socket Mode receiver for one job class (docs/slack-socket.md).

Why a service and not the job: Socket Mode is a persistent outbound WebSocket to Slack's own hosts, which have no
published address list, so a job holding it would need open egress to the public internet. This small receiver runs
no model, interprets nothing and holds the Slack app's app-level token (xapp-, sealed for its own service as
/etc/credstore.encrypted/<prefix>-slack-socket/app-token). The receiving class keeps its private network and holds no
Slack credential: its Web API calls go through a gateway route that attaches the bot token.

What it does, and only this:
  1. on an authorized POST /slack-socket/connect (the connection must come from agentgateway's kernel uid, and the
     gate's class header must name [slack_socket] class), exchange the app token for a private Slack wss:// URL
  2. open that WebSocket (TLS, certificate checked against the host name), wait for Slack's hello and a pong, read frames
  3. every envelope is ACKNOWLEDGED (Slack retries otherwise); an `events_api` envelope whose event type is listed in
     [slack_socket] events is first written to /srv/queue/<queue>/slack-<event id>.json (0640, by rename) with a fixed
     subset of fields; everything else is acknowledged and dropped. A file that cannot be written is NOT
     acknowledged, so Slack sends the event again.
  4. on disconnect, close the WebSocket. A fresh gated connect request is required to open another.
The journal gets counts and envelope types only, never text. The process is not dumpable and writes no core file, so a
crash never leaves the token in a dump.

The standard-library WebSocket client implements masked client frames, text/continuation/ping/pong/close, no extensions.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import pwd
import re
import resource
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import config  # noqa: E402
from common import slack_socket as ss  # noqa: E402
from common.log import Log  # noqa: E402

PLAIN, FRESH = ss.body(False), ss.body(True)
PR_SET_DUMPABLE = 4
OPEN_URL = ("slack.com", "/api/apps.connections.open")
WS_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)*slack\.com$")
ENV_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
MAX_FRAME = 4 * 1024 * 1024
MAX_TEXT = 40000
SILENCE = 120
READY_TIMEOUT = 10
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
EVENT_FIELDS = ("type", "user", "channel", "ts", "thread_ts", "text", "bot_id", "subtype")


class WSClosed(Exception):
    pass


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise WSClosed("timed out waiting for Slack readiness")
    return remaining


def _budget(sock, deadline):
    if deadline is not None:
        sock.settimeout(_remaining(deadline))


# ------------------------------------------------------------------ the queue file (pure, tested)

def queue_record(env: dict, now: float, events: tuple[str, ...] = ("app_mention",)) -> dict | None:
    """The file content for one envelope, or None when it is not an Events API event of a listed type. Only fixed
    fields are kept."""
    if env.get("type") != "events_api":
        return None
    payload = env.get("payload") if isinstance(env.get("payload"), dict) else {}
    ev = payload.get("event") if isinstance(payload.get("event"), dict) else {}
    if ev.get("type") not in events:
        return None
    out = {k: ev[k] for k in EVENT_FIELDS if isinstance(ev.get(k), str)}
    if "text" in out:
        out["text"] = out["text"][:MAX_TEXT]
    eid = payload.get("event_id")
    return {"v": 1, "envelope_id": env.get("envelope_id"), "event_id": eid if isinstance(eid, str) else "",
            "received": int(now), "event": out}


EVENT_ID_RE = re.compile(r"^Ev[A-Za-z0-9]{6,40}$")


def file_id(env_id: str, rec: dict) -> str:
    """The queue file's name part: Slack's event_id when it has the usual shape (a resend after a lost ack carries a
    NEW envelope id but the same event id, so it lands on the same name; the class should also remember handled
    event ids across restarts), else the envelope id."""
    eid = rec.get("event_id") or ""
    return eid if EVENT_ID_RE.fullmatch(eid) else env_id


def write_record(queue: str, env_id: str, rec: dict) -> str:
    """Write by rename (a reader globs slack-*.json and never sees half a file); 0640, group from the setgid dir (the
    queue's default ACL gives only its class read)."""
    name = f"slack-{file_id(env_id, rec)}.json"
    tmp = os.path.join(queue, f".{name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o640)
            json.dump(rec, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, os.path.join(queue, name))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    directory = os.open(queue, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return name


# ------------------------------------------------------------------ WebSocket client (RFC 6455, client side)

def ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


def encode_frame(opcode: int, payload: bytes, mask: bytes | None = None) -> bytes:
    mask = mask or secrets.token_bytes(4)
    n = len(payload)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack("!H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack("!Q", n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


class WS:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.deadline = None
        self.pending = []
        self.parts = []
        self.total = 0

    def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            _budget(self.sock, self.deadline)
            b = self.sock.recv(65536)
            if not b:
                raise WSClosed("socket closed")
            self.buf += b
        if self.deadline is not None:
            _remaining(self.deadline)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, opcode: int, payload: bytes) -> None:
        frame = encode_frame(opcode, payload)
        _budget(self.sock, self.deadline)
        self.sock.sendall(frame)

    def send_text(self, text: str) -> None:
        self.send(0x1, text.encode())

    def frame(self) -> tuple[int, bool, bytes]:
        b1, b2 = self._read(2)
        fin, op = bool(b1 & 0x80), b1 & 0x0F
        if b1 & 0x70:
            raise WSClosed("reserved bits set (no extension was negotiated)")
        n = b2 & 0x7F
        if n == 126:
            n = struct.unpack("!H", self._read(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self._read(8))[0]
        if n > MAX_FRAME:
            raise WSClosed("frame over the cap")
        mask = self._read(4) if b2 & 0x80 else None
        data = self._read(n)
        if mask:
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
        return op, fin, data

    def message(self, *, pong: bytes | None = None) -> str | None:
        """Next text message (or None on the requested pong), preserving any interrupted fragments."""
        while True:
            op, fin, data = self.frame()
            if op == 0x9:
                self.send(0xA, data)
                continue
            if op == 0xA:
                if pong is not None and data == pong:
                    return None
                continue
            if op == 0x8:
                try:
                    self.send(0x8, data[:2])
                except OSError:
                    pass
                raise WSClosed("close frame")
            if op in (0x1, 0x0, 0x2):
                self.parts.append(data)
                self.total += len(data)
                if self.total > MAX_FRAME:
                    raise WSClosed("message over the cap")
                if fin:
                    text = b"".join(self.parts).decode("utf-8", "replace")
                    self.parts.clear()
                    self.total = 0
                    return text
                continue
            raise WSClosed(f"opcode {op}")


def handshake(sock, host: str, path: str, *, deadline) -> bytes:
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: item17-slack-socket/1\r\n\r\n")
    _budget(sock, deadline)
    sock.sendall(req.encode())
    head = b""
    while b"\r\n\r\n" not in head:
        _budget(sock, deadline)
        b = sock.recv(4096)
        if not b:
            raise WSClosed("closed during the handshake")
        head += b
        if len(head) > 16384:
            raise WSClosed("handshake answer too long")
    text, rest = head.split(b"\r\n\r\n", 1)
    lines = text.decode("latin-1").split("\r\n")
    if not lines[0].startswith("HTTP/1.1 101"):
        raise WSClosed("WebSocket upgrade refused")
    hdr = {ln.split(":", 1)[0].strip().lower(): ln.split(":", 1)[1].strip() for ln in lines[1:] if ":" in ln}
    if hdr.get("sec-websocket-accept") != ws_accept(key):
        raise WSClosed("bad Sec-WebSocket-Accept")
    return rest


# ------------------------------------------------------------------ the service

class Receiver:
    def __init__(self, token: str, queue: str, log: Log, context: ssl.SSLContext | None = None,
                 open_url=OPEN_URL, connect=None, clock=time.time, events: tuple[str, ...] = ("app_mention",)):
        self.token, self.queue, self.log, self.events = token, queue, log, tuple(events)
        self.context = context or ssl.create_default_context()
        self.open_url = open_url
        self.connect = connect or self._connect
        self.clock = clock
        self.counts = {"mentions": 0, "acked": 0, "dropped": 0}

    def _connect(self, host: str, port: int, deadline):
        # Socket timeouts do not cover libc/NSS lookups. Use one short-lived resolver
        # child at a time and kill/reap it on timeout, rather than leaving blocked threads.
        # A fork can inherit the token in memory, but inherits the dump guard too.
        # The exec'd resolver gets only the host and port, not the token.
        _remaining(deadline)
        try:
            with subprocess.Popen(
                [sys.executable, '-IBc',
                 'import json,socket,sys; print(json.dumps(socket.getaddrinfo('
                 'sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM)))', host, str(port)],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ) as resolver:
                try:
                    addresses, _ = resolver.communicate(timeout=_remaining(deadline))
                except BaseException:
                    resolver.kill()
                    raise
                if resolver.returncode != 0:
                    raise WSClosed("Slack name resolution failed")
        except subprocess.TimeoutExpired:
            raise WSClosed("Slack name resolution timed out") from None
        for family, kind, proto, _, address in json.loads(addresses):
            _remaining(deadline)
            with socket.socket(family, kind, proto) as raw:
                _budget(raw, deadline)
                try:
                    raw.connect(tuple(address))
                except OSError:
                    continue
                tls = self.context.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False)
                try:
                    _budget(tls, deadline)
                    tls.do_handshake()
                    _remaining(deadline)
                    return tls
                except BaseException:
                    tls.close()
                    raise
        raise WSClosed("Slack TCP connection failed")

    def wss_url(self, deadline) -> tuple[str, str]:
        host, path = self.open_url
        s = self.connect(host, 443, deadline)
        try:
            _budget(s, deadline)
            s.sendall((f"POST {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {self.token}\r\n"
                       "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n"
                       "User-Agent: item17-slack-socket/1\r\n\r\n").encode())
            data = b""
            while len(data) < 65536:
                _budget(s, deadline)
                b = s.recv(65536)
                if not b:
                    break
                data += b
        finally:
            s.close()
        _remaining(deadline)
        head, _, body = data.partition(b"\r\n\r\n")
        if not head.startswith(b"HTTP/1.1 200"):
            raise WSClosed("apps.connections.open did not answer 200")
        if b"transfer-encoding: chunked" in head.lower():
            body = _dechunk(body)
        try:
            d = json.loads(body)
        except ValueError:
            raise WSClosed("apps.connections.open answer is not JSON") from None
        if not isinstance(d, dict) or d.get("ok") is not True or not isinstance(d.get("url"), str):
            raise WSClosed("apps.connections.open refused")
        u = urllib.parse.urlsplit(d["url"])
        if u.scheme != "wss" or not WS_HOST_RE.fullmatch(u.hostname or "") or u.port not in (None, 443):
            raise WSClosed("the socket URL is not wss:// on a slack.com host")
        return u.hostname, (u.path or "/") + (("?" + u.query) if u.query else "")

    def handle(self, ws: WS, text: str) -> str:
        """One message: returns "hello", "disconnect", "mention", "acked" or "ignored"."""
        try:
            env = json.loads(text)
        except ValueError:
            return "ignored"
        if not isinstance(env, dict):
            return "ignored"
        t = env.get("type")
        if t == "hello":
            return "hello"
        if t == "disconnect":
            return "disconnect"
        eid = env.get("envelope_id")
        if not isinstance(eid, str) or not ENV_ID_RE.fullmatch(eid):
            return "ignored"
        rec = queue_record(env, self.clock(), self.events)
        did = "acked"
        if rec is not None:
            write_record(self.queue, eid, rec)   # an OSError here means no ack: Slack sends it again
            self.counts["mentions"] += 1
            did = "mention"
        else:
            self.counts["dropped"] += 1
        ws.send_text(json.dumps({"envelope_id": eid}))
        self.counts["acked"] += 1
        return did

    def open_socket(self) -> WS:
        deadline = time.monotonic() + READY_TIMEOUT
        host, path = self.wss_url(deadline)
        _remaining(deadline)
        sock = self.connect(host, 443, deadline)
        try:
            rest = handshake(sock, host, path, deadline=deadline)
            ws = WS(sock)
            ws.buf = rest
            ws.deadline = deadline
            if _message_type(ws.message()) != "hello":
                raise WSClosed("expected Slack hello")
            # Do not let queue I/O (or the journal) block the readiness deadline.
            # Early events are handled durably by the reader after readiness, or
            # left unacked for Slack to resend if readiness fails.
            nonce = secrets.token_bytes(8)
            ws.send(0x9, nonce)
            pending_size = 0
            while (text := ws.message(pong=nonce)) is not None:
                if _message_type(text) == "disconnect":
                    raise WSClosed("Slack disconnected before the readiness pong")
                pending_size += len(text) + 1
                if pending_size > MAX_FRAME or len(ws.pending) >= 256:
                    raise WSClosed("too many messages before readiness")
                ws.pending.append(text)
            _remaining(deadline)
            ws.deadline = None
            sock.settimeout(SILENCE)
            return ws
        except BaseException:
            sock.close()
            raise

    def receive(self, ws: WS) -> None:
        with ws.sock:
            self.log.event("connected")
            for text in ws.pending:
                self._receive_message(ws, text)
            ws.pending.clear()
            while True:
                did = self._receive_message(ws, ws.message())
                if did == "disconnect":
                    return

    def _receive_message(self, ws: WS, text: str) -> str:
        did = self.handle(ws, text)
        if did == "mention":
            self.log.event("mention", **self.counts)
        return did


def _message_type(text):
    try:
        env = json.loads(text)
    except ValueError:
        return None
    return env.get("type") if isinstance(env, dict) else None


class Control(HTTPServer):
    """Single-threaded control plane serializes handshakes. Only the established socket has a reader."""

    def __init__(self, receiver, listener, gateway_uid, consumer: str, class_header: str):
        self.receiver = receiver
        self.gateway_uid = gateway_uid
        self.consumer, self.class_header = consumer, class_header
        self.reader = None
        super().__init__(listener.getsockname(), ControlHandler, bind_and_activate=False)
        self.socket.close()
        self.socket = listener

    def verify_request(self, request, client_address):
        # The firewall is an outer filter, not proof of who owns this TCP connection.
        try:
            return connecting_uid(request) == self.gateway_uid
        except (OSError, ValueError):
            return False

    def ensure_connected(self, *, fresh):
        if self.reader is not None and self.reader.is_alive():
            return not fresh
        ws = self.receiver.open_socket()
        self.reader = threading.Thread(target=self.read_session, args=(ws,), daemon=True)
        self.reader.start()
        return True

    def read_session(self, ws):
        try:
            self.receiver.receive(ws)
        except (WSClosed, OSError, ValueError):
            pass
        finally:
            self.receiver.log.event("disconnected", **self.receiver.counts)


class ControlHandler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass  # Paths, headers and upstream data are never journal fields.

    def do_POST(self):
        if self.path != f"/{ss.ROUTE}/connect":
            return self.answer(404, b'{"error":"unknown endpoint"}')
        if self.headers.get_all(self.server.class_header) != [self.server.consumer]:
            return self.answer(403, b'{"error":"the receiving class identity is required"}')
        length = self.headers.get_all("content-length")
        if length not in ([str(len(PLAIN))], [str(len(FRESH))]) or self.headers.get("transfer-encoding"):
            return self.answer(400, b'{"error":"invalid connect request"}')
        body = self.rfile.read(int(length[0]))
        if body not in (PLAIN, FRESH):
            return self.answer(400, b'{"error":"invalid connect request"}')
        fresh = body == FRESH
        try:
            if not self.server.ensure_connected(fresh=fresh):
                return self.answer(409, b'{"error":"Slack reader already running"}')
        except (OSError, WSClosed, ValueError):
            return self.answer(502, b'{"error":"Slack connection failed"}')
        self.answer(200, b'{"connected":true,"fresh":true}' if fresh else b'{"connected":true}')

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _dechunk(body: bytes) -> bytes:
    out, rest = b"", body
    while rest:
        line, _, rest = rest.partition(b"\r\n")
        try:
            n = int(line.split(b";")[0], 16)
        except ValueError:
            break
        if n == 0:
            break
        out, rest = out + rest[:n], rest[n + 2:]
    return out


def _disable_dumps() -> None:
    # Block same-UID memory access before the token is loaded.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int,)
    zero = ctypes.c_ulong(0)
    if prctl(PR_SET_DUMPABLE, zero, zero, zero, zero) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0)")


def connecting_uid(sock, table: str = "/proc/self/net/tcp") -> int:
    """The owner uid of the live client side of this accepted loopback connection (not its listening peer)."""
    lhost, lport = sock.getsockname()[:2]
    rhost, rport = sock.getpeername()[:2]
    local, remote = _proc_addr(rhost, rport), _proc_addr(lhost, lport)
    with open(table) as f:
        next(f, None)
        for line in f:
            fields = line.split()
            if len(fields) > 9 and fields[1:4] == [local, remote, "01"] and fields[9] != "0":
                return int(fields[7])
    raise OSError("no live loopback client socket")


def _proc_addr(host: str, port: int) -> str:
    """An address as /proc/net/tcp prints it: the IPv4 bytes in host order as hex, then the port as hex."""
    return f"{int.from_bytes(socket.inet_aton(host), sys.byteorder):08X}:{port:04X}"


def main(argv=None) -> int:
    s = config.site()
    consumer = ss.consumer(s)
    ap = argparse.ArgumentParser(prog=f"{s.prefix}-slack-socket")
    ap.add_argument("--queue", default=f"/srv/queue/{s.v('classes', 'queue_names').get(consumer, consumer)}")
    ap.add_argument("--creds-dir", default=os.environ.get("CREDENTIALS_DIRECTORY", ""))
    a = ap.parse_args(argv)
    log = Log(f"{s.prefix}-slack-socket")
    if not consumer:
        log.event("off")
        print("slack-socket: the door is off ([slack_socket] class and [ports] slack_socket)", file=sys.stderr)
        return 78
    try:
        _disable_dumps()
    except OSError as e:
        log.event("dump-protection-failed", errno=e.errno)
        return 78
    try:
        with open(os.path.join(a.creds_dir, ss.CREDENTIAL)) as f:
            token = f.read().strip()
    except OSError:
        token = ""
    if not re.fullmatch(r"xapp-[A-Za-z0-9-]{20,}", token):
        log.event("no-token", cred=ss.CREDENTIAL)
        print(f"slack-socket: the app-level token is not sealed (item17 seal {ss.CREDENTIAL} "
              f"--for adapter:{ss.SERVICE})", file=sys.stderr)
        return 78
    if not os.path.isdir(a.queue):
        log.event("no-queue", queue=a.queue)
        return 78
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        sys.exit("slack-socket: expected one listener from systemd")
    listener = socket.socket(fileno=3)
    if listener.getsockname() != ("127.0.0.1", s.port(ss.PORT_NAME)) or \
            not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        sys.exit("slack-socket: wrong listener")
    log.event("start", queue=a.queue)
    receiver = Receiver(token, a.queue, log, events=ss.events(s))
    with Control(receiver, listener, pwd.getpwnam(f"{s.prefix}-agw").pw_uid, consumer,
                 f"x-{s.prefix}-class") as control:
        control.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
