# SPDX-License-Identifier: Apache-2.0
"""The approval page service, `<prefix>-approve-web` (docs/approve.md, The approval page).

It serves one page, its script and the app files (manifest, service worker, icons, stylesheet) over HTTPS on the
listener systemd passes it (`<prefix>-approve-web.socket`, ListenStream=<[approve] listen>:443), and relays each
`/api/*` body as ONE line to the approval service's socket as the page's own user (`[approve] web_user`, the socket's
`web` role), returning the service's one-line answer as the HTTP body. It verifies nothing and keeps no request state:
the approval service and the root executor verify every assertion, and the page script itself checks that every
byte it shows hashes to the signed record before it offers the button.

What it adds: to a begin answer that carries a record, the approvers list it reads itself from the root-owned
approvers file, so the service cannot choose which credentials the page offers.

Rules: Host must equal rp_id exactly (else 421, no body); request bodies JSON, Content-Type application/json, at most
16 KiB; headers at most 8 KiB; 10 s to read a request; at most 8 connections at a time; the security headers on every
answer; one log line per request {"ev":"http","t","route","status","ms"} and never the path, body or client address.
Anything it does not understand is refused. Standard library only.

Operator cancel (/api/cancel, /api/cancel/all) and the YubiKey connector (/api/connector/poll, /api/connector/answer,
adapt/approve_connector.py) are answered only for an operator device: a client address
listed in `[approve] operator_devices` (name -> IPv4, a private address: RFC 1918 or 100.64.0.0/10), never the page's
own `[approve] listen` address. Every process on this machine reaches the listener from that own address, whatever its
user, so neither a job here nor an unlisted device can cancel the operator's requests through the page; the
operator's terminal cancels through the socket's operator role instead. A missing or malformed list refuses every page
cancel. The address decides only; it is never logged.

Its one secret is the TLS private key, passed by LoadCredential= (tls_cert, tls_key).
"""

from __future__ import annotations

import ctypes
import errno
import ipaddress
import json
import os
import re
import resource
import socket
import ssl
import stat
import struct
import sys
import threading
import time

if __name__ == "__main__":  # the installed entry point runs with python3 -I
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import config, paths  # noqa: E402

VERSION = 1

MAX_BODY = 16 * 1024
MAX_HEADERS = 8 * 1024
READ_TIMEOUT_S = 10
MAX_CONNECTIONS = 8
MAX_ANSWER = 512 * 1024
MAX_APPROVERS = 64 * 1024
MAX_STATIC = 512 * 1024
RELAY_TIMEOUT_S = 30
RELAY_FINISH_TIMEOUT_S = 150       # finish waits for the service's verify and its executor call

SECURITY_HEADERS = (
    ("Content-Security-Policy",
     "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    ("Strict-Transport-Security", "max-age=31536000"),
)

REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 411: "Length Required",
           413: "Payload Too Large", 415: "Unsupported Media Type", 421: "Misdirected Request",
           431: "Request Header Fields Too Large", 500: "Internal Server Error", 502: "Bad Gateway",
           503: "Service Unavailable"}

REQUEST_RE = re.compile(r"^q[0-9]{14}-[0-9a-f]{8}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")          # 16 random bytes, base64url without padding
B64U_RE = re.compile(r"^[A-Za-z0-9_-]*$")
LABEL_RE = re.compile(r"^[a-z0-9-]{1,32}$")
TRANSPORT_RE = re.compile(r"^[a-z-]{1,16}$")
ROW_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
DEVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
RP_ID_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
PATH_CHARS_RE = re.compile(r"^/[A-Za-z0-9._/-]*$")
ENDPOINT_RE = re.compile(r"^https://fcm\.googleapis\.com/(fcm/send|wp)/[A-Za-z0-9_:-]{16,1024}$")
TIER_NAMES = ("free", "window", "touch")
PRIVATE_NETS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                         "100.64.0.0/10"))
MAX_DEVICES = 32
CANCEL_ALL_MAX = 200               # must equal adapt.approve_gate.CANCEL_ALL_MAX (tests check)
BATCH_MAX = 20                     # must equal common.approve_verify.BATCH_MAX (tests check)
HOST_PLACEHOLDER = b"@HOST@"       # the machine's name in approve.html, filled in at start

ASSERTION_LIMITS = {   # key -> (min chars, max chars, nullable)
    "credential_id": (16, 1023, False),
    "authenticator_data": (50, 2048, False),
    "client_data_json": (0, 4096, False),
    "signature": (0, 512, False),
    "user_handle": (0, 128, True),
}

# the page's POST routes -> the approval socket's op (the web role's ops, adapt/approve_gate.py WEB_OPS)
POST_OPS = {("api", "begin"): "begin", ("api", "finish"): "finish", ("api", "finish_batch"): "finish_batch",
            ("api", "deny"): "deny", ("api", "reviews"): "reviews", ("api", "pending"): "pending",
            ("api", "state"): "state", ("api", "window", "begin"): "window/begin", ("api", "lock_up"): "lock_up",
            ("api", "cancel"): "cancel", ("api", "cancel", "all"): "cancel/all",
            ("api", "tier", "status"): "tier/status", ("api", "tier", "begin"): "tier/begin",
            ("api", "key", "add", "start"): "key/add/start", ("api", "key", "add", "attest"): "key/add/attest",
            ("api", "key", "remove", "begin"): "key/remove/begin",
            ("api", "push", "begin"): "push/begin", ("api", "push", "finish"): "push/finish",
            ("api", "push", "off"): "push/off", ("api", "push", "state"): "push/state",
            ("api", "connector", "poll"): "connector/poll", ("api", "connector", "answer"): "connector/answer",
            ("api", "enroll", "finish"): "enroll_finish"}
EMPTY_OPS = ("reviews", "pending", "state", "window/begin", "lock_up", "push/state", "tier/status")
OPERATOR_DEVICE_OPS = ("cancel", "cancel/all", "connector/poll", "connector/answer")
CONNECTOR_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")  # must equal adapt.approve_connector.NAME_RE
FINISH_OPS = ("finish", "finish_batch", "deny", "state", "lock_up", "tier/begin")
# (path parts, file in static/, content type): the installable app and the page's look
APP_FILES = ((("manifest.webmanifest",), "approve.webmanifest", "application/manifest+json"),
             (("sw.js",), "sw.js", "text/javascript; charset=utf-8"),
             (("static", "approve.css"), "approve.css", "text/css; charset=utf-8"))
ICON_SIZES = (192, 512)            # the app's icons, drawn at start (no binary file in the tree)


def icon_png(n: int) -> bytes:
    """The app icon: a blue circle in a light ring on a dark square, n x n, 8-bit RGB PNG."""
    import zlib
    bg, ring, dot = b"\x1d\x27\x33", b"\xe6\xeb\xf0", b"\x24\x55\x7a"
    rows = []
    for y in range(n):
        row = bytearray(b"\0")
        for x in range(n):
            r = ((x - n / 2) ** 2 + (y - n / 2) ** 2) ** 0.5
            row += dot if r < n * 0.30 else ring if r < n * 0.36 else bg
        rows.append(bytes(row))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b"")


class Refuse(Exception):
    """An answer other than a relayed one: status, a short reason (never request data)."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


class StartError(Exception):
    pass


# ------------------------------------------------------------------ strict JSON


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _no_constant(s):
    raise ValueError(f"{s} not allowed")


def _no_float(s):
    raise ValueError("floats not allowed")


def strict_json(b: bytes):
    """UTF-8 JSON with no duplicate keys, no floats, no NaN/Infinity. Raises ValueError."""
    if b.startswith(b"\xef\xbb\xbf"):
        raise ValueError("byte order mark")
    return json.loads(b.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_no_constant,
                      parse_float=_no_float)


def _dumps(x) -> bytes:
    return json.dumps(x, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def read_checked(path: str, owner_uid: int, max_bytes: int) -> bytes:
    """Walk from / with O_NOFOLLOW|O_DIRECTORY, open with O_NOFOLLOW; regular file, one link, owner uid as stated,
    no group or other write, size within the cap, read once. Raises OSError or ValueError."""
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        raise ValueError("path")
    parts = [p for p in path.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts) or path != "/" + "/".join(parts):
        raise ValueError("path")
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for p in parts[:-1]:
            nfd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        if st.st_nlink != 1:
            raise ValueError("link count")
        if st.st_uid != owner_uid:
            raise ValueError("owner")
        if st.st_mode & 0o022:
            raise ValueError("group or other write")
        if st.st_size > max_bytes:
            raise ValueError("size")
        chunks, total = [], 0
        while True:
            c = os.read(fd, 65536)
            if not c:
                break
            total += len(c)
            if total > max_bytes:
                raise ValueError("size")
            chunks.append(c)
        return b"".join(chunks)
    finally:
        os.close(fd)


# ------------------------------------------------------------------ config


class Config:
    """rp_id (the page's host name), the page's own listen address and the operator devices' addresses."""

    def __init__(self, rp_id: str, listen: ipaddress.IPv4Address | None, devices: frozenset, host: str):
        self.rp_id, self.origin = rp_id, "https://" + rp_id
        self.listen, self.devices, self.host = listen, devices, host


def _private(a: ipaddress.IPv4Address) -> bool:
    return any(a in n for n in PRIVATE_NETS)


def site_config(s: "config.Site") -> Config:
    """[approve] rp_id, listen, operator_devices and [operator] host_label. A bad operator device list lists none
    (every page cancel is refused); a bad rp_id or listen address stops the start."""
    rp_id = s.v("approve", "rp_id")
    if not isinstance(rp_id, str) or not RP_ID_RE.fullmatch(rp_id):
        raise StartError("[approve] rp_id: a host name")
    listen = None
    if s.v("approve", "listen"):
        try:
            listen = ipaddress.IPv4Address(s.v("approve", "listen"))
        except ValueError:
            raise StartError("[approve] listen: an IPv4 address") from None
        if not _private(listen):
            raise StartError("[approve] listen: a private address")
    return Config(rp_id, listen, operator_devices(s.v("approve", "operator_devices"), listen),
                  str(s.v("operator", "host_label") or s.name))


def operator_devices(table, listen) -> frozenset:
    """{name: IPv4} -> the device addresses; anything malformed lists none (fail closed)."""
    if listen is None or not isinstance(table, dict) or len(table) > MAX_DEVICES:
        return frozenset()
    out = set()
    for name, addr in table.items():
        if not isinstance(name, str) or not DEVICE_NAME_RE.fullmatch(name) or not isinstance(addr, str):
            return frozenset()
        try:
            a = ipaddress.IPv4Address(addr)
        except ValueError:
            return frozenset()
        if not _private(a) or a == listen:
            return frozenset()
        out.add(a)
    return frozenset(out)


# ------------------------------------------------------------------ body shapes (shape and size only)


def _b64u(v, lo: int, hi: int) -> bool:
    return isinstance(v, str) and lo <= len(v) <= hi and bool(B64U_RE.fullmatch(v)) and len(v) % 4 != 1


def _request_id(v) -> None:
    if not isinstance(v, str) or not REQUEST_RE.fullmatch(v):
        raise Refuse(400, "bad_shape")


def check_assertion(a) -> None:
    if not isinstance(a, dict) or set(a) != set(ASSERTION_LIMITS):
        raise Refuse(400, "bad_shape")
    for k, (lo, hi, nullable) in ASSERTION_LIMITS.items():
        if a[k] is None and nullable:
            continue
        if not _b64u(a[k], lo, hi):
            raise Refuse(400, "bad_shape")


def _new_key_shape(body: dict) -> bool:
    return _b64u(body["credential_id"], 16, 1023) and _b64u(body["attestation_object"], 1, 8192) and \
        _b64u(body["client_data_json"], 1, 4096)


def check_body(op: str, body) -> None:
    """The shape of each relayed body. Unknown keys, missing keys and wrong types refuse (400)."""
    if not isinstance(body, dict):
        raise Refuse(400, "bad_shape")
    keys = set(body)
    if op in ("begin", "status", "cancel"):
        if keys != {"request"}:
            raise Refuse(400, "bad_shape")
        _request_id(body["request"])
    elif op in ("finish", "deny"):
        if keys != {"request", "assertion"}:
            raise Refuse(400, "bad_shape")
        _request_id(body["request"])
        check_assertion(body["assertion"])
    elif op == "cancel/all":     # the requests the page shows; one that arrives later is never included
        rq = body.get("requests")
        if keys != {"requests"} or not isinstance(rq, list) or not 1 <= len(rq) <= CANCEL_ALL_MAX or \
                len(set(map(str, rq))) != len(rq):
            raise Refuse(400, "bad_shape")
        for x in rq:
            _request_id(x)
    elif op == "finish_batch":
        rq, bt = body.get("requests"), body.get("batch")
        if keys != {"requests", "batch", "assertion"} or not isinstance(rq, list) or not isinstance(bt, list) or \
                not 1 <= len(rq) <= BATCH_MAX or len(bt) != len(rq) or len(set(map(str, rq))) != len(rq) or \
                not all(isinstance(x, str) and _b64u(x, 43, 43) for x in bt):
            raise Refuse(400, "bad_shape")
        for x in rq:
            _request_id(x)
        check_assertion(body["assertion"])
    elif op == "push/begin":
        fields, encrypted = {"endpoint"}, {"p256dh", "auth"}
        if keys not in (fields, fields | encrypted) or not isinstance(body["endpoint"], str) or \
                not ENDPOINT_RE.fullmatch(body["endpoint"]) or \
                (keys == fields | encrypted and not (_b64u(body["p256dh"], 87, 87) and _b64u(body["auth"], 22, 22))):
            raise Refuse(400, "bad_shape")
    elif op == "push/finish":
        if keys != {"token", "assertion"} or not isinstance(body["token"], str) or not TOKEN_RE.fullmatch(body["token"]):
            raise Refuse(400, "bad_shape")
        check_assertion(body["assertion"])
    elif op == "push/off":
        if keys != {"id"} or not isinstance(body["id"], str) or not re.fullmatch(r"[0-9a-f]{8}", body["id"]):
            raise Refuse(400, "bad_shape")
    elif op in ("connector/poll", "connector/answer"):
        # a signed envelope: the approval service checks the signature, the clock, the nonce and the payload's exact
        # shape (adapt/approve_connector.py); here only the outer shape
        if keys != {"connector", "t", "nonce", "payload", "sig"} or not isinstance(body["connector"], str) or \
                not CONNECTOR_NAME_RE.fullmatch(body["connector"]) or not isinstance(body["t"], int) or \
                isinstance(body["t"], bool) or not isinstance(body["nonce"], str) or \
                not TOKEN_RE.fullmatch(body["nonce"]) or not _b64u(body["sig"], 86, 86) or \
                not isinstance(body["payload"], dict) or len(body["payload"]) > 5:
            raise Refuse(400, "bad_shape")
    elif op in EMPTY_OPS:
        if keys:
            raise Refuse(400, "bad_shape")
    elif op == "tier/begin":
        if keys != {"v", "row", "from", "to"} or type(body["v"]) is not int or body["v"] != 2 or \
                body["from"] not in TIER_NAMES or not isinstance(body["row"], str) or \
                not ROW_RE.fullmatch(body["row"]) or body["to"] not in TIER_NAMES:
            raise Refuse(400, "bad_shape")
    elif op == "key/add/start":
        if keys != {"label"} or not isinstance(body["label"], str) or not LABEL_RE.fullmatch(body["label"]):
            raise Refuse(400, "bad_shape")
    elif op == "key/add/attest":
        if keys != {"token", "credential_id", "attestation_object", "client_data_json"} or \
                not isinstance(body["token"], str) or not TOKEN_RE.fullmatch(body["token"]) or not _new_key_shape(body):
            raise Refuse(400, "bad_shape")
    elif op == "key/remove/begin":
        if keys != {"credential_id"} or not _b64u(body["credential_id"], 16, 1023):
            raise Refuse(400, "bad_shape")
    elif op == "enroll_finish":
        base = {"token", "credential_id", "attestation_object", "client_data_json"}
        if keys - (base | {"transports"}) or not base <= keys or not isinstance(body["token"], str) or \
                not TOKEN_RE.fullmatch(body["token"]) or not _new_key_shape(body):
            raise Refuse(400, "bad_shape")
        tr = body.get("transports", [])
        if not isinstance(tr, list) or len(tr) > 8 or \
                not all(isinstance(t, str) and TRANSPORT_RE.fullmatch(t) for t in tr):
            raise Refuse(400, "bad_shape")
    else:
        raise Refuse(404, "not_found")


# ------------------------------------------------------------------ the service


class Answer:
    def __init__(self, status: int, body: bytes = b"", ctype: str = "application/json", route: str = "-"):
        self.status, self.body, self.ctype, self.route = status, body, ctype, route


class Service:
    """Everything except the listener: routing, relay, files. Built once at start; holds no request state."""

    def __init__(self, cfg: Config, *, static_dir: str, static_owner: int, approvers_path: str, approvers_owner: int,
                 approve_sock: str, approve_owner: int, enroll_dir: str, push_path: str, push_owner: int = 0,
                 log_stream=None, clock=time.time):
        self.cfg = cfg
        self.approvers_path, self.approvers_owner = approvers_path, approvers_owner
        self.approve_sock, self.approve_owner = approve_sock, approve_owner
        self.enroll_dir = enroll_dir
        self.push_path, self.push_owner = push_path, push_owner
        self.log_stream = log_stream if log_stream is not None else sys.stderr
        self.clock = clock
        self._log_lock = threading.Lock()
        try:   # read once at start: the page cannot change under a running service
            html = read_checked(os.path.join(static_dir, "approve.html"), static_owner, MAX_STATIC)
            self.page_js = read_checked(os.path.join(static_dir, "approve.js"), static_owner, MAX_STATIC)
        except (OSError, ValueError) as e:
            raise StartError(f"static files: {e}") from None
        if not HOST_LABEL_RE.fullmatch(cfg.host):
            raise StartError("[operator] host_label: letters, digits, space, dot, dash, underscore")
        self.page_html = html.replace(HOST_PLACEHOLDER, cfg.host.encode())
        # a missing app file turns its route off (404); one that fails its check stops the start like the page's
        self.app_files: dict[tuple, tuple[bytes, str]] = {("static", f"icon-{n}.png"): (icon_png(n), "image/png")
                                                          for n in ICON_SIZES}
        for route, name, ctype in APP_FILES:
            fp = os.path.join(static_dir, name)
            if not os.path.lexists(fp):
                continue
            try:
                self.app_files[route] = (read_checked(fp, static_owner, MAX_STATIC), ctype)
            except (OSError, ValueError) as e:
                raise StartError(f"static files: {name}: {e}") from None

    def log(self, route: str, status: int, ms: int) -> None:
        line = json.dumps({"ev": "http", "t": int(self.clock()), "route": route, "status": status, "ms": ms},
                          separators=(",", ":")) + "\n"
        with self._log_lock:
            try:
                self.log_stream.write(line)
                self.log_stream.flush()
            except (OSError, ValueError):
                pass

    # ---------------------------------------------------------- routing

    def handle(self, method: str, target: str, headers: dict, body: bytes, peer: str | None = None) -> Answer:
        """One parsed request -> one answer. headers: lower-case name -> value (each name once). peer: the client's
        IP address as the kernel gave it (decides operator-device ops only; never logged)."""
        if headers.get("host") != self.cfg.rp_id:
            return Answer(421, b"", route="host_mismatch")
        if not PATH_CHARS_RE.fullmatch(target) or "//" in target:
            return self._not_found()
        parts = target.split("/")[1:]
        try:
            if method == "GET":
                return self._get(parts)
            if method == "POST":
                return self._post(parts, headers, body, peer)
        except Refuse as r:
            return self._refusal(r)
        return self._not_found()

    def _not_found(self) -> Answer:
        return Answer(404, b"not found\n", "text/plain; charset=utf-8", "not_found")

    def _refusal(self, r: Refuse) -> Answer:
        if r.status == 404:
            return self._not_found()
        return Answer(r.status, _dumps({"v": VERSION, "error": r.reason}), route="refused")

    def _page(self, route: str) -> Answer:
        return Answer(200, self.page_html, "text/html; charset=utf-8", route)

    def _get(self, parts: list) -> Answer:
        n = len(parts)
        if parts == [""]:
            return self._page("page_home")          # waiting requests, window, Lock up, keys, tiers
        if parts == ["healthz"]:
            return Answer(200, b"ok\n", "text/plain; charset=utf-8", "healthz")
        if parts == ["static", "approve.js"]:
            return Answer(200, self.page_js, "text/javascript; charset=utf-8", "static_js")
        if tuple(parts) in self.app_files:
            body, ctype = self.app_files[tuple(parts)]
            return Answer(200, body, ctype, "app_" + parts[-1].split(".")[0].replace("-", "_"))
        if parts == ["b"]:
            return self._page("page_batch")         # the batch view a phone alert opens (ids in the #fragment)
        if parts[0] == "r" and n == 2 and REQUEST_RE.fullmatch(parts[1]):
            return self._page("page_request")
        if parts[0] == "e" and n == 2 and TOKEN_RE.fullmatch(parts[1]) and self.enroll_open():
            return self._page("page_enroll")
        if parts == ["api", "push", "key"]:
            try:
                return Answer(200, _dumps({"v": VERSION, "vapid_public": self.push_key()}), route="api_push_key")
            except (OSError, ValueError):
                return Answer(503, _dumps({"v": VERSION, "error": "push_not_set_up"}), route="api_push_key")
        if parts == ["api", "approvers"]:
            try:   # answered from the root-owned file, never relayed
                return Answer(200, _dumps({"v": VERSION, "approvers": self.approvers()}), route="api_approvers")
            except (OSError, ValueError):
                return Answer(503, _dumps({"v": VERSION, "error": "approvers_unreadable"}), route="api_approvers")
        if parts == ["api", "tiers"]:
            return self.relay("tiers", {}, "api_tiers")
        if parts[0] == "api" and n == 3 and parts[1] == "status" and REQUEST_RE.fullmatch(parts[2]):
            return self.relay("status", {"request": parts[2]}, "api_status")
        return self._not_found()

    def operator_device(self, peer: str | None) -> bool:
        """A listed private address that is not this page's own: the operator's phone or laptop."""
        if self.cfg.listen is None or not isinstance(peer, str):
            return False
        try:
            a = ipaddress.ip_address(peer)
        except ValueError:
            return False
        if isinstance(a, ipaddress.IPv6Address):
            a = a.ipv4_mapped
        return a is not None and a != self.cfg.listen and a in self.cfg.devices

    def _post(self, parts: list, headers: dict, body: bytes, peer: str | None = None) -> Answer:
        op = POST_OPS.get(tuple(parts))
        if op is None:
            return self._not_found()
        route = "api_" + op.replace("/", "_")
        # A browser sends Origin on every POST fetch; a missing or foreign one is refused (CSRF from another origin).
        if headers.get("origin") != self.cfg.origin:
            raise Refuse(403, "origin")
        if headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            raise Refuse(403, "origin")
        if headers.get("content-type") != "application/json":
            raise Refuse(415, "content_type")
        if op in OPERATOR_DEVICE_OPS and not self.operator_device(peer):
            raise Refuse(403, "operator_device_only")
        try:
            obj = strict_json(body)
        except ValueError:
            raise Refuse(400, "bad_json") from None
        check_body(op, obj)
        if op == "enroll_finish":
            return self.enroll_finish(obj, body, route)
        return self.relay(op, obj, route)

    # ---------------------------------------------------------- relay

    def relay(self, op: str, body: dict, route: str) -> Answer:
        line = _dumps({"v": VERSION, "op": op, "body": body}) + b"\n"
        try:
            raw = self._exchange(line, RELAY_FINISH_TIMEOUT_S if op in FINISH_OPS else RELAY_TIMEOUT_S)
        except (OSError, ValueError):
            return Answer(502, _dumps({"v": VERSION, "error": "service_unavailable"}), route=route)
        try:
            ans = strict_json(raw)
        except ValueError:
            return Answer(502, _dumps({"v": VERSION, "error": "service_answer"}), route=route)
        if not isinstance(ans, dict):
            return Answer(502, _dumps({"v": VERSION, "error": "service_answer"}), route=route)
        # Only this service says which credentials a begun record may be signed with.
        if op == "begin" and "record_b64u" in ans:
            if "approvers" in ans:
                return Answer(502, _dumps({"v": VERSION, "error": "service_answer"}), route=route)
            try:
                ans["approvers"] = self.approvers()
            except (OSError, ValueError):
                return Answer(503, _dumps({"v": VERSION, "error": "approvers_unreadable"}), route=route)
            return Answer(200, _dumps(ans), route=route)
        return Answer(200, raw, route=route)

    def _exchange(self, line: bytes, timeout: float) -> bytes:
        """One connection to the root approval socket, one line out, one line back (without the newline)."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(timeout)
            s.connect(self.approve_sock)
            uid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
            if uid != self.approve_owner:
                raise ValueError("not the approval service")
            s.sendall(line)
            buf = bytearray()
            deadline = time.monotonic() + timeout
            while b"\n" not in buf:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise ValueError("service timeout")
                s.settimeout(left)
                c = s.recv(65536)
                if not c:
                    break
                buf += c
                if len(buf) > MAX_ANSWER + 1:
                    raise ValueError("service answer too big")
            if b"\n" not in buf:
                raise ValueError("service answer without a newline")
            out, rest = bytes(buf).split(b"\n", 1)
            if rest.strip() or len(out) > MAX_ANSWER:
                raise ValueError("service answer shape")
            return out
        finally:
            s.close()

    def push_key(self) -> str:
        """The VAPID public key (root 0644, written by the push setup): the browser's applicationServerKey. The
        private key is sealed to the push class and never here."""
        d = strict_json(read_checked(self.push_path, self.push_owner, 4096))
        if not isinstance(d, dict) or set(d) != {"v", "vapid_public"} or d["v"] != 1 or \
                not _b64u(d["vapid_public"], 87, 87):
            raise ValueError("push.json")
        return d["vapid_public"]

    def approvers(self):
        """The approvers file, read by this service itself (checked file, owner root)."""
        a = strict_json(read_checked(self.approvers_path, self.approvers_owner, MAX_APPROVERS))
        if not isinstance(a, dict) or a.get("v") != 1 or a.get("rp_id") != self.cfg.rp_id:
            raise ValueError("approvers: version or rp_id")
        creds = a.get("credentials")
        if not isinstance(creds, list):
            raise ValueError("approvers: credentials")
        for c in creds:
            if not isinstance(c, dict) or not _b64u(c.get("id"), 16, 1023) or \
                    not isinstance(c.get("label"), str) or not LABEL_RE.fullmatch(c["label"]) or \
                    c.get("kind") not in ("platform", "security-key", "desk"):
                raise ValueError("approvers: entry")
        return a

    # ---------------------------------------------------------- the first browser key (tools/approve-enroll LABEL)

    def enroll_open(self) -> bool:
        """The enrolment folder exists only while approve-enroll runs."""
        try:
            return stat.S_ISDIR(os.stat(self.enroll_dir, follow_symlinks=False).st_mode)
        except OSError:
            return False

    def enroll_finish(self, obj: dict, raw: bytes, route: str) -> Answer:
        if not self.enroll_open():
            return self._not_found()
        try:
            dfd = os.open(self.enroll_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return Answer(503, _dumps({"v": VERSION, "error": "enroll_closed"}), route=route)
        try:
            try:   # one answer per token, never rewritten
                fd = os.open(obj["token"] + ".json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                             os.O_CLOEXEC, 0o600, dir_fd=dfd)
            except FileExistsError:
                return Answer(403, _dumps({"v": VERSION, "error": "enroll_used"}), route=route)
            except OSError:
                return Answer(503, _dumps({"v": VERSION, "error": "enroll_closed"}), route=route)
            try:
                view = memoryview(raw)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
        return Answer(200, _dumps({"v": VERSION, "ok": True}), route=route)


# ------------------------------------------------------------------ HTTP over TLS


def read_request(conn, deadline: float) -> tuple[str, str, dict, bytes]:
    """Read one HTTP/1.1 request within the deadline. Raises Refuse (with the status to answer) or OSError."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("read timeout")
        conn.settimeout(left)
        c = conn.recv(4096)
        if not c:
            raise ConnectionError("closed")
        buf += c
        if len(buf) > MAX_HEADERS and b"\r\n\r\n" not in bytes(buf[:MAX_HEADERS + 4]):
            raise Refuse(431, "headers")
    head, rest = bytes(buf).split(b"\r\n\r\n", 1)
    if len(head) > MAX_HEADERS:
        raise Refuse(431, "headers")
    try:
        lines = head.decode("ascii").split("\r\n")
    except UnicodeDecodeError:
        raise Refuse(400, "headers") from None
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[2] != "HTTP/1.1" or parts[0] not in ("GET", "POST") or not parts[1].startswith("/"):
        raise Refuse(400, "request line")
    method, target = parts[0], parts[1]
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" not in ln or ln[0] in " \t":
            raise Refuse(400, "header line")
        k, v = ln.split(":", 1)
        k = k.strip().lower()
        if not k or k in headers:
            raise Refuse(400, "header repeated")
        headers[k] = v.strip()
    if "transfer-encoding" in headers:
        raise Refuse(400, "transfer-encoding")
    body = b""
    if method == "POST":
        cl = headers.get("content-length")
        if cl is None:
            raise Refuse(411, "length")
        if not cl.isdigit() or len(cl) > 6:
            raise Refuse(400, "length")
        n = int(cl)
        if n > MAX_BODY:
            raise Refuse(413, "too_big")
        got = bytearray(rest)
        while len(got) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("read timeout")
            conn.settimeout(left)
            c = conn.recv(min(65536, n - len(got)))
            if not c:
                raise ConnectionError("closed")
            got += c
        if len(got) != n:
            raise Refuse(400, "length")
        body = bytes(got)
    elif rest or headers.get("content-length", "0") != "0":
        raise Refuse(400, "body on GET")
    return method, target, headers, body


def render(a: Answer) -> bytes:
    lines = [f"HTTP/1.1 {a.status} {REASONS.get(a.status, 'Error')}"]
    lines += [f"{k}: {v}" for k, v in SECURITY_HEADERS]
    if a.body:
        lines.append(f"Content-Type: {a.ctype}")
    lines += [f"Content-Length: {len(a.body)}", "Connection: close"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + a.body


def _drain(conn) -> None:
    """After an early answer (413, 431) the client may still be sending; closing with unread bytes would reset the
    connection before it reads the answer. Read and drop at most 64 KiB for at most one second."""
    try:
        conn.settimeout(1)
        total = 0
        while total < 65536:
            c = conn.recv(65536)
            if not c:
                break
            total += len(c)
    except (OSError, ssl.SSLError, ValueError):
        pass


def serve_connection(svc: Service, ctx: ssl.SSLContext, raw: socket.socket) -> None:
    t0 = time.monotonic()
    deadline = t0 + READ_TIMEOUT_S
    route, status = "-", 0
    conn = None
    try:
        raw.settimeout(READ_TIMEOUT_S)
        try:
            peer = raw.getpeername()[0]
        except (OSError, IndexError, TypeError):
            peer = None
        conn = ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
        conn.settimeout(max(0.1, deadline - time.monotonic()))
        conn.do_handshake()
        early = False
        try:
            method, target, headers, body = read_request(conn, deadline)
            a = svc.handle(method, target, headers, body, peer)
        except Refuse as r:
            early = True
            a = Answer(r.status, b"" if r.status == 421 else _dumps({"v": VERSION, "error": r.reason}),
                       route="bad_request")
        except (OSError, ssl.SSLError):
            raise   # timeout or a closed connection: nothing to answer
        except Exception:  # noqa: BLE001 - an unexpected fault answers 500, never proceeds
            a = Answer(500, _dumps({"v": VERSION, "error": "internal"}), route="error")
        route, status = a.route, a.status
        conn.settimeout(30)
        conn.sendall(render(a))
        if early:
            _drain(conn)
    except (OSError, ssl.SSLError, ValueError):
        if not status:
            route = "tls_or_read"
    finally:
        try:
            (conn or raw).close()
        except OSError:
            pass
        svc.log(route, status, int((time.monotonic() - t0) * 1000))


def make_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


def serve(svc: Service, ctx: ssl.SSLContext, listener: socket.socket, stop: threading.Event | None = None) -> None:
    """Accept forever (or until stop is set); at most MAX_CONNECTIONS handled at a time, more are closed at once."""
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    listener.settimeout(0.5 if stop is not None else None)
    while stop is None or not stop.is_set():
        try:
            raw, _addr = listener.accept()
        except socket.timeout:
            continue
        except OSError as e:
            if e.errno in (errno.EINTR, errno.ECONNABORTED, errno.EMFILE, errno.ENFILE):
                time.sleep(0.05)
                continue
            raise
        if not slots.acquire(blocking=False):
            raw.close()
            svc.log("busy", 0, 0)
            continue

        def run(c=raw):
            try:
                serve_connection(svc, ctx, c)
            finally:
                slots.release()

        threading.Thread(target=run, daemon=True).start()


def inherited_listener() -> socket.socket:
    """The one socket systemd passes (sd_listen_fds: LISTEN_PID is us, LISTEN_FDS is 1, fd 3)."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise StartError("no inherited socket (run from <prefix>-approve-web.socket)")
    s = socket.socket(fileno=3)
    if s.type != socket.SOCK_STREAM or not s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        raise StartError("inherited socket is not a listening stream socket")
    for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(k, None)
    return s


def no_core_dumps() -> None:
    """The process holds the TLS key in memory: no core file, not dumpable."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0:   # PR_SET_DUMPABLE
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0)")


def main() -> int:
    os.umask(0o077)
    try:
        no_core_dumps()
        s = config.site()
        cfg = site_config(s)
        creds = os.environ.get("CREDENTIALS_DIRECTORY", "")
        if not creds.startswith("/"):
            raise StartError("no CREDENTIALS_DIRECTORY (tls_cert, tls_key)")
        ctx = make_context(os.path.join(creds, "tls_cert"), os.path.join(creds, "tls_key"))
        svc = Service(cfg, static_dir=os.path.join(os.path.dirname(os.path.abspath(__file__)), "static"),
                      static_owner=0, approvers_path=paths.APPROVE_ETC + "/approvers.json", approvers_owner=0,
                      approve_sock=paths.APPROVE_SOCKET, approve_owner=0, enroll_dir=paths.APPROVE_ENROLL,
                      push_path=paths.APPROVE_ETC + "/push.json")
        listener = inherited_listener()
    except (StartError, OSError, ValueError, ssl.SSLError, config.SiteError) as e:
        sys.stderr.write(f"approve_web: refused to start: {type(e).__name__}: {e}\n")
        return 1
    serve(svc, ctx, listener)
    return 0


if __name__ == "__main__":
    sys.exit(main())
