"""Check the current door grant and approval before forwarding to agentgateway."""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import pwd
import socket
import sys
import threading
import time
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adapt import door_wire  # noqa: E402
from common import config, doors, paths, request_rules, tokens, workload  # noqa: E402
from common.httpmini import HttpError, Request, connection_headers, read_request, response_head, send_json  # noqa: E402
from common.log import Log  # noqa: E402
from common.peer import accepting_uid, peer_uid as kernel_peer_uid  # noqa: E402
from manifest.schema import ManifestError, ManifestIndex, load_dir, narrow_rules  # noqa: E402

MAX_BODY = doors.MAX_BODY
LARGE_BODIES = 2  # requests over MAX_BODY held in memory at once, for all callers together
LARGE_SECONDS = 60  # for reading one whole body over MAX_BODY; 50 MiB needs under 1 MB/s, a local socket is far faster
MAIL_DOOR = "agent-mail"
MAIL_CONNS, MAIL_RPM = 64, 6000
MAX_STREAM = 64 * 1024 * 1024
APPROVAL_HEADER = "X-Item17-Approval"
REQUEST_HEADERS = ("accept", "content-type", "if-match", "if-none-match", "idempotency-key", "range")
RESPONSE_HEADERS = ("content-type", "retry-after", "etag", "last-modified", "content-range")


def context_header() -> str:
    return f"x-{paths.PREFIX}-door-context"


def caller_header() -> str:
    return f"x-{paths.PREFIX}-door-caller"


def caller_value(claims: dict) -> str:
    """Who called, for a local adapter: the operator's session, an installed job class or an enrolled workload."""
    unit = claims["req_wl"]
    who = ({"kind": "session", "id": config.site().operator} if unit == doors.SESSION_UNIT else
           {"kind": "workload", "id": tokens.job_class(claims).removeprefix(workload.PREFIX)} if unit == workload.UNIT
           else {"kind": "job", "id": tokens.job_class(claims)})
    return base64.urlsafe_b64encode(json.dumps(who, sort_keys=True, separators=(",", ":")).encode()).decode()


class ListenerNotAgw(Exception):
    """The connection to agentgateway's port was accepted by a socket of another user."""


class Caps:
    """Concurrent connections and requests/minute (token bucket) per caller: a uid, or the name of a workload."""

    def __init__(self, default_conns=4, default_rpm=60, per_uid: dict[int, tuple[int, int]] | None = None,
                 clock: Callable[[], float] = time.monotonic, workloads: tuple[int, int] | None = None):
        self.default = (default_conns, default_rpm)
        self.workloads = workloads or self.default
        self.per_uid = per_uid or {}
        self.clock = clock
        self.active: dict[int | str, int] = {}
        self.buckets: dict[int | str, tuple[float, float]] = {}
        self.lock = threading.Lock()

    def limits(self, caller):
        return self.workloads if isinstance(caller, str) else self.per_uid.get(caller, self.default)

    def acquire(self, caller: int | str) -> str | None:
        conns, rpm = self.limits(caller)
        now = self.clock()
        with self.lock:
            if self.active.get(caller, 0) >= conns:
                return "too many connections for this caller"
            tokens_, last = self.buckets.get(caller, (float(rpm), now))
            tokens_ = min(float(rpm), tokens_ + (now - last) * rpm / 60.0)
            if tokens_ < 1.0:
                self.buckets[caller] = (tokens_, now)
                return "rate limit for this caller"
            self.buckets[caller] = (tokens_ - 1.0, now)
            self.active[caller] = self.active.get(caller, 0) + 1
            return None

    def release(self, caller: int | str) -> None:
        with self.lock:
            self.active[caller] = max(0, self.active.get(caller, 0) - 1)


class KeysetCache:
    def __init__(self, path: str):
        self.path = path
        self.mtime = None
        self.ks = None
        self.lock = threading.Lock()

    def get(self) -> tokens.KeySet:
        with self.lock:
            m = os.stat(self.path).st_mtime_ns
            if self.ks is None or m != self.mtime:
                self.ks = tokens.KeySet.from_file(self.path)
                self.mtime = m
            return self.ks


def _uid(user: str) -> int | None:
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return None


def _operator_uid() -> int | None:
    return _uid(config.site().operator)


def _approval_digest(name: str, row: doors.DoorRow, revision: str, claims: dict, req: Request, headers: dict) -> str:
    body = req.body
    if row.tier != "free":
        body, headers = request_rules.approved_part(row.rules, body, headers)
    envelope = [name, row.id, revision, claims["sub"], claims["uid"], req.method, req.target,
                headers, hashlib.sha256(body).hexdigest()]
    return hashlib.sha256(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Gate:
    def __init__(self, keyset: Callable[[], tokens.KeySet], agw=None, *,
                 peer_uid: Callable[[socket.socket], int] = kernel_peer_uid, caps: Caps | None = None,
                 log: Log | None = None, clock: Callable[[], float] | None = None,
                 upstream_timeout: float = 600.0, agw_uid: int | None = None,
                 catalog: Callable[[], dict] | None = None, index: Callable[[], ManifestIndex] | None = None,
                 operator_uid: Callable[[], int | None] = _operator_uid,
                 relay_uid: Callable[[], int | None] = lambda: _uid(config.site().v("kubernetes", "relay_user"))):
        self.keyset = keyset
        self.agw_uid = agw_uid
        self.agw = (paths.AGW_HOST, paths.AGW_PORT) if agw is None else agw
        self.peer_uid = peer_uid
        self.caps = caps or Caps()
        # Agent mail holds one long poll per agent and sends files in chunks; its own bucket keeps that traffic
        # from ever using up the caller's other door calls.
        self.mail_caps = Caps(default_conns=MAIL_CONNS, default_rpm=MAIL_RPM)
        self.large = threading.BoundedSemaphore(LARGE_BODIES)
        self.log = log or Log(f"{paths.PREFIX}-gate")
        self.clock = clock
        self.timeout = upstream_timeout
        self.catalog = catalog or (lambda: doors.load_dir(paths.DOORS_DIR))
        self.index = index or (lambda: ManifestIndex.from_dir(paths.MANIFEST_DIR))
        self.operator_uid = operator_uid
        self.relay_uid = relay_uid

    def _claims(self, req: Request, uid: int) -> tuple[dict, list[str]]:
        toks = req.header_all(paths.TOKEN_HEADER)
        if len(toks) != 1 or paths.TOKEN_HEADER in connection_headers(req.headers):
            raise HttpError(401, f"exactly one {paths.TOKEN_HEADER_NAME} required")
        try:
            claims = tokens.verify(toks[0], self.keyset(), now=self.clock() if self.clock else None)
        except tokens.TokenError as e:
            raise HttpError(401, f"token: {e}") from None
        if claims["uid"] != uid:
            raise HttpError(403, "caller uid does not own this pass")
        return claims, toks

    def authorize(self, req: Request, uid: int):
        """Check everything but the content. Returns the rows this caller may use for the method and path; when there
        are several, request_rules.choose finds the one for the request's body. The last value has the job's own rules
        by row ID, read from the installed job file, so a change also counts for passes issued before it."""
        claims, toks = self._claims(req, uid)
        if any(not 0x21 <= ord(c) <= 0x7e or c == "#" for c in req.target):
            raise HttpError(400, "invalid request target")
        if not req.path.startswith("/"):
            raise HttpError(400, "expected an absolute path")
        name, slash, inner = req.path[1:].partition("/")
        if not slash or not doors.NAME_RE.fullmatch(name):
            raise HttpError(404, "no such door")
        inner = "/" + inner
        try:
            doors.validate_path(inner)
        except doors.DoorError as e:
            raise HttpError(400, str(e)) from None
        door = self.catalog().get(name)
        if door is None:
            raise HttpError(404, "no such door")
        rows = door.rows_for(req.method, inner)
        if not rows:
            raise HttpError(404, "no matching door row")
        if name not in tokens.scopes(claims):
            raise HttpError(403, "door not in pass scope")
        revision = tokens.door_version(door)
        if claims["drev"][name] != revision:
            raise HttpError(403, "door changed; obtain a fresh pass")

        unit = claims["req_wl"]
        cls = tokens.job_class(claims)
        if unit == doors.SESSION_UNIT:
            if claims["sub"] != doors.subject() or uid != self.operator_uid():
                raise HttpError(403, "not the configured operator session")
            cls = None
            grant = {"rows": None, "params": {}}
        elif unit == workload.UNIT:
            # Enrollment is read again here: removing a workload denies its passes still in flight.
            cluster = workload.cluster()
            if (cluster is None or not cls.startswith(workload.PREFIX)
                    or cls.removeprefix(workload.PREFIX) not in cluster.workloads
                    or uid != self.relay_uid()):
                raise HttpError(403, "not an enrolled workload through the workload relay")
            grant = {"rows": None, "params": {}}
        else:
            manifest = self.index().for_unit(unit)
            if manifest is None or manifest.job_class != cls or manifest.uid != uid:
                raise HttpError(403, "unit, class or uid no longer matches the installed job")
            grant = manifest.tctx_for(unit).get(name)
            if grant is None:
                raise HttpError(403, "door no longer granted to this unit")
        signed = claims["tctx"][name]
        try:
            current = tokens.door_context(door, cls, grant)
        except doors.DoorError:
            raise HttpError(403, "installed grant no longer admits the selected rows") from None
        rows = [r for r in rows if r.id in signed["rows"] and r.id in current["rows"]]
        if not rows or not tokens.same_params(signed["params"], current["params"]):
            raise HttpError(403, "row or parameters not granted by both pass and installed grant")
        return claims, door, rows, revision, toks[0], grant.get("rules", {})

    def _send(self, req: Request, headers: dict[str, str], token: str, sent: Callable[[], None]):
        c = http.client.HTTPConnection(*self.agw, timeout=self.timeout)
        try:
            c.connect()
            if self.agw_uid is not None and accepting_uid(c.sock) != self.agw_uid:
                raise ListenerNotAgw
            outbound = {**headers, paths.TOKEN_HEADER: token, "connection": "close"}
            c.request(req.method, req.target, body=req.body or None, headers=outbound)
            req.body = b""  # not needed for the answer; let go before `sent` frees the upload's slot
            sent()
            return c, c.getresponse()
        except (ListenerNotAgw, OSError, ValueError, http.client.HTTPException):
            c.close()
            raise

    def forward(self, conn: socket.socket, req: Request, headers: dict[str, str], token: str,
                sent: Callable[[], None], max_answer: int = MAX_BODY, more_headers: tuple[str, ...] = ()) -> int:
        try:
            c, resp = self._send(req, headers, token, sent)
        except ListenerNotAgw:
            send_json(conn, 502, {"error": "unexpected gateway listener; nothing was sent", "hop": "agentgateway"})
            return 502
        except (OSError, ValueError, http.client.HTTPException):
            send_json(conn, 502, {"error": "gateway unavailable", "hop": "agentgateway"})
            return 502
        try:
            out = [(paths.HOP_HEADER_NAME, "agentgateway")]
            out.extend((h, v) for h in (*RESPONSE_HEADERS, *more_headers) if (v := resp.getheader(h)) is not None)
            if (resp.getheader("content-type") or "").partition(";")[0] == "text/event-stream":
                conn.sendall(response_head(resp.status, out))
                sent = 0
                while chunk := resp.read1(65536):
                    sent += len(chunk)
                    if sent > MAX_STREAM:
                        return 502
                    conn.sendall(chunk)
            elif max_answer > MAX_BODY:
                return self._stream(conn, resp, out, max_answer)
            else:
                body = resp.read(MAX_BODY + 1)
                if len(body) > MAX_BODY:
                    send_json(conn, 502, {"error": "upstream response too large", "hop": "gate"})
                    return 502
                out.append(("Content-Length", str(len(body))))
                conn.sendall(response_head(resp.status, out))
                conn.sendall(body)
            return resp.status
        except (OSError, http.client.HTTPException):
            return 502
        finally:
            c.close()

    def _stream(self, conn: socket.socket, resp: http.client.HTTPResponse, out: list, limit: int) -> int:
        """Pass on an answer of up to `limit` bytes, holding one piece at a time. One that is cut off ends before its
        Content-Length or its last chunk, so the caller can tell."""
        size = resp.length
        if size is not None and size > limit:
            send_json(conn, 502, {"error": "upstream response too large", "hop": "gate"})
            return 502
        out.append(("Transfer-Encoding", "chunked") if size is None else ("Content-Length", str(size)))
        conn.sendall(response_head(resp.status, out))
        sent = 0
        while chunk := resp.read1(65536):
            sent += len(chunk)
            if sent > limit:
                return 502
            conn.sendall(chunk if size is not None else b"%x\r\n%s\r\n" % (len(chunk), chunk))
        if size is None:
            conn.sendall(b"0\r\n\r\n")
        elif sent < size:
            return 502
        return resp.status

    def handle(self, conn: socket.socket) -> None:
        conn.settimeout(30)
        try:
            uid = self.peer_uid(conn)
        except OSError:
            return
        caps = self.mail_caps if _is_mail(conn) else self.caps
        # Every workload arrives with the relay's uid, so those calls are counted by the name in the pass (admit below).
        relayed = uid == self.relay_uid()
        counted = None if relayed else uid
        why = None if relayed else caps.acquire(uid)
        if why:
            send_json(conn, 429, {"error": why, "hop": "gate"})
            _finish(conn)
            return
        slot = refused = False

        def free_slot() -> None:
            nonlocal slot
            if slot:
                slot = False
                self.large.release()

        def admit(head: Request) -> None:
            nonlocal counted
            claims, _ = self._claims(head, uid)
            caller = tokens.job_class(claims) if claims["req_wl"] == workload.UNIT else uid
            if why := caps.acquire(caller):
                raise HttpError(429, why)
            counted = caller

        def larger(head: Request, size: int) -> float:
            # Only an authorized call to a door that raises its limit may send a large body. authorize runs again after
            # the upload, so a grant removed meanwhile still denies it.
            nonlocal slot
            _, door, rows, *_ = self.authorize(head, uid)
            if size > max(door.max_body if r.rules is None else request_rules.max_bytes(r.rules) for r in rows):
                return 0
            slot = self.large.acquire(blocking=False)
            if not slot:
                raise HttpError(429, "too many large uploads at once; try again later")
            return LARGE_SECONDS

        try:
            req = read_request(conn, MAX_BODY, larger, admit if relayed else None)
            claims, door, rows, revision, token, job_rules = self.authorize(req, uid)
            try:
                row, read = request_rules.choose(rows, req)
            except HttpError as e:
                raise HttpError(e.status, f"door {door.name}: {e.msg}") from None
            hop = connection_headers(req.headers)
            credential_header = (door.auth.header or "").lower()
            passed = (*REQUEST_HEADERS, *request_rules.header_names(row.rules))
            headers = {h: v for h in passed if h not in hop and h != credential_header
                       and (v := req.header(h)) is not None}
            if door.doc.get("api_mode") == "anthropic_messages":
                headers["anthropic-version"] = (req.header("anthropic-version") if "anthropic-version" not in hop
                                                else None) or "2023-06-01"
                if "anthropic-beta" not in hop and (beta := req.header("anthropic-beta")) is not None:
                    headers["anthropic-beta"] = beta
            card, calls, given, answers = {}, [], None, False
            if row.rules is not None:
                try:
                    calls, given, answers = request_rules.check(row.rules, req, headers, read)
                except HttpError as e:
                    raise HttpError(e.status, f"door {door.name}, row {row.id}: {e.msg}") from None
            if row.id in job_rules:
                try:
                    narrowed = narrow_rules(row.rules, job_rules[row.id], door.auth, door.max_body)
                    request_rules.check(narrowed, req, headers, read)
                except HttpError as e:
                    raise HttpError(e.status, f"door {door.name}, row {row.id}, job rules: {e.msg}") from None
                except request_rules.RuleError:
                    raise HttpError(403, f"door {door.name}, row {row.id}: the job's rules do not fit the door") \
                        from None
            if row.tier != "free":
                path = req.path.removeprefix(f"/{door.name}") if row.exact is None else None
                shown = request_rules.card(row.rules, given, req.query, answers, path)
                card = {key: value for key, value in (("calls", calls), ("shown", shown)) if value}
            params = claims["tctx"][door.name]["params"]
            if door.upstream.startswith("unix:"):
                # Local adapters learn who called and the authenticated parameters, never the pass itself.
                headers[caller_header()] = caller_value(claims)
                if params:
                    headers[context_header()] = base64.urlsafe_b64encode(
                        json.dumps(params, sort_keys=True, separators=(",", ":")).encode()).decode()
            replay = None if APPROVAL_HEADER.lower() in hop else req.header(APPROVAL_HEADER)
            try:
                result = door_wire.decide((row.id, row.tier), claims["sub"],
                                          _approval_digest(door.name, row, revision, claims, req, headers),
                                          approval=replay, summary=f"{req.method} {req.path}", **card)
            except door_wire.ProtocolError:
                raise HttpError(403, "door approval denied or unavailable") from None
            verdict = result["verdict"]
            if verdict in ("needs_window", "needs_touch"):
                send_json(conn, 423, {**result, "error": verdict, "hop": "gate"})
                return
            if verdict != "allow":
                raise HttpError(403, "door approval denied")
            conn.settimeout(self.timeout)
            status = self.forward(conn, req, headers, token, free_slot, door.max_answer,
                                  request_rules.answer_headers(row.rules))
            self.log.event("pass", uid=uid, cls=tokens.job_class(claims), row=row.id, status=status,
                           txn=claims.get("txn"))
        except HttpError as e:
            self.log.event("refuse", uid=uid, status=e.status, reason=e.msg)
            send_json(conn, e.status, {"error": e.msg, "hop": "gate"})
            refused = True
        except (ValueError, ManifestError, config.SiteError) as e:
            self.log.event("invalid-policy", err=type(e).__name__)
            send_json(conn, 503, {"error": "invalid installed policy", "hop": "gate"})
            refused = True
        except socket.timeout:
            send_json(conn, 408, {"error": "request timed out", "hop": "gate"})
        except (OSError, tokens.TokenError):
            send_json(conn, 503, {"error": "gate state unavailable", "hop": "gate"})
            refused = True
        finally:
            req = None  # free a large body before its place goes to the next upload
            free_slot()
            if refused:
                _finish(conn)
            if counted is not None:
                caps.release(counted)


def _is_mail(conn: socket.socket) -> bool:
    """Whether the request line names the agent mail door (peeked, not consumed; authorize checks it again)."""
    want = f" /{MAIL_DOOR}/".encode()
    try:
        head = conn.recv(32, socket.MSG_PEEK)
    except OSError:
        return False
    return want in head


def _finish(conn: socket.socket) -> None:
    """Discard a bounded amount of unread input so a refusal arrives instead of a reset."""
    try:
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(1.0)
        remaining, end = doors.MAX_BODY_CEILING, time.monotonic() + 10
        while remaining > 0 and time.monotonic() < end and (chunk := conn.recv(65536)):
            remaining -= len(chunk)
    except OSError:
        pass


def serve(gate: Gate, path: str, stop: threading.Event | None = None, mode: int = 0o666) -> None:
    stop = stop or threading.Event()
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(path)
        os.chmod(path, mode)
        listener.listen(128)
        listener.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            threading.Thread(target=_serve_one, args=(gate, conn), daemon=True).start()


def _serve_one(gate: Gate, conn: socket.socket) -> None:
    with conn:
        gate.handle(conn)


def caps_from_manifests(path: str) -> dict[int, tuple[int, int]]:
    return {m.uid: (m.max_connections, m.requests_per_minute) for m in load_dir(path).values()}


def session_caps() -> dict[int, tuple[int, int]]:
    uid, operator = _operator_uid(), config.site().data["operator"]
    return {} if uid is None else {uid: (operator["max_connections"], operator["requests_per_minute"])}


def workload_caps() -> tuple[int, int]:
    kubernetes = config.site().data["kubernetes"]
    return kubernetes["max_connections"], kubernetes["requests_per_minute"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-gate")
    ap.add_argument("--socket", default=paths.GATE_SOCKET)
    ap.add_argument("--jwks", default=paths.JWKS_PATH)
    ap.add_argument("--agw", default=f"{paths.AGW_HOST}:{paths.AGW_PORT}")
    ap.add_argument("--manifests", default=paths.MANIFEST_DIR)
    ap.add_argument("--doors-dir", default=paths.DOORS_DIR)
    a = ap.parse_args(argv)
    host, _, port = a.agw.rpartition(":")
    if host != "127.0.0.1":
        ap.error("agentgateway must be on 127.0.0.1 (the listener check uses the IPv4 socket table)")
    try:
        agw_uid = pwd.getpwnam(f"{paths.PREFIX}-agw").pw_uid
    except KeyError:
        ap.error(f"missing {paths.PREFIX}-agw user")
    gate = Gate(KeysetCache(a.jwks).get, (host, int(port)), agw_uid=agw_uid,
                caps=Caps(per_uid=caps_from_manifests(a.manifests) | session_caps(), workloads=workload_caps()),
                catalog=lambda: doors.load_dir(a.doors_dir), index=lambda: ManifestIndex.from_dir(a.manifests))
    serve(gate, a.socket)
    return 0


if __name__ == "__main__":
    sys.exit(main())
