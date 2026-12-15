"""i17-gate: Unix-socket HTTP front between jobs and agentgateway.

Per request, in order:
  1. caller uid from SO_PEERCRED (kernel); per-uid connection cap and token-bucket rate cap
  2. strict HTTP parse; odd paths refused (%2e, %2f, //, dot segments, backslash, controls)
  3. exactly one X-I17-Token; signature (JWKS), iss, aud, exp
  4. token uid == caller uid  (the binding that makes a stolen token useless to another job)
  5. route named by the path is in the token's scope
  6. upstream request BUILT from the route's fixed verb and the token's tctx (gate/verbs.py)
  7. forwarded to agentgateway on 127.0.0.1 with the token in x-i17-token; one request per
     connection, no reuse across jobs; only allowlisted response headers come back. Before a byte
     is sent, the gate checks that the socket that accepted the connection belongs to the
     agentgateway user (the kernel's socket owner, read from /proc/self/net/tcp): if agentgateway
     is down and another local process has taken its port, the token and the job's Authorization
     header never reach it.
"""

from __future__ import annotations

import argparse
import http.client
import os
import selectors
import socket
import sys
import threading
import time
import urllib.parse
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import github_identities  # noqa: E402
from common import paths, tokens  # noqa: E402
from common.httpmini import HttpError, read_request, response_head, send_json  # noqa: E402
from common.log import Log  # noqa: E402
from common.peer import peer_uid as kernel_peer_uid  # noqa: E402
from gate import github_transport, verbs  # noqa: E402

MAX_BODY = 16 * 1024 * 1024
MAX_STREAM = 64 * 1024 * 1024
MAX_REDIRECTS = 3


class ListenerNotAgw(Exception):
    """The connection to agentgateway's port was accepted by a socket of another user."""


def _proc_addr(host: str, port: int) -> str:
    """An address as /proc/net/tcp prints it: the IPv4 bytes in host order as hex, then the port as hex."""
    packed = socket.inet_aton(host)
    return f"{int.from_bytes(packed, sys.byteorder):08X}:{port:04X}"


def accepting_uid(sock: socket.socket, table: str = "/proc/self/net/tcp", wait: float = 2.0) -> int | None:
    """The owner uid of the socket at the other end of this connected loopback TCP socket, from the kernel's table
    of sockets in this network namespace. Once the listening process has accepted the connection the kernel shows the
    accepting process's uid. Before accept, what it shows depends on the kernel: some show uid 0 (the queued socket has
    no owner yet), others already show the uid that owns the listening socket. Either way a queued connection never
    shows a uid other than root or the listener's owner, so a squatter cannot pass for another user by not accepting.
    This waits (up to `wait` seconds) while the entry shows 0 and returns the first non-zero uid; it returns 0 when
    the entry still shows 0 at the deadline, None when the connection is not in the table at all. The caller compares
    the result to the one uid it trusts (Gate._send: agw_uid), which is never 0, so 0 and None are both refusals."""
    lhost, lport = sock.getsockname()[:2]
    rhost, rport = sock.getpeername()[:2]
    want_local, want_rem = _proc_addr(rhost, rport), _proc_addr(lhost, lport)
    deadline = time.monotonic() + wait
    seen = None
    while True:
        with open(table) as f:
            next(f, None)
            for line in f:
                c = line.split()
                if len(c) > 7 and c[1] == want_local and c[2] == want_rem:
                    seen = int(c[7])
                    break
        if seen or time.monotonic() >= deadline:
            return seen
        time.sleep(0.002)


class Caps:
    """Per-uid concurrent connections and requests/minute (token bucket)."""

    def __init__(self, default_conns=4, default_rpm=60, per_uid: dict[int, tuple[int, int]] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.default = (default_conns, default_rpm)
        self.per_uid = per_uid or {}
        self.clock = clock
        self.active: dict[int, int] = {}
        self.buckets: dict[int, tuple[float, float]] = {}
        self.lock = threading.Lock()

    def limits(self, uid):
        return self.per_uid.get(uid, self.default)

    def acquire(self, uid: int) -> str | None:
        conns, rpm = self.limits(uid)
        now = self.clock()
        with self.lock:
            if self.active.get(uid, 0) >= conns:
                return "too many connections for this uid"
            tokens_, last = self.buckets.get(uid, (float(rpm), now))
            tokens_ = min(float(rpm), tokens_ + (now - last) * rpm / 60.0)
            if tokens_ < 1.0:
                self.buckets[uid] = (tokens_, now)
                return "rate limit for this uid"
            self.buckets[uid] = (tokens_ - 1.0, now)
            self.active[uid] = self.active.get(uid, 0) + 1
            return None

    def release(self, uid: int) -> None:
        with self.lock:
            self.active[uid] = max(0, self.active.get(uid, 0) - 1)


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


class Gate:
    def __init__(self, keyset: Callable[[], tokens.KeySet], agw=None,
                 peer_uid: Callable[[socket.socket], int] = kernel_peer_uid, caps: Caps | None = None,
                 log: Log | None = None, resolver=verbs.system_resolver, clock: Callable[[], float] | None = None,
                 upstream_timeout: float = 600.0, agw_uid: int | None = None,
                 policy: Callable | None = None, github_grants: github_identities.Identities | None = None):
        """agw_uid: the uid that must own the socket accepting the connection to agentgateway; main() always sets it
        (the <prefix>-agw user). None skips the check, for tests against a fake upstream that set no owner."""
        self.keyset = keyset
        self.agw_uid = agw_uid
        self.agw = (paths.AGW_HOST, paths.AGW_PORT) if agw is None else agw
        self.peer_uid = peer_uid
        self.caps = caps or Caps()
        self.log = log or Log(f"{paths.PREFIX}-gate")
        self.resolver = resolver
        self.clock = clock
        self.policy = policy
        self.github_grants = github_grants
        self.timeout = upstream_timeout

    # -------------------------------------------------------------- checks

    def authorize(self, req, uid: int):
        if self.github_grants is not None and req.path.startswith("/github/"):
            from gate import github
            req = github.decode_ref_slashes(req)
        verbs.check_path(req.path)
        route = "github" if self.github_grants is not None and req.path.startswith("/github/") else verbs.route_for(req.path)
        if route is None:
            raise verbs.Reject(404, "no such route")
        toks = req.header_all(paths.TOKEN_HEADER)
        if len(toks) != 1:
            raise verbs.Reject(401, f"exactly one {paths.TOKEN_HEADER_NAME} required")
        try:
            claims = tokens.verify(toks[0], self.keyset(), now=self.clock() if self.clock else None)
        except tokens.TokenError as e:
            raise verbs.Reject(401, f"token: {e}") from None
        if claims["uid"] != uid:
            raise verbs.Reject(403, f"caller uid {uid} does not own this token (uid {claims['uid']})")
        if route not in tokens.scopes(claims):
            raise verbs.Reject(403, f"route {route} not in scope")
        if route == "github" and (self.github_grants is not None or paths.GITHUB_IDENTITIES):
            if self.github_grants is None:
                raise verbs.Reject(403, "github: no configured identity grants")
            return claims, self.github_request(req, uid, claims, toks[0]), toks[0]
        from common import doors
        if route in doors.door_names() and tokens.job_class(claims) != doors.session_class():
            raise verbs.Reject(403, f"door {route}: only the operator's session pass opens a door")
        if self.policy is not None:
            self.policy(req, uid, route, claims)
        up = verbs.build(req, route, claims.get("tctx", {}), self.resolver)
        if verbs.adapter_route(route) or up.class_header:
            # the adapter (a site package's adapter route, or an adapter service behind a gateway route whose builder
            # asks for it) re-checks the request against this class's manifest; the value comes from the verified
            # token, never from the client (client headers are never copied)
            up.headers.append((f"x-{paths.PREFIX}-class", tokens.job_class(claims)))
        return claims, up, toks[0]

    def github_request(self, req, uid, claims, token):
        from gate import github

        ids = self.github_grants
        cls, unit = tokens.job_class(claims), claims.get("req_wl")
        grant = {}
        machine = None
        guarded = ()
        if unit == github_identities.SESSION_UNIT:
            user = github_transport.username(uid)
            profile = ids.users.get(user)
            if profile is None or cls != github_identities.session_class(user):
                raise verbs.Reject(403, "github: no session grant for caller")
            if profile == "operator":
                machine = ids.machine if ids.machine and user in ids.machine.users else None
                guarded = ids.guarded_owners
        else:
            current = ids.units.get(cls)
            if uid <= 0 or current is None or unit != current.unit or github_transport.username(uid) != current.user:
                raise verbs.Reject(403, "github: no service grant for caller")
            grant = claims.get("tctx", {}).get("github")
            if grant != current.tctx:
                raise verbs.Reject(403, "github: service grant changed; refresh the pass")
            profile = "scoped"
        return github.build(req, uid, claims["sub"], profile, grant, machine=machine, guarded_owners=guarded,
                            resolve=(lambda ids: self.github_node_owners(ids, token)) if machine or guarded else None,
                            approve=github_transport.approve)

    def github_node_owners(self, ids, token):
        from gate import github

        path = "/github/api/graphql"
        up = verbs.Upstream("github", "POST", path, [("content-type", "application/json"),
                            ("user-agent", f"{paths.PREFIX}-gate")], github.node_query(ids))
        try:
            c, resp = self._send(up, token, path, None)
            try:
                if resp.status == 200:
                    body = resp.read((1 << 20) + 1)
                    if len(body) <= 1 << 20:
                        return github.node_owners(ids, body)
            finally:
                c.close()
        except (ListenerNotAgw, OSError, ValueError, http.client.HTTPException):
            pass
        return {}

    # -------------------------------------------------------------- forwarding

    def _send(self, up: verbs.Upstream, token: str, path: str, host_hdr: str | None):
        c = http.client.HTTPConnection(self.agw[0], self.agw[1], timeout=self.timeout)
        if self.agw_uid is not None:
            c.connect()
            try:
                owner = accepting_uid(c.sock)
            except (OSError, ValueError):
                owner = None
            if owner != self.agw_uid:
                c.close()
                raise ListenerNotAgw(f"the listener on {self.agw[0]}:{self.agw[1]} is uid {owner}, not {self.agw_uid}")
        hdrs = {"Host": f"{self.agw[0]}:{self.agw[1]}", paths.TOKEN_HEADER: token, "Connection": "close"}
        for k, v in up.headers:
            hdrs[k] = v
        if host_hdr:
            hdrs[paths.FETCH_HOST_HEADER] = host_hdr
        if up.body or up.method == "POST":
            hdrs["Content-Length"] = str(len(up.body))
        try:
            c.request(up.method, path, body=up.body or None, headers=hdrs)
            return c, c.getresponse()
        except (OSError, ValueError, http.client.HTTPException):
            c.close()
            raise

    def forward(self, conn: socket.socket, up: verbs.Upstream, token: str) -> int:
        path, host = up.path, up.fetch_host
        followed = False
        for hop in range(MAX_REDIRECTS + 1):
            try:
                c, resp = self._send(up, token, path, host)
            except ListenerNotAgw as e:
                self.log.event("refuse-listener", route=up.route, reason=str(e))
                send_json(conn, 502, {"error": "agentgateway port is held by another user; nothing was sent",
                                      "hop": "agentgateway"})
                return 502
            except (OSError, ValueError, http.client.HTTPException) as e:
                send_json(conn, 502, {"error": f"agentgateway unreachable: {type(e).__name__}", "hop": "agentgateway"})
                return 502
            if up.route == "fetch" and resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("location") or ""
                c.close()
                target = urllib.parse.urljoin(f"https://{host}{path[len('/fetch'):]}", loc)
                try:
                    host, pq = verbs.check_fetch_url(target, up.follow_redirects_hosts or [], self.resolver)
                except verbs.Reject as e:
                    send_json(conn, 502, {"error": f"redirect refused: {e.msg}", "hop": "gate"})
                    return 502
                path = "/fetch" + pq
                up.method = "GET" if resp.status == 303 else up.method
                followed = True
                continue
            break
        else:
            send_json(conn, 502, {"error": "too many redirects", "hop": "gate"})
            return 502
        try:
            out_hdrs = [(paths.HOP_HEADER_NAME, "agentgateway")]
            if followed:
                # the Claude classes review: the caller learns where it landed, so its own same-site and robots.txt checks keep
                # working (gwhttp's geturl()); host and path were checked by check_fetch_url, no CR/LF can pass
                final = f"https://{host}{path[len('/fetch'):]}"
                if "\r" in final or "\n" in final:
                    # the Claude classes review: never answer a followed fetch without saying where it landed (the client
                    # treats a missing header as "not redirected"); check_fetch_url refuses controls, so this is a
                    # second lock only
                    send_json(conn, 502, {"error": "redirect target not representable", "hop": "gate"})
                    return 502
                out_hdrs.append((paths.FINAL_URL_HEADER_NAME, final))
            for h in up.response_headers:
                v = resp.getheader(h)
                if v is not None:
                    out_hdrs.append((h, v))
            if up.stream:
                # streamed routes get a cap too (review): past it the stream is cut and the
                # connection closed; the client sees a truncated response, never unbounded data
                cap = up.response_cap or MAX_STREAM
                sent = 0
                conn.sendall(response_head(resp.status, out_hdrs))
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    sent += len(chunk)
                    if sent > cap:
                        self.log.event("cut", route=up.route, reason="streamed response over the cap", cap=cap)
                        return 502
                    conn.sendall(chunk)
            else:
                cap = up.response_cap or MAX_BODY
                body = resp.read(cap + 1)
                if len(body) > cap:
                    send_json(conn, 502, {"error": "upstream response over the route's size cap", "hop": "gate"})
                    return 502
                out_hdrs.append(("Content-Length", str(len(body))))
                conn.sendall(response_head(resp.status, out_hdrs) + body)
            return resp.status
        except (OSError, http.client.HTTPException):
            return 502
        finally:
            c.close()

    # -------------------------------------------------------------- one connection

    def handle(self, conn: socket.socket, transport: str = "unix") -> None:
        conn.settimeout(30)
        try:
            uid = github_transport.git_peer_uid(conn) if transport == "git" else self.peer_uid(conn)
        except OSError:
            if transport == "git":
                send_json(conn, 403, {"message": "github: no live local Git client"})
            return
        if transport != "unix" and (self.github_grants is None or
                transport == "git" and github_transport.username(uid) not in self.github_grants.git_users):
            send_json(conn, 403, {"message": "github: no local listener grant"})
            _finish(conn)
            return
        why = self.caps.acquire(uid)
        if why:
            self.log.event("refuse", uid=uid, status=429, reason=why)
            send_json(conn, 429, {"error": why, "hop": "gate"})
            _finish(conn)
            return
        route = None
        try:
            req = read_request(conn, MAX_BODY)
            if transport != "unix":
                req = github_transport.adapt(req, transport)
            route = verbs.route_for(req.path)
            claims, up, token = self.authorize(req, uid)
            conn.settimeout(self.timeout)
            status = self.forward(conn, up, token)
            self.log.event("pass", uid=uid, cls=tokens.job_class(claims), route=up.route, status=status,
                           txn=claims.get("txn"))
        except HttpError as e:
            self.log.event("refuse", uid=uid, route=route, status=e.status, reason=e.msg)
            extra = [("WWW-Authenticate", f'Basic realm="{paths.PREFIX} GitHub"')] if transport == "git" and e.status == 401 else None
            message = {"error": e.msg, "hop": "gate"}
            if transport != "unix" or route == "github":
                message["message"] = e.msg
            send_json(conn, e.status, message, extra)
            _finish(conn)
        except (OSError, socket.timeout):
            pass
        except Exception as e:  # noqa: BLE001 - never let a worker die silently with the client waiting
            self.log.event("error", uid=uid, route=route, err=type(e).__name__)
            send_json(conn, 500, {"error": "internal error", "hop": "gate"})
        finally:
            self.caps.release(uid)


def _finish(conn: socket.socket) -> None:
    """Half-close and drain what the client still sends, so it reads our answer instead of a reset."""
    try:
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(1.0)
        n = 0
        while n < 1 << 20:
            b = conn.recv(65536)
            if not b:
                break
            n += len(b)
    except OSError:
        pass


def serve(gate: Gate, path: str, stop: threading.Event | None = None, mode: int = 0o666, *,
          gh_socket: str | None = None, git_address: tuple[str, int] | None = None) -> None:
    stop = stop or threading.Event()
    with selectors.DefaultSelector() as selector:
        try:
            for address, transport in ((path, "unix"), (gh_socket, "gh"), (git_address, "git")):
                if address is None:
                    continue
                tcp = transport == "git"
                listener = socket.socket(socket.AF_INET if tcp else socket.AF_UNIX, socket.SOCK_STREAM)
                selector.register(listener, selectors.EVENT_READ, transport)
                if tcp:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                else:
                    try:
                        os.unlink(address)
                    except FileNotFoundError:
                        pass
                listener.bind(address)
                if not tcp:
                    os.chmod(address, mode)
                listener.listen(128)
            while not stop.is_set():
                for ready, _ in selector.select(0.5):
                    conn, _ = ready.fileobj.accept()
                    threading.Thread(target=_serve_one, args=(gate, conn, ready.data), daemon=True).start()
        finally:
            for listener in selector.get_map().values():
                listener.fileobj.close()


def _serve_one(gate, conn, transport):
    with conn:
        gate.handle(conn, transport)


def caps_from_manifests(path: str) -> dict[int, tuple[int, int]]:
    from manifest.schema import load_dir
    return {m.uid: (m.max_connections, m.requests_per_minute) for m in load_dir(path).values()}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-gate")
    ap.add_argument("--socket", default=paths.GATE_SOCKET)
    ap.add_argument("--jwks", default=paths.JWKS_PATH)
    ap.add_argument("--agw", default=f"{paths.AGW_HOST}:{paths.AGW_PORT}")
    ap.add_argument("--manifests", default=paths.MANIFEST_DIR)
    a = ap.parse_args(argv)
    host, port = a.agw.rsplit(":", 1)
    if host not in ("127.0.0.1", "::1", "localhost"):
        print("agentgateway must be on loopback", file=sys.stderr)
        return 2
    if host == "localhost":
        host = "127.0.0.1"
    if host != "127.0.0.1":
        print("agentgateway must be on 127.0.0.1 (the listener check reads the IPv4 socket table)", file=sys.stderr)
        return 2
    import pwd
    try:
        agw_uid = pwd.getpwnam(f"{paths.PREFIX}-agw").pw_uid
    except KeyError:
        print(f"user {paths.PREFIX}-agw does not exist: cannot check who listens on the agentgateway port",
              file=sys.stderr)
        return 2
    per_uid = caps_from_manifests(a.manifests) if os.path.isdir(a.manifests) else {}
    try:
        github_grants = github_identities.load()
    except github_identities.IdentityError as e:
        print(str(e), file=sys.stderr)
        return 2
    gate = Gate(KeysetCache(a.jwks).get, (host, int(port)), caps=Caps(per_uid=per_uid), agw_uid=agw_uid,
                github_grants=github_grants)
    gate.log.event("start", socket=a.socket, agw=a.agw, classes=len(per_uid))
    serve(gate, a.socket,
          gh_socket=paths.GITHUB_GH_SOCKET if github_grants and (github_grants.users or github_grants.units) else None,
          git_address=("127.0.0.1", paths.GITHUB_GIT_PORT) if github_grants and github_grants.git_users else None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
