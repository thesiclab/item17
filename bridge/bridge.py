#!/usr/bin/python3 -I
"""i17-bridge: runs inside a job's PrivateNetwork namespace.

Listens on 127.0.0.1:8088 (the job's own loopback) and forwards each HTTP request to the gate's Unix
socket, which is reachable because filesystem sockets are not network-namespaced. The kernel uid on the
gate connection is the job's, so the gate's uid binding holds.

It also carries the run token so job code never handles it: the token is read once from
$CREDENTIALS_DIRECTORY/run-token, kept in memory, refreshed through the mint's refresh socket at two
thirds of its life, and added as X-I17-Token to every request (a client-sent one is dropped).
One request per connection (Connection: close), matching the gate.

Usage (the generated unit's ExecStart):
  bridge.py [--listen 127.0.0.1:8088] [--gate SOCK] [--token-file F] [--refresh SOCK] -- CMD ARGS...
The command runs as a child; its exit code is the bridge's exit code; SIGTERM/SIGINT are forwarded.

Long-running classes:
  --listen-unix PATH  listen on a Unix socket (mode 0600, the job's own uid) instead of TCP: for a class WITHOUT
                      PrivateNetwork (a chat or web panel service), where a TCP port on the host loopback could be used by
                      any local process. PATH is in the unit's PrivateTmp. The child gets <PREFIX>_GW=unix:PATH and no
                      ANTHROPIC_BASE_URL (such a class runs no claude).
  --service           recycle: when the refresh chain is about to reach its cap (claims rat + mlt; the mint refuses
                      past it), stop the child with SIGTERM and exit 0; systemd's Restart=always starts the unit again
                      and the mint hands it a fresh chain. Without this a 24/7 job would lose its token after mlt.
  --recycle-grace N   with --service: seconds between the recycle's SIGTERM and SIGKILL (5..900, default 25; the
                      manifest's service.recycle_grace_sec), so a job can finish what it runs (a bot's command)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import config, paths  # noqa: E402
from common.log import Log  # noqa: E402

MAX_HEAD = 32 * 1024
EX_CONFIG = 78
HOP_HEADERS = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "upgrade", "te"}


def drop_headers() -> set[str]:
    """Headers the bridge never forwards: the hop-by-hop ones and the token header (the bridge adds its own token)."""
    return HOP_HEADERS | {paths.TOKEN_HEADER}


def token_exp(tok: str) -> int | None:
    """exp from the payload, UNVERIFIED (scheduling only; the gate and agentgateway verify)."""
    return token_claim(tok, "exp")


def token_claim(tok: str, name: str) -> int | None:
    try:
        p = tok.split(".")[1]
        return int(json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))[name])
    except (IndexError, ValueError, KeyError, TypeError):
        return None


# --service: recycle this long before the chain cap (two refresh periods of a 15 min token, and room to stop cleanly)
RECYCLE_MARGIN = 20 * 60


def chain_end(tok: str) -> int | None:
    """rat + mlt: the moment the mint stops refreshing this chain (UNVERIFIED, scheduling only)."""
    rat, mlt = token_claim(tok, "rat"), token_claim(tok, "mlt")
    return rat + mlt if rat is not None and mlt is not None else None


class TokenHolder:
    def __init__(self, token: str, refresh_socket: str | None, log: Log, clock=time.time):
        self._tok = token
        self.refresh_socket = refresh_socket
        self.log = log
        self.clock = clock
        self.lock = threading.Lock()
        self.issued = clock()

    def get(self) -> str:
        with self.lock:
            return self._tok

    def refresh_once(self) -> bool:
        if not self.refresh_socket:
            return False
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(self.refresh_socket)
            s.sendall(json.dumps({"op": "refresh", "token": self.get()}).encode() + b"\n")
            resp = json.loads(s.makefile().readline() or "{}")
            s.close()
        except (OSError, ValueError) as e:
            self.log.event("refresh-failed", reason=type(e).__name__)
            return False
        if "token" not in resp:
            self.log.event("refresh-refused", reason=str(resp.get("error"))[:200])
            return False
        with self.lock:
            self._tok = resp["token"]
            self.issued = self.clock()
        self.log.event("refreshed", exp=token_exp(resp["token"]))
        return True

    def next_refresh_in(self) -> float:
        exp = token_exp(self.get())
        if exp is None:
            return 60.0
        life = max(exp - self.issued, 1.0)
        return max(5.0, self.issued + life * 2 / 3 - self.clock())

    def run(self, stop: threading.Event, recycle: threading.Event | None = None) -> None:
        while True:
            wait = self.next_refresh_in()
            if recycle is not None and not recycle.is_set():
                wait = min(wait, self.recycle_in())
            if stop.wait(wait):
                return
            if recycle is not None and not recycle.is_set() and self.recycle_in() <= 0:
                self.log.event("recycle", reason="refresh chain near its cap")
                recycle.set()
                # keep refreshing: the child gets up to --recycle-grace seconds to finish what it runs under this
                # token, and the mint still refreshes the chain for RECYCLE_MARGIN (20 min) more
            if self.next_refresh_in() > 5.0:
                continue
            if not self.refresh_once():
                stop.wait(30)  # retry; the old token stays usable until exp

    def recycle_in(self) -> float:
        end = chain_end(self.get())
        if end is None:
            return 3600.0
        return max(0.0, end - RECYCLE_MARGIN - self.clock())


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            b = src.recv(65536)
            if not b:
                break
            dst.sendall(b)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def rewrite_head(head: bytes, token: str) -> bytes:
    lines = head.split(b"\r\n")
    out = [lines[0]]
    for ln in lines[1:]:
        if not ln:
            continue
        name = ln.split(b":", 1)[0].strip().lower().decode("latin-1")
        if name in drop_headers():
            continue
        out.append(ln)
    out.append(paths.TOKEN_HEADER_NAME.encode() + b": " + token.encode())
    out.append(b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n"


def handle(client: socket.socket, gate_path: str, holder: TokenHolder, log: Log) -> None:
    client.settimeout(30)
    buf = b""
    try:
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_HEAD:
                client.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
            b = client.recv(65536)
            if not b:
                return
            buf += b
        head, rest = buf.split(b"\r\n\r\n", 1)
        g = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            g.connect(gate_path)
        except OSError:
            body = b'{"error":"gate unreachable","hop":"bridge"}'
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nConnection: close\r\n"
                           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            log.event("gate-unreachable")
            return
        g.settimeout(None)
        client.settimeout(None)
        g.sendall(rewrite_head(head, holder.get()) + rest)
        t = threading.Thread(target=_pipe, args=(client, g), daemon=True)
        t.start()
        _pipe(g, client)
        t.join(1)
        g.close()
    except OSError:
        pass
    finally:
        client.close()


def serve(listen: tuple[str, int], gate_path: str, holder: TokenHolder, log: Log, stop: threading.Event,
          ready: threading.Event | None = None) -> None:
    host, port = listen
    if host not in ("127.0.0.1", "::1"):
        raise SystemExit("bridge listens on loopback only")
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(64)
    s.settimeout(0.5)
    if ready:
        ready.port = s.getsockname()[1]
        ready.set()
    try:
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle, args=(c, gate_path, holder, log), daemon=True).start()
    finally:
        s.close()


def serve_unix(path: str, gate_path: str, holder: TokenHolder, log: Log, stop: threading.Event,
               ready: threading.Event | None = None) -> None:
    """the same forwarding on a Unix socket (0600) in the unit's PrivateTmp."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        s.bind(path)
    finally:
        os.umask(old)
    os.chmod(path, 0o600)
    s.listen(64)
    s.settimeout(0.5)
    if ready:
        ready.port = None
        ready.path = path
        ready.set()
    try:
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle, args=(c, gate_path, holder, log), daemon=True).start()
    finally:
        s.close()
        try:
            os.unlink(path)
        except OSError:
            pass


def load_token(path: str) -> str | None:
    try:
        with open(path) as f:
            tok = f.read().strip()
    except OSError:
        return None
    return tok if tok.count(".") == 2 and token_exp(tok) else None


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmd = []
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-bridge")
    ap.add_argument("--listen", default=f"127.0.0.1:{paths.BRIDGE_PORT}")
    ap.add_argument("--gate", default=paths.GATE_SOCKET)
    ap.add_argument("--token-file", default=os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "run-token"))
    ap.add_argument("--refresh", default=paths.REFRESH_SOCKET)
    ap.add_argument("--listen-unix", default="")
    ap.add_argument("--service", action="store_true")
    ap.add_argument("--recycle-grace", type=int, default=25)
    a = ap.parse_args(argv)
    if not 5 <= a.recycle_grace <= 900:      # inside the recycle margin: the token must outlive the wait
        return EX_CONFIG
    log = Log(f"{paths.PREFIX}-bridge")
    tok = load_token(a.token_file)
    if not tok:
        # the mint refused (systemd then hands the job an empty credential): fail loudly, OnFailure alerts
        log.event("no-token", file=a.token_file)
        print(f"{paths.PREFIX}-bridge: no run token (the mint refused this start?)", file=sys.stderr)
        return EX_CONFIG
    holder = TokenHolder(tok, a.refresh, log)
    stop = threading.Event()
    ready = threading.Event()
    recycle = threading.Event() if a.service else None
    if a.listen_unix:
        if not a.listen_unix.startswith("/"):
            return EX_CONFIG
        threading.Thread(target=serve_unix, args=(a.listen_unix, a.gate, holder, log, stop, ready), daemon=True).start()
    else:
        host, port = a.listen.rsplit(":", 1)
        threading.Thread(target=serve, args=((host, int(port)), a.gate, holder, log, stop, ready), daemon=True).start()
    threading.Thread(target=holder.run, args=(stop, recycle), daemon=True).start()
    if not ready.wait(5):
        return EX_CONFIG
    if not cmd:
        signal.sigwait({signal.SIGTERM, signal.SIGINT})
        return 0
    env = dict(os.environ)
    gw_env = f"{config.site().env_prefix}_GW"            # I17_GW for prefix i17
    if a.listen_unix:
        env[gw_env] = f"unix:{a.listen_unix}"
        env.pop("ANTHROPIC_BASE_URL", None)
    else:
        env[gw_env] = f"http://127.0.0.1:{ready.port}"
        env["ANTHROPIC_BASE_URL"] = f"http://127.0.0.1:{ready.port}/anthropic"
    child = subprocess.Popen(cmd, env=env)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda s, f: child.send_signal(s))
    if recycle is not None:
        return _supervise_service(child, recycle, stop, log, grace=float(a.recycle_grace))
    rc = child.wait()
    stop.set()
    return rc if rc >= 0 else 128 - rc


def _supervise_service(child, recycle: threading.Event, stop: threading.Event, log: Log, grace: float = 25.0) -> int:
    """--service: the child's exit code, or 0 after a recycle (SIGTERM, then SIGKILL after `grace` seconds)."""
    while True:
        try:
            rc = child.wait(timeout=1.0)
            stop.set()
            return rc if rc >= 0 else 128 - rc
        except subprocess.TimeoutExpired:
            pass
        if recycle.is_set():
            log.event("recycle-stop", pid=child.pid)
            child.terminate()
            try:
                child.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            stop.set()
            print(f"{paths.PREFIX}-bridge: recycled (refresh chain near its cap); systemd restarts the unit", file=sys.stderr)
            return 0


if __name__ == "__main__":
    sys.exit(main())
