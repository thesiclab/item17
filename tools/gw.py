"""gw doctor: is the chain healthy?

Checks, in order, each reported PASS / FAIL / SKIP with the hop:
  mint      refresh socket answers (a malformed request must come back as a JSON refusal)
  jwks      the public JWKS parses and holds an Ed25519 key; its age
  gate      the gate socket answers an unauthenticated request with 401 from hop "gate"
  agw       agentgateway readiness (unix socket, GET /healthz/ready -> 200)
  routes    with --token-file: one harmless request per route in the token's scope
            (fetch HEAD to the first host, telegram only with --send-telegram, anthropic count_tokens only with
            --anthropic-auth-file, a site gateway route's own harmless request (GatewayRoute.doctor) with its
            --route-args entry)
  creds     ages of credential files in --creds-dir if visible (names and mtimes only, never contents)
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import paths, tokens  # noqa: E402


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
        except OSError:
            s.close()
            raise
        self.sock = s


def unix_request(path, method, target, headers=None, body=None, timeout=10):
    c = UnixHTTP(path, timeout)
    try:
        c.request(method, target, body=body, headers=headers or {})
        r = c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(1 << 20)
    finally:
        c.close()


def _claims_unverified(tok: str) -> dict:
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


class Doctor:
    def __init__(self, a):
        self.a = a
        self.results: list[tuple[str, str, str]] = []

    def rec(self, status, what, detail=""):
        self.results.append((status, what, detail))

    def mint(self):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(self.a.refresh_socket)
            s.sendall(b'{"op":"ping"}\n')
            resp = json.loads(s.makefile().readline() or "{}")
            s.close()
            if "error" in resp:
                self.rec("PASS", "mint", "refresh socket answers")
            else:
                self.rec("FAIL", "mint", "unexpected answer to a malformed request")
        except (OSError, ValueError) as e:
            self.rec("FAIL", "mint", f"refresh socket: {type(e).__name__}")

    def jwks(self):
        try:
            ks = tokens.KeySet.from_file(self.a.jwks)
            age = int(time.time() - os.stat(self.a.jwks).st_mtime)
            self.rec("PASS", "jwks", f"{len(ks.keys)} key(s), file age {age // 86400} d")
            return ks
        except (OSError, ValueError, tokens.TokenError) as e:
            self.rec("FAIL", "jwks", f"{type(e).__name__}: {e}")
            return None

    def gate(self):
        try:
            st, _, body = unix_request(self.a.gate_socket, "POST", "/telegram/send",
                                       {"Content-Type": "application/json"}, b"{}")
            hop = json.loads(body or b"{}").get("hop")
            if st == 401 and hop == "gate":
                self.rec("PASS", "gate", "refuses an unauthenticated request")
            else:
                self.rec("FAIL", "gate", f"expected 401 from hop gate, got {st} {hop}")
        except (OSError, ValueError, http.client.HTTPException) as e:
            self.rec("FAIL", "gate", f"socket: {type(e).__name__}")

    def agw(self):
        path = self.a.agw_ready
        if path.startswith("unix:"):
            path = path[5:]
        try:
            st, _, _ = unix_request(path, "GET", "/healthz/ready")
            self.rec("PASS" if st == 200 else "FAIL", "agentgateway", f"readiness {st}")
        except PermissionError:
            # the socket sits in agentgateway's own 0750 runtime directory, which the operator cannot enter on
            # purpose; the hop is not known here rather than failed (as for the credential ages below)
            self.rec("SKIP", "agentgateway", f"{path} not reachable without root; run doctor with sudo for this hop")
        except (OSError, http.client.HTTPException) as e:
            self.rec("FAIL", "agentgateway", f"readiness socket: {type(e).__name__}")

    def routes(self, token: str):
        try:
            claims = _claims_unverified(token)
        except (IndexError, ValueError):
            self.rec("FAIL", "routes", "token file is not a JWT")
            return
        tctx = claims.get("tctx", {})
        hdr = {paths.TOKEN_HEADER_NAME: token, "Content-Type": "application/json"}
        args = json.loads(self.a.route_args) if self.a.route_args else {}
        for route in sorted(claims.get("scope", "").split()):
            t = tctx.get(route, {})
            req = None
            if route == "fetch" and t.get("hosts"):
                req = ("/fetch", {"url": f"https://{t['hosts'][0]}/", "method": "HEAD"})
            elif _gateway_route(route) is not None and _gateway_route(route).doctor is not None:
                req = _gateway_route(route).doctor(t, args.get(route))
            elif route == "telegram" and self.a.send_telegram:
                req = ("/telegram/send", {"text": self.a.send_telegram})
            elif route == "anthropic" and self.a.anthropic_auth_file:
                with open(self.a.anthropic_auth_file) as f:
                    auth = f.read().strip()
                h = dict(hdr, Authorization=auth, **{"anthropic-version": "2023-06-01"})
                self._one(route, "/anthropic/v1/messages/count_tokens",
                          {"model": "claude-haiku-4-5", "messages": [{"role": "user", "content": "x"}]}, h)
                continue
            if req is None:
                self.rec("SKIP", f"route {route}", "no harmless request without extra args")
                continue
            self._one(route, req[0], req[1], hdr)

    def _one(self, route, target, obj, hdr):
        try:
            st, h, body = unix_request(self.a.gate_socket, "POST", target, hdr, json.dumps(obj).encode())
        except (OSError, http.client.HTTPException) as e:
            self.rec("FAIL", f"route {route}", f"gate socket: {type(e).__name__}")
            return
        hop = h.get(f"x-{paths.PREFIX}-hop") or (json.loads(body).get("hop") if body[:1] == b"{" else None)
        ok = 200 <= st < 400
        self.rec("PASS" if ok else "FAIL", f"route {route}", f"{st} via {hop or '?'}")

    def creds(self):
        d = self.a.creds_dir
        if not d:
            return
        try:
            now = time.time()
            for n in sorted(os.listdir(d)):
                age = int((now - os.stat(os.path.join(d, n)).st_mtime) // 86400)
                self.rec("PASS", f"credential {n}", f"age {age} d")
        except PermissionError:
            self.rec("SKIP", "credentials", f"{d} not visible without root")
        except FileNotFoundError:
            self.rec("SKIP", "credentials", f"{d} absent")

    def run(self) -> int:
        self.mint()
        self.jwks()
        self.gate()
        self.agw()
        if self.a.token_file:
            try:
                with open(self.a.token_file) as f:
                    self.routes(f.read().strip())
            except OSError as e:
                self.rec("FAIL", "routes", f"token file: {e.strerror}")
        self.creds()
        for st, what, detail in self.results:
            print(f"{st:5} {what:24} {detail}")
        return 1 if any(r[0] == "FAIL" for r in self.results) else 0


def _gateway_route(route: str):
    """The site package's gateway route `route`, or None (no site package, or it cannot be loaded here)."""
    try:
        from common import registry
        return registry.gateway_route(route)
    except Exception:          # the doctor reports the chain; a site package it cannot load only skips the probe
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gw")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("doctor")
    d.add_argument("--refresh-socket", default=paths.REFRESH_SOCKET)
    d.add_argument("--jwks", default=paths.JWKS_PATH)
    d.add_argument("--gate-socket", default=paths.GATE_SOCKET)
    d.add_argument("--agw-ready", default=paths.AGW_READY)
    d.add_argument("--token-file")
    d.add_argument("--route-args", help='JSON: {"<gateway route>": {...}} for routes whose probe needs arguments')
    d.add_argument("--send-telegram", help="text to send on the telegram route (must pass the class's content rule)")
    d.add_argument("--anthropic-auth-file")
    d.add_argument("--creds-dir", default=f"{paths.CREDSTORE}/{paths.PREFIX}-agw")
    a = ap.parse_args(argv)
    return Doctor(a).run()


if __name__ == "__main__":
    sys.exit(main())
