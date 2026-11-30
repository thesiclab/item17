#!/usr/bin/env python3
"""The sample zabbix adapter service: holds the monitoring API token, answers the fixed verbs of zabbix_verbs.py.

  python3 -I zabbix_adapter.py [--port N]       (as its own service user; the token in $CREDENTIALS_DIRECTORY)

The pattern every adapter follows:
  - the token comes from $CREDENTIALS_DIRECTORY/zabbix-token (systemd LoadCredentialEncrypted=), never a file
    a job can read, never logged;
  - the gate has already checked the request against the class's token; the adapter checks it AGAIN against the
    class's manifest (the class name comes from the gate's x-<prefix>-class header, set from the verified token);
  - one fixed upstream call per verb, the answer projected to a few fields and capped;
  - errors name the hop and the status, never the token or an upstream body.
Listens on 127.0.0.1 only; the site's nft rule lets only the gateway user connect.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_PKG_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_FW = os.environ.get("ITEM17_FW") or ""
for _p in (_FW, _PKG_ROOT):
    if _p and _p not in sys.path:
        sys.path.append(_p)

from adapt.adapters import LoginAdapter, Result  # noqa: E402
from common import config  # noqa: E402
from common.registry import VerbError  # noqa: E402
from item17_example import zabbix_verbs as zv  # noqa: E402

CREDENTIAL = "zabbix-token"
METHODS = ("problem.get", "trigger.get", "history.push")
ANSWER_CAP = 1_000_000


class Fail(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status, self.msg = status, msg


def read_token(creds_dir: str | None) -> str | None:
    if not creds_dir:
        return None
    try:
        with open(os.path.join(creds_dir, CREDENTIAL), encoding="utf-8") as f:
            return f.read().strip() or None
    except OSError:
        return None


class Zabbix:
    """JSON-RPC over HTTP(S) with a bearer token (Zabbix 6.4 and later)."""

    def __init__(self, url: str, token: str | None, timeout: float = 20.0):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("[adapters.zabbix] url: an http(s) URL")
        self.tls, self.host, self.path = u.scheme == "https", u.hostname, u.path or "/api_jsonrpc.php"
        self.port = u.port or (443 if self.tls else 80)
        self.token, self.timeout = token, timeout

    def rpc(self, method: str, params):
        if method not in METHODS:  # pragma: no cover - the verbs fix the methods
            raise Fail(500, "zabbix: method not allowed")
        if not self.token:
            raise Fail(503, f"zabbix: {CREDENTIAL} not sealed")
        body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode()
        cls = http.client.HTTPSConnection if self.tls else http.client.HTTPConnection
        c = cls(self.host, self.port, timeout=self.timeout)
        try:
            c.request("POST", self.path, body=body, headers={"Content-Type": "application/json-rpc",
                                                             "Authorization": "Bearer " + self.token})
            r = c.getresponse()
            data = r.read(ANSWER_CAP + 1)
        except (OSError, http.client.HTTPException) as e:
            raise Fail(502, f"zabbix: unreachable ({type(e).__name__})") from None
        finally:
            c.close()
        if r.status != 200 or len(data) > ANSWER_CAP:
            raise Fail(502, f"zabbix: answered {r.status}" if r.status != 200 else "zabbix: answer too large")
        try:
            d = json.loads(data)
        except ValueError:
            raise Fail(502, "zabbix: not JSON") from None
        if not isinstance(d, dict) or "error" in d:
            raise Fail(502, "zabbix refused the call")
        return d.get("result")

    def problems(self) -> dict:
        probs = [p for p in (self.rpc("problem.get", {"output": ["name", "severity", "clock", "objectid"]}) or [])
                 if isinstance(p, dict)][:200]
        hosts = {}
        if probs:
            for t in self.rpc("trigger.get", {"output": ["triggerid"], "selectHosts": ["host"],
                                              "triggerids": [str(p.get("objectid")) for p in probs]}) or []:
                if isinstance(t, dict) and t.get("hosts"):
                    hosts[str(t.get("triggerid"))] = str((t["hosts"][0] or {}).get("host", "?"))[:128]
        out = [{"severity": str(p.get("severity", ""))[:2], "clock": str(p.get("clock", ""))[:12],
                "name": str(p.get("name", ""))[:200], "host": hosts.get(str(p.get("objectid")), "?")} for p in probs]
        out.sort(key=lambda p: -int(p["severity"]) if p["severity"].isdigit() else 0)
        return {"count": len(out), "problems": out[:50]}

    def push(self, items: list[dict]) -> dict:
        res = self.rpc("history.push", items) or {}
        if not isinstance(res, dict):
            raise Fail(502, "zabbix: unexpected answer")
        return {"response": str(res.get("response", ""))[:20],
                "failed": sum(1 for x in res.get("data") or [] if isinstance(x, dict) and x.get("error"))}


class ZabbixAdapter(LoginAdapter):
    route, verbs = zv.ROUTE, zv.VERBS

    def __init__(self, api: Zabbix, allow_by_class: dict[str, dict]):
        self.api, self.allow = api, allow_by_class

    def login(self) -> None:   # a token, no session
        return None

    def session_valid(self) -> bool:
        return bool(self.api.token)

    def call(self, verb: str, args: dict, caller_class: str) -> Result:
        try:
            a = zv.validate(verb, args, self.allow.get(caller_class, {}))   # again, against this class's manifest
            body = self.api.problems() if verb == "problems" else self.api.push(a["items"])
            return Result(200, body)
        except VerbError as e:
            return Result(e.status, {"error": e.msg, "hop": "adapter"})
        except Fail as e:
            return Result(e.status, {"error": e.msg, "hop": "adapter"})


def allow_from_manifests(manifest_dir: str) -> dict[str, dict]:
    from manifest.schema import load_dir
    return {cls: m.routes[zv.ROUTE] for cls, m in load_dir(manifest_dir).items() if zv.ROUTE in m.routes}


def make_handler(adapter: ZabbixAdapter, class_header: str):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):   # no request lines in the journal (they carry nothing useful)
            pass

        def do_POST(self):
            prefix = f"/{zv.ROUTE}/"
            n = int(self.headers.get("Content-Length") or 0)
            if not self.path.startswith(prefix) or not 0 <= n <= 16384:
                return self.answer(Result(404, {"error": "no such verb", "hop": "adapter"}))
            try:
                args = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self.answer(Result(400, {"error": "not JSON", "hop": "adapter"}))
            self.answer(adapter.call(self.path[len(prefix):], args, self.headers.get(class_header, "")))

        def answer(self, res: Result):
            data = json.dumps(res.body).encode()
            self.send_response(res.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    return H


def serve(adapter: ZabbixAdapter, port: int) -> ThreadingHTTPServer:
    s = config.site()
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(adapter, f"x-{s.prefix}-class"))


def main(argv=None) -> int:
    s = config.site()
    ap = argparse.ArgumentParser(prog="zabbix_adapter")
    ap.add_argument("--port", type=int, default=s.port("adapt"))
    a = ap.parse_args(argv)
    url = (s.data.get("adapters", {}).get("zabbix") or {}).get("url")
    if not url:
        print("zabbix_adapter: [adapters.zabbix] url missing in site.toml", file=sys.stderr)
        return 2
    api = Zabbix(url, read_token(os.environ.get("CREDENTIALS_DIRECTORY")))
    srv = serve(ZabbixAdapter(api, allow_from_manifests(f"{s.etc}/jobs")), a.port)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
