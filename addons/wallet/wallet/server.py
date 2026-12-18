"""The wallet signer behind the `wallet` door (docs/wallet.md).

agentgateway adds the door's sealed bearer secret to every request; this service refuses any request without it, so
the agent, which can reach the loopback port but never sees the secret, has to come through mint -> gate ->
agentgateway like for every other door. The door key itself is opened only here (systemd LoadCredentialEncrypted).

    GET  /status                 balances, caps, what is left today, subscriptions, pending Ledger signatures
    POST /send      {to, amount}                     Free within the rules, else a Ledger transaction (202)
    POST /x402      {url, method?, body?, headers?}  pay an x402 resource
    POST /sweep                                      pocket money back to the Safe
    POST /ledger/policy | /ledger/lockdown | /ledger/assign   prepare a Safe transaction for the hardware wallet
    POST /submit    {id, signature}                  run a Ledger-signed transaction
    POST /cancel    {id}
    GET  /subs                   subscriptions and what is due
    POST /subs/pay-due | /subs/skip {name} | /subs/pause {name} | /subs/resume {name}
"""

from __future__ import annotations

import hmac
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wallet import evm
from wallet.core import NeedsLedger, Refused, Wallet

BODY_MAX = 64 * 1024


def _text(b: bytes, cap: int = 64 * 1024) -> str:
    return b[:cap].decode("utf-8", "replace")


def handle(w: Wallet, method: str, path: str, args: dict) -> tuple[int, dict]:
    try:
        if method == "GET" and path == "/status":
            return 200, w.status()
        if method == "GET" and path == "/subs":
            return 200, {"subscriptions": w.subs_status(), "due": w.subs_due(),
                         "chain_id": w.c.chain_id, "token": w.c.token}
        if method != "POST":
            return 404, {"error": "unknown call"}
        if path == "/send":
            return 200, w.send(str(args.get("to", "")), str(args.get("amount", "")))
        if path == "/x402":
            body = args.get("body")
            r = w.pay_x402(str(args.get("url", "")), str(args.get("method", "GET")).upper(),
                           body.encode() if isinstance(body, str) else None,
                           {str(k): str(v) for k, v in (args.get("headers") or {}).items()})
            r["body"] = _text(r["body"])
            r["headers"] = {k: v for k, v in r["headers"].items() if k.lower() in ("content-type", "payment-response")}
            return 200, r
        if path == "/sweep":
            return 200, w.sweep()
        if path == "/ledger/policy":
            return 202, {"level": "ledger", "pending": w.prepare_policy()}
        if path == "/ledger/lockdown":
            return 202, {"level": "ledger", "pending": w.prepare_lockdown()}
        if path == "/ledger/assign":
            return 202, {"level": "ledger", "pending": w.prepare_assign()}
        if path == "/submit":
            return 200, w.submit(str(args.get("id", "")), str(args.get("signature", "")))
        if path == "/cancel":
            return 200, w.cancel(str(args.get("id", "")))
        if path == "/subs/pay-due":
            return 200, pay_due(w)
        if path in ("/subs/skip", "/subs/pause", "/subs/resume"):
            name = str(args.get("name", ""))
            if path == "/subs/skip":
                return 200, w.skip_sub(name)
            return 200, w.pause_sub(name, path == "/subs/pause")
        return 404, {"error": "unknown call"}
    except NeedsLedger as e:
        return 202, {"level": "ledger", "why": e.why, "pending": e.pending}
    except (Refused, ValueError) as e:
        return 403, {"error": str(e)}
    except (evm.RpcError, evm.TxFailed, OSError) as e:
        return 502, {"error": f"chain or network: {e}"}


def pay_due(w: Wallet) -> dict:
    """Pay every due subscription once and return one result per subscription."""
    out = []
    for name in w.subs_due():
        try:
            out.append({"ok": True, **w.pay_sub(name)})
        except (Refused, evm.RpcError, evm.TxFailed) as e:
            out.append({"ok": False, "name": name, "error": str(e)})
    return {"results": out}


def make_server(w: Wallet, port: int, secret: str, host: str = "127.0.0.1",
                *, socket_fd: int | None = None) -> ThreadingHTTPServer:
    want = ("Bearer " + secret).encode()

    class H(BaseHTTPRequestHandler):
        server_version = "item17-wallet"
        sys_version = ""

        def log_message(self, fmt, *a):  # the journal gets one line per call from _reply
            pass

        def _reply(self, code: int, obj: dict):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            print(f"{self.command} {self.path.split('?')[0]} -> {code}", flush=True)

        def _go(self):
            got = self.headers.get("authorization", "").encode()
            if not hmac.compare_digest(got, want):
                return self._reply(401, {"error": "use the wallet door"})
            n = int(self.headers.get("content-length") or 0)
            if n > BODY_MAX:
                return self._reply(413, {"error": "body over 64 KiB"})
            args = {}
            if n:
                try:
                    args = json.loads(self.rfile.read(n))
                except ValueError:
                    return self._reply(400, {"error": "body is JSON"})
                if not isinstance(args, dict):
                    return self._reply(400, {"error": "body is a JSON object"})
            self._reply(*handle(w, self.command, self.path.split("?")[0], args))

        do_GET = do_POST = _go

    if socket_fd is None:
        return ThreadingHTTPServer((host, port), H)
    srv = ThreadingHTTPServer((host, port), H, bind_and_activate=False)
    srv.socket.close()
    srv.socket = socket.socket(fileno=socket_fd)
    srv.server_name = "localhost"
    srv.server_port = 0
    return srv


def lockup_watch(w: Wallet, lockup_path: str, stop: threading.Event, every: float = 15.0) -> None:
    """Sweep the pocket money after each lock up (Item 17's lockup.json)."""
    while not stop.wait(every):
        try:
            r = w.lockup_check(lockup_path)
            if r:
                print(f"lock up: swept {r.get('swept')}", flush=True)
        except (evm.RpcError, evm.TxFailed, OSError) as e:
            print(f"lock up sweep failed: {e}", flush=True)
