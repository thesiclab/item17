"""05:30 chain probe: mint -> gate -> agentgateway -> Telegram test route.

Runs as the `gw-probe` job class (its own unit, token and bridge). Checks hop by hop and, on the
first failure, sends {"kind": "probe-failed", "hop": <hop>} through i17-alert (which does not
depend on the gateway). Exit 0 on success, 1 on failure.

Hops:
  mint          $CREDENTIALS_DIRECTORY/run-token exists, parses as a JWT, exp in the future
                (signature verified only when --jwks is given)
  gate          gate socket accepts a connection; a gate refusal ({"hop": "gate"}, 4xx)
  bridge        (via bridge) 127.0.0.1:8088 refuses or drops
  agentgateway  502 {"hop": "agentgateway"}, or a relayed non-2xx (X-I17-Hop: agentgateway)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alert.sender import send_alert  # noqa: E402
from common import paths  # noqa: E402

PROBE_TEXT = "probe ok chain"


def probe_unit() -> str:
    return f"{paths.PREFIX}-job-gw-probe.service"


def __getattr__(name: str):
    if name == "UNIT":
        return probe_unit()
    raise AttributeError(name)


class HopFailed(Exception):
    def __init__(self, hop: str, why: str):
        super().__init__(f"{hop}: {why}")
        self.hop, self.why = hop, why


def check_mint(token_path: str, jwks: str | None = None, now: float | None = None) -> str:
    try:
        with open(token_path) as f:
            tok = f.read().strip()
    except OSError:
        raise HopFailed("mint", "no run-token credential")
    parts = tok.split(".")
    if len(parts) != 3 or not tok:
        raise HopFailed("mint", "run-token is not a JWT")
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        raise HopFailed("mint", "run-token payload unreadable")
    now = time.time() if now is None else now
    if not isinstance(claims, dict) or not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= now:
        raise HopFailed("mint", "run-token expired or has no exp")
    if jwks:
        from common import tokens
        try:
            tokens.verify(tok, tokens.KeySet.from_file(jwks), now=now)
        except Exception as e:  # noqa: BLE001
            raise HopFailed("mint", f"signature check failed ({type(e).__name__})")
    return tok


def _http(sock: socket.socket, method: str, path: str, body: bytes, headers: dict) -> tuple[int, dict, bytes]:
    head = [f"{method} {path} HTTP/1.1", f"Host: {paths.PREFIX}-gate", f"Content-Length: {len(body)}",
            "Content-Type: application/json", "Connection: close"]
    head += [f"{k}: {v}" for k, v in headers.items()]
    sock.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + body)
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > 1_000_000:
            break
    if b"\r\n\r\n" not in data:
        raise ValueError("no response head")
    hdr, rest = data.split(b"\r\n\r\n", 1)
    lines = hdr.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    hd = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hd[k.strip().lower()] = v.strip()
    return status, hd, rest


def classify(status: int, headers: dict, body: bytes) -> str | None:
    """None on success, else the failing hop."""
    if 200 <= status < 300:
        return None
    hop = None
    try:
        j = json.loads(body)
        if isinstance(j, dict) and j.get("hop") in ("gate", "agentgateway", "upstream"):
            hop = j["hop"]
    except ValueError:
        pass
    if headers.get(f"x-{paths.PREFIX}-hop") == "agentgateway":
        return "agentgateway"
    return hop or ("agentgateway" if status == 502 else "gate")


def run(token_path: str, via: str = "bridge", gate_socket: str | None = None,
        bridge: tuple[str, int] | None = None, jwks: str | None = None,
        timeout: float = 20.0) -> None:
    gate_socket = paths.GATE_SOCKET if gate_socket is None else gate_socket
    bridge = ("127.0.0.1", paths.BRIDGE_PORT) if bridge is None else bridge
    tok = check_mint(token_path, jwks)
    body = json.dumps({"text": PROBE_TEXT}).encode()
    if via == "gate":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(gate_socket)
        except OSError:
            s.close()
            raise HopFailed("gate", "gate socket not reachable")
        headers = {paths.TOKEN_HEADER_NAME: tok}
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(bridge)
        except OSError:
            s.close()
            raise HopFailed("bridge", "bridge not listening")
        headers = {}
    try:
        status, hd, rbody = _http(s, "POST", "/telegram/send", body, headers)
    except (OSError, ValueError):
        raise HopFailed("bridge" if via == "bridge" else "gate", "no HTTP response")
    finally:
        s.close()
    hop = classify(status, hd, rbody)
    if hop:
        raise HopFailed(hop, f"status {status}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-gw-probe")
    ap.add_argument("--token", default=os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "run-token"))
    ap.add_argument("--via", choices=("bridge", "gate"), default="bridge")
    ap.add_argument("--gate-socket", default=paths.GATE_SOCKET)
    ap.add_argument("--bridge-port", type=int, default=paths.BRIDGE_PORT)
    ap.add_argument("--jwks", default=None)
    ap.add_argument("--alert-socket", default=paths.ALERT_SOCKET)
    a = ap.parse_args(argv)
    try:
        run(a.token, a.via, a.gate_socket, ("127.0.0.1", a.bridge_port), a.jwks)
    except HopFailed as e:
        print(f"probe FAILED at {e.hop}: {e.why}", file=sys.stderr)
        try:
            send_alert({"kind": "probe-failed", "unit": probe_unit(), "hop": e.hop, "exit_code": 1}, a.alert_socket)
        except OSError:
            print("alert socket unreachable too", file=sys.stderr)
        return 1
    print("probe ok: mint -> gate -> agentgateway -> telegram")
    return 0


if __name__ == "__main__":
    sys.exit(main())
