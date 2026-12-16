"""Runtime pieces for the empty Trailcam profile. No site packages or dynamic upstreams."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentgateway import gen
from common import config, doors, paths, tokens
from gate import server, verbs
from manifest import schema

MAX_TTL = 300


def grant_rows(manifests):
    """Mint, gate and gateway use the same validated class manifests."""
    for m in manifests.values():
        if m.ttl > MAX_TTL or not m.private_network or m.raw_credentials or m.forward:
            raise ValueError(f"{m.job_class}: native grants require isolated jobs, no raw credentials or forwarding, and TTL <= {MAX_TTL}s")
    return manifests


def policy(rows):
    def authorize(req, uid, route, claims):
        if route in doors.door_names() and tokens.job_class(claims) == doors.session_class():
            return      # the operator's door pass: the mint gave it to the operator's uid only (Gate checked the uid)
        m = rows.get(tokens.job_class(claims))
        if (m is None or m.uid != uid or claims.get("req_wl") not in m.units
                or route not in m.scope or (route == "telegram" and req.target != req.path)
                or not 0 < claims["exp"] - claims["iat"] <= m.ttl
                or claims.get("tctx") != m.tctx()):
            raise verbs.Reject(403, "no matching native grant for identity, operation and destination")
        # The route's verb builder enforces the signed row's operation and destination.
    return authorize


def gateway_config(manifests, root=""):
    """The config with the installed doors (common/doors.py) kept, and its record."""
    text = gen.render(gen.generate(grant_rows(manifests), doors=doors.load_all(root)[0]))
    return text, hashlib.sha256(text.encode()).hexdigest() + "\n"


def gate_main():
    rows = grant_rows(schema.load_dir(paths.MANIFEST_DIR))
    gate = server.Gate(server.KeysetCache(paths.JWKS_PATH).get,
                       caps=server.Caps(per_uid={m.uid: (m.max_connections, m.requests_per_minute) for m in rows.values()}),
                       agw_uid=pwd.getpwnam(f"{paths.PREFIX}-agw").pw_uid, policy=policy(rows))
    server.serve(gate, paths.GATE_SOCKET)


def probe(path, method, target, status):
    conn = http.client.HTTPConnection("localhost", timeout=1)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            s.connect(path)
            conn.sock = s
            conn.request(method, target)
            return conn.getresponse().status == status
    finally:
        conn.close()


def pipe_test():
    """Check that mint, gateway and gate answer locally without sending an upstream request."""
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mint:
                mint.settimeout(1)
                mint.connect(paths.REFRESH_SOCKET)
                mint.sendall(b'{"op":"refresh","token":"bad"}\n')
                refused = "error" in json.loads(mint.recv(4096))
            if (refused and probe(paths.AGW_READY.removeprefix("unix:"), "GET", "/healthz/ready", 200)
                    and probe(paths.GATE_SOCKET, "POST", "/telegram/send", 401)):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.1)
    raise SystemExit("pipe TEST failed: the gateway, mint or gate did not answer as expected")


def test_notifier():
    """Use the real systemd-delivered credential; verify locally without forwarding to Telegram."""
    from common.httpmini import Request
    from bridge.bridge import load_token

    rows = grant_rows(schema.load_dir(paths.MANIFEST_DIR))
    m = rows["trailcam-notifier"]
    token = load_token(str(Path(os.environ["CREDENTIALS_DIRECTORY"]) / "run-token"))
    if not token:
        raise ValueError("the real mint did not supply the notifier credential")
    gate = server.Gate(server.KeysetCache(paths.JWKS_PATH).get, policy=policy(rows))
    headers = [(paths.TOKEN_HEADER, token), ("content-type", "application/json")]
    def request(body):
        return Request("POST", "/telegram/send", "HTTP/1.1", headers, body)
    allowed = request(b'{"text":"test ready"}')
    _, upstream, _ = gate.authorize(allowed, os.getuid())
    payload = json.loads(upstream.body)
    route = m.routes["telegram"]
    if (upstream.path != "/telegram/sendMessage" or payload["chat_id"] != str(route["chat_id"])
            or payload.get("message_thread_id", 0) != route["topic"]):
        raise ValueError("offline notifier destination check failed")
    for req, uid in ((allowed, 0), (request(b'{"text":"test ready","chat_id":"123"}'), m.uid)):
        try:
            gate.authorize(req, uid)
        except verbs.Reject:
            continue
        raise ValueError("offline notifier grant allowed a different identity or destination")


def notify():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
    from item17_client import gw

    if not gw.telegram_send("test ready"):
        raise SystemExit("Telegram did not return a message ID")
    print("TEST: Telegram accepted the message")


def check_site(path, operator):
    """Only [approve] may diverge from the native install's original site config."""
    fw = Path(__file__).resolve().parents[1]
    baseline = fw / "install/native-site.toml"
    if baseline.exists():
        expected = config.load(baseline).data
    else:
        template = fw / "templates/install/trailcam-native.toml"
        expected = config.loads(template.read_text().replace("@OPERATOR@", operator)).data
    current = config.load(path).data
    return all(current[k] == v for k, v in expected.items() if k != "approve")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=("gate", "test", "notify", "test-notifier", "check-site"))
    ap.add_argument("site", nargs="?")
    ap.add_argument("operator", nargs="?")
    a = ap.parse_args()
    if a.action == "gate":
        gate_main()
    elif a.action == "notify":
        notify()
    elif a.action == "test-notifier":
        test_notifier()
    elif a.action == "check-site":
        if not (a.site and a.operator):
            ap.error("check-site needs a site file and operator")
        if not check_site(a.site, a.operator):
            raise SystemExit(1)
    else:
        pipe_test()


if __name__ == "__main__":
    main()
