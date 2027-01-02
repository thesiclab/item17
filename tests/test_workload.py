"""Kubernetes workload identity against a stand-in TokenReview server (a real HTTPS server with its own CA)."""
import base64
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import jwt

from bridge import workload as relay
from common import config, doors, workload
from gate.server import Caps, Gate, caller_header, serve, workload_caps
from mint.server import Mint, Refused, serve as serve_mint
from tests import TESTBOX_SITE
from tests.fakes import FakeUpstream, wait_for
from tests.helpers import TmpDir, quiet_log, signer
from tests.test_gate import gate_request

ISSUER = "https://kubernetes.default.svc"
AUDIENCE = "item17-agent-mail"
NAMESPACE = "agents"


class FakeCluster:
    """Issues projected tokens and answers TokenReview the way the API server does: a token is authenticated while it
    is unexpired, was issued here, its service account still has the UID it was issued for, and it has an audience the
    review asks for."""

    def __init__(self, tmp: Path):
        self.accounts: dict[str, str] = {}      # service account name -> current UID
        self.issued: set[str] = set()
        self.reviews: list[dict] = []
        self.reviewer = secrets.token_hex(16)
        self.cert, key = tmp / "api.crt", tmp / "api.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(self.cert)],
                       capture_output=True, check=True, timeout=30)
        (tmp / "reviewer").write_text(self.reviewer + "\n")
        cluster = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                ok = self.path == workload.REVIEW_PATH and self.headers["Authorization"] == f"Bearer {cluster.reviewer}"
                status = cluster.review(body["spec"]) if ok else None
                data = json.dumps({"apiVersion": workload.REVIEW_VERSION, "kind": "TokenReview",
                                   "status": status}).encode() if ok else b'{"kind":"Status"}'
                self.send_response(201 if ok else 403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(self.cert, key)
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.api = f"https://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def account(self, name: str) -> str:
        """Create (or delete and create again) a service account; its new UID."""
        self.accounts[name] = str(uuid.uuid4())
        return self.accounts[name]

    def token(self, account: str, audience: str = AUDIENCE, ttl: int = 600) -> str:
        claims = {"iss": ISSUER, "aud": [audience], "sub": f"system:serviceaccount:{NAMESPACE}:{account}",
                  "exp": int(time.time()) + ttl, "iat": int(time.time()),
                  "kubernetes.io": {"namespace": NAMESPACE, "serviceaccount": {"name": account,
                                                                             "uid": self.accounts.get(account, "")},
                                    "pod": {"name": f"{account}-0", "uid": str(uuid.uuid4())}}}
        token = jwt.encode(claims, secrets.token_bytes(32), algorithm="HS256")
        self.issued.add(token)
        return token

    def review(self, spec: dict) -> dict:
        self.reviews.append(spec)
        token = spec["token"]
        claims = jwt.decode(token, options={"verify_signature": False})
        k8s = claims["kubernetes.io"]
        audiences = [a for a in spec.get("audiences", []) if a in claims["aud"]]
        if (token not in self.issued or claims["exp"] <= time.time() or not audiences
                or self.accounts.get(k8s["serviceaccount"]["name"]) != k8s["serviceaccount"]["uid"]):
            return {"authenticated": False, "error": "invalid bearer token"}
        return {"authenticated": True, "audiences": audiences,
                "user": {"username": claims["sub"], "uid": k8s["serviceaccount"]["uid"],
                         "groups": ["system:serviceaccounts"],
                         "extra": {"authentication.kubernetes.io/pod-uid": [k8s["pod"]["uid"]],
                                   "authentication.kubernetes.io/pod-name": [k8s["pod"]["name"]]}}}

    def site(self, tmp: Path, workloads: dict[str, str], **extra) -> config.Site:
        return config.loads(self.site_text(tmp, workloads, **extra))

    def site_text(self, tmp: Path, workloads: dict[str, str], **extra) -> str:
        """The test site with these workloads (name -> service account) enrolled under their current UIDs."""
        rows = "".join(f'[kubernetes.workloads.{name}]\nnamespace = "{NAMESPACE}"\nservice_account = "{sa}"\n'
                       f'uid = "{self.accounts[sa]}"\n' for name, sa in workloads.items())
        more = "".join(f'{k} = "{v}"\n' for k, v in extra.items())
        return (Path(TESTBOX_SITE).read_text() + f'\n[kubernetes]\napi = "{self.api}"\nissuer = "{ISSUER}"\n'
                f'audience = "{AUDIENCE}"\nca_file = "{self.cert}"\nreviewer_file = "{tmp / "reviewer"}"\n' + more + rows)


def mail_door(prefix="tbx"):
    text = (Path(__file__).resolve().parents[1] / "agent_mail/templates/agent-mail.json").read_text()
    return doors.parse(json.loads(text.replace("@PREFIX@", prefix)))


def pod_door(name, **changes):
    return doors.parse({"v": 2, "door": name, "service": name, "account": "reader", "auth": {"type": "none"},
                        "users": ["workloads"], "upstream": f"unix:/run/fixture/{name}.sock",
                        "rows": [{"id": f"{name}-items", "methods": ["GET", "POST", "PUT", "DELETE"],
                                  "path": {"prefix": "/items"}, "tier": "free"},
                                 {"id": f"{name}-read", "methods": ["GET"], "path": {"exact": "/read"}, "tier": "free"}],
                        **changes})


class WorkloadIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(TmpDir()))
        self.cluster = FakeCluster(self.tmp)
        self.addCleanup(self.cluster.close)
        self.cluster.account("agent-alice")
        self.cluster.account("agent-bob")
        self.enterContext(config.using(self.cluster.site(self.tmp, {"alice": "agent-alice", "bob": "agent-bob"})))
        self.relay = os.getuid() or 4242
        self.signer = signer()
        self.catalog = {"agent-mail": mail_door()}
        self.mint = Mint(self.signer, lambda: None, uid_of=lambda _: self.relay, log=quiet_log(),
                         catalog=lambda: self.catalog)

    def issue(self, token, uid=None):
        return self.mint.handle_request(self.relay if uid is None else uid, {"op": "workload", "token": token})

    def test_a_valid_token_gives_the_enrolled_workload_name(self):
        reply = self.issue(self.cluster.token("agent-bob"))
        claims = jwt.decode(reply["token"], options={"verify_signature": False})
        self.assertEqual((claims["sub"], claims["req_wl"], claims["uid"]),
                         (config.site().sub_prefix + "workload:bob", workload.UNIT, self.relay))
        self.assertEqual(claims["tctx"]["agent-mail"]["rows"], ["agent-mail-send", "agent-mail-health"])
        self.assertLessEqual(claims["exp"] - claims["iat"], workload.PASS_TTL)
        self.assertEqual(self.cluster.reviews[-1]["audiences"], [AUDIENCE])

    def test_unknown_account_replaced_uid_wrong_audience_and_expired_are_refused(self):
        self.cluster.account("stranger")
        cases = {"unknown service account": lambda: self.cluster.token("stranger"),
                 "wrong audience": lambda: self.cluster.token("agent-alice", audience="some-other-service"),
                 "expired": lambda: self.cluster.token("agent-alice", ttl=-30)}
        for why, make in cases.items():
            with self.subTest(why), self.assertRaises(Refused):
                self.issue(make())
        self.cluster.account("agent-alice")            # deleted and created again: a new UID, a valid new token
        with self.assertRaisesRegex(Refused, "replaced"):
            self.issue(self.cluster.token("agent-alice"))
        with self.assertRaisesRegex(Refused, "relay"):
            self.issue(self.cluster.token("agent-bob"), uid=self.relay + 1)

    def test_a_token_the_cluster_does_not_authenticate_is_refused(self):
        forged = jwt.encode(jwt.decode(self.cluster.token("agent-bob"), options={"verify_signature": False}),
                            b"not-the-cluster-key-0123456789abcdef", algorithm="HS256")
        with self.assertRaisesRegex(Refused, "refused the token"):
            self.issue(forged)

    def test_the_gate_names_the_workload_and_never_a_name_from_the_request(self):
        with FakeUpstream() as up:
            gate = Gate(self.signer.keyset, ("127.0.0.1", up.port), catalog=lambda: self.catalog, log=quiet_log(),
                        index=lambda: None, peer_uid=lambda _: self.relay, relay_uid=lambda: self.relay)
            token = self.issue(self.cluster.token("agent-alice"))["token"]
            forged = base64.urlsafe_b64encode(b'{"id":"bob","kind":"workload"}').decode()
            status, _, body = gate_request(gate, "POST", "/agent-mail/v1/submit", token, body=b'{"as":"bob"}',
                                           headers={caller_header(): forged, "Content-Type": "application/json"})
            self.assertEqual(status, 200, body)
            seen = json.loads(base64.urlsafe_b64decode(up.seen[-1]["headers"][caller_header()]))
            self.assertEqual(seen, {"kind": "workload", "id": "alice"})
            other = Gate(self.signer.keyset, ("127.0.0.1", up.port), catalog=lambda: self.catalog, log=quiet_log(),
                         index=lambda: None, peer_uid=lambda _: self.relay + 1, relay_uid=lambda: self.relay)
            self.assertEqual(gate_request(other, "POST", "/agent-mail/v1/agents", token, body=b"{}")[0], 403)
            with config.using(self.cluster.site(self.tmp, {"bob": "agent-bob"})):   # alice removed from enrollment
                self.assertEqual(gate_request(gate, "POST", "/agent-mail/v1/agents", token, body=b"{}")[0], 403)
        self.assertEqual(len(up.seen), 1)

    def test_pods_connect_while_the_relay_is_busy(self):
        server = self.enterContext(relay.Relay(("127.0.0.1", 0), None, "", ""))     # it accepts nobody yet
        for _ in range(64):
            self.addCleanup(socket.create_connection(server.server_address, timeout=2).close)

    def test_many_pods_can_call_at_the_same_moment(self):
        self.catalog["stock"] = pod_door("stock")
        gate_path, mint_path, stop = str(self.tmp / "gate.sock"), str(self.tmp / "refresh.sock"), threading.Event()
        self.addCleanup(stop.set)

        def review(cluster, token):
            time.sleep(0.2)  # long enough for every call to be open at once
            return self.cluster.review({"token": token, "audiences": [cluster.audience]})

        self.enterContext(patch.object(workload, "review", review))
        proofs = [self.cluster.token(account) for account in ("agent-alice", "agent-bob") for _ in range(32)]
        with FakeUpstream() as up:
            gate = self.gate(up, caps=Caps(workloads=(32, 600)))
            for target, args in ((serve, (gate, gate_path, stop)),
                                 (serve_mint, (self.mint, str(self.tmp / "mint.sock"), mint_path, stop))):
                threading.Thread(target=target, args=args, daemon=True).start()
            self.assertTrue(wait_for(gate_path) and wait_for(mint_path))
            server = self.enterContext(relay.Relay(("127.0.0.1", 0), None, mint_path, gate_path))
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            self.addCleanup(server.shutdown)
            start = threading.Barrier(len(proofs))

            def call(proof):
                conn = http.client.HTTPConnection(*server.server_address, timeout=20)
                try:
                    start.wait(10)
                    conn.request("GET", "/stock/read", headers={"Authorization": f"Bearer {proof}"})
                    return conn.getresponse().status
                finally:
                    conn.close()

            with ThreadPoolExecutor(len(proofs)) as pool:
                self.assertEqual(Counter(pool.map(call, proofs)), {200: len(proofs)})

    def test_a_change_of_the_enrolled_workloads_needs_no_restart(self):
        file = self.tmp / "site.toml"
        both = {"alice": "agent-alice", "bob": "agent-bob"}

        def call(token):
            return gate_request(gate, "POST", "/agent-mail/v1/agents", token, body=b"{}")[0]

        def ask_mint(account):
            client, peer = socket.socketpair()
            with client, peer:
                client.sendall(json.dumps({"op": "workload", "token": self.cluster.token(account)}).encode() + b"\n")
                self.mint.serve_request_conn(peer, peer_uid=self.relay)
                return json.loads(client.recv(65536))

        file.write_text(self.cluster.site_text(self.tmp, both))
        with FakeUpstream() as up, patch.dict(os.environ, {config.ENV: str(file)}), config.using(None):
            gate = self.gate(up)
            alice, bob = (self.issue(self.cluster.token(both[name]))["token"] for name in both)
            self.assertEqual((call(alice), call(bob)), (200, 200))
            file.write_text(self.cluster.site_text(self.tmp, {"bob": "agent-bob"}))
            self.assertEqual((call(alice), call(bob)), (403, 200))
            self.assertIn("not enrolled", ask_mint("agent-alice")["error"])
            self.assertIn("token", ask_mint("agent-bob"))
            file.write_text("[kubernetes")  # half-written: refused with an answer, until the file is whole again
            self.assertEqual(call(bob), 503)
            self.assertIn("error", ask_mint("agent-bob"))
            file.write_text(self.cluster.site_text(self.tmp, both))
            self.assertEqual((call(alice), call(bob)), (200, 200))
        self.assertEqual(len(up.seen), 5)

    def gate(self, up, **options):
        return Gate(self.signer.keyset, ("127.0.0.1", up.port), catalog=lambda: self.catalog, log=quiet_log(),
                    index=lambda: None, peer_uid=lambda _: self.relay, relay_uid=lambda: self.relay, **options)

    def test_each_workload_has_its_own_limits(self):
        self.catalog["stock"] = pod_door("stock")
        with FakeUpstream() as up:
            gate = self.gate(up, caps=Caps(default_conns=1, default_rpm=2, clock=lambda: 0.0))
            alice, bob = (self.issue(self.cluster.token(f"agent-{name}"))["token"] for name in ("alice", "bob"))
            calls = [gate_request(gate, "GET", "/stock/read", token)[0] for token in (alice, alice, alice, bob)]
            self.assertEqual(calls, [200, 200, 429, 200])
            self.assertEqual(gate_request(gate, "GET", "/stock/read", "not-a-pass")[0], 401)

    def test_a_site_can_raise_the_limits_of_its_workloads(self):
        self.catalog["stock"] = pod_door("stock")
        enrolled = {"alice": "agent-alice"}
        with FakeUpstream() as up:
            for limits, allowed in (({}, 60), ({"max_connections": 8, "requests_per_minute": 300}, 300)):
                with self.subTest(allowed=allowed):
                    site = self.cluster.site(self.tmp, enrolled)
                    if limits:
                        site = config.parse({"schema": 1, **site.data, "kubernetes": site.data["kubernetes"] | limits})
                    with config.using(site):
                        caps = Caps(workloads=workload_caps(), clock=lambda: 0.0)
                        self.assertEqual(caps.limits("workload:alice"), (limits.get("max_connections", 4), allowed))
                        self.assertEqual(caps.limits(self.relay), (4, 60))
                        gate = self.gate(up, caps=caps)
                        caps.buckets["workload:alice"] = (1.0, 0.0)  # one request left in this minute
                        token = self.issue(self.cluster.token("agent-alice"))["token"]
                        self.assertEqual([gate_request(gate, "GET", "/stock/read", token)[0] for _ in range(2)], [200, 429])

    def test_the_relay_starts_with_the_flags_in_its_unit(self):
        repo = Path(__file__).resolve().parents[1]
        unit = (repo / "agent_mail/templates/workload-relay.service").read_text()
        start, = (line.removeprefix("ExecStart=").split() for line in unit.splitlines() if line.startswith("ExecStart="))
        command = [sys.executable, *(arg.replace("@FW_LIB@", str(repo)) for arg in start[1:])]
        done = subprocess.run(command, env={**os.environ, config.ENV: str(TESTBOX_SITE)}, capture_output=True, text=True,
                              timeout=30)
        self.assertEqual(done.stderr, 'set [kubernetes] listen = "ip:port" in site.toml\n')  # it read its settings

    def start_relay(self, up):
        """The relay in front of a gate; only its TLS and its socket to the mint are left out."""
        path, stop = str(self.tmp / "gate.sock"), threading.Event()
        threading.Thread(target=serve, args=(self.gate(up), path, stop), daemon=True).start()
        self.addCleanup(stop.set)
        self.assertTrue(wait_for(path))
        self.enterContext(patch.object(relay, "workload_pass", lambda _, proof: self.issue(proof)["token"]))
        server = self.enterContext(relay.Relay(("127.0.0.1", 0), None, "", path))
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.address = server.server_address

    def pod(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(*self.address, timeout=10)
        try:
            conn.request(method, path, body, {"Authorization": f"Bearer {self.cluster.token('agent-alice')}",
                                              **(headers or {})})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_the_relay_passes_the_anthropic_headers_to_an_anthropic_door_only(self):
        self.catalog |= {"model": pod_door("model", api_mode="anthropic_messages"), "stock": pod_door("stock")}
        sent = {"Anthropic-Version": "2024-01-01", "Anthropic-Beta": "example", "X-Other": "dropped"}
        with FakeUpstream() as up:
            self.start_relay(up)
            for door, expected in (("model", ("2024-01-01", "example", None)), ("stock", (None, None, None))):
                with self.subTest(door=door):
                    self.assertEqual(self.pod("POST", f"/{door}/items", b"{}", sent)[0], 200)
                    got = up.seen.pop()["headers"]
                    self.assertEqual(tuple(got.get(name.lower()) for name in sent), expected)

    def test_put_and_delete_reach_only_a_row_that_lists_them(self):
        self.catalog["stock"] = pod_door("stock")
        with FakeUpstream() as up:
            self.start_relay(up)
            for method in ("PUT", "DELETE"):
                with self.subTest(method=method):
                    self.assertEqual(self.pod(method, "/stock/read")[0], 404)
                    self.assertEqual(up.seen, [])
                    self.assertEqual(self.pod(method, "/stock/items/7")[0], 200)
                    self.assertEqual(up.seen.pop()["method"], method)

    def test_a_larger_push_and_answer_and_the_git_headers_pass_the_relay_for_a_door_that_asks(self):
        size = doors.MAX_BODY + 1
        git = {"text": 100, "optional": True}
        rows = [{"id": "code-push", "methods": ["POST"], "path": {"prefix": "/push"}, "tier": "free",
                 "rules": {"body": "any", "max_bytes": size, "headers": {"git-protocol": git, "content-encoding": git}}}]
        self.catalog |= {"code": pod_door("code", rows=rows, max_body_bytes=size, max_answer_bytes=size),
                         "stock": pod_door("stock")}
        sent = {"Git-Protocol": "version=2", "Content-Encoding": "gzip"}
        with FakeUpstream({"/code/push": (200, {}, b"y" * size)}) as up, \
                patch.object(doors, "load", side_effect=lambda path, **_: self.catalog[path.stem]):
            self.start_relay(up)
            status, answer = self.pod("POST", "/code/push", b"x" * size, sent)
            self.assertEqual((status, len(answer)), (200, size))
            seen = up.seen.pop()
            self.assertEqual((len(seen["body"]), seen["headers"].get("git-protocol"),
                              seen["headers"].get("content-encoding")), (size, "version=2", "gzip"))
            self.assertEqual(self.pod("POST", "/stock/items", b"{}", sent)[0], 200)
            self.assertFalse({"git-protocol", "content-encoding"} & set(up.seen.pop()["headers"]))
            head = (f"POST /stock/items HTTP/1.1\r\nAuthorization: Bearer {self.cluster.token('agent-alice')}\r\n"
                    f"Content-Length: {size}\r\n\r\n")
            with socket.create_connection(self.address, timeout=5) as client, client.makefile("rb") as answer:
                client.sendall(head.encode())  # refused on the head alone: the body is never sent
                self.assertIn(b" 400 ", answer.readline())
        self.assertEqual(up.seen, [])


if __name__ == "__main__":
    unittest.main()
