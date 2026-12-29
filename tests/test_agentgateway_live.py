"""Mint and gate requests against the pinned gateway with real isolated upstream sockets."""
import base64
import http.client
import json
import os
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from agentgateway import gen
from common import doors, paths, tokens
from gate.server import Gate, context_header
from manifest.schema import ManifestIndex
from mint.server import Mint
from tests.helpers import ROOT, TmpDir, quiet_log, signer
from tests.test_gate import gate_request
from tests.test_mint import reporter, reports_door

BIN = Path(ROOT, "vendor/agentgateway-v1.7.0/agentgateway-linux-amd64")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Upstream(BaseHTTPRequestHandler):
    def _request(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        self.server.seen.append((self.command, self.path, dict((k.lower(), v) for k, v in self.headers.items()), body))
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = _request

    def log_message(self, *args):
        pass


def alternative(name, auth):
    return doors.parse({"v": 2, "door": name, "service": name, "account": "reader", "auth": auth,
                        "users": ["session"], "upstream": f"unix:/run/fixture/{name}.sock",
                        "rows": [{"id": f"{name}-read", "methods": ["GET"], "path": {"exact": "/read"}, "tier": "free"}]})


def shapes():
    """Each path kind twice: GET for the job and POST for the session."""
    paths_by_kind = {"exact": "/one", "prefix": "/tree", "pattern": "/sites/*/stats"}
    return doors.parse({"v": 2, "door": "shapes", "service": "shapes", "account": "reader", "auth": {"type": "none"},
                        "users": ["session", "job:reporter"], "upstream": "unix:/run/fixture/shapes.sock",
                        "rows": [{"id": f"shapes-{kind}-{method.lower()}", "methods": [method], "path": {kind: path},
                                  "tier": "free", "users": [user]}
                                 for kind, path in paths_by_kind.items()
                                 for method, user in (("GET", "job:reporter"), ("POST", "session"))]})


def shared():
    """Two rows on one path: the job may use one, the session both."""
    return doors.parse({"v": 2, "door": "shared", "service": "shared", "account": "reader", "auth": {"type": "none"},
                        "users": ["session", "job:reporter"], "upstream": "unix:/run/fixture/shared.sock",
                        "rows": [{"id": f"shared-{tool}", "methods": ["POST"], "path": {"exact": "/mcp"}, "tier": "free",
                                  "users": users, "rules": {"body": {"mcp": {"tools": [tool]}}}}
                                 for tool, users in (("look", ["session", "job:reporter"]), ("make", ["session"]))]})


def layered():
    """Free reads, and stricter rows for some of their paths."""
    return doors.parse({"v": 2, "door": "layered", "service": "layered", "account": "reader", "auth": {"type": "none"},
                        "users": ["session"], "upstream": "unix:/run/fixture/layered.sock",
                        "rows": [{"id": f"layered-{name}", "methods": ["GET"], "path": path, "tier": tier}
                                 for name, path, tier in (
                                     ("free", {"prefix": "/"}, "free"), ("exact", {"exact": "/members/"}, "touch"),
                                     ("words", {"prefix": "/", "contains": ["secret", "/keys", "a.b", "x-y~&+$("]},
                                      "window"))]})


@unittest.skipUnless(BIN.is_file() and os.access(BIN, os.X_OK), "fetch the pinned agentgateway binary to run the live hop")
class TestAgentgatewayLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(cls.enterClassContext(TmpDir()))
        # The temporary path keeps this fixture isolated and works without writes to /run.
        socket_path = cls.tmp / "upstream.sock"
        upstream = cls.enterClassContext(socketserver.ThreadingUnixStreamServer(str(socket_path), Upstream))
        plain_server = cls.enterClassContext(ThreadingHTTPServer(("127.0.0.1", 0), Upstream))
        tls_server = cls.enterClassContext(ThreadingHTTPServer(("127.0.0.1", 0), Upstream))
        cert, private = cls.tmp / "loopback.crt", cls.tmp / "loopback.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:named.example.invalid",
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-keyout", str(private), "-out", str(cert)], capture_output=True, check=True, timeout=3)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, private)
        tls_server.socket = tls.wrap_socket(tls_server.socket, server_side=True)
        cls.seen = []
        for server in (upstream, plain_server, tls_server):
            server.seen = cls.seen
            worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            worker.start()
            cls.addClassCleanup(worker.join, 2)
            cls.addClassCleanup(server.shutdown)
        raw = [reports_door({"type": "bearer", "credential": "bearer-seal"}),
               alternative("header", {"type": "header", "credential": "header-seal", "header": "X-Sample", "prefix": "Key "}),
               alternative("query", {"type": "query", "credential": "query-seal", "param": "key"}),
               alternative("public", {"type": "none"}), shapes(), shared(), layered()]
        cls.catalog = {door.name: replace(door, upstream=f"unix:{socket_path}") for door in raw}
        cls.catalog["header"] = doors.parse(dict(cls.catalog["header"].doc,
                                                upstream=f"https://127.0.0.1:{tls_server.server_address[1]}"))
        # Door files refuse loopback, so the fixture sets it after parsing.
        cls.tls_port = tls_server.server_address[1]
        cls.plain = f"127.0.0.1:{plain_server.server_address[1]}"
        none = {"type": "none"}
        cls.catalog["plain"] = replace(alternative("plain", none), upstream=f"http://{cls.plain}")
        for name in ("named", "misnamed"):
            cls.catalog[name] = replace(alternative(name, none), address="127.0.0.1",
                                        upstream=f"https://{name}.example.invalid:{cls.tls_port}")
        cls.key = signer()
        jwks = cls.tmp / "jwks.json"
        tokens.write_jwks(str(jwks), [cls.key.key.public_key()])
        for seal in ("bearer", "header", "query"):
            (cls.tmp / f"{seal}-seal").write_text(f"fixture-{seal}")
        cls.job = reporter()
        cls.job.routes["shapes"] = cls.job.routes["shared"] = {}
        cls.uid = cls.job.uid = os.getuid() or cls.job.uid
        cls.manifests = {cls.job.job_class: cls.job}
        idx = ManifestIndex(cls.manifests)
        cls.mint = Mint(cls.key, lambda: idx, catalog=lambda: cls.catalog, invocation_id=lambda _: None,
                        uid_of=lambda _: cls.uid, log=quiet_log())
        cls.port = free_port()
        cls.address = ("127.0.0.1", cls.port)
        cfg = gen.generate(cls.manifests, doors=cls.catalog, port=cls.port, jwks_path=str(jwks), creds_dir=str(cls.tmp),
                           readiness=f"unix:{cls.tmp / 'ready.sock'}")
        # Trust the ephemeral fixture certificate only in this test config.
        for route in cfg["routes"]:
            if route["name"] in ("header", "named", "misnamed"):
                route["backends"][0]["policies"]["backendTLS"]["root"] = str(cert)
        yaml = cls.tmp / "agw.yaml"
        yaml.write_text(gen.render(cfg))
        log = cls.enterClassContext((cls.tmp / "agw.log").open("wb"))
        proc = subprocess.Popen([BIN, "-f", yaml], cwd=cls.tmp, stdout=log, stderr=subprocess.STDOUT)

        def cleanup():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(2)

        cls.addClassCleanup(cleanup)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                with socket.create_connection(cls.address, timeout=0.1):
                    break
            except OSError:
                time.sleep(0.025)
        else:
            raise AssertionError((cls.tmp / "agw.log").read_text())
        options = {"peer_uid": lambda _: cls.uid} if os.getuid() == 0 else {"agw_uid": cls.uid}
        cls.gate = Gate(cls.key.keyset, cls.address, catalog=lambda: cls.catalog, index=lambda: idx,
                        operator_uid=lambda: cls.uid, log=quiet_log(), **options)

    def setUp(self):
        self.seen.clear()
        self.token = self.mint.mint_for(self.job, self.job.unit)

    def gateway(self, target, token=None, method="GET", headers=None):
        c = http.client.HTTPConnection(*self.address, timeout=3)
        try:
            out = {} if headers is None else dict(headers)
            if token is not None:
                out[paths.TOKEN_HEADER_NAME] = token
            c.request(method, target, headers=out)
            resp = c.getresponse()
            return resp.status, resp.read()
        finally:
            c.close()

    def test_job_crosses_both_checks_without_leaking_pass(self):
        status, _, data = gate_request(self.gate, "GET", "/reports/reports/q1?x=1", self.token,
                                       headers={"Authorization": "Bearer forged", context_header(): "forged"})
        self.assertEqual((status, data), (200, b"ok"))
        [(method, target, headers, body)] = self.seen
        self.assertEqual((method, target, body), ("GET", "/reports/q1?x=1", b""))
        self.assertEqual(headers["authorization"], "Bearer fixture-bearer")
        self.assertNotIn(paths.TOKEN_HEADER, headers)
        self.assertNotIn(self.token, headers.values())
        self.assertEqual(json.loads(base64.urlsafe_b64decode(headers[context_header()])),
                         self.job.tctx_for(self.job.unit)["reports"]["params"])

    def test_scope_subject_uid_unit_and_row_each_required_even_if_gate_absent(self):
        orig = tokens.verify(self.token, self.key.keyset())
        for patch, target, method in (
            ({"scope": "reports-extra"}, "/reports/reports", "GET"),
            ({"sub": tokens.sub_prefix() + "outsider"}, "/reports/reports", "GET"),
            ({"uid": self.uid + 1}, "/reports/reports", "GET"),
            ({"req_wl": "outsider.service"}, "/reports/reports", "GET"),
            ({"req_wl": self.job.test_unit}, "/reports/publish", "POST"),
            ({"tctx": {"reports": {"rows": ["reports-publish"], "params": {}}}}, "/reports/reports", "GET"),
            ({"drev": {"reports": "outdated"}}, "/reports/reports", "GET"),
        ):
            with self.subTest(claim=list(patch)):
                self.assertEqual(self.gateway(target, self.key.sign(dict(orig, **patch)), method)[0], 403)
        self.assertEqual(self.seen, [])

    def test_unknown_method_path_and_bad_signatures_never_reach_upstream(self):
        claims = tokens.verify(self.token, self.key.keyset())
        cases = [("/reports/reports-no", self.token, "GET", 403), ("/reports/reports", self.token, "POST", 403),
                 ("/reports/publish/extra", self.token, "POST", 403), ("/unknown/reports", self.token, "GET", 404),
                 ("/reports/reports", None, "GET", 401),
                 ("/reports/reports", signer().sign(claims), "GET", 401),
                 ("/reports/reports", self.key.sign(dict(claims, exp=0)), "GET", 401)]
        for target, token, method, status in cases:
            with self.subTest(target=target, method=method, status=status):
                self.assertEqual(self.gateway(target, token, method)[0], status)
        self.assertEqual(self.seen, [])

    def test_each_path_kind_admits_only_its_caller_method_row_and_path(self):
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        claims = tokens.verify(self.token, self.key.keyset())
        kinds = {"exact": (["/one"], ["/one/", "/one/x", "/on"]),
                 "prefix": (["/tree", "/tree/", "/tree/a/b"], ["/trees", "/tre", "/tree/../one", "/tree//a", "/tree/%2e"]),
                 "pattern": (["/sites/7/stats"], ["/sites/stats", "/sites//stats", "/sites/7/8/stats", "/sites/7/stats/",
                                                  "/sites/../stats", "/sites/%2f/stats", "/sites/7/other"])}
        for kind, (good, bad) in kinds.items():
            mine = f"shapes-{kind}-get"
            others = [row for row in claims["tctx"]["shapes"]["rows"] if row != mine]
            self.assertEqual(len(others), 2)
            one, rest = (self.key.sign(tokens.narrowed_claims(claims, ["shapes"], {"shapes": {"rows": rows}}, None))
                         for rows in ([mine], others))
            for path in good:
                with self.subTest(path=path):
                    target = f"/shapes{path}?x=1"
                    self.assertEqual(gate_request(self.gate, "GET", target, self.token)[0], 200)
                    self.assertEqual(self.gateway(target, one), (200, b"ok"))
                    self.assertEqual(self.gateway(target, session, "POST"), (200, b"ok"))
                    self.assertEqual([(m, t) for m, t, _, _ in self.seen],
                                     [(m, f"{path}?x=1") for m in ("GET", "GET", "POST")])
                    self.seen.clear()
                    for why, token, method in (("caller", session, "GET"), ("caller", self.token, "POST"),
                                               ("method", self.token, "PUT"), ("row", rest, "GET")):
                        self.assertEqual(self.gateway(target, token, method)[0], 403, why)
            for path in bad:
                with self.subTest(path=path):
                    self.assertEqual(self.gateway(f"/shapes{path}", self.token)[0], 403)
                    self.assertIn(gate_request(self.gate, "GET", f"/shapes{path}", self.token)[0], (400, 404))
            self.assertEqual(self.seen, [])

    def test_two_rows_on_one_path_both_reach_the_service(self):
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        for token, tool, want in ((session, "look", 200), (session, "make", 200), (self.token, "look", 200),
                                  (self.token, "make", 403), (session, "drop", 403)):
            with self.subTest(tool=tool, want=want):
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool}}).encode()
                self.assertEqual(gate_request(self.gate, "POST", "/shared/mcp", token, body=body,
                                              headers={"Content-Type": "application/json"})[0], want)
                self.assertEqual([seen[3] for seen in self.seen], [body] if want == 200 else [])
                self.seen.clear()

    def test_gateway_keeps_a_stricter_rows_paths_from_the_free_row(self):
        claims = tokens.verify(self.mint.handle_request(self.uid, {"op": "issue"})["token"], self.key.keyset())
        door = self.catalog["layered"]
        one = {row.id: self.key.sign(tokens.narrowed_claims(claims, ["layered"], {"layered": {"rows": [row.id]}}, None))
               for row in door.rows}
        for path, row_id in (
            ("/", "free"), ("/members", "free"), ("/monkeys", "free"), ("/aXb", "free"), ("/layered", "free"),
            ("/members/", "exact"), ("/secret", "words"), ("/x/mySECRETs/y", "words"), ("/keys", "words"),
            ("/x/Keysets", "words"), ("/a.b", "words"), ("/x-y~&+$(", "words"),
        ):
            self.assertEqual([row.id for row in door.rows_for("GET", path)], [f"layered-{row_id}"])
            for row, token in one.items():
                with self.subTest(path=path, row=row):
                    self.assertEqual(self.gateway(f"/layered{path}?q=secret", token)[0],
                                     200 if row == f"layered-{row_id}" else 403)

    def test_gateway_refuses_old_config_after_door_change(self):
        old = self.catalog["reports"]
        newer = reports_door({"type": "bearer", "credential": "different-seal"})
        self.catalog["reports"] = replace(newer, upstream=old.upstream)
        try:
            self.assertEqual(gate_request(self.gate, "GET", "/reports/reports", self.token)[0], 403)
            fresh = self.mint.mint_for(self.job, self.job.unit)
            status, headers, _ = gate_request(self.gate, "GET", "/reports/reports", fresh)
            self.assertEqual(status, 403)
            self.assertEqual(headers[paths.HOP_HEADER_NAME.lower()], "agentgateway")
        finally:
            self.catalog["reports"] = old
        self.assertEqual(self.seen, [])

    def test_header_query_and_no_credential_routes(self):
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        self.assertEqual(gate_request(self.gate, "GET", "/header/read", self.token)[0], 403)
        self.assertEqual(self.gateway("/header/read", self.token)[0], 403)
        self.assertEqual(self.seen, [])
        status, _, data = gate_request(self.gate, "GET", "/header/read", session, headers={"x-sample": "forged"})
        self.assertEqual((status, data), (200, b"ok"))
        self.assertEqual(self.seen[-1][1], "/read")
        self.assertEqual(self.seen[-1][2]["x-sample"], "Key fixture-header")
        self.assertEqual(self.gateway("/query/read?%6bey=wrong&key=also-wrong&limit=1", session), (200, b"ok"))
        self.assertEqual(parse_qs(urlsplit(self.seen[-1][1]).query), {"key": ["fixture-query"], "limit": ["1"]})
        self.assertEqual(self.gateway("/public/read", session), (200, b"ok"))
        self.assertNotIn("authorization", self.seen[-1][2])
        for _, _, headers, _ in self.seen:
            self.assertNotIn(paths.TOKEN_HEADER, headers)

    def test_fixed_address_keeps_the_name_for_tls_and_host(self):
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        self.assertEqual(self.gateway("/named/read", session), (200, b"ok"))
        self.assertEqual(self.seen.pop()[2]["host"], f"named.example.invalid:{self.tls_port}")
        self.assertEqual(self.gateway("/misnamed/read", session)[0], 503)
        self.assertEqual(self.seen, [])

    def test_plain_http_upstream(self):
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        self.assertEqual(self.gateway("/plain/read", session), (200, b"ok"))
        self.assertEqual(self.seen[0][2]["host"], self.plain)

    def test_raised_door_carries_a_50_mb_upload_to_a_socket_upstream(self):
        old = self.catalog["reports"]
        self.catalog["reports"] = replace(old, max_body=doors.MAX_BODY_CEILING)
        self.addCleanup(self.catalog.__setitem__, "reports", old)
        body = b"x" * 50_001_000
        status, _, data = gate_request(self.gate, "POST", "/reports/publish", self.token, body=body)
        self.assertEqual((status, data), (200, b"ok"))
        self.assertTrue(self.seen.pop()[3] == body)
