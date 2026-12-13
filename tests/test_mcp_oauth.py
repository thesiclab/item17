"""OAuth MCP enrolment, refresh and relay policy on offline loopback fixtures."""
import base64
from contextlib import contextmanager
from dataclasses import replace
import hashlib
from http.client import HTTPSConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

from agentgateway import gen, oauth_mcp as oauth, oauth_relay as relay
from common import config
from install import render
from tests.helpers import example_index


LOOPBACK = "127.0.0.1"
ISSUER = "https://mcp.example.com"
RESOURCE = ISSUER + "/mcp"
HOP = b"h" * 43
REDIRECT = f"http://{LOOPBACK}:18647/callback"


def doc(**oauth_keys):
    return {"schema": 1, "site": {"name": "example", "prefix": "host1"}, "mcp": {"servers": {
        "tracker": {"url": RESOURCE, "read_tools": ["list_tickets"],
                    "oauth": dict(issuer=ISSUER, port=15170) | oauth_keys}}}}


class ConfigAndRoute(unittest.TestCase):
    def test_defaults_and_explicit_endpoints(self):
        s = config.parse(doc(token=ISSUER + "/oauth/token?tenant=default"))
        self.assertEqual(s.data["mcp"]["servers"]["tracker"]["oauth"], {
            "issuer": ISSUER, "port": 15170, "resource": RESOURCE, "callback_port": 18647, "scope": "",
            "token": ISSUER + "/oauth/token?tenant=default"})

    def test_refusals(self):
        for change in ({"port": None}, {"port": True}, {"port": 65536}, {"port": 15100}, {"callback_port": 15170},
                       {"callback_port": 15100}, {"callback_port": "18647"}, {"issuer": "http://example.com"},
                       {"issuer": ISSUER + "?tenant=default"}, {"token": "https://user@example.com/token"},
                       {"register": ISSUER + "#fragment"}, {"resource": 2}, {"scope": "read\nwrite"}, {"other": 1}):
            with self.subTest(change=change), self.assertRaisesRegex(config.SiteError, "mcp.servers"):
                config.parse(doc(**change))
        for change in ({"credential": "static"}, {"create_tools": {"write": {}}},
                       {"url": f"http://{LOOPBACK}/mcp"}, {"oauth": True}):
            d = doc()
            d["mcp"]["servers"]["tracker"].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(config.SiteError, "mcp.servers.tracker.oauth"):
                config.parse(d)
        for change in ({}, {"port": 15171, "callback_port": 15170}):
            d = doc()
            d["mcp"]["servers"]["tracker-two"] = doc(**change)["mcp"]["servers"]["tracker"]
            with self.subTest(change=change), self.assertRaisesRegex(config.SiteError, "port"):
                config.parse(d)

    def test_gateway_uses_only_pinned_local_relay(self):
        ms = {m.job_class: replace(m, routes={"mcp": m.routes["mcp"]})
              for m in example_index().by_class.values() if "mcp" in m.routes}
        with config.using(config.parse(doc())):
            route, = gen.generate(ms, upstreams={"mcp-tracker": {"host": "mcp.example.com:443"}})["routes"]
            credentials = gen.required_credentials(ms)
            core_credentials = gen.core_credentials({})
            unit = render.render()["install/units/host1-oauth-mcp@.service"]
        b, = route["backends"]
        self.assertEqual(b["host"], LOOPBACK + ":15170")
        self.assertEqual(b["policies"]["backendTLS"], {"root": "/etc/host1/mcp-oauth/tracker.pem"})
        key = b["policies"]["backendAuth"]["key"]
        self.assertEqual(key["location"], {"header": {"name": "X-Host1-Hop"}})
        self.assertEqual(Path(key["value"]["file"]).name, "mcp-hop-tracker")
        self.assertEqual(route["policies"]["urlRewrite"]["path"], {"full": "/mcp"})
        self.assertIn('"tracker" in jwt.tctx.mcp.servers', route["policies"]["authorization"]["rules"][0]["require"])
        self.assertEqual(credentials, {"mcp-hop-tracker": {"classes": sorted(ms), "routes": ["mcp/tracker"]}})
        self.assertTrue({"oauth-tracker", "mcp-hop-tracker"} <= core_credentials)
        self.assertIn("User=host1-agw", unit)
        self.assertIn("LimitCORE=0", unit)


class OAuthChecks(unittest.TestCase):
    def test_callback_pkce_and_conflicting_authorization_query(self):
        v, c = oauth.pkce()
        self.assertRegex(v, r"^[a-zA-Z0-9_-]{43,128}$")
        self.assertEqual(hashlib.sha256(v.encode()).digest(), base64.urlsafe_b64decode(c + "="))
        self.assertNotEqual(v, oauth.pkce()[0])
        url = oauth.authorization_url(ISSUER + "/authorize?tenant=default", "client", REDIRECT,
                                      {"resource": RESOURCE, "scope": "read search"}, "expected", c)
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query["tenant"], ["default"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["code_challenge"], [c])
        self.assertEqual(query["redirect_uri"], [REDIRECT])
        self.assertEqual(query["resource"], [RESOURCE])
        self.assertEqual(query["scope"], ["read search"])
        with self.assertRaisesRegex(oauth.OAuthError, "conflicts"):
            oauth.authorization_url(ISSUER + "/authorize?state=other", "client", REDIRECT, {"resource": RESOURCE},
                                    "expected", c)
        for q in ("state=other&code=ok", "state=expected&state=expected&code=ok", "state=%FF&code=ok", "code=ok",
                  "state=expected&code=ok&iss=wrong", "state=expected&code=ok&code=another", "state=expected&error=denied",
                  "a=b&" * 16 + "state=expected"):
            with self.subTest(query=q), self.assertRaises(oauth.OAuthError):
                oauth.callback_code(q, "expected", ISSUER)
        self.assertEqual(oauth.callback_code("state=expected&code=ok", "expected", ISSUER), "ok")

    def test_registration_receipt(self):
        with patch.object(oauth, "_json_request", return_value={"client_id": "fake-client"}) as request:
            self.assertEqual(oauth.register(ISSUER + "/register", REDIRECT, "example"), "fake-client")
            sent = json.loads(request.call_args.args[1])
            self.assertEqual(sent["redirect_uris"], [REDIRECT])
            self.assertEqual(sent["token_endpoint_auth_method"], "none")
        for change in ({"client_id": None}, {"client_id": "line\nbreak"}, {"client_secret": "wrong"},
                       {"redirect_uris": ["https://example.com"]}, {"token_endpoint_auth_method": "client_secret_basic"},
                       {"grant_types": ["authorization_code"]}, {"response_types": ["token"]}):
            with self.subTest(change=change), patch.object(oauth, "_json_request", return_value={"client_id": "id"} | change):
                with self.assertRaisesRegex(oauth.OAuthError, "public client"):
                    oauth.register(ISSUER + "/register", REDIRECT, "example")

    def test_discovery_checks_issuer_and_pkce_and_respects_overrides(self):
        meta = {"issuer": ISSUER, "code_challenge_methods_supported": ["S256"],
                **{field: ISSUER + "/" + key for key, field in oauth.ENDPOINTS.items()}}
        explicit = {"issuer": ISSUER, "register": ISSUER + "/alt"}
        with patch.object(oauth, "_json_request", return_value=meta) as request:
            endpoints = oauth.discover(explicit)
            request.assert_called_once_with(ISSUER + "/.well-known/oauth-authorization-server")
        self.assertEqual(endpoints, {"authorize": ISSUER + "/authorize", "token": ISSUER + "/token",
                                     "register": ISSUER + "/alt"})
        with patch.object(oauth, "_json_request") as request:
            self.assertEqual(oauth.discover(explicit | endpoints), endpoints)
            request.assert_not_called()
        for change in ({"issuer": "https://example.com"}, {"code_challenge_methods_supported": ["plain"]},
                       {"token_endpoint": "http://example.com"}, {"authorization_endpoint": None}):
            with self.subTest(change=change), patch.object(oauth, "_json_request", return_value=meta | change):
                with self.assertRaises(oauth.OAuthError):
                    oauth.discover(explicit)

    def test_bad_token_answers_are_sanitized(self):
        good = {"access_token": "access", "refresh_token": "refresh", "expires_in": 3600, "token_type": "Bearer"}
        for change in ({"token_type": "secret"}, {"access_token": "secret\r\nInjected: yes"},
                       {"expires_in": True}, {"expires_in": 0}, {"refresh_token": None}):
            with self.subTest(change=change), patch.object(oauth, "_json_request", return_value=good | change):
                with self.assertRaisesRegex(oauth.OAuthError, "^invalid OAuth token answer$"):
                    oauth._exchange(ISSUER, {})

    def test_sealed_grant_binding_and_failed_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            key = oauth.AESGCM.generate_key(bit_length=256)
            store = oauth.GrantStore(directory, key, "host1/tracker")
            settings = {"issuer": ISSUER, "scope": "mcp", "resource": RESOURCE}
            g = oauth.Grant(ISSUER, RESOURCE, RESOURCE, "mcp", "id", {"token": ISSUER + "/token"}, "old-refresh")
            store.save(g)
            self.assertEqual(store.load(), g)
            self.assertNotIn(b"old-refresh", store.file.read_bytes())
            for wrong_key, identity in ((bytes(32), "host1/tracker"), (key, "host1/other")):
                with self.assertRaisesRegex(oauth.OAuthError, "could not be read"):
                    oauth.GrantStore(directory, wrong_key, identity).load()
            with self.assertRaisesRegex(oauth.OAuthError, "settings changed"):
                oauth.TokenManager(store, settings | {"scope": "other"}, RESOURCE)
            manager = oauth.TokenManager(store, settings, RESOURCE)
            with patch.object(oauth, "_exchange", return_value=("access", "rotated", 3600)) as exchange:
                with patch.object(store, "save", side_effect=oauth.OAuthError("could not save")):
                    with self.assertRaisesRegex(oauth.OAuthError, "could not save"):
                        manager.bearer()
                    # a failed refresh is not retried in that call; the next request tries again
                    with self.assertRaisesRegex(oauth.OAuthError, "could not save"):
                        manager.bearer()
                self.assertEqual(exchange.call_count, 2)
            self.assertEqual(store.load().refresh_token, "old-refresh")
            lock = oauth.lock_grant(directory)
            try:
                with self.assertRaisesRegex(oauth.OAuthError, "grant is in use"):
                    oauth.lock_grant(directory)
            finally:
                os.close(lock)


@contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


class FakeUpstream(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.received.append((self.path, self.headers, body))
        status, headers, answer = self.server.answer(self.path, body)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(answer)


def json_reply(id, result):
    return json.dumps({"jsonrpc": "2.0", "id": id, "result": result}).encode()


INIT = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {"sampling": {}}, "_meta": {"x": 1},
                   "clientInfo": {"name": "job", "version": "1"}}}
TOOLS = [{"name": "search", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
         {"name": "write", "inputSchema": {"type": "object"}}]


class RelayChecks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.cert = self.directory / "cert.pem"
        with patch.object(oauth, "_credential", side_effect=lambda path, name, make: oauth._write(path, make()) or path.read_bytes()):
            oauth._local_tls(self.directory, self.cert)
        self.tls = ssl.create_default_context(cafile=str(self.cert))
        self.server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_tls.load_cert_chain(self.cert, self.directory / "tls-key")

    def test_enrolment_registers_and_exchanges_code_after_callback(self):
        provider = ThreadingHTTPServer((LOOPBACK, 0), FakeUpstream)
        provider.socket = self.server_tls.wrap_socket(provider.socket, server_side=True)
        provider.received = []
        def answer(path, _body):
            if path == "/register":
                return 201, {}, b'{"client_id":"fake-client","token_endpoint_auth_method":"none"}'
            return 200, {}, b'{"access_token":"fake-access","refresh_token":"fake-refresh","expires_in":3600,"token_type":"Bearer"}'
        provider.answer = answer
        with socket.socket() as free:
            free.bind((LOOPBACK, 0))
            callback_port = free.getsockname()[1]
        callback = f"http://{LOOPBACK}:{callback_port}{oauth.CALLBACK_PATH}"
        browser_results = []
        shown = []
        finished = threading.Event()
        def browser(url):
            shown.append(parse_qs(urlsplit(url).query))
            def visit():
                opener = build_opener(ProxyHandler({}))
                for state in ("wrong", shown[0]["state"][0]):
                    try:
                        with opener.open(f"{callback}?code=fake-code&state={state}", timeout=2) as res:
                            browser_results.append(res.status)
                    except oauth.HTTPError as exc:
                        browser_results.append(exc.code)
                        exc.close()
                finished.set()
            thread = threading.Thread(target=visit)
            thread.start()
            self.addCleanup(thread.join)
        def credential(path, name, make):
            data = make()
            path.write_bytes(data)
            return data
        with serving(provider) as port:
            origin = f"https://{LOOPBACK}:{port}"
            d = doc(issuer=origin, authorize=origin + "/authorize", register=origin + "/register", token=origin + "/token",
                    callback_port=callback_port)
            etc, credstore = self.directory / "etc", self.directory / "creds"
            with (config.using(config.parse(d)), patch.object(oauth.paths, "OAUTH_ETC", etc, create=True),
                  patch.object(oauth.paths, "OAUTH_CREDSTORE", credstore, create=True),
                  patch.object(oauth.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())),
                  patch.object(oauth, "_credential", side_effect=credential),
                  patch.object(oauth, "DIRECT", build_opener(ProxyHandler({}), HTTPSHandler(context=self.tls)))):
                oauth.enroll("tracker", browser)
                self.assertTrue(finished.wait(3))
        self.assertEqual(browser_results, [400, 200])
        reg, exchange = provider.received
        self.assertEqual(json.loads(reg[2])["redirect_uris"], [callback])
        fields = parse_qs(exchange[2].decode())
        self.assertEqual(fields["code"], ["fake-code"])
        self.assertEqual(fields["client_id"], ["fake-client"])
        self.assertEqual(fields["redirect_uri"], [callback])
        self.assertEqual(fields["resource"], [RESOURCE])
        self.assertEqual(hashlib.sha256(fields["code_verifier"][0].encode()).digest(),
                         base64.urlsafe_b64decode(shown[0]["code_challenge"][0] + "="))
        state = credstore / "oauth-tracker"
        grant = oauth.GrantStore(state / "state", (state / "wrap").read_bytes(), "host1/tracker").load()
        self.assertEqual(grant.refresh_token, "fake-refresh")
        self.assertEqual(grant.endpoints["token"], origin + "/token")

    @contextmanager
    def pipeline(self, *, uid=None, answer=None):
        upstream = ThreadingHTTPServer((LOOPBACK, 0), FakeUpstream)
        upstream.socket = self.server_tls.wrap_socket(upstream.socket, server_side=True)
        upstream.received = []
        def normal(path, raw):
            if path == "/token":
                return 200, {}, b'{"access_token":"fake-access","refresh_token":"rotated","expires_in":3600,"token_type":"Bearer"}'
            # A token arriving upstream must already have its rotation committed.
            if store.load().refresh_token != "rotated":
                return 500, {}, b"rotation was not saved"
            request = json.loads(raw)
            if request["method"] == "initialize":
                data = json_reply(request["id"], {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}, "x": 1},
                                                  "serverInfo": {"name": "fake", "version": "1"}})
                return 200, {"Content-Type": "application/json", "Mcp-Session-Id": "server-session",
                             "Set-Cookie": "hidden"}, data
            if answer:
                return answer(raw)
            if request["method"] == "notifications/initialized":
                return 202, {}, b""
            if request["method"] == "tools/list":
                return 200, {"Content-Type": "application/json"}, json_reply(request["id"], {"tools": TOOLS})
            return 200, {"Content-Type": "application/json"}, json_reply(request["id"], {"content": []})
        upstream.answer = normal
        opener = build_opener(ProxyHandler({}), oauth.NoRedirect(), HTTPSHandler(context=self.tls))
        with serving(upstream) as port, patch.object(oauth, "DIRECT", opener), config.using(config.parse(doc())):
            origin = f"https://{LOOPBACK}:{port}"
            store = oauth.GrantStore(self.directory, bytes(32), "example/tracker")
            store.save(oauth.Grant(origin, origin + "/mcp", origin + "/mcp", "", "id", {"token": origin + "/token"}, "old"))
            manager = oauth.TokenManager(store, {"issuer": origin, "scope": "", "resource": origin + "/mcp"}, origin + "/mcp")
            transport = relay.Relay(origin + "/mcp", ["search"], HOP, manager, opener=opener)
            with serving(relay.Server(0, transport, self.server_tls, os.getuid() if uid is None else uid)) as endpoint:
                yield endpoint, upstream.received, store

    def session(self, endpoint):
        status, headers, _ = self.call(endpoint, INIT)
        self.assertEqual(status, 200)
        return {"Mcp-Session-Id": headers["Mcp-Session-Id"], "Mcp-Protocol-Version": "2025-03-26"}

    def call(self, endpoint, obj, headers=None, *, path="/mcp", method="POST"):
        conn = HTTPSConnection(LOOPBACK, endpoint, timeout=3, context=self.tls)
        try:
            conn.request(method, path, obj if isinstance(obj, bytes) else json.dumps(obj).encode(),
                         {"X-Host1-Hop": HOP.decode(), "Content-Type": "application/json"} | (headers or {}))
            response = conn.getresponse()
            return response.status, response.headers, response.read()
        finally:
            conn.close()

    def test_rotation_and_session_translation_and_no_client_headers(self):
        with self.pipeline() as (endpoint, received, store):
            status, headers, body = self.call(endpoint, INIT, {"Authorization": "fake-client-token",
                                                               "X-Job-Header": "private", "Cookie": "hidden"})
            local = headers["Mcp-Session-Id"]
            self.assertEqual(status, 200)
            self.assertIsNotNone(local)
            self.assertNotEqual(local, "server-session")
            self.assertNotIn("Set-Cookie", headers)
            self.assertEqual(json.loads(body)["result"]["capabilities"], {"tools": {}})
            s = {"Mcp-Session-Id": local, "Mcp-Protocol-Version": "2025-03-26"}
            note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            self.assertEqual(self.call(endpoint, note, s | {"Mcp-Protocol-Version": "2024-01-01"})[0], 400)
            self.assertEqual(self.call(endpoint, note, s)[0], 202)
            call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search"}}
            self.assertEqual(self.call(endpoint, call, s)[0], 403)     # not advertised yet
            status, _, body = self.call(endpoint, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, s)
            self.assertEqual([t["name"] for t in json.loads(body)["result"]["tools"]], ["search"])
            self.assertEqual(self.call(endpoint, call, s)[0], 200)
            write = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "write"}}
            self.assertEqual(self.call(endpoint, write, s)[0], 403)
            self.assertEqual(self.call(endpoint, {"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
                                       {"Mcp-Session-Id": "server-session"})[0], 404)
        self.assertEqual(store.load().refresh_token, "rotated")
        token, init, notify, listing, tool = received
        self.assertEqual(json.loads(init[2])["params"], {"protocolVersion": "2025-03-26", "capabilities": {},
                                                         "clientInfo": {"name": "job", "version": "1"}})
        self.assertEqual(token[0], "/token")
        self.assertEqual(parse_qs(token[2].decode())["refresh_token"], ["old"])
        self.assertEqual(init[1]["Authorization"], "Bearer fake-access")
        for header in ("X-Job-Header", "Cookie", "X-Host1-Hop", "Mcp-Session-Id"):
            self.assertNotIn(header, init[1])
        self.assertEqual(notify[1]["Mcp-Protocol-Version"], "2025-03-26")
        self.assertEqual(tool[1]["Mcp-Session-Id"], "server-session")

    def test_request_refusals_do_not_refresh_or_forward(self):
        base = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        with self.pipeline() as (endpoint, received, _):
            for status, body, headers in (
                (403, b"", {"X-Host1-Hop": "wrong"}), (403, b"", {"X-Host1-Hop": ""}),
                (403, base | {"method": "ping"}, {}), (403, base | {"method": "resources/list"}, {}),
                (400, base | {"method": "tools/call", "params": {"name": "write"}}, {}),   # no session
                (400, base, {}),
                (400, base | {"method": "tools/call", "params": {"name": "search", "arguments": []}}, {}),
                (400, base | {"method": "tools/call"}, {}), (400, base | {"extra": "data"}, {}),
                (400, base | {"method": "notifications/initialized"}, {}), (400, [base], {}),
                (400, b'{"jsonrpc":"2.0","method":"tools/list","method":"initialize","id":1}', {}),
                (400, b"", {"Mcp-Session-Id": "has space"}), (400, b"", {"Content-Encoding": "gzip"}),
                (400, b"", {"Content-Length": "invalid"}), (400, b"", {"Transfer-Encoding": "chunked"}),
                (415, b"", {"Content-Type": "text/plain"}), (413, b"", {"Content-Length": str(relay.REQUEST_CAP + 1)}),
            ):
                with self.subTest(status=status, headers=headers):
                    self.assertEqual(self.call(endpoint, body, headers)[0], status)
            self.assertEqual(self.call(endpoint, b"", path="/mcp?query=x")[0], 404)
            self.assertEqual(self.call(endpoint, b"", method="GET")[0], 501)
            self.assertEqual(received, [])

    def test_connecting_uid_is_required_even_with_hop(self):
        with self.pipeline(uid=os.getuid() + 1) as (endpoint, received, _):
            with self.assertRaises((ConnectionResetError, ssl.SSLError, RemoteDisconnected)):
                self.call(endpoint, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(received, [])

    def test_sse_ends_at_matching_reply(self):
        data = b": keepalive\r\n\r\ndata: " + json_reply(1, {"tools": TOOLS, "secretField": 1}) + b"\r\n\r\n"
        def answer(_raw):
            return 200, {"Content-Type": "text/event-stream"}, data + b"data: unrelated\n\n"
        with self.pipeline(answer=answer) as (endpoint, _, _):
            s = self.session(endpoint)
            status, headers, body = self.call(endpoint, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, s)
        self.assertEqual((status, headers.get_content_type()), (200, "application/json"))
        self.assertEqual(json.loads(body), {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
            {"name": "search", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}})

    def test_upstream_errors_are_one_fixed_line(self):
        def answer(raw):
            rid = json.loads(raw)["id"]
            if json.loads(raw)["method"] == "tools/list":
                return 200, {"Content-Type": "application/json"}, json_reply(rid, {"tools": TOOLS})
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"jsonrpc": "2.0", "id": rid, "error": {"code": 1, "message": "secret detail"}}).encode()
        with self.pipeline(answer=answer) as (endpoint, _, _):
            s = self.session(endpoint)
            self.call(endpoint, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, s)
            _, _, body = self.call(endpoint, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                              "params": {"name": "search"}}, s)
        self.assertEqual(json.loads(body)["error"], {"code": -32603, "message": "upstream request failed"})

    def test_no_read_tools_listed_means_the_hints_and_names_decide(self):
        for name, hints, ok in (("get_report", {}, True), ("list_items", {}, True), ("create_get", {}, False),
                                ("delete_x", {"readOnlyHint": True}, False), ("delete_x", {"readOnlyHint": True,
                                "destructiveHint": False}, True), ("search", {"readOnlyHint": False}, False),
                                ("update_report", {}, False)):
            with self.subTest(name=name, hints=hints):
                self.assertEqual(relay.read_only_tool(name, hints), ok)

    def test_upstream_response_refusals(self):
        for status, hdrs, body in (
            (302, {"Location": "/elsewhere"}, b"must not redirect"),
            (401, {}, b"secret upstream error"), (200, {"Content-Type": "text/plain"}, b"no"),
            (200, {"Content-Type": "application/json", "Mcp-Session-Id": "wrong id"}, json_reply(1, {})),
            (200, {"Content-Type": "application/json", "Content-Length": "9999"}, b""),
            (200, {"Content-Type": "application/json"}, b"x" * 513),
            (200, {"Content-Type": "text/event-stream"}, b"x" * 513),
        ):
            with self.subTest(status=status, hdrs=hdrs), patch.object(relay, "RESPONSE_CAP", 512):
                with self.pipeline(answer=lambda _raw: (status, hdrs, body)) as (endpoint, received, _):
                    s = self.session(endpoint)
                    actual, _, raw = self.call(endpoint, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, s)
                self.assertEqual((actual, raw), (401 if status == 401 else 502, b""))
                self.assertEqual([path for path, _, _ in received], ["/token", "/mcp", "/mcp"])


if __name__ == "__main__":
    unittest.main()
