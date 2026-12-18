"""Generated agentgateway config against the REAL pinned binary (vendor/, v1.7.0).

Fake JWKS (fresh Ed25519 key), fake credential files, a fake upstream on 127.0.0.1 that echoes what
it received. Proves: valid JWT passes and the upstream sees the file credential but not the token;
absent / bad signature / expired / wrong aud / route not in scope / class not granted are refused;
Anthropic uses either gateway-owned auth or unchanged pass-through, with separate subject grants;
fetch enforces the tctx host list and goes to the static fetch shim; per-class rate limit.
"""

import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentgateway import gen
from common import config, tokens
from tests.helpers import ROOT, example_index

BIN = os.path.join(ROOT, "vendor", "agentgateway-v1.7.0", "agentgateway-linux-amd64")
HAVE_BIN = os.path.isfile(BIN) and os.access(BIN, os.X_OK)
SKIP_MSG = f"agentgateway binary not found at {BIN}; run tools/fetch-agentgateway.sh"

FAKE_CREDS = {"telegram-bot-token": "111:FAKE-tg", "tracker-mcp-acme": "FAKE-tracker",
              "claude-token": "FAKE-managed-anthropic"}


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo(BaseHTTPRequestHandler):
    seen: list = []

    def _any(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        rec = {"method": self.command, "path": self.path,
               "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
        Echo.seen.append(rec)
        out = json.dumps(rec).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_HEAD = _any

    def log_message(self, *a):
        pass


class Agw:
    """Run the binary in a tmp dir; always killed in stop()."""

    def __init__(self, cfg: dict, workdir: str):
        self.dir = workdir
        self.path = os.path.join(workdir, "agw.yaml")
        with open(self.path, "w") as f:
            f.write(gen.render(cfg))
        self.port = cfg["gateways"][config.site().prefix]["port"]
        self.proc = None
        self.logf = None
        self.log = os.path.join(workdir, "agw.log")

    def validate(self) -> subprocess.CompletedProcess:
        return subprocess.run([BIN, "-f", self.path, "--validate-only"], capture_output=True, text=True,
                              timeout=30, cwd=self.dir)

    def start(self):
        self.logf = open(self.log, "w")
        self.proc = subprocess.Popen([BIN, "-f", self.path], cwd=self.dir, stdout=self.logf,
                                     stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                with open(self.log) as f:
                    raise RuntimeError("agentgateway exited: " + f.read()[-2000:])
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        self.stop()
        raise RuntimeError("agentgateway did not listen")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait(5)
        if self.logf:
            self.logf.close()
            self.logf = None


def req(port, path, method="POST", headers=None, body=b"{}"):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body if method not in ("GET", "HEAD") else None,
                               method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            data = resp.read()
            return resp.status, (json.loads(data) if data[:1] == b"{" else data)
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@unittest.skipUnless(HAVE_BIN, SKIP_MSG)
class TestAgentgatewayLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tbxfw-agw-")
        cls.key = tokens.generate_key()
        cls.signer = tokens.Signer(cls.key)
        jwks = os.path.join(cls.tmp, "jwks.json")
        tokens.write_jwks(jwks, [cls.key.public_key()])
        creds = os.path.join(cls.tmp, "creds")
        os.mkdir(creds, 0o700)
        for k, v in FAKE_CREDS.items():
            with open(os.path.join(creds, k), "w") as f:
                f.write(v)
        cls.up = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        uh = f"127.0.0.1:{cls.up.server_address[1]}"
        ups = {r: {"host": uh, "tls": False} for r in ("anthropic", "telegram", "adapt", "mcp-tracker")}
        ups["fetch"] = {"host": uh, "tls": False}  # stands in for adapt/fetch_shim.py
        from tests.test_agentgateway_gen import with_document_class
        cls.manifests = with_document_class(example_index().by_class)   # "notes" may sendDocument, scores may not
        from manifest import schema
        digest = cls.manifests["digest"]
        m = schema.parse({k: v for k, v in digest.raw.items() if k != "credentials"} |
                         {"class": "managed-report", "uid": digest.uid + 78})
        cls.manifests[m.job_class] = m
        cfg = gen.generate(cls.manifests, port=free_port(), jwks_path=jwks, creds_dir=creds,
                           readiness="unix:" + os.path.join(cls.tmp, "ready.sock"), upstreams=ups)
        cls.agw = Agw(cfg, cls.tmp)
        v = cls.agw.validate()
        if v.returncode != 0:
            raise RuntimeError("validate failed: " + v.stdout + v.stderr)
        cls.validate_out = v.stdout + v.stderr
        cls.agw.start()
        cls.port = cls.agw.port

    @classmethod
    def tearDownClass(cls):
        cls.agw.stop()
        cls.up.shutdown()
        cls.up.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def tok(self, cls_="scores", scope=None, tctx=None, aud=None, exp_delta=None, signer=None):
        m = self.manifests[cls_]
        c = tokens.build_claims(tokens.MintRequest(cls_, m.unit, m.uid, scope if scope is not None else m.scope,
                                                   tctx if tctx is not None else m.tctx()))
        if aud:
            c["aud"] = aud
        if exp_delta is not None:
            c["iat"] = int(time.time()) - 3600
            c["exp"] = int(time.time()) + exp_delta
        return (signer or self.signer).sign(c)

    def setUp(self):
        Echo.seen.clear()

    # ---------------------------------------------------------------- validity

    def test_validate_only_passes(self):
        self.assertIn("valid", self.validate_out.lower())

    def test_valid_token_passes_with_file_credential_and_token_stripped(self):
        st, body = req(self.port, "/telegram/sendMessage", headers={"x-tbx-token": self.tok()},
                       body=b'{"chat_id":"-1001234567890","text":"ok"}')
        self.assertEqual(st, 200, body)
        self.assertEqual(body["path"], "/telegram/sendMessage")
        self.assertEqual(body["headers"].get("x-telegram-bot-token"), FAKE_CREDS["telegram-bot-token"])
        self.assertNotIn("x-tbx-token", body["headers"])

    def test_absent_token_refused(self):
        st, _ = req(self.port, "/telegram/sendMessage")
        self.assertEqual(st, 401)
        self.assertEqual(Echo.seen, [])

    def test_bad_signature_refused(self):
        st, _ = req(self.port, "/telegram/sendMessage",
                    headers={"x-tbx-token": self.tok(signer=tokens.Signer(tokens.generate_key()))})
        self.assertEqual(st, 401)
        head, payload, sig = self.tok().split(".")
        st, _ = req(self.port, "/telegram/sendMessage", headers={"x-tbx-token": f"{head}.{payload}.{sig[::-1]}"})
        self.assertEqual(st, 401)
        self.assertEqual(Echo.seen, [])

    def test_expired_refused(self):
        st, _ = req(self.port, "/telegram/sendMessage", headers={"x-tbx-token": self.tok(exp_delta=-120)})
        self.assertEqual(st, 401)

    def test_wrong_aud_refused(self):
        st, _ = req(self.port, "/telegram/sendMessage", headers={"x-tbx-token": self.tok(aud="someone-else")})
        self.assertEqual(st, 401)

    def test_token_in_authorization_header_not_accepted(self):
        st, _ = req(self.port, "/telegram/sendMessage", headers={"Authorization": "Bearer " + self.tok()})
        self.assertEqual(st, 401)

    def test_route_not_in_scope_refused(self):
        st, _ = req(self.port, "/telegram/sendMessage", headers={"x-tbx-token": self.tok(scope=["fetch"])})
        self.assertEqual(st, 403)
        self.assertEqual(Echo.seen, [])

    def test_class_not_granted_refused_even_with_scope(self):
        # digest's manifest has no telegram route; a token claiming it anyway fails the sub check
        st, _ = req(self.port, "/telegram/sendMessage",
                    headers={"x-tbx-token": self.tok("digest", scope=["telegram"])})
        self.assertEqual(st, 403)

    def test_verb_not_granted(self):
        # the sendDocument route exists (class "notes" lists the verb); scores, a sendMessage-only class with the
        # telegram scope, is refused on it by the class check, not by a missing route (C54)
        st, body = req(self.port, "/telegram/sendDocument", headers={"x-tbx-token": self.tok("notes")})
        self.assertEqual(st, 200, body)
        Echo.seen.clear()
        st, _ = req(self.port, "/telegram/sendDocument", headers={"x-tbx-token": self.tok()})
        self.assertEqual(st, 403)
        self.assertEqual(Echo.seen, [])

    def test_unknown_path_and_method(self):
        st, _ = req(self.port, "/telegram/setWebhook", headers={"x-tbx-token": self.tok()})
        self.assertEqual(st, 404)
        st, _ = req(self.port, "/telegram/sendMessage", method="GET", headers={"x-tbx-token": self.tok()})
        self.assertEqual(st, 404)

    # ---------------------------------------------------------------- anthropic pass-through

    def test_anthropic_passthrough_unchanged(self):
        auth = "Bearer FAKE-oauth-held-by-claude"
        beta = "oauth-2025-04-20,claude-code-20250219"
        st, body = req(self.port, "/anthropic/v1/messages?beta=true",
                       headers={"x-tbx-token": self.tok("digest"), "Authorization": auth,
                                "anthropic-beta": beta, "anthropic-version": "2023-06-01"},
                       body=b'{"model":"x","messages":[]}')
        self.assertEqual(st, 200, body)
        self.assertEqual(body["path"], "/v1/messages?beta=true")
        h = body["headers"]
        self.assertEqual(h.get("authorization"), auth)
        self.assertEqual(h.get("anthropic-beta"), beta)
        self.assertNotIn("x-api-key", h)
        self.assertNotIn("x-tbx-token", h)
        for v in FAKE_CREDS.values():
            self.assertNotIn(v, json.dumps(h))

    def test_anthropic_managed_auth_uses_gateway_credential_for_only_its_classes(self):
        path = "/anthropic/_gateway/v1/messages"
        st, body = req(self.port, path + "?beta=true", headers={"x-tbx-token": self.tok("managed-report")})
        self.assertEqual(st, 200, body)
        self.assertEqual(body["path"], "/v1/messages?beta=true")
        self.assertEqual(body["headers"]["authorization"], "Bearer " + FAKE_CREDS["claude-token"])
        for cls, wrong_path in (("digest", path), ("managed-report", "/anthropic/v1/messages")):
            st, _ = req(self.port, wrong_path, headers={"x-tbx-token": self.tok(cls)})
            self.assertEqual(st, 403)

    def test_anthropic_count_tokens_and_other_paths(self):
        hdr = {"x-tbx-token": self.tok("digest"), "Authorization": "Bearer x"}
        st, body = req(self.port, "/anthropic/v1/messages/count_tokens", headers=hdr)
        self.assertEqual((st, body["path"]), (200, "/v1/messages/count_tokens"))
        for p in ("/anthropic/v1/files", "/anthropic/v1/messages/batches", "/anthropic/v1/models"):
            st, _ = req(self.port, p, headers=hdr)
            self.assertEqual(st, 404, p)

    def test_anthropic_refused_for_scores(self):
        st, _ = req(self.port, "/anthropic/v1/messages", headers={"x-tbx-token": self.tok()})
        self.assertEqual(st, 403)

    # ---------------------------------------------------------------- other routes

    def test_mcp_server_credential(self):
        t = self.tok("digest")
        st, b = req(self.port, "/mcp/tracker", headers={"x-tbx-token": t},
                    body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
        self.assertEqual((st, b["path"], b["headers"]["authorization"]), (200, "/mcp", "Bearer FAKE-tracker"))
        st, _ = req(self.port, "/mcp/tracker", method="GET", headers={"x-tbx-token": t})
        self.assertEqual(st, 404)
        st, _ = req(self.port, "/mcp/tracker", headers={"x-tbx-token": self.tok()},
                    body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
        self.assertEqual(st, 403)

    def test_fetch_host_list(self):
        t = self.tok(tctx={"fetch": {"hosts": ["localhost"], "max_bytes": 1000}, "telegram": {}})
        st, b = req(self.port, "/fetch/scores/today?x=1", method="GET",
                    headers={"x-tbx-token": t, "x-tbx-fetch-host": "localhost"})
        self.assertEqual((st, b["path"]), (200, "/scores/today?x=1"))
        st, _ = req(self.port, "/fetch/x", method="GET",
                    headers={"x-tbx-token": t, "x-tbx-fetch-host": "evil.example"})
        self.assertEqual(st, 403)
        st, _ = req(self.port, "/fetch/x", method="GET", headers={"x-tbx-token": t})
        self.assertEqual(st, 403)
        st, _ = req(self.port, "/fetch/x", method="POST", headers={"x-tbx-token": t, "x-tbx-fetch-host": "localhost"})
        self.assertEqual(st, 404)

    def test_rate_limit_per_class(self):
        # gw-probe: requests_per_minute = 5 in its manifest
        t = self.tok("gw-probe")
        codes = [req(self.port, "/telegram/sendMessage", headers={"x-tbx-token": t})[0] for _ in range(7)]
        self.assertEqual(codes[:5], [200] * 5, codes)
        self.assertEqual(codes[5:], [429, 429], codes)
        # another class has its own bucket
        self.assertEqual(req(self.port, "/telegram/sendMessage", headers={"x-tbx-token": self.tok()})[0], 200)


@unittest.skipUnless(HAVE_BIN, SKIP_MSG)
class TestAgentgatewayFetchStatic(unittest.TestCase):
    """Finding B: the production fetch route is a static backend (the fetch shim on 127.0.0.1:15130),
    never a dynamic target, and the config still validates on the real binary."""

    def test_fetch_backend_static_and_validates(self):
        tmp = tempfile.mkdtemp(prefix="tbxfw-agw-")
        try:
            key = tokens.generate_key()
            tokens.write_jwks(os.path.join(tmp, "jwks.json"), [key.public_key()])
            for k, v in FAKE_CREDS.items():
                with open(os.path.join(tmp, k), "w") as f:
                    f.write(v)
            cfg = gen.generate(example_index().by_class, port=free_port(), jwks_path=os.path.join(tmp, "jwks.json"),
                               creds_dir=tmp, readiness="off")
            fetch = [r for r in cfg["routes"] if r["name"] == "fetch"][0]
            self.assertEqual(fetch["backends"], [{"host": "127.0.0.1:15130"}])
            self.assertNotIn("backend", cfg["config"])
            v = Agw(cfg, tmp).validate()
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
