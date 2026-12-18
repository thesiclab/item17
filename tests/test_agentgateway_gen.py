"""Offline checks of the generated agentgateway config structure (no binary needed)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from agentgateway import gen
from common import config
from common.httpmini import Request
from gate import verbs
from manifest import generate, schema
from tests.helpers import EXAMPLES, ROOT, example_index


def with_document_class(ms: dict) -> dict:
    """The example classes plus "notes": a copy of scores whose telegram verbs add sendDocument."""
    import copy
    import dataclasses
    scores = ms["scores"]
    routes = copy.deepcopy(scores.routes)
    routes["telegram"]["verbs"] = ["sendMessage", "sendDocument"]
    return dict(ms, notes=dataclasses.replace(scores, job_class="notes", uid=scores.uid + 77, routes=routes))


class TestGenerate(unittest.TestCase):
    def setUp(self):
        self.ms = example_index().by_class
        self.cfg = gen.generate(self.ms, creds_dir="/run/credentials/tbx-agentgateway.service")
        self.routes = {r["name"]: r for r in self.cfg["routes"]}

    def test_top_level(self):
        c = self.cfg["config"]
        self.assertEqual(c["adminAddr"], "off")
        self.assertEqual(c["statsAddr"], "off")
        self.assertTrue(c["readinessAddr"].startswith("unix:"))
        self.assertEqual(c["session"], {"key": "disabled"})
        self.assertNotIn("backend", c)  # allowDynamicLoopback stays at its default (false)
        self.assertEqual(self.cfg["gateways"], {"tbx": {"port": 15100, "bindAddress": "127.0.0.1"}})
        self.assertNotIn("binds", self.cfg)  # deprecated form not used

    def test_route_set(self):
        self.assertEqual(set(self.routes), {
            "anthropic-v1-messages", "anthropic-v1-messages-count_tokens", "telegram-sendMessage",
            "mcp-tracker", "fetch"})

    def test_every_route_has_strict_jwt_authz_and_ratelimit(self):
        for name, r in self.routes.items():
            p = r["policies"]
            j = p["jwtAuth"]
            self.assertEqual(j["mode"], "strict", name)
            self.assertEqual(j["location"], {"header": {"name": "x-tbx-token"}}, name)
            self.assertEqual((j["issuer"], j["audiences"]), ("tbx-mint/tbx", ["tbx-gw"]), name)
            self.assertIn("file", j["jwks"])
            self.assertNotIn("preserveToken", j)
            rule = p["authorization"]["rules"][0]["require"]
            self.assertIn("jwt.scope.matches", rule)
            self.assertIn("jwt.sub in [", rule)
            self.assertEqual(p["localRateLimit"]["conditional"][-1]["maxTokens"], 1)
            self.assertNotIn("condition", p["localRateLimit"]["conditional"][-1])
            for e in p["localRateLimit"]["conditional"]:
                self.assertEqual((e["key"], e["type"]), ("jwt.sub", "requests"))

    def test_send_document_route_only_for_classes_that_list_it(self):
        # one class with sendDocument, one without: the route exists, and only the first is on its jwt.sub list (C54)
        ms = with_document_class(self.ms)
        routes = {r["name"]: r for r in gen.generate(ms, creds_dir="/run/c")["routes"]}
        doc = routes["telegram-sendDocument"]["policies"]["authorization"]["rules"][0]["require"]
        msg = routes["telegram-sendMessage"]["policies"]["authorization"]["rules"][0]["require"]
        self.assertIn('jwt.sub in ["spiffe://tbx/job/notes"]', doc)
        self.assertNotIn("spiffe://tbx/job/scores", doc)
        self.assertIn('"spiffe://tbx/job/notes"', msg)
        self.assertIn('"spiffe://tbx/job/scores"', msg)

    def test_anthropic_has_no_backend_auth(self):
        for n in ("anthropic-v1-messages", "anthropic-v1-messages-count_tokens"):
            r = self.routes[n]
            self.assertEqual(r["matches"][0]["method"], "POST")
            b = r["backends"][0]
            self.assertEqual(b["host"], "api.anthropic.com:443")
            self.assertEqual(b["policies"], {"backendTLS": {}})
            self.assertNotIn("backendAuth", r["policies"])
            self.assertIn('"spiffe://tbx/job/digest"', r["policies"]["authorization"]["rules"][0]["require"])
            self.assertNotIn("scores", r["policies"]["authorization"]["rules"][0]["require"])

    def test_anthropic_gateway_auth_is_separate_from_legacy_classes(self):
        digest = self.ms["digest"]
        data = dict(digest.raw, uid=config.site().uid_max)
        data["class"] = "managed-report"
        del data["credentials"]
        managed = schema.parse(data)
        m = gen.generate({digest.job_class: digest, managed.job_class: managed}, creds_dir="/run/c")
        routes = {r["name"]: r for r in m["routes"]}
        for verb in ("messages", "messages-count_tokens"):
            legacy_route = routes[f"anthropic-v1-{verb}"]
            managed_route = routes[f"anthropic-gateway-v1-{verb}"]
            self.assertNotIn("backendAuth", legacy_route["backends"][0]["policies"])
            self.assertEqual(managed_route["backends"][0]["policies"]["backendAuth"]["key"],
                             {"value": {"file": "/run/c/claude-token"},
                              "location": {"header": {"name": "Authorization", "prefix": "Bearer "}}})
            rule = managed_route["policies"]["authorization"]["rules"][0]["require"]
            self.assertIn('jwt.sub in ["spiffe://tbx/job/managed-report"]', rule)
            self.assertIn("jwt.scope.matches", rule)
        unit = generate.service(managed)
        self.assertIn("SetCredential=claude-token:gateway-managed\n", unit)
        self.assertNotIn("LoadCredentialEncrypted=claude-token:", unit)

        headers = [("authorization", "Bearer caller-provided"), ("content-type", "application/json")]
        request = Request("POST", "/anthropic/v1/messages", "HTTP/1.1", headers, b'{"model":"example"}')
        up = verbs.anthropic(request, managed.tctx())
        self.assertNotIn("authorization", dict(up.headers))
        self.assertEqual(up.path, routes["anthropic-gateway-v1-messages"]["matches"][0]["path"]["exact"])
        for path, body in (("/anthropic/_gateway/v1/messages", b"{}"),
                           ("/anthropic/v1/messages", b'{"container":{}}')):
            with self.subTest(path=path, body=body), self.assertRaises(verbs.Reject):
                verbs.anthropic(Request("POST", path, "HTTP/1.1", headers, body), managed.tctx())

    def test_credentials_from_files(self):
        tg = self.routes["telegram-sendMessage"]["backends"][0]["policies"]["backendAuth"]["key"]
        self.assertEqual(tg["value"]["file"], "/run/credentials/tbx-agentgateway.service/telegram-bot-token")
        self.assertEqual(tg["location"], {"header": {"name": "x-telegram-bot-token"}})
        mcp = self.routes["mcp-tracker"]["backends"][0]["policies"]["backendAuth"]["key"]
        self.assertEqual(mcp["value"]["file"], "/run/credentials/tbx-agentgateway.service/tracker-mcp-acme")
        self.assertEqual(mcp["location"], {"header": {"name": "Authorization", "prefix": "Bearer "}})
        self.assertEqual(self.routes["mcp-tracker"]["matches"][0]["method"], "POST")
        raw = gen.render(self.cfg)
        self.assertNotIn("FAKE", raw)

    def test_fetch_checks_host_in_tctx(self):
        r = self.routes["fetch"]
        self.assertIn('request.headers["x-tbx-fetch-host"] in jwt.tctx.fetch.hosts',
                      r["policies"]["authorization"]["rules"][0]["require"])
        self.assertEqual({m["method"] for m in r["matches"]}, {"GET", "HEAD"})
        self.assertEqual(r["backends"][0], {"host": "127.0.0.1:15130"})  # the fetch shim, never dynamic

    def test_per_class_rate(self):
        cond = self.routes["telegram-sendMessage"]["policies"]["localRateLimit"]["conditional"]
        probe = [e for e in cond if e.get("condition") == 'jwt.sub == "spiffe://tbx/job/gw-probe"'][0]
        self.assertEqual(probe["maxTokens"], 5)

    def test_render_is_json_yaml(self):
        raw = gen.render(self.cfg)
        self.assertEqual(json.loads(raw.split("\n", 1)[1]), self.cfg)

    def test_empty_manifests(self):
        cfg = gen.generate({})
        self.assertEqual(cfg["routes"], [])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "agw.yaml")
            r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "agentgateway", "gen.py"),
                                "--manifests", EXAMPLES, "--out", out],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out) as f:
                cfg = json.loads(f.read().split("\n", 1)[1])
            self.assertIn("mcp-tracker", [x["name"] for x in cfg["routes"]])
            self.assertIn("wrote", r.stdout)


if __name__ == "__main__":
    unittest.main()
