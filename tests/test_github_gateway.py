"""Offline checks of GitHub's Gateway routes and derived Git credentials."""

import base64
from dataclasses import replace
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agentgateway import gen, github_auth
from common import config, doors, github_identities, mcp_servers, paths, tokens
from tests.helpers import ROOT, example_index

IDENTITIES = '''
[users]
local-operator = "operator"
local-reader = "crew"

[units.release-agent]
unit = "publish.service"
user = "release-bot"
lanes = ["api"]
repos = ["demo/project"]
calls = ["release"]

[units.clone-agent]
unit = "clone.service"
user = "clone-bot"
lanes = ["git"]
repos = ["demo/project"]

[units.export-agent]
unit = "export.service"
user = "export-bot"
lanes = ["graphql"]
orgs = ["demo"]
authors = ["account"]

[machine]
owner = "Demo"
login = "automation-account"
users = ["local-operator"]
'''


class GitHubGateway(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        self.owner = os.geteuid()
        self.enterContext(patch.object(paths, "GITHUB_IDENTITIES", "/site/github.toml"))
        self.enterContext(patch.object(paths, "DOORS_DIR", "/site/doors"))
        self.enterContext(patch.object(paths, "TIERS", "/site/tiers.json"))
        self.enterContext(patch.object(paths, "AGW_CONFIG", "/site/agw.yaml"))
        self.enterContext(patch.object(paths, "CREDSTORE", "/sealed"))
        self.identity_file = Path(self.root + paths.GITHUB_IDENTITIES)
        self.identity_file.parent.mkdir()
        self.identity_file.write_text(IDENTITIES)
        self.creds = Path(self.root, "credentials")
        self.creds.mkdir()
        self.runtime = Path(self.root, "runtime")
        self.runtime.mkdir(mode=0o700)
        self.basic = str(self.runtime / "classic")
        self.machine_basic = str(self.runtime / "machine")
        self.enterContext(patch.object(paths, "GITHUB_BASIC", self.basic))
        self.enterContext(patch.object(paths, "GITHUB_MACHINE_BASIC", self.machine_basic))

    def generate(self, **kwargs):
        return gen.generate({}, root=self.root, owner=self.owner, creds_dir=str(self.creds), **kwargs)

    def test_signed_workloads_cannot_use_a_different_lane(self):
        cfg = self.generate()
        self.assertEqual(cfg["gateways"][paths.PREFIX]["bindAddress"], "127.0.0.1")
        routes = {r["name"]: r for r in cfg["routes"]}
        for lane, cls, unit in (("api", "release-agent", "publish.service"),
                                ("git", "clone-agent", "clone.service"),
                                ("graphql", "export-agent", "export.service")):
            with self.subTest(lane=lane):
                r = routes[f"github-{lane}"]["policies"]
                self.assertEqual(r["jwtAuth"]["mode"], "strict")
                self.assertEqual(r["jwtAuth"]["location"], {"header": {"name": paths.TOKEN_HEADER}})
                rule = r["authorization"]["rules"][0]["require"]
                self.assertIn('jwt.scope.matches("(^| )github( |$)")', rule)
                self.assertIn(f'jwt.sub == "{tokens.SUB_PREFIX}{cls}" && jwt.req_wl == "{unit}" && '
                              f'"{lane}" in jwt.tctx.github.lanes', rule)
                self.assertIn(f'"{tokens.SUB_PREFIX}github-user-local-reader"', rule)
                self.assertIn(f'jwt.req_wl == "{github_identities.SESSION_UNIT}"', rule)
                for other in {"release-agent", "clone-agent", "export-agent"} - {cls}:
                    self.assertNotIn(other, rule)
        self.assertEqual(routes["github-graphql"]["matches"], [
            {"path": {"exact": "/github/api/graphql"}, "method": "POST"}])

    def test_machine_auth_is_bound_to_its_members_and_organization(self):
        routes = {r["name"]: r for r in self.generate(upstreams={
            "github-api": {"host": "127.0.0.1:19001", "tls": False},
            "github-git": {"host": "127.0.0.1:19002", "tls": False},
        })["routes"]}
        for suffix, match, rewrite, modes, host, value in (
                ("api", {"pathPrefix": "/github-machine/api/repos/demo/"}, {"prefix": "/repos/demo/"},
                 {"POST", "PUT", "PATCH", "DELETE"}, "127.0.0.1:19001", self.creds / "github-machine"),
                ("git", {"pathPrefix": "/github-machine/git/demo/"}, {"prefix": "/demo/"},
                 {"GET", "POST"}, "127.0.0.1:19002", self.machine_basic),
                ("graphql", {"exact": "/github-machine/api/graphql"}, {"full": "/graphql"},
                 {"POST"}, "127.0.0.1:19001", self.creds / "github-machine")):
            with self.subTest(suffix=suffix):
                r = routes[f"github-machine-{suffix}"]
                self.assertEqual({m["method"] for m in r["matches"]}, modes)
                self.assertTrue(all(m["path"] == match for m in r["matches"]))
                self.assertEqual(r["policies"]["urlRewrite"], {"authority": {"full": host}, "path": rewrite})
                rule = r["policies"]["authorization"]["rules"][0]["require"]
                self.assertIn(f'jwt.sub in ["{tokens.SUB_PREFIX}github-user-local-operator"]', rule)
                self.assertIn(f'jwt.req_wl == "{github_identities.SESSION_UNIT}"', rule)
                self.assertNotIn("local-reader", rule)
                self.assertNotIn("release-agent", rule)
                b = r["backends"][0]
                self.assertEqual(b["host"], host)
                self.assertEqual(b["policies"]["backendAuth"]["key"], {
                    "value": {"file": str(value)},
                    "location": {"header": {"name": "Authorization", "prefix": "Basic " if suffix == "git" else "Bearer "}},
                })

    def test_checked_generation_requires_the_two_sealed_credentials(self):
        needed = gen.required_credentials({}, root=self.root, owner=self.owner)
        self.assertEqual(set(needed), {"github-classic", "github-machine"})
        self.assertIn("github-git", needed["github-classic"]["routes"])
        self.assertNotIn("release-agent", needed["github-machine"]["classes"])
        sealed = Path(doors.cred_dir(self.root))
        sealed.mkdir(parents=True)
        (sealed / "github-classic").write_bytes(b"sealed")
        cfg, problems = gen.generate_checked({}, root=self.root, owner=self.owner)
        self.assertIsNone(cfg)
        self.assertEqual(problems, [f"GitHub: no sealed credential {doors.cred_dir()}/github-machine"])
        (sealed / "github-machine").write_bytes(b"sealed")
        cfg, problems = gen.generate_checked({}, root=self.root, owner=self.owner)
        self.assertEqual(problems, [])
        self.assertTrue(any(r["name"] == "github-machine-git" for r in cfg["routes"]))

    def test_mcp_generator_rejects_reserved_credentials_with_and_without_github(self):
        manifests = {m.job_class: replace(m, routes={"mcp": m.routes["mcp"]})
                     for m in example_index().by_class.values() if "mcp" in m.routes}
        github = github_identities.load(str(self.identity_file), owner=self.owner)
        original = mcp_servers.MCP_SERVERS["tracker"]
        for identities in (None, github):
            for credential in ("github-classic", "github-machine"):
                for source in ("server", "override"):
                    with self.subTest(github=identities is not None, credential=credential, source=source):
                        spec = dict(original)
                        upstreams = {}
                        if source == "server":
                            spec["cred"] = credential
                        else:
                            upstreams["mcp-tracker"] = {"cred": credential}
                        with patch.object(mcp_servers, "MCP_SERVERS", {"tracker": spec}):
                            with self.assertRaisesRegex(config.SiteError, r"mcp.*reserved.*GitHub"):
                                gen.generate(manifests, _github=identities, upstreams=upstreams)

    def test_checked_mcp_reservations_preserve_the_last_published_config(self):
        self.identity_file.unlink()
        manifests = {m.job_class: replace(m, routes={"mcp": m.routes["mcp"]})
                     for m in example_index().by_class.values() if "mcp" in m.routes}
        original = mcp_servers.MCP_SERVERS["tracker"]
        out = Path(doors.gateway_config(self.root))
        record = Path(doors.record_path(str(out)))
        out.write_bytes(b"last good config\n")
        previous_record = (hashlib.sha256(out.read_bytes()).hexdigest() + "\n").encode()
        record.write_bytes(previous_record)
        for credential in ("github-classic", "github-machine"):
            for source in ("server", "override"):
                with self.subTest(credential=credential, source=source):
                    spec = dict(original)
                    upstreams = {}
                    if source == "server":
                        spec["cred"] = credential
                    else:
                        upstreams["mcp-tracker"] = {"cred": credential}
                    with patch.object(mcp_servers, "MCP_SERVERS", {"tracker": spec}):
                        cfg, problems = gen.generate_checked(manifests, root=self.root, owner=self.owner,
                                                             upstreams=upstreams)
                        self.assertIsNone(cfg)
                        self.assertTrue(any("reserved" in p and "GitHub" in p for p in problems), problems)
                        problems = gen.write_checked(manifests, root=self.root, owner=self.owner,
                                                     upstreams=upstreams)
                    self.assertTrue(any("reserved" in p for p in problems), problems)
                    self.assertEqual(out.read_bytes(), b"last good config\n")
                    self.assertEqual(record.read_bytes(), previous_record)

    def test_missing_github_seals_preserve_the_last_published_config(self):
        out = Path(doors.gateway_config(self.root))
        record = Path(doors.record_path(str(out)))
        out.write_bytes(b"last good config\n")
        previous_record = (hashlib.sha256(out.read_bytes()).hexdigest() + "\n").encode()
        record.write_bytes(previous_record)
        problems = gen.write_checked({}, root=self.root, owner=self.owner)
        self.assertTrue(any("no sealed credential" in p and "github-classic" in p for p in problems), problems)
        self.assertTrue(any("no sealed credential" in p and "github-machine" in p for p in problems), problems)
        self.assertEqual(out.read_bytes(), b"last good config\n")
        self.assertEqual(record.read_bytes(), previous_record)

    def test_invalid_identities_fail_closed_and_absent_file_preserves_doors(self):
        d = doors.load(os.path.join(ROOT, "tests", "fixtures", "doors", "github.json"))
        with self.assertRaisesRegex(doors.DoorError, "name is taken"):
            self.generate(doors={d.name: d})
        self.identity_file.write_text("[broken\n")
        cfg, problems = gen.generate_checked({}, root=self.root, owner=self.owner)
        self.assertIsNone(cfg)
        self.assertTrue(any("as TOML" in p for p in problems))
        self.identity_file.unlink()
        self.assertEqual([r["name"] for r in self.generate(doors={d.name: d})["routes"]], ["door-github"])
        self.assertEqual(gen.required_credentials({}, root=self.root, owner=self.owner), {})

    def test_auth_preparation_writes_one_private_basic_value_per_git_lane(self):
        selected = {"github-classic": (self.basic, b"ghp_FakeClassic"),
                    "github-machine": (self.machine_basic, b"github_pat_FakeMachine")}
        for credential, (_, fake_token) in selected.items():
            (self.creds / credential).write_bytes(fake_token)
        filename = Path(self.root, "agw.yaml")
        filename.write_text(gen.render(self.generate()))
        github_auth.prepare(str(filename), str(self.creds))
        for target, fake_token in selected.values():
            value = Path(target).read_bytes()
            self.assertEqual(base64.b64decode(value), paths.PREFIX.encode("ascii") + b":" + fake_token)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
            self.assertNotIn(fake_token, filename.read_bytes())
            self.assertNotIn(value, filename.read_bytes())

    def test_auth_preparation_refuses_loose_directory_and_invalid_token(self):
        filename = Path(self.root, "agw.yaml")
        self.identity_file.write_text(IDENTITIES.split("[machine]", 1)[0])
        filename.write_text(gen.render(self.generate()))
        key = self.creds / "github-classic"
        key.write_bytes(b"ghp_FakeToken")
        self.runtime.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "mode 0700"):
            github_auth.prepare(str(filename), str(self.creds))
        self.runtime.chmod(0o700)
        key.write_bytes(b"ghp_FakeToken\n")
        with self.assertRaisesRegex(ValueError, "no newline"):
            github_auth.prepare(str(filename), str(self.creds))
        self.assertEqual(list(self.runtime.iterdir()), [])
        key.write_bytes(b"ghp_FakeToken")
        github_auth.prepare(str(filename), str(self.creds))
        self.assertTrue(Path(self.basic).is_file())
        self.assertFalse(Path(self.machine_basic).exists())
