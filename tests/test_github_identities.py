"""Offline checks for installed GitHub grants and the tokens they authorize."""

import copy
import dataclasses
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from common import config, doors, github_identities as gi, tokens
from manifest.schema import ManifestIndex
from mint.server import Mint, Refused
from tests.helpers import FakeInspector, TmpDir, addr, example_index, quiet_log, signer


UNIT = "example-release.service"
CLASS = "example-release"
RELEASE = {
    "unit": UNIT, "user": "release-bot", "lanes": ["api"], "repos": ["example-org/project"], "calls": ["release"],
}
NOW = 1_800_000_000


class TestIdentityFile(unittest.TestCase):
    def test_only_absence_disables(self):
        with TmpDir() as tmp:
            path = Path(tmp) / "identities.toml"
            self.assertIsNone(gi.load(path))
            path.write_text('[users]\noperator = "operator"\n')
            path.chmod(0o644)
            self.assertEqual(gi.load(path, owner=os.geteuid()).users, {"operator": "operator"})
            with self.assertRaisesRegex(gi.IdentityError, "owned"):
                gi.load(path, owner=os.geteuid() + 1)
            for mode in (0o664, 0o646):
                with self.subTest(mode=mode):
                    path.chmod(mode)
                    with self.assertRaisesRegex(gi.IdentityError, "writable"):
                        gi.load(path, owner=os.geteuid())
            path.chmod(0o644)
            path.write_bytes(b"\xff")
            with self.assertRaisesRegex(gi.IdentityError, "TOML"):
                gi.load(path, owner=os.geteuid())
            path.write_text("[users\n")
            with self.assertRaisesRegex(gi.IdentityError, "TOML"):
                gi.load(path, owner=os.geteuid())
            path.write_text('[users]\nroot = "operator"\n')
            with self.assertRaisesRegex(gi.IdentityError, "non-root"):
                gi.load(path, owner=os.geteuid())

    def test_refuses_symlinks_and_nonregular_files(self):
        with TmpDir() as tmp:
            directory = Path(tmp)
            missing = directory / "missing.toml"
            link = directory / "link"
            link.symlink_to(missing)
            fifo = directory / "fifo"
            os.mkfifo(fifo)
            for path in (link, fifo, directory):
                with self.subTest(path=path), self.assertRaises(gi.IdentityError):
                    gi.load(path, owner=os.geteuid())


class TestIdentitySchema(unittest.TestCase):
    def test_complete_grants(self):
        ids = gi.parse({
            "users": {"ops": "operator", "dev": "crew"},
            "units": {
                CLASS: RELEASE,
                "stats-export": {
                    "unit": "stats-export@daily.service", "user": "stats-bot", "lanes": ["graphql"],
                    "orgs": ["example-org"], "authors": ["some-user"],
                },
                "repo-mirror": {
                    "unit": "repo-mirror.service", "user": "mirror-bot", "lanes": ["git", "api", "graphql"],
                    "repos": ["example-org/project", "example-org/tools"],
                    "orgs": ["example-org"], "authors": ["some-user"],
                },
            },
            "machine": {"owner": "Example-Org", "login": "Publisher", "users": ["ops"]},
            "review_guard": {"owners": ["Example-Org", "Second-Org"]},
        })
        self.assertEqual(ids.units[CLASS], gi.UnitGrant(UNIT, "release-bot", {
            "lanes": ["api"], "repos": ["example-org/project"], "calls": ["release"],
        }))
        self.assertEqual(ids.git_users, ("dev", "mirror-bot", "ops"))
        self.assertEqual(ids.machine, gi.Machine("example-org", "Publisher", ("ops",)))
        self.assertEqual(ids.guarded_owners, ("example-org", "second-org"))
        self.assertEqual(dataclasses.replace(ids, review_guard=()).guarded_owners, ("example-org",))
        self.assertEqual(dataclasses.replace(ids, machine=None).guarded_owners, ("example-org", "second-org"))

    def test_grant_size_budget_accounts_for_claims_not_only_repository_count(self):
        # All names are benign syntactically valid repositories; only encoded size differs.
        small = RELEASE | {"calls": None, "repos": [f"example-org/repo-{i}" for i in range(80)]}
        del small["calls"]
        self.assertEqual(len(gi.parse({"units": {CLASS: small}}).units[CLASS].tctx["repos"]), 80)
        large = small | {"repos": [f"example-org/{i:04d}" + "x" * 96 for i in range(120)]}
        with self.assertRaisesRegex(gi.IdentityError, "size|large|budget"):
            gi.parse({"units": {CLASS: large}})
        # Near the encoded grant budget: accepted config must still mint a verifiable pass.
        edge = small | {"repos": [f"example-org/{i:04d}" + "x" * 96 for i in range(79)]}
        ids = gi.parse({"units": {CLASS: edge}})
        signing = signer()
        claims = tokens.build_claims(tokens.MintRequest(
            CLASS, UNIT, 20003, ["github"], {"github": ids.units[CLASS].tctx}), now=NOW)
        token = signing.sign(claims)
        self.assertLessEqual(len(token), 16384)
        self.assertEqual(tokens.verify(token, signing.keyset(), now=NOW)["tctx"], claims["tctx"])
        edge["repos"].extend([f"example-org/{i:04d}" + "x" * 96 for i in range(79, 82)])
        with self.assertRaisesRegex(gi.IdentityError, "size|large|budget"):
            gi.parse({"units": {CLASS: edge}})

    def test_invalid_scopes(self):
        for change in (
            {"lanes": []}, {"lanes": ["git", "git"]}, {"lanes": ["rest"]}, {"lanes": ["git", "api"]},
            {"repos": []}, {"repos": ["example-org/project", "Example-Org/PROJECT"]},
            {"repos": ["example-org/.."]}, {"repos": ["example-org/sub/project"]}, {"repos": ["example-org/*"]},
            {"repos": ["example-org/project", "example-org/other"]}, {"calls": ["workflow"]},
            {"orgs": ["example-org"]}, {"lanes": ["graphql"], "orgs": ["example-org"]},
            {"lanes": ["api", "graphql"], "orgs": ["example-org"], "authors": ["some-user"]},
            {"unit": "example@.service"}, {"unit": "example@x@y.service"}, {"unit": "example.timer"},
            {"user": "root"}, {"user": "dev"}, {"extra": True},
        ):
            with self.subTest(change=change), self.assertRaises(gi.IdentityError):
                gi.parse({"users": {"dev": "crew"}, "units": {CLASS: RELEASE | change}})
        for lane in ("api", "git", "graphql"):
            with self.subTest(lane=lane), self.assertRaises(gi.IdentityError):
                gi.parse({"units": {CLASS: {"unit": UNIT, "user": "release-bot", "lanes": [lane]}}})

    def test_refuses_ambiguous_or_unrecognized_identity_shapes(self):
        for raw in (
            {"collaboration": ["ops"]}, {"users": {"ops": "admin"}}, {"users": {"root": "crew"}},
            {"users": ["dev"]}, {"units": {"github-user-ops": RELEASE}},
            {"units": {CLASS: RELEASE, "other-release": RELEASE}},
            {"review_guard": {"owners": ["example-org", "Example-Org"]}}, {"review_guard": {"owners": []}},
            {"review_guard": {"owners": ["example.org"]}}, {"review_guard": {"owners": ["example-org"], "typo": 1}},
        ):
            with self.subTest(raw=raw), self.assertRaises(gi.IdentityError):
                gi.parse(raw)
        raw = {"users": {"ops": "operator", "dev": "crew"}}
        machine = {"owner": "example-org", "login": "publisher", "users": ["ops"]}
        for change in ({"users": ["dev"]}, {"users": ["absent"]}, {"users": ["ops", "ops"]},
                       {"login": "Example-Org"}, {"owner": "*"}, {"users": []}):
            with self.subTest(change=change), self.assertRaises(gi.IdentityError):
                gi.parse(raw | {"machine": machine | change})


class TestGitHubMint(unittest.TestCase):
    def setUp(self):
        self.raw = {"users": {"ops": "operator", "dev": "crew"}, "units": {CLASS: RELEASE}}
        self.uids = {"ops": 30001, "dev": 30002, "release-bot": 30003}
        self.users = {uid: user for user, uid in self.uids.items()}
        self.inspect = FakeInspector(cgroup=f"0::/system.slice/{UNIT}\n")
        self.signer = signer()
        self.now = NOW
        self.mint = self.make_mint(self.raw)

    def make_mint(self, raw, index=None):
        grants = gi.parse(raw) if raw is not None else None
        return Mint(self.signer, index if index is not None else ManifestIndex({}), inspector=self.inspect,
                    uid_of=self.uids.get, user_of=self.users.get, invocation_id=lambda _: "ab" * 16,
                    clock=lambda: self.now, log=quiet_log(), github=grants)

    def claims(self, token):
        return tokens.verify(token, self.signer.keyset(), now=self.now)

    def test_session_tokens_are_github_only_and_not_refreshable(self):
        for user in ("ops", "dev"):
            uid = self.uids[user]
            with self.subTest(user=user):
                issued = self.mint.handle_request(uid, {"op": "issue-github"})
                c = self.claims(issued["token"])
                self.assertEqual((tokens.job_class(c), c["req_wl"], c["uid"], c["scope"], c["tctx"]),
                                 (f"github-user-{user}", "github-session", uid, "github", {}))
                self.assertEqual(issued["exp"], NOW + 300)
                for op in ("refresh", "narrow"):
                    with self.assertRaisesRegex(Refused, "cannot be refreshed or narrowed"):
                        self.mint.handle_request(uid, {"op": op, "token": issued["token"]})
        for uid in (0, self.uids["release-bot"], 30099):
            with self.subTest(uid=uid), self.assertRaisesRegex(Refused, "no.*session grant"):
                self.mint.handle_request(uid, {"op": "issue-github"})
        with self.assertRaisesRegex(Refused, "bad issue-github"):
            self.mint.handle_request(self.uids["dev"], {"op": "issue-github", "user": "ops"})
        with self.assertRaisesRegex(Refused, "no GitHub session grant"):
            self.make_mint(None).handle_request(self.uids["ops"], {"op": "issue-github"})

    def test_session_uses_current_canonical_account_for_uid(self):
        self.users[self.uids["ops"]] = "unconfigured"
        self.users[30011] = "ops"
        with self.assertRaisesRegex(Refused, "no.*session grant"):
            self.mint.handle_request(self.uids["ops"], {"op": "issue-github"})
        issued = self.mint.handle_request(30011, {"op": "issue-github"})
        self.assertEqual(self.claims(issued["token"])["uid"], 30011)

    def test_operator_door_issue_is_independent(self):
        operator = config.site().operator
        self.uids[operator] = 1400
        with patch.object(doors, "door_names", return_value=["gallery"]):
            issued = self.mint.handle_request(1400, {"op": "issue"})
        c = self.claims(issued["token"])
        self.assertEqual((c["req_wl"], c["scope"], tokens.job_class(c)),
                         (doors.SESSION_UNIT, "gallery", doors.session_class(operator)))
        with self.assertRaises(Refused):
            self.mint.handle_request(1500, {"op": "issue"})

    def test_unit_credential_checks_are_not_bypassed(self):
        for checks, message in (
            ({"uid": 30003}, "is not 0"), ({"cg": "0::/system.slice/other.service\n"}, "other.service"),
            ({"src": "none"}, "cannot pin"), ({"exits": True}, "exited before"),
        ):
            with self.subTest(checks=checks):
                self.inspect._read = False
                with patch.multiple(self.inspect, **checks), self.assertRaisesRegex(Refused, message):
                    self.mint.authorize(None, addr(UNIT))
        with self.assertRaisesRegex(Refused, "credential id"):
            self.mint.authorize(None, addr(UNIT, cred="github-classic"))
        for uid in (None, 0):
            with self.subTest(uid=uid), patch.dict(self.uids, {"release-bot": uid}):
                with self.assertRaisesRegex(Refused, "no non-root uid"):
                    self.mint.authorize(None, addr(UNIT))
        with patch.dict(self.users, {30003: "unconfigured"}), self.assertRaisesRegex(Refused, "no non-root uid"):
            self.mint.authorize(None, addr(UNIT))
        c = self.claims(self.mint.handle_credential(None, addr(UNIT)))
        self.assertEqual((tokens.job_class(c), c["req_wl"], c["uid"], c["scope"], c["txn"]),
                         (CLASS, UNIT, self.uids["release-bot"], "github", "ab" * 16))
        self.assertEqual(c["tctx"], {"github": {"lanes": ["api"], "repos": ["example-org/project"], "calls": ["release"]}})
        with self.assertRaisesRegex(Refused, "replay"):
            self.mint.authorize(None, addr(UNIT, nonce="bb"))

    def test_unit_refresh_follows_reinstall_but_requires_current_class_unit_and_uid(self):
        token = self.mint.handle_credential(None, addr(UNIT))
        claims = self.claims(token)
        self.now += 100
        req = {"op": "refresh", "token": token}
        with self.assertRaisesRegex(Refused, "caller uid"):
            self.mint.handle_request(30002, req)
        with self.assertRaisesRegex(Refused, "cannot be narrowed"):
            self.mint.handle_request(30003, req | {"op": "narrow"})
        reinstall = copy.deepcopy(self.raw)
        reinstall["units"][CLASS]["repos"] = ["example-org/replacement"]
        refreshed = self.claims(self.make_mint(reinstall).handle_request(30003, req)["token"])
        self.assertEqual((refreshed["txn"], refreshed["rat"], refreshed["scope"]),
                         (claims["txn"], claims["rat"], claims["scope"]))
        self.assertEqual(refreshed["tctx"]["github"]["repos"], ["example-org/replacement"])
        self.assertGreater(refreshed["exp"], claims["exp"])
        reinstall["units"][CLASS]["unit"] = "other.service"
        with self.assertRaisesRegex(Refused, "no longer matches"):
            self.make_mint(reinstall).handle_request(30003, req)
        with self.assertRaisesRegex(Refused, "no longer installed"):
            self.make_mint({"users": self.raw["users"]}).handle_request(30003, req)
        self.uids["release-bot"] = 30004
        with self.assertRaisesRegex(Refused, "no longer matches"):
            self.mint.handle_request(30003, req)

    def test_actual_encoded_pass_size_is_checked_at_mint_and_refresh(self):
        # The site issuer/audience also consume space, independent of the grant parser.
        run = self.mint.authorize(None, addr(UNIT))[0]
        with patch.object(tokens, "issuer", return_value="example-" * 2500):
            with self.assertRaisesRegex(tokens.TokenError, "size|large|limit"):
                self.mint.mint_for(run, UNIT)
        token = self.mint.mint_for(run, UNIT)
        grant = dataclasses.replace(self.mint.github.units[CLASS], tctx={
            "lanes": ["api"], "repos": [f"example-org/{i:04d}" + "x" * 96 for i in range(120)],
        })
        self.mint.github.units[CLASS] = grant
        with self.assertRaisesRegex((Refused, tokens.TokenError), "size|large|limit"):
            self.mint.handle_request(self.uids["release-bot"], {"op": "refresh", "token": token})

    def test_refresh_refuses_expired_pass_even_inside_verification_leeway(self):
        token = self.mint.handle_credential(None, addr(UNIT))
        self.now = NOW + tokens.DEFAULT_TTL + 1
        with self.assertRaisesRegex(Refused, "expired"):
            self.mint.handle_request(self.uids["release-bot"], {"op": "refresh", "token": token})

    def test_manifest_grants_cannot_collide(self):
        index = example_index()
        for units in ({"scores": RELEASE}, {CLASS: RELEASE | {"unit": "tbx-job-scores.service"}}):
            with self.subTest(units=units), self.assertRaisesRegex(gi.IdentityError, "collides"):
                self.make_mint({"units": units}, index)
        # A currently unconfigured interactive name is also reserved.
        cls = "github-user-future"
        manifest = dataclasses.replace(index.by_class["scores"], job_class=cls)
        with self.assertRaisesRegex(gi.IdentityError, "reserved GitHub user prefix"):
            self.make_mint(self.raw, ManifestIndex({cls: manifest}))
