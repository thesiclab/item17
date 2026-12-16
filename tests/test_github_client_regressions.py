"""Benign offline clocks, private caches, and local endpoint admission."""

import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from common import github_client as client, github_identities as gi, paths, tokens
from manifest.schema import ManifestIndex
from mint.server import Mint
from tests.helpers import quiet_log, signer


NOW = 1_800_000_000


class UnitPassCache(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.credentials = Path(self.tmp) / "credentials"
        self.credentials.mkdir()
        self.enterContext(patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(self.credentials)}))
        self.enterContext(patch.object(tempfile, "gettempdir", return_value=self.tmp))
        self.signer = signer()
        self.now = NOW
        ids = gi.parse({"units": {"example-job": {
            "unit": "example-job.service", "user": "example-bot", "lanes": ["git", "api"],
            "repos": ["example-org/project"],
        }}})
        self.mint = Mint(self.signer, ManifestIndex({}), github=ids,
                         uid_of=lambda _: os.getuid(), user_of=lambda _: "example-bot",
                         clock=lambda: self.now, log=quiet_log())
        self.original = self.signer.sign(tokens.build_claims(tokens.MintRequest(
            "example-job", "example-job.service", os.getuid(), ["github"],
            {"github": ids.units["example-job"].tctx}), now=NOW))
        (self.credentials / "run-token").write_text(self.original)
        self.refresh = self.enterContext(patch.object(client, "_mint", side_effect=self.issue))
        self.enterContext(patch.object(client.time, "time", side_effect=lambda: self.now))

    def issue(self, request):
        return self.mint.handle_request(os.getuid(), request)["token"]

    def test_both_clients_share_refresh_chain_past_original_expiry(self):
        # gh and git each call get_pass afresh; no process-local token state survives.
        self.now = NOW + tokens.DEFAULT_TTL - 20
        first = client.get_pass()
        self.assertNotEqual(first, self.original)
        self.now = NOW + tokens.DEFAULT_TTL + 20
        self.assertEqual(client.get_pass(), first)
        self.now = NOW + 2 * tokens.DEFAULT_TTL - 40
        second = client.get_pass()
        self.assertNotEqual(second, first)
        self.assertEqual(self.refresh.call_args.args[0]["token"], first)
        claims = tokens.verify(second, self.signer.keyset(), now=self.now)
        self.assertEqual((claims["uid"], claims["rat"]), (os.getuid(), NOW))
        self.assertEqual(self.refresh.call_count, 2)

    def test_expired_original_is_not_submitted_for_refresh(self):
        self.now = NOW + tokens.DEFAULT_TTL + 1
        with self.assertRaises(client.ClientError):
            client.get_pass()
        self.refresh.assert_not_called()

    def test_cache_is_private_and_cannot_follow_symlinks(self):
        self.now = NOW + tokens.DEFAULT_TTL - 20
        client.get_pass()
        cache = [p for p in Path(self.tmp).rglob("*") if p.is_file() and p.parent != self.credentials]
        self.assertTrue(cache)
        for path in cache:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        target = Path(self.tmp) / "untouched"
        target.write_text("unchanged")
        cache[0].unlink()
        cache[0].symlink_to(target)
        with self.assertRaises(client.ClientError):
            client.get_pass()
        self.assertEqual(target.read_text(), "unchanged")

    def test_new_invocation_does_not_reuse_another_chain(self):
        self.now = NOW + tokens.DEFAULT_TTL - 20
        refreshed = client.get_pass()
        newer = self.signer.sign(tokens.build_claims(tokens.MintRequest(
            "example-job", "example-job.service", os.getuid(), ["github"], {}), now=self.now))
        (self.credentials / "run-token").write_text(newer)
        self.assertEqual(client.get_pass(), newer)
        self.assertNotEqual(newer, refreshed)
        self.assertEqual(self.refresh.call_count, 1)

    def test_expired_cached_pass_is_not_submitted_for_refresh(self):
        self.now = NOW + tokens.DEFAULT_TTL - 20
        client.get_pass()
        self.now = NOW + 2 * tokens.DEFAULT_TTL
        with self.assertRaises(client.ClientError):
            client.get_pass()
        self.assertEqual(self.refresh.call_count, 1)

    def test_wrong_uid_credential_is_not_used(self):
        uid = os.getuid()
        with patch.object(client.os, "getuid", return_value=uid + 1):
            with self.assertRaises(client.ClientError):
                client.get_pass()
        self.refresh.assert_not_called()

    def test_group_readable_cache_is_refused(self):
        self.now = NOW + tokens.DEFAULT_TTL - 20
        client.get_pass()
        cache = next(p for p in Path(self.tmp).rglob("*") if p.is_file() and p.parent != self.credentials)
        cache.chmod(0o640)
        with self.assertRaises(client.ClientError):
            client.get_pass()
        self.assertEqual(self.refresh.call_count, 1)

    def test_refreshed_pass_is_available_to_a_new_process(self):
        self.now = NOW + tokens.DEFAULT_TTL - 20
        refreshed = client.get_pass()
        later = NOW + tokens.DEFAULT_TTL + 20
        script = (
            "from unittest.mock import patch; from common import github_client as c; "
            f"p=patch.object(c.tempfile, 'gettempdir', return_value={self.tmp!r}); p.start(); "
            f"p=patch.object(c.time, 'time', return_value={later}); p.start(); "
            "print(c.get_pass())"
        )
        result = subprocess.run([sys.executable, "-c", script], check=True, capture_output=True,
                                text=True, timeout=5)
        self.assertEqual(result.stdout.strip(), refreshed)

    def test_cache_cannot_extend_the_mint_chain_lifetime(self):
        for offset in range(tokens.DEFAULT_TTL - 20, tokens.DEFAULT_MAX_LIFETIME, tokens.DEFAULT_TTL - 20):
            self.now = NOW + offset
            token = client.get_pass()
        claims = tokens.verify(token, self.signer.keyset(), now=self.now)
        self.assertEqual(claims["exp"], NOW + tokens.DEFAULT_MAX_LIFETIME)
        calls = self.refresh.call_count
        self.now = claims["exp"]
        with self.assertRaises(client.ClientError):
            client.get_pass()
        self.assertEqual(self.refresh.call_count, calls)


class CredentialEndpoint(unittest.TestCase):
    @staticmethod
    def request(host):
        return io.StringIO(f"protocol=http\nhost={host}:{paths.GITHUB_GIT_PORT}\n"
                           "path=github/git/example-org/project.git\n\n")

    def test_localhost_is_not_an_ipv6_endpoint_alias(self):
        issue = Mock(return_value="test.pass.signature")
        out = io.StringIO()
        client.git_credential(["get"], self.request("localhost"), out, issue)
        issue.assert_not_called()
        self.assertEqual(out.getvalue(), "")

    def test_untrusted_endpoint_cannot_obtain_a_pass(self):
        issue = Mock(return_value="test.pass.signature")
        out = io.StringIO()
        with patch.object(client, "_check_git_endpoint", side_effect=client.ClientError("untrusted"), create=True):
            self.assertEqual(client.git_credential(["get"], self.request("127.0.0.1"), out, issue), 1)
        issue.assert_not_called()
        self.assertEqual(out.getvalue(), "")

    def test_endpoint_checked_before_issue(self):
        events = []
        out = io.StringIO()
        with patch.object(client, "_check_git_endpoint", side_effect=lambda: events.append("check"), create=True):
            client.git_credential(["get"], self.request("127.0.0.1"), out,
                                  lambda: events.append("issue") or "test.pass.signature")
        self.assertEqual(events, ["check", "issue"])
        self.assertIn("password=test.pass.signature", out.getvalue())

    def test_live_connections_have_only_the_expected_gate_peer(self):
        from types import SimpleNamespace

        endpoint = client._proc_addr("127.0.0.1", paths.GITHUB_GIT_PORT)
        address = endpoint.split(":")[0]
        local = f"{address}:C001"
        other = f"{address}:C002"

        def row(local, remote, uid, inode=100, state="01"):
            return f"0: {local} {remote} {state} 0:0 0:0 0 {uid} 0 {inode}\n"

        valid = row(local, endpoint, os.getuid()) + row(endpoint, local, 20004)
        cases = (
            (valid, True), ("", False),
            (row(local, endpoint, os.getuid()) + row(endpoint, local, 20005), False),
            (valid + row(other, endpoint, os.getuid()) + row(endpoint, other, 20005), False),
            (row(local, endpoint, os.getuid()) + row(endpoint, local, 20004, inode=0), False),
            (row(local, endpoint, os.getuid(), inode=0) + row(endpoint, local, 20004), False),
            (row(local, endpoint, os.getuid()) + row(endpoint, local, 20004, state="08"), False),
            (row(local, endpoint, os.getuid()), False),
            ("malformed\n", False),
        )
        for table, allowed in cases:
            with self.subTest(table=table), \
                    patch.object(client.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=20004)), \
                    patch("builtins.open", return_value=io.StringIO("header\n" + table)):
                issue, out = Mock(return_value="test.pass.signature"), io.StringIO()
                code = client.git_credential(["get"], self.request("127.0.0.1"), out, issue)
                self.assertEqual(code, 0 if allowed else 1)
                self.assertEqual(issue.call_count, int(allowed))
                if not allowed:
                    self.assertEqual(out.getvalue(), "")
