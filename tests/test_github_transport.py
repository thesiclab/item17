"""Exercise the native client transports without GitHub or root privileges."""

import base64
import io
import socket
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from common import config, door, github_client, github_identities as gi, paths, tokens
from gate.server import Gate
from gate import github_transport
from install import github_nft, render
from tests.fakes import parse_response
from tests.helpers import quiet_log, signer


class NativeTransport(unittest.TestCase):
    def setUp(self):
        self.signer = signer()
        self.gate = Gate(self.signer.keyset, peer_uid=lambda _: 30001, log=quiet_log(),
                         github_grants=gi.parse({"users": {"example-reader": "crew"}}))
        self.forward = self.enterContext(patch.object(self.gate, "forward", side_effect=self.reply))
        self.enterContext(patch.object(github_transport, "username", side_effect=lambda uid: {30001: "example-reader"}.get(uid)))
        self.enterContext(patch.object(github_transport, "git_peer_uid", return_value=30001))
        self.enterContext(patch.object(door, "park", return_value={"verdict": "run", "tier": "free"}))
        self.pass_ = self.token()

    @staticmethod
    def reply(conn, request, token):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        return 200

    def token(self, uid=30001, cls=None):
        request = tokens.MintRequest(cls or gi.session_class("example-reader"), gi.SESSION_UNIT, uid, [gi.SCOPE], {})
        return self.signer.sign(tokens.build_claims(request))

    def exchange(self, transport, target, auth=None, **headers):
        if auth is not None:
            headers["Authorization"] = auth
        client, server = socket.socketpair()
        with client, server:
            request = f"GET {target} HTTP/1.1\r\nHost: localhost\r\n"
            request += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            client.sendall((request + "\r\n").encode())
            client.shutdown(socket.SHUT_WR)
            self.gate.handle(server, transport)
            server.close()
            with client.makefile("rb") as response:
                return parse_response(response.read())

    def test_gh_request_uses_verified_pass_and_strips_user_credentials(self):
        code, _, _ = self.exchange("gh", "/user", f"token {self.pass_}", Cookie="not-forwarded")
        self.assertEqual(code, 200)
        _, request, pass_ = self.forward.call_args.args
        self.assertEqual((request.path, pass_), ("/github/api/user", self.pass_))
        self.assertFalse({"authorization", "cookie"} & dict(request.headers).keys())
        for token, status in ((self.token(uid=30002), 403), (self.token(cls="example-job"), 403), ("invalid", 401)):
            with self.subTest(status=status):
                self.assertEqual(self.exchange("gh", "/user", f"token {token}")[0], status)
        self.assertEqual(self.forward.call_count, 1)

    def test_git_challenges_then_accepts_basic_pass_for_the_same_uid(self):
        target = "/github/git/example-org/project.git/info/refs?service=git-upload-pack"
        code, headers, _ = self.exchange("git", target)
        self.assertEqual(code, 401)
        self.assertTrue(headers["www-authenticate"].startswith("Basic "))
        for user, status in (("invalid", 401), (paths.PREFIX, 200)):
            auth = base64.b64encode(f"{user}:{self.pass_}".encode()).decode()
            self.assertEqual(self.exchange("git", target, "Basic " + auth)[0], status)
        with patch.object(github_transport, "username", return_value="example-other"):
            self.assertEqual(self.exchange("git", target)[0], 403)
        self.assertEqual(self.forward.call_count, 1)

    def test_git_challenge_keeps_connection_for_checked_helper_and_retry(self):
        target = "/github/git/example-org/project.git/info/refs?service=git-upload-pack"
        client, server = socket.socketpair()
        with client, server:
            worker = threading.Thread(target=self.gate.handle, args=(server, "git"), daemon=True)
            worker.start()
            client.settimeout(2)
            client.sendall(f"GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
            with client.makefile("rb") as response:
                self.assertIn(b"401", response.readline())
                headers = {}
                while (line := response.readline()) != b"\r\n":
                    key, _, value = line.decode().partition(":")
                    headers[key.lower()] = value.strip()
                response.read(int(headers["content-length"]))
                self.assertEqual(headers["connection"], "keep-alive")
                auth = base64.b64encode(f"{paths.PREFIX}:{self.pass_}".encode()).decode()
                client.sendall((f"GET {target} HTTP/1.1\r\nHost: localhost\r\n"
                                f"Authorization: Basic {auth}\r\n\r\n").encode())
                client.shutdown(socket.SHUT_WR)
                self.assertIn(b"200", response.readline())
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(self.forward.call_count, 1)


class ClientAndRules(unittest.TestCase):
    def test_credential_helper_is_scoped_and_never_stores(self):
        host = f"127.0.0.1:{paths.GITHUB_GIT_PORT}"
        request = f"protocol=http\nhost={host}\npath=github/git/example-org/project.git\n\n"
        for op, data, allowed in (("get", request, True), ("store", request, False), ("erase", request, False),
                                  ("get", request.replace(host, "example.com"), False),
                                  ("get", request.replace("github/git/", "github/api/"), False),
                                  ("get", request.replace("http", "https"), False),
                                  ("get", "host=example.com\n" + request, False)):
            with self.subTest(op=op, data=data):
                out = io.StringIO()
                issuer = Mock(return_value="test.pass.signature")
                with patch.object(github_client, "_check_git_endpoint"):
                    self.assertEqual(github_client.git_credential([op], io.StringIO(data), out, issuer), 0)
                self.assertEqual(issuer.call_count, int(allowed))
                self.assertEqual(out.getvalue(), f"username={paths.PREFIX}\npassword=test.pass.signature\n\n" if allowed else "")

    def test_nft_matches_only_site_port_and_keeps_empty_grant_closed(self):
        site = config.site()
        site = config.Site({**site.data, "github": {"identities": "/etc/example/github/identities.toml", "git_port": 15201}},
                           site.source)
        template = render.render(site)["github/git.nft"]
        directory = {"example-a": 102, "example-b": 100, "example-root": 0}
        lookup = lambda user: SimpleNamespace(pw_uid=directory[user])
        self.assertIn('oifname "lo" ip daddr 127.0.0.1 tcp dport 15201 meta skuid != { 100, 102 } counter drop',
                      github_nft.rules(template, ["example-a", "example-b"], lookup))
        self.assertIn("tcp dport 15201 counter drop", github_nft.rules(template, [], lookup))
        for user in ("example-root", "example-missing"):
            with self.subTest(user=user), self.assertRaises(ValueError):
                github_nft.rules(template, [user], lookup)
