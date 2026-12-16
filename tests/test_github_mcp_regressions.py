"""Offline invariants separating MCP credentials from the reserved GitHub lanes."""

import unittest

from common import config


class MCPConfigReservations(unittest.TestCase):
    def test_github_credentials_are_reserved_even_when_github_is_disabled(self):
        for identities in ("", "/etc/i17/github.toml"):
            for credential in ("github-classic", "github-machine"):
                with self.subTest(identities=identities, credential=credential):
                    doc = {"schema": 1, "site": {"name": "example"},
                           "github": {"identities": identities},
                           "mcp": {"servers": {"tracker": {
                               "url": "https://mcp.example.com/mcp", "credential": credential}}}}
                    with self.assertRaisesRegex(config.SiteError,
                                                r"mcp\.servers\.tracker\.credential:.*reserved.*GitHub"):
                        config.parse(doc)

    def test_nonreserved_mcp_credentials_remain_available(self):
        for credential in (None, "tracker-key", "github-classic-mcp"):
            with self.subTest(credential=credential):
                spec = {"url": "https://mcp.example.com/mcp"}
                if credential is not None:
                    spec["credential"] = credential
                site = config.parse({"schema": 1, "site": {"name": "example"},
                                     "mcp": {"servers": {"tracker": spec}}})
                self.assertEqual(site.data["mcp"]["servers"]["tracker"]["cred"], credential)
