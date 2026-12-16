"""[vault] and [sas] in site.toml: a laptop with neither is valid, and a Sas vault must be a configured vault of
the Sas provider."""

from __future__ import annotations

import tomllib
import unittest

from common import config

SHA = "a" * 64


def load(extra: str) -> config.Site:
    return config.parse(tomllib.loads(f'schema = 1\n[site]\nname = "box"\n{extra}'))


class VaultSasConfig(unittest.TestCase):
    def test_defaults_are_no_vault_and_root_only_sas(self):
        s = load("")
        self.assertEqual(s.v("vault", "vaults"), {})
        self.assertEqual(s.v("vault", "default"), "")
        self.assertEqual(s.v("sas", "vaults"), [])
        self.assertEqual(s.v("sas", "vault_provider"), "")

    def test_a_broker_vault_of_the_provider(self):
        s = load(f'[vault]\nvaults = {{ personal = "pass:AbC-1=", work = "op:xyz" }}\ndefault = "work"\n'
                 f'[sas]\nvault_provider = "pass"\nvaults = ["personal"]\nprovider_sha256 = "{SHA}"\n')
        self.assertEqual(s.v("vault", "vaults"), {"personal": "pass:AbC-1=", "work": "op:xyz"})
        self.assertEqual(s.v("vault", "default"), "work")
        self.assertEqual(s.v("sas", "vaults"), ["personal"])

    def test_refusals(self):
        bad = [
            '[vault]\nvaults = { personal = "keepass:1" }',
            '[vault]\nvaults = { Personal = "pass:1" }',
            '[vault]\ndefault = "missing"',
            '[sas]\nvault_provider = "keepass"',
            '[sas]\nvaults = ["personal"]',
            '[sas]\ntpm_pcrs = "7,14"',
            '[sas]\nvault_provider = "pass"\nvaults = ["personal"]',
            f'[vault]\nvaults = {{ work = "op:1" }}\n[sas]\nvault_provider = "pass"\nvaults = ["work"]\n'
            f'provider_sha256 = "{SHA}"',
            f'[sas]\nvault_provider = "op"\nprovider_sha256 = "{SHA}"',
        ]
        for extra in bad:
            with self.subTest(extra=extra), self.assertRaises(config.SiteError):
                load(extra)


if __name__ == "__main__":
    unittest.main()
