"""Discovery and isolation for the retained site profile."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from common import config, paths
from gate import server
from manifest import generate, schema
from tests import GENERIC_SITE, TESTBOX_SITE


def minimal(extra=""):
    return 'schema = 1\n[site]\nname = "box"\n' + extra


class SiteConfig(unittest.TestCase):
    def test_pointer_refuses_relative_path(self):
        with tempfile.TemporaryDirectory() as root:
            pointer = Path(root) / "SITE"
            self.assertIsNone(config.pointer_path(root))
            pointer.write_text("/etc/i17/site.toml\n")
            self.assertEqual(config.pointer_path(root), "/etc/i17/site.toml")
            pointer.write_text("relative/site.toml\n")
            with self.assertRaises(config.SiteError):
                config.pointer_path(root)

    def test_profiles_do_not_leak_names_to_subsequent_generation(self):
        data = {"schema": 1, "class": "report-reader", "command": ["/bin/true"]}
        for site, uid, prefix in ((GENERIC_SITE, 30012, "i17"), (TESTBOX_SITE, 20012, "tbx"),
                                  (GENERIC_SITE, 30012, "i17")):
            with config.using(site):
                m = schema.parse(dict(data, uid=uid))
                text = generate.service(m)
                self.assertIn(f"LoadCredential=run-token:/run/{prefix}-mint/mint.sock", text)
                self.assertEqual(paths.DOORS_DIR, f"/etc/{prefix}/doors")

    def test_site_default_reaches_job_and_test_without_changing_other_unit_settings(self):
        for agent in ({}, {"agent": {"engine": "deterministic"}}):
            job = {"schema": 1, "class": "sample-job", "uid": 20042, "command": ["/bin/true"],
                   "helpers": {"test": ["/bin/true"]}, "schedule": {"on_calendar": ["daily"]}, **agent}
            for helper in (None, "test"):
                def render(extra="", **fields):
                    with config.using(config.loads(minimal('prefix = "box"\n' + extra))):
                        return generate.service(schema.parse(job | fields), helper).splitlines()

                extra = '[models]\ndefault = "example/current"\n'
                with self.subTest(agent=agent, helper=helper):
                    before = render()
                    self.assertFalse(any(line.startswith("Environment=BOX_MODEL=") for line in before))
                    after = render(extra)
                    after.remove("Environment=BOX_MODEL=example/current")
                    self.assertEqual(before, after)
                    override = {"environment": {"BOX_MODEL": "custom:v2"}}
                    self.assertEqual(render(extra, **override), render(**override))
                    self.assertIn("Environment=BOX_MODEL=custom:v2", render(extra, **override))

    def test_agent_model_stays_distinct_from_site_default_and_engine(self):
        site = config.loads(minimal('prefix = "box"\n[models]\ndefault = "example/default"'))
        with config.using(site):
            for engine in ("claude", "codex", "hermes"):
                for choice in ("other/native-v2.1", "legacy:2", "_local", ".alias", ":tag", "example/native[1m]"):
                    with self.subTest(engine=engine, choice=choice):
                        agent = {"engine": engine, "model": choice}
                        if engine != "hermes":
                            agent.update(brief="/usr/local/etc/task", time_limit_sec=120)
                        job = schema.parse({"schema": 1, "class": "sample-job", "uid": 20042,
                                            "command": ["/bin/true"], "io": {"publishes": True}, "agent": agent})
                        lines = generate.service(job).splitlines()
                        self.assertIn("Environment=BOX_AGENT_MODEL=" + choice, lines)
                        self.assertIn("Environment=BOX_MODEL=example/default", lines)
                        if engine != "hermes":
                            self.assertIn("Environment=BOX_AGENT_ENGINE=" + engine, lines)

    def test_model_fields_refuse_unsafe_or_malformed_selections(self):
        profile = {"schema": 1, "site": {"name": "fixture", "prefix": "lab"}}
        job = {"schema": 1, "class": "sample-job", "uid": 20042, "command": ["/bin/true"]}
        with config.using(config.parse(profile)):
            for value in ("%n", "-option", "../reader", "x/../y", "x//y", "p/", "/model", "a b", "m\\n", "m\n",
                          ".", "..", "p/..", "p/-option", "m[any]", "a" * 65, "m/" + "x" * 65, False):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(config.SiteError, "models.default"):
                        config.parse(profile | {"models": {"default": value}})
                    with self.assertRaisesRegex(schema.ManifestError, "environment"):
                        schema.parse(job | {"environment": {"LAB_MODEL": value}})
                    with self.assertRaisesRegex(schema.ManifestError, "agent.model"):
                        schema.parse(job | {"agent": {"engine": "hermes", "model": value}})

    def test_environment_override_applies_only_to_its_site(self):
        with patch.dict(os.environ, {"TBX_DOORS_DIR": "/tmp/fixture-doors"}):
            with config.using(TESTBOX_SITE):
                self.assertEqual(paths.DOORS_DIR, "/tmp/fixture-doors")
            with config.using(GENERIC_SITE):
                self.assertEqual(paths.DOORS_DIR, "/etc/i17/doors")

    def test_session_limits_have_defaults_and_an_upper_bound(self):
        def caps(extra=""):
            with config.using(config.loads(minimal(extra))), patch.object(server, "_operator_uid", return_value=1000):
                return server.Caps(per_uid=server.session_caps()).limits(1000)

        self.assertEqual(caps(), server.Caps().default)
        self.assertEqual(caps("\n[operator]\nmax_connections = 16\nrequests_per_minute = 120"), (16, 120))
        for wrong in ("max_connections = 33", "max_connections = 0", "requests_per_minute = 601",
                      "requests_per_minute = 0", 'max_connections = "8"'):
            for section in ("operator", "kubernetes"):
                with self.subTest(section=section, wrong=wrong), \
                        self.assertRaisesRegex(config.SiteError, f"{section}.{wrong.split()[0]}"):
                    config.loads(minimal(f"\n[{section}]\n{wrong}"))

    def test_profile_rejects_unknown_and_unsafe_values(self):
        for extra in ('\n[provider]\nenabled = true', '\n[ports]\nunknown = 1234',
                      '\n[operator]\nuser = "root"', '\n[operator]\nhome = "/home/../root"',
                      '\n[credentials]\nraw = ["run-token"]', '\n[approve]\nwindow_s = 0',
                      '\n[sas]\ndefault_minutes = 90\nmax_minutes = 30'):
            with self.subTest(extra=extra), self.assertRaises(config.SiteError):
                config.loads(minimal(extra))
