import unittest

from common import config
from manifest import generate, schema


def watch():
    return {"schema": 1, "class": "sample-check", "uid": 20321,
            "command": ["/usr/local/bin/sample-check"],
            "helpers": {"test": ["/usr/local/bin/sample-check", "--test"]},
            "schedule": {"on_calendar": ["hourly"]}, "sandbox": {"runtime_max_sec": 300},
            "agent": {"engine": "watch", "brief": "/usr/local/etc/check.json", "time_limit_sec": 120}}


class Watch(unittest.TestCase):
    def setUp(self):
        site = config.loads('schema = 1\n[site]\nname = "fixture"\nprefix = "lab"\n')
        self.enterContext(config.using(site))

    def test_main_and_test_get_the_brief_without_model_or_publish_access(self):
        job = schema.parse(watch())
        for helper in (None, "test"):
            with self.subTest(helper=helper):
                lines = generate.service(job, helper).splitlines()
                self.assertCountEqual([line for line in lines if line.startswith("Environment=LAB_AGENT_")], [
                    "Environment=LAB_AGENT_ENGINE=watch", "Environment=LAB_AGENT_BRIEF=/usr/local/etc/check.json",
                    "Environment=LAB_AGENT_TIME_LIMIT=120"])
                self.assertIn("Environment=LAB_PUB_DIR=/srv/pub/sample-check", lines)
                self.assertNotIn("ReadWritePaths=/srv/pub/sample-check", lines)
                self.assertIn("RuntimeMaxSec=300", lines)
                self.assertIn("PrivateNetwork=yes", lines)

    def test_watch_ignores_configured_model(self):
        data = watch()
        expected = [generate.service(schema.parse(data), helper) for helper in (None, "test")]
        with config.using(config.loads('schema = 1\n[site]\nname = "fixture"\nprefix = "lab"\n'
                                       '[models]\ndefault = "sample/reader"\n')):
            self.assertEqual([generate.service(schema.parse(data), helper) for helper in (None, "test")], expected)

    def test_brief_must_be_safe_and_in_scope(self):
        data = watch()
        data["sandbox"]["bind_read_only"] = ["/srv/jobs/input"]
        for path in ("relative", "/usr/local/../other", "//usr/local/file", "/usr/local/%n", "/srv/jobs/input2/file"):
            with self.subTest(path=path), self.assertRaisesRegex(schema.ManifestError, "agent.brief"):
                data["agent"]["brief"] = path
                schema.parse(data)
        data["agent"]["brief"] = "/srv/jobs/input/list"
        self.assertIn("Environment=LAB_AGENT_BRIEF=/srv/jobs/input/list\n", generate.service(schema.parse(data)))

    def test_time_limit_requires_an_integer_and_cleanup_margin(self):
        data = watch()
        for limit in (59, 181, True, "120"):
            with self.subTest(limit=limit), self.assertRaisesRegex(schema.ManifestError, "time_limit_sec"):
                data["agent"]["time_limit_sec"] = limit
                schema.parse(data)
        for limit in (60, 180):
            data["agent"]["time_limit_sec"] = limit
            self.assertIn(f"Environment=LAB_AGENT_TIME_LIMIT={limit}\n", generate.service(schema.parse(data)))

    def test_watch_rejects_missing_fields_and_model_options(self):
        for key in ("brief", "time_limit_sec"):
            data = watch()
            del data["agent"][key]
            with self.subTest(key=key), self.assertRaisesRegex(schema.ManifestError, key):
                schema.parse(data)
        for key, value in (("model", "sample"), ("notify", True)):
            data = watch()
            data["agent"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(schema.ManifestError, key):
                schema.parse(data)

    def test_environment_cannot_override_the_unit(self):
        for key in ("LAB_AGENT_ENGINE", "LAB_AGENT_BRIEF", "LAB_AGENT_TIME_LIMIT", "LAB_AGENT_MODEL",
                    "LAB_AGENT_NOTIFY", "LAB_PUB_DIR", "LAB_CLASS", "STATE_DIRECTORY"):
            with self.subTest(key=key), self.assertRaisesRegex(schema.ManifestError, "environment"):
                schema.parse(watch() | {"environment": {key: "override"}})

    def test_watch_cannot_publish_or_load_raw_credentials(self):
        with self.assertRaisesRegex(schema.ManifestError, "watch jobs cannot publish"):
            schema.parse(watch() | {"io": {"publishes": True}})
        with self.assertRaisesRegex(schema.ManifestError, "watch jobs cannot have raw credentials"):
            schema.parse(watch() | {"credentials": {"raw": ["fixture"]}})

    def test_watch_rejects_writable_publications_even_after_replacement(self):
        for path in ("/srv/pub/sample-check", "/srv/pub/sample-check/subdir", "/srv/pub/other"):
            data = watch()
            data["sandbox"]["bind_read_write"] = [path]
            with self.subTest(path=path), self.assertRaisesRegex(schema.ManifestError, "publication folders"):
                schema.parse(data)
        data = watch()
        data["sandbox"]["bind_read_only"] = ["/srv/pub/other"]
        self.assertEqual(schema.parse(data).agent["engine"], "watch")

    def test_watch_keeps_site_state_separate_from_published_data(self):
        site = config.loads('schema = 1\n[site]\nname = "fixture"\n[classes.state_binds]\n'
                            'sample-check = ["/srv", "/srv/pub", "/srv/state/check"]\n')
        with config.using(site):
            data = watch()
            for path in ("/srv", "/srv/pub"):
                data["sandbox"]["bind_read_write"] = [path]
                with self.subTest(path=path), self.assertRaisesRegex(schema.ManifestError, "publication folders"):
                    schema.parse(data)
            data["sandbox"]["bind_read_write"] = ["/srv/state/check"]
            self.assertEqual(schema.parse(data).bind_read_write, ["/srv/state/check"])

    def test_model_engines_still_require_publishing(self):
        for engine in ("claude", "codex"):
            data = watch()
            data["agent"]["engine"] = engine
            with self.subTest(engine=engine), self.assertRaisesRegex(schema.ManifestError, "io.publishes"):
                schema.parse(data)
