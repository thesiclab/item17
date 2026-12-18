import tempfile
import tomllib
from pathlib import Path
import unittest

from common import doors
from manifest import generate, newjob, schema
from tests.test_doors import definition


def job():
    return {"schema": 1, "class": "report-writer", "uid": 20321, "command": ["/bin/echo", "run"],
            "helpers": {"test": ["/bin/echo", "test"]}, "routes": {"reports": {"model": "adapter-choice",
            "filters": {"future": [1, True, "yes"]}}}, "token": {"test_rows": {"reports": ["reports-read"]}}}


class Grants(unittest.TestCase):
    def setUp(self):
        door = doors.parse(definition())
        self.catalog = {door.name: door}

    def test_opaque_params_survive_and_test_loses_writes(self):
        data = job()
        m = schema.parse(data)
        main = schema.door_context(m, m.unit, self.catalog)["reports"]
        test = schema.door_context(m, m.test_unit, self.catalog)["reports"]
        self.assertEqual(main["rows"], ["reports-read", "reports-write"])
        self.assertEqual(test["rows"], ["reports-read"])
        self.assertEqual(main["params"], data["routes"]["reports"])
        self.assertEqual(test["params"], main["params"])

    def test_doors_are_resolved_at_enrollment_and_cannot_expand_test(self):
        data = job()
        data["routes"]["reports"]["rows"] = ["reports-write"]
        with self.assertRaisesRegex(schema.ManifestError, "must narrow"):
            schema.parse(data)
        del data["token"]
        m = schema.parse(data)
        with self.assertRaisesRegex(schema.ManifestError, "not installed"):
            schema.door_context(m, m.unit, {})
        data["class"] = "report-reader"
        m = schema.parse(data)
        with self.assertRaisesRegex(schema.ManifestError, "disallowed"):
            schema.door_context(m, m.unit, self.catalog)

    def test_old_route_keys_have_no_special_rules(self):
        data = job()
        data.pop("token")
        data["routes"] = {"anthropic": {"formerly-invalid": {"anything": [10, False]}}}
        m = schema.parse(data)
        self.assertEqual(m.tctx()["anthropic"]["params"], data["routes"]["anthropic"])

    def test_main_queue_trigger_preserves_fallback_timer(self):
        data = job()
        data["schedule"] = {"queue_start": "json", "on_calendar": ["daily"]}
        data["io"] = {"consumes_queue": True}
        m = schema.parse(data)
        self.assertIn("PathExistsGlob=/srv/queue/report-writer/*.json", generate.path_unit(m))
        self.assertIn("OnCalendar=daily", generate.timer(m))
        del data["schedule"]["on_calendar"]
        with self.assertRaisesRegex(schema.ManifestError, "fallback timer"):
            schema.parse(data)

    def test_deterministic_scaffold_has_no_grants_and_stays_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            jobs = Path(tmp) / "drafts"
            args = ["report-writer", "--jobs-dir", str(jobs), "--root", str(root)]
            self.assertEqual(newjob.main([*args, "--skeleton", "--kind", "agent-job"]), 0)
            source = jobs / "report-writer/job.toml"
            manifest = schema.parse(tomllib.loads(source.read_text()))
            self.assertEqual(manifest.agent["engine"], "deterministic")
            self.assertEqual(manifest.scope_for(manifest.unit), [])
            self.assertFalse(manifest.enabled)
            self.assertEqual(newjob.main([*args, "--skeleton", "--kind", "agent-job"]), 1)
