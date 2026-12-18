import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from agentgateway import gen
from common import doors, paths
from tests.test_mint import reporter, reports_door


class TestAgentgatewayGen(unittest.TestCase):
    def test_empty_install_serves_no_route(self):
        cfg = gen.generate({})
        self.assertEqual(cfg["routes"], [])
        self.assertEqual(cfg["gateways"][paths.PREFIX]["bindAddress"], "127.0.0.1")

    def test_document_sets_https_origin_and_auth_location_without_values(self):
        for auth, expected in (
            ({"type": "none"}, None),
            ({"type": "bearer", "credential": "reading-seal"}, {"header": {"name": "Authorization", "prefix": "Bearer "}}),
            ({"type": "header", "credential": "reading-seal", "header": "X-Access", "prefix": "Key "},
             {"header": {"name": "X-Access", "prefix": "Key "}}),
            ({"type": "query", "credential": "reading-seal", "param": "key"}, {"queryParameter": {"name": "key"}}),
        ):
            with self.subTest(auth=auth):
                door = doors.parse(dict(reports_door(auth).doc, upstream="https://reports.example.invalid:8443"))
                cfg = gen.generate({}, doors={door.name: door}, creds_dir="/test/seals")
                by_row = {r["name"]: r for r in cfg["routes"]}
                self.assertEqual(set(by_row), {"reports-read", "reports-publish", "reports-delete"})
                self.assertEqual(by_row["reports-read"]["matches"], [
                    {"path": {"pathPrefix": "/reports/reports"}, "method": "GET"}])
                self.assertEqual(by_row["reports-publish"]["matches"], [
                    {"path": {"exact": "/reports/publish"}, "method": "POST"}])
                backend = by_row["reports-read"]["backends"][0]
                self.assertEqual(backend["host"], "reports.example.invalid:8443")
                self.assertEqual(backend["policies"]["backendTLS"], {})
                if expected is None:
                    self.assertNotIn("backendAuth", backend["policies"])
                else:
                    self.assertEqual(backend["policies"]["backendAuth"]["key"], {
                        "value": {"file": "/test/seals/reading-seal"}, "location": expected,
                    })

    def test_missing_seal_or_tampered_config_does_not_replace_previous_config(self):
        door = reports_door({"type": "bearer", "credential": "report-seal"})
        job = reporter()
        with TemporaryDirectory() as root:
            defs = Path(doors.doors_dir(root))
            defs.mkdir(parents=True)
            cfg = Path(root + paths.AGW_CONFIG)
            cfg.parent.mkdir(parents=True, exist_ok=True)
            kwargs = {"root": root, "owner": os.geteuid()}
            self.assertEqual(gen.write_checked({}, **kwargs), [])
            before = cfg.read_bytes()
            (defs / "reports.json").write_bytes(doors.dumps(door))
            self.assertIn("missing sealed gateway credential", gen.write_checked({job.job_class: job}, **kwargs)[0])
            self.assertEqual(cfg.read_bytes(), before)
            seals = Path(doors.cred_dir(root))
            seals.mkdir(parents=True)
            (seals / "report-seal").touch()
            self.assertEqual(gen.write_checked({job.job_class: job}, **kwargs), [])
            self.assertEqual(len(json.loads(cfg.read_text().split("\n", 1)[1])["routes"]), 3)
            cfg.write_bytes(b"manual edit")
            self.assertIn("differs", gen.write_checked({}, **kwargs)[0])
            self.assertEqual(cfg.read_bytes(), b"manual edit")
