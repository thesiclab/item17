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
                [route] = cfg["routes"]
                self.assertEqual(route["name"], "reports")
                self.assertEqual(route["matches"], [{"path": {"pathPrefix": "/reports"}}])
                backend = route["backends"][0]
                self.assertEqual(backend["host"], "reports.example.invalid:8443")
                self.assertEqual(backend["policies"]["backendTLS"], {})
                if expected is None:
                    self.assertNotIn("backendAuth", backend["policies"])
                else:
                    self.assertEqual(backend["policies"]["backendAuth"]["key"], {
                        "value": {"file": "/test/seals/reading-seal"}, "location": expected,
                    })

    def test_fixed_address_and_plain_http(self):
        def route(**changes):
            door = doors.parse(dict(reports_door({"type": "none"}).doc, **changes))
            [route] = gen.generate({}, doors={door.name: door})["routes"]
            return route["backends"][0], route["policies"]["urlRewrite"]

        path, name = {"path": {"prefix": "/"}}, "reports.example.invalid"
        for port, authority in (("", name), (":8443", f"{name}:8443")):
            with self.subTest(port=port):
                self.assertEqual(route(upstream=f"https://{name}{port}", address="192.0.2.20"), (
                    {"host": f"192.0.2.20{port or ':443'}", "policies": {"backendTLS": {"hostname": name}}},
                    {**path, "authority": {"full": authority}}))
        self.assertEqual(route(upstream=f"https://{name}"),
                         ({"host": f"{name}:443", "policies": {"backendTLS": {}}}, path))
        self.assertEqual(route(upstream="http://10.20.0.5:3000"), (
            {"host": "10.20.0.5:3000"}, {**path, "authority": {"full": "10.20.0.5:3000"}}))

    def test_condition_names_each_row_a_caller_can_use(self):
        def condition(door, manifests):
            [route] = gen.generate(manifests, doors={door.name: door})["routes"]
            [rule] = route["policies"]["authorization"]["rules"]
            return rule["require"]

        job, door = reporter(), reports_door()
        _, read, publish, delete = condition(door, {job.job_class: job}).split("(request.method in ")
        for text, method, path, row_id in (
            (read, "GET", 'request.path.startsWith("/reports/reports/")', "reports-read"),
            (publish, "POST", 'request.path == "/reports/publish"', "reports-publish"),
            (delete, "POST", 'request.path == "/reports/report"', "reports-delete"),
        ):
            with self.subTest(row=row_id):
                self.assertTrue(text.startswith(f'["{method}"] && '))
                self.assertIn(path, text)
                self.assertIn(f'"{row_id}" in jwt.tctx["reports"].rows', text)
        self.assertIn(job.unit, publish)
        self.assertNotIn(job.test_unit, publish)
        self.assertNotIn(job.unit, delete)
        only_jobs = doors.parse(dict(door.doc, users=["job:reporter"], rows=door.doc["rows"][:2]))
        self.assertEqual(condition(only_jobs, {}), "false")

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
            self.assertEqual(len(json.loads(cfg.read_text().split("\n", 1)[1])["routes"]), 1)
            cfg.write_bytes(b"manual edit")
            self.assertIn("differs", gen.write_checked({}, **kwargs)[0])
            self.assertEqual(cfg.read_bytes(), b"manual edit")
