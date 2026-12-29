import io
import json
import tempfile
import tomllib
from contextlib import redirect_stderr
from pathlib import Path
import unittest

from cli import klass
from common import config, doors, paths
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

    def narrowed(self, door_rules, job_rules, row="reports-write"):
        """Check the grant of a job with these rules for a door row with those."""
        door = definition()
        if door_rules is not None:
            door["rows"][1]["rules"] = door_rules
        data = job()
        data["routes"]["reports"]["rules"] = {row: job_rules}
        m = schema.parse(data)
        klass.check_grants(m, {"reports": doors.parse(door)}, install=True)
        return m

    def test_job_rules_stay_out_of_the_params(self):
        m = self.narrowed({"query": "any"}, {"query": {}})
        self.assertEqual(m.tctx()["reports"]["params"], job()["routes"]["reports"])
        self.assertEqual(m.tctx()["reports"]["rules"], {"reports-write": {"query": {}}})

    def test_job_rules_that_fit_the_door(self):
        def field(value):
            return {"body": {"json": {"fields": {"a": value}}}}

        for door, narrower in (
            ({}, {}), ({"max_bytes": 9}, {"max_bytes": 8}), ({"body": "any"}, {"body": "any", "max_bytes": 5}),
            ({"body": {"json": {"any": True}}}, {"no_secrets": True}), (field({"text": 9}), {"max_bytes": 5}),
            ({"query": "any"}, {"query": {"a": {"text": 1}}}), ({"query": {"a": {"int": [1, 9]}}}, {"query": {"a": {"in": ["9"]}}}),
            ({"headers": {"x-a": {"text": 5}}}, {"headers": {"x-a": {"in": ["1"]}}}),
            (field({"any": True}), field({"fields": {"b": {"text": 1}}})), (field({"text": 9}), field({"in": ["on"]})),
            (field({"text": 9}), field({"match": "[a-z]{1,9}"})), (field({"match": "[a-z]{1,9}"}), field({"match": "[a-f]{2}"})),
            (field({"int": [1, 9]}), field({"int": [2, 9]})), (field({"text": 9, "optional": True}), field({"text": 9})),
            (field({"list": {"text": 9}, "size": [0, 9]}), field({"list": {"in": ["x"]}, "size": [1, 2]})),
            ({"body": {"mcp": {"handshake": True, "tools": ["a", "b"], "arguments": {"a": {"fields": {"n": {"text": 9}}}}}}},
             {"body": {"mcp": {"arguments": {"a": {"fields": {"n": {"text": 5}}}, "b": {"fields": {}}}}}}),
            ({"body": {"rpc": {"methods": ["a", "b"]}}}, {"body": {"rpc": {"methods": ["a"]}}}),
            ({"body": {"graphql": {"query": ["a", "b"]}}}, {"body": {"graphql": {"query": ["b"]}}}),
        ):
            with self.subTest(door=door, narrower=narrower):
                self.narrowed(door, narrower)

    def test_job_rules_that_do_not_fit_the_door_are_refused(self):
        def field(value):
            return {"body": {"json": {"fields": {"a": value}}}}

        one = {"body": {"mcp": {"tools": ["a"], "arguments": {"a": {"fields": {"n": {"text": 9}}}}}}}
        for door, job_rules, message in (
            (None, {}, "the door has no rules"), ({}, [], "expected a table"), ({}, {"other": 1}, "unknown key"),
            ({"max_bytes": 9}, {"max_bytes": 10}, "the door allows 9"), ({}, {"body": "any"}, "same kind of body"),
            ({"body": "any"}, field({"text": 1}), "same kind of body"), (field({"text": 1}), {"body": {}}, "same kind of body"),
            (field({"text": 1}), {"body": "any"}, "same kind of body"), (field({"text": 1}), one, "same kind of body"),
            ({}, {"query": "any"}, "more than the door"), ({}, {"query": {"a": {"text": 1}}}, "does not list 'a'"),
            ({}, {"headers": {"x-a": {"text": 1}}}, "does not list 'x-a'"),
            (field({"text": 9}), {"body": {"json": {"fields": {"b": {"text": 1}}}}}, "does not list 'b'"),
            (field({"text": 9}), field({"text": 9, "optional": True}), "the door requires"),
            (field({"text": 9}), field({"text": 10}), "a: text allows more"), (field({"text": 9}), field({"any": True}), "any allows more"),
            (field({"text": 2}), field({"in": ["on", "off"]}), "does not allow 'off'"),
            (field({"int": [0, 1]}), field({"in": [True]}), "does not allow True"),
            (field({"int": [1, 9]}), field({"int": [0, 9]}), "int allows more"),
            (field({"match": "[a-z]{1,9}"}), field({"text": 5}), "text allows more"),
            (field({"match": "[a-z]{2}"}), field({"match": "[a-z]{3}"}), "match allows more"),
            (field({"list": {"text": 9}, "size": [1, 2]}), field({"list": {"text": 9}, "size": [0, 2]}), "list allows more"),
            (field({"list": {"text": 9}, "size": [1, 2]}), field({"list": {"text": 10}, "size": [1, 2]}), "text allows more"),
            (field({"fields": {}}), field({"fields": {}, "more": True}), "fields allows more"),
            (one, {"body": {"mcp": {"tools": ["a", "b"]}}}, "does not list 'b'"), (one, {"body": {"mcp": {"handshake": True}}}, "handshake"),
            (one, {"body": {"mcp": {"answers": True}}}, "answers: the door does not allow it"),
            (one, {"body": {"mcp": {"arguments": {"a": {"any": True}}}}}, "any allows more"),
            (one, {"body": {"mcp": {"arguments": {"b": {"any": True}}}}}, "names from tools"),
            ({"body": {"rpc": {"methods": ["a"]}}}, {"body": {"rpc": {"methods": ["b"]}}}, "does not list 'b'"),
            ({"body": {"graphql": {"query": ["a"]}}}, {"body": {"graphql": {"query": ["b"]}}}, "does not list 'b'"),
            ({"body": {"graphql": {"query": ["a"]}}}, {"body": {"graphql": {"mutation": ["a"]}}}, "does not list 'a'"),
        ):
            with self.subTest(door=door, job=job_rules), self.assertRaisesRegex(
                    schema.ManifestError, f"routes.reports.rules.reports-write: .*{message}"):
                self.narrowed(door, job_rules)
        shows = {"body": {"json": {"any": True}}, "show": ["title"]}
        self.narrowed(shows, {"max_bytes": 9})
        with self.assertRaisesRegex(schema.ManifestError, "only the door file can set"):
            self.narrowed(shows, {"show": ["note"]})
        with self.assertRaisesRegex(schema.ManifestError, "reports-other is not a row of this job"):
            self.narrowed({}, {}, row="reports-other")

    def test_newjob_and_klass_add_refuse_job_rules_that_allow_more(self):
        door = definition()
        door["rows"][1]["rules"] = {"max_bytes": 9}
        text = """schema = 1
class = "report-writer"
uid = 20321
command = ["/bin/echo", "run"]
[helpers]
test = ["/bin/echo", "test"]
[token.test_rows]
reports = ["reports-read"]
[routes.reports.rules.reports-write]
max_bytes = 10
"""
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp + paths.DOORS_DIR)
            folder.mkdir(parents=True)
            (folder / "reports.json").write_bytes(doors.dumps(doors.parse(door)))
            file = Path(tmp, "jobs/report-writer/job.toml")
            file.parent.mkdir(parents=True)
            file.write_text(text)
            message = "routes.reports.rules.reports-write: max_bytes: the door allows 9"
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(newjob.main(["report-writer", "--jobs-dir", f"{tmp}/jobs", "--root", tmp]), 1)
            self.assertIn(message, err.getvalue())
            with self.assertRaisesRegex(schema.ManifestError, message):
                klass.build_add(config.site(), newjob.System(tmp), jobs=[str(file)])

    def test_forward_reaches_a_tailnet_address_only_when_the_site_lists_it_alone(self):
        def forward(cidrs, address, to=None):
            data = job() | {"sandbox": {"forward": {"peer": {"to": to or f"{address}:443", "allow": [address]}}}}
            site = f'schema = 1\n[site]\nname = "example"\n[network]\nlan_cidrs = {json.dumps(cidrs)}\n'
            with config.using(config.loads(site)):
                return "\n".join(generate.forward_units(schema.parse(data)).values())

        units = forward(["100.64.0.7/32"], "100.64.0.7")
        self.assertIn("--exit-idle-time=10min 100.64.0.7:443\n", units)
        self.assertIn("IPAddressAllow=100.64.0.7\n", units)
        for cidrs, address, to, error in (
                (["100.64.0.7/32"], "100.64.0.8", None, "lan_cidrs"),
                (["100.64.0.0/10"], "100.64.0.7", None, "not a fixed upstream"),
                (["100.64.0.6/31"], "100.64.0.7", None, "not a fixed upstream"),
                (["100.64.0.7/32"], "100.64.0.7", "peer.example.com:443", "not a fixed upstream"),
                (["100.64.0.7/32"], "100.64.0.0/10", "100.64.0.7:443", "exactly its own address"),
                (["127.0.0.1/32"], "127.0.0.1", None, "not a fixed upstream")):
            with self.subTest(cidrs=cidrs, address=address, to=to), self.assertRaisesRegex(schema.ManifestError, error):
                forward(cidrs, address, to)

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

    def test_a_failed_job_starts_the_unit_the_site_names(self):
        data = job() | {"after_run": "tidy", "io": {"consumes_queue": True}, "schedule": {"queue_trigger": "take"}}
        data["helpers"].update(tidy=["/bin/echo", "tidy"], take=["/bin/echo", "take"])
        watching = job() | {"schedule": {"path_changed": ["/srv/pub/notes/today.json"], "on_calendar": ["daily"]}}
        always_on = job() | {"service": {"heartbeat_sec": 60}}

        def units(unit=None):
            setting = f'[classes]\non_failure = "{unit}"\n' if unit is not None else ""
            with config.using(config.loads(f'schema = 1\n[site]\nname = "example"\n{setting}')):
                m, service = schema.parse(data), schema.parse(always_on)
                paths = generate.queue_path_unit(m) + generate.path_unit(schema.parse(watching))
                return (generate.service(m), generate.service(m, "take"), paths, generate.service(service),
                        "\n".join(generate.unit_properties(service)))

        main, helper, path_units, service, shell = units("site-alert@%n.service")
        self.assertIn("\nOnFailure=site-alert@%n.service i17-job-report-writer-tidy.service\n", main)
        for text in (helper, service):
            self.assertIn("\nOnFailure=site-alert@%n.service\n", text)
        self.assertEqual(path_units.count("\nOnFailure=site-alert@%n.service\n"), 2)
        self.assertIn("\nSuccessExitStatus=143\n", service)      # a normal stop of an always-on job
        for text in (main, helper, shell):
            self.assertNotIn("SuccessExitStatus", text)

        main, helper, path_units, service, shell = units()
        self.assertIn("\nOnFailure=i17-job-report-writer-tidy.service\n", main)
        for text in (helper, path_units, service):
            self.assertNotIn("OnFailure", text)
        self.assertNotIn("SuccessExitStatus", service)

        for bad in ("site-alert", "site-alert@%i.service", "a.service b.service", "a.service\\nExecStart=/bin/true"):
            with self.subTest(unit=bad), self.assertRaisesRegex(config.SiteError, "classes.on_failure"):
                units(bad)

    def test_check_reports_a_code_folder_that_others_can_change(self):
        site = """schema = 1
[site]
name = "example"
[classes]
read_everything = ["report-reader"]
privileged_code_dir = "/usr/local/lib/site-code"
"""
        manifest = """schema = 1
class = "report-reader"
uid = 20321
command = ["/usr/local/lib/site-code/run"]
[sandbox]
read_everything = true
private_network = false
ip_address_allow = ["192.0.2.7"]
"""
        with tempfile.TemporaryDirectory() as tmp, config.using(config.loads(site)):
            system = newjob.System(tmp)
            code = Path(system.p("/usr/local/lib/site-code"))
            jobs = Path(system.p("/etc/i17/jobs"))
            for folder in (code, jobs):
                folder.mkdir(parents=True)
            (code / "run").write_text("")
            (jobs / "report-reader.toml").write_text(manifest)
            code.chmod(0o755)
            (code / "run").chmod(0o755)
            self.assertNotIn("must be a", "\n".join(newjob.check(system)))
            for path in (code / "run", code.parent):       # a parent folder counts too
                path.chmod(0o775)
                self.assertIn(f"{path}: must be a", "\n".join(newjob.check(system)))
                path.chmod(0o755)

    def test_monitor_is_read_as_seconds_for_a_watcher(self):
        scheduled = job() | {"schedule": {"on_calendar": ["daily"], "helpers": {"verify": {"on_calendar": ["weekly"]}}}}
        scheduled["helpers"]["verify"] = ["/bin/echo", "verify"]
        always_on = job() | {"service": {"heartbeat_sec": 60}}
        for data, monitor, expected in (
                (scheduled, {"success_within": "26h"}, {"kind": "success_within", "value": 93600, "helpers": {}}),
                (scheduled, {"success_within": "3d", "helpers": {"verify": "8d"}},
                 {"kind": "success_within", "value": 259200, "helpers": {"verify": 691200}}),
                (always_on, {"heartbeat_within": "15min"}, {"kind": "heartbeat_within", "value": 900, "helpers": {}}),
                (always_on, {"url": "http://127.0.0.1:8090/"},
                 {"kind": "url", "value": "http://127.0.0.1:8090/", "helpers": {}}),
                (job(), {"none": "started by hand"}, {"kind": "none", "value": "started by hand", "helpers": {}})):
            with self.subTest(monitor=monitor):
                self.assertEqual(schema.parse(data | {"monitor": monitor}).monitor, expected)
        self.assertIsNone(schema.parse(job()).monitor)

    def test_monitor_refuses_what_a_watcher_could_not_check(self):
        scheduled = job() | {"schedule": {"on_calendar": ["daily"]}}
        always_on = job() | {"service": {"heartbeat_sec": 600}}
        for data, monitor, error in (
                (scheduled, "26h", "expected a table"),
                (scheduled, {}, "exactly one of"),
                (scheduled, {"success_within": "26h", "none": "reason"}, "exactly one of"),
                (scheduled, {"success_within": "26h", "sucess_within": "3h"}, "unknown key"),
                (scheduled, {"success_within": "1 day"}, "a span like"),
                (scheduled, {"success_within": "5min"}, "a span like"),
                (scheduled, {"success_within": 26}, "expected str"),
                (scheduled, {"success_within": "26h", "helpers": {"test": "26h"}}, "not a helper with a timer"),
                (job(), {"success_within": "26h"}, "only for a class with a timer"),
                (scheduled, {"heartbeat_within": "15min"}, "only for an always-on class"),
                (scheduled, {"url": "http://127.0.0.1:8090/"}, "only for an always-on class"),
                (always_on, {"heartbeat_within": "15min"}, "a span like"),
                (always_on, {"url": "http://127.0.0.1:8090/?key=value"}, "without a query"),
                (job(), {"none": " "}, "write the reason")):
            with self.subTest(monitor=monitor), self.assertRaisesRegex(schema.ManifestError, error):
                schema.parse(data | {"monitor": monitor})

    def test_monitor_limits(self):
        scheduled = job() | {"schedule": {"on_calendar": ["daily"], "helpers": {"verify": {"on_calendar": ["weekly"]}}}}
        scheduled["helpers"]["verify"] = ["/bin/echo", "verify"]
        always_on = job() | {"service": {"heartbeat_sec": 60}}
        for data, key, monitor, low, below, high, above in (
                (scheduled, "success_within", lambda v: {"success_within": v}, "15min", "14min", "100d", "101d"),
                (scheduled, "helpers.verify", lambda v: {"success_within": "26h", "helpers": {"verify": v}},
                 "15min", "14min", "100d", "101d"),
                (always_on, "heartbeat_within", lambda v: {"heartbeat_within": v}, "5min", "4min", "1d", "25h")):
            for span in (low, high):
                with self.subTest(key=key, accepted=span):
                    schema.parse(data | {"monitor": monitor(span)})
            for span in (below, above):
                with self.subTest(key=key, refused=span), \
                        self.assertRaisesRegex(schema.ManifestError, f"monitor.{key}: a span like"):
                    schema.parse(data | {"monitor": monitor(span)})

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
