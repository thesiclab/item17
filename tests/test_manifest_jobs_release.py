"""Job manifests validate release paths and pin the selected release in each unit."""

from pathlib import Path
import tomllib
import unittest
from unittest import mock

from common import config, paths, registry
from install import render
from manifest import generate, schema
from manifest.plugin import Plugin
from tests import TESTBOX_SITE


def settings(enabled=True):
    text = Path(TESTBOX_SITE).read_text(encoding="utf-8")
    return config.loads(text + f"\n[jobs_store]\nenabled = {str(enabled).lower()}\n"
                        'private_parts = ["reporter", "collector"]\n', "jobs-store.toml")


def read_binds(text):
    return next(line.partition("=")[2].split() for line in text.splitlines()
                if line.startswith("BindReadOnlyPaths="))


class JobsReleaseManifest(unittest.TestCase):
    def setUp(self):
        site = config.using(settings())
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)

    def manifest(self, *, code=True):
        entry = ["/usr/bin/python3", "-I", f"{paths.JOBS_RUN}/reports/run.py" if code else "/srv/jobs/report.py"]
        return {"schema": 1, "class": "reporter", "uid": 20500, "command": entry,
                "helpers": {"test": [*entry, "--test"], "retry": [*entry, "--retry"]},
                "sandbox": {"code_roots": ["reports", "lib/paths.py"]} if code else {}}

    def test_main_and_other_helpers_pin_current_but_test_pins_candidate(self):
        manifest = self.manifest()
        manifest["sandbox"]["bind_read_only"] = ["/srv/pub/publisher/data"]
        m = schema.parse(manifest)
        for helper in (None, "retry", "test"):
            with self.subTest(helper=helper):
                unit = generate.service(m, helper)
                source = paths.JOBS_CANDIDATE if helper == "test" else paths.JOBS_CURRENT
                self.assertEqual([b for b in read_binds(unit) if paths.JOBS_STORE in b],
                                 [f"{source}:{paths.JOBS_RUN}"])
                self.assertIn("/srv/pub/publisher/data", read_binds(unit))
                self.assertIn(f"{paths.JOBS_RUN}/reports/run.py", unit)
                self.assertIn(f"TemporaryFileSystem={paths.JOBS_STORE}:ro {paths.JOBS_PRIVATE_STORE}:ro\n", unit)
                self.assertFalse(any(line.startswith("BindPaths=") and paths.JOBS_STORE in line
                                     for line in unit.splitlines()))

    def test_legacy_units_do_not_bind_a_release(self):
        manifest = self.manifest(code=False)
        manifest["sandbox"]["bind_read_only"] = ["/srv/jobs/report.py"]
        for enabled in (False, True):
            with self.subTest(enabled=enabled), config.using(settings(enabled)):
                unit = generate.service(schema.parse(manifest))
                self.assertIn("/srv/jobs/report.py", read_binds(unit))
                self.assertNotIn(paths.JOBS_RUN, unit)
                self.assertEqual(paths.JOBS_STORE in unit, enabled)

    def test_nonempty_roots_require_enabled_store_and_explicit_test(self):
        manifest = self.manifest()
        with config.using(settings(False)), self.assertRaisesRegex(schema.ManifestError, "enabled = true"):
            schema.parse(manifest)
        del manifest["helpers"]["test"]
        with self.assertRaisesRegex(schema.ManifestError, "explicit helpers.test"):
            schema.parse(manifest)

    def test_test_must_run_the_main_entry_point(self):
        manifest = self.manifest()
        manifest["helpers"]["test"][2] = f"{paths.JOBS_RUN}/reports/other.py"
        with self.assertRaisesRegex(schema.ManifestError, "TEST must start with the class's own entry point"):
            schema.parse(manifest)

    def test_roots_are_distinct_normalized_release_relative_paths(self):
        manifest = self.manifest()
        for roots in ([""], ["/reports"], ["../lib"], ["reports/../lib"], ["reports/./lib"], ["reports/"],
                      ["reports//lib"], [".git"], ["reports/.data"], ["reports\tlib"], ["reports", "reports"],
                      [f"dir-{i}" for i in range(17)], "reports"):
            with self.subTest(roots=roots):
                manifest["sandbox"]["code_roots"] = roots
                with self.assertRaisesRegex(schema.ManifestError, "code_roots"):
                    schema.parse(manifest)

    def test_command_helper_and_stop_post_paths_must_lie_in_roots(self):
        for path in (f"{paths.JOBS_RUN}/reports-copy/run.py", f"{paths.JOBS_RUN}/reports/../lib/paths.py",
                     f"{paths.JOBS_RUN}/../run/reports/run.py", f"/{paths.JOBS_RUN}/reports/run.py",
                     f"{paths.JOBS_STORE}/./run/reports/run.py", paths.JOBS_RUN, f"{paths.JOBS_RUN}/reports/.data"):
            for field in ("command", "retry", "stop_post"):
                with self.subTest(path=path, field=field):
                    manifest = self.manifest()
                    argv = ["/usr/bin/python3", "-I", path]
                    if field == "retry":
                        manifest["helpers"][field] = argv
                    else:
                        manifest[field] = argv
                    with self.assertRaisesRegex(schema.ManifestError, "not normalized|inside sandbox.code_roots"):
                        schema.parse(manifest)
        manifest = self.manifest(code=False)
        manifest["command"] = [f"{paths.JOBS_RUN}/reports/run"]
        with self.assertRaisesRegex(schema.ManifestError, "sandbox.code_roots"):
            schema.parse(manifest)

    def test_release_pointers_and_paths_cannot_be_bound_directly(self):
        for path in (paths.JOBS_CURRENT, paths.JOBS_CANDIDATE, paths.JOBS_RUN, paths.JOBS_PRIVATE_STORE,
                     str(Path(paths.JOBS_STORE).parent)):
            with self.subTest(path=path):
                manifest = self.manifest()
                manifest["sandbox"]["bind_read_only"] = [path]
                with self.assertRaisesRegex(schema.ManifestError, "bound by the generator"):
                    schema.parse(manifest)
        for source in (paths.JOBS_CURRENT, paths.JOBS_CANDIDATE, paths.JOBS_STORE + "/releases/demo",
                       paths.JOBS_PRIVATE_STORE + "/reporter/current"):
            with self.subTest(source=source):
                manifest = self.manifest()
                manifest["command"] = [source + "/run"]
                with self.assertRaisesRegex(schema.ManifestError, "not a store path"):
                    schema.parse(manifest)

    def test_moved_jobs_do_not_use_live_code_paths_or_binds(self):
        for directory in ("/srv/jobs", config.site().operator_home + "/jobs"):
            with self.subTest(directory=directory):
                manifest = self.manifest()
                manifest["sandbox"]["bind_read_only"] = [directory + "/reporter/"]
                with self.assertRaisesRegex(schema.ManifestError, "cannot bind legacy job code"):
                    schema.parse(manifest)
        manifest = self.manifest()
        manifest["helpers"]["retry"][2] = "/srv/jobs/legacy.py"
        with self.assertRaisesRegex(schema.ManifestError, "cannot use legacy job code"):
            schema.parse(manifest)
        manifest = self.manifest()
        other_home = config.site().operator_home + "/work"
        manifest["sandbox"]["bind_read_only"] = [other_home]
        manifest["helpers"]["retry"][2] = other_home + "/legacy.py"
        with self.assertRaisesRegex(schema.ManifestError, "cannot run code from the operator's home"):
            schema.parse(manifest)

    def test_release_job_can_bind_only_the_sites_exact_read_only_data_grant(self):
        source = "/srv/jobs/data"
        text = Path(TESTBOX_SITE).read_text(encoding="utf-8")
        site = config.loads(text + '\n[classes.release_data_binds]\nreporter = ["/srv/jobs/data"]\n'
                            '\n[jobs_store]\nenabled = true\n')
        data = self.manifest()
        with config.using(site):
            data["sandbox"]["bind_read_only"] = [source]
            unit = generate.service(schema.parse(data))
            self.assertIn(source, read_binds(unit))
            unsafe = dict(data["sandbox"], bind_read_only=[source + "/other"])
            with self.assertRaisesRegex(schema.ManifestError, r"cannot bind legacy job code"):
                schema.parse(dict(data, sandbox=unsafe))
            unsafe = dict(data["sandbox"], bind_read_only=[], bind_read_write=[source])
            with self.assertRaisesRegex(schema.ManifestError, "never writes the operator's home|must not be writable"):
                schema.parse(dict(data, sandbox=unsafe))
            data["helpers"]["retry"][2] = source + "/run.py"
            with self.assertRaisesRegex(schema.ManifestError, "cannot use legacy job code"):
                schema.parse(data)

    def test_explicit_private_code_uses_only_the_class_configured_overlay(self):
        data = self.manifest()
        data["sandbox"].update(code_roots=["reports", "reporter"], private_code="reporter")
        unit = generate.service(schema.parse(data))
        self.assertIn(f"{paths.JOBS_PRIVATE_STORE}/reporter/current:{paths.JOBS_RUN}/reporter", read_binds(unit))
        for name in ("collector", "reports"):
            with self.subTest(name=name), self.assertRaisesRegex(schema.ManifestError, "configured private part"):
                schema.parse(dict(data, sandbox=dict(data["sandbox"], private_code=name)))

    def test_legacy_queue_start_preserves_the_path_filter_and_slow_timer(self):
        data = self.manifest(code=False)
        for kind, pattern in (("json", "*.json"), ("uuid", "[0-9a-f]???????-????-????-????-???????????[0-9a-f]")):
            with self.subTest(kind=kind):
                schedule = {"queue_start": kind, "on_boot_sec": "5min", "on_unit_active_sec": "15min"}
                io = {"consumes_queue": True}
                m = schema.parse(dict(data, schedule=schedule, io=io))
                unit = generate.files_for(m)[f"/etc/systemd/system/{m.unit.removesuffix('.service')}.path"]
                self.assertIn(f"PathExistsGlob=/srv/queue/reporter/{pattern}\n", unit)
                self.assertIn(f"Unit={m.unit}\n", unit)
                with self.assertRaisesRegex(schema.ManifestError, "own queue"):
                    schema.parse(dict(data, schedule=schedule))
                with self.assertRaisesRegex(schema.ManifestError, "not both"):
                    schema.parse(dict(data, schedule=dict(schedule, queue_trigger="retry"), io=io))
                with self.assertRaisesRegex(schema.ManifestError, "needs a calendar or boot timer"):
                    schema.parse(dict(data, schedule={"queue_start": kind}, io=io))
        with self.assertRaisesRegex(schema.ManifestError, "expected 'json' or 'uuid'"):
            schema.parse(dict(data, schedule={"queue_start": "*"}))

    def test_private_overlay_requires_a_root_in_the_matching_part(self):
        manifest = self.manifest()
        for root in ("collector", "collector/scripts"):
            with self.subTest(root=root):
                manifest["sandbox"]["code_roots"] = ["reports", root]
                with self.assertRaisesRegex(schema.ManifestError, "belongs to another class"):
                    schema.parse(manifest)

        manifest["sandbox"]["code_roots"] = ["reporter/scripts", "lib"]
        entry = [f"{paths.JOBS_RUN}/reporter/scripts/start"]
        manifest["command"] = entry
        manifest["helpers"] = {"test": [*entry, "--test"], "retry": entry}
        m = schema.parse(manifest)
        for helper in (None, "retry", "test"):
            with self.subTest(helper=helper):
                selector = "candidate" if helper == "test" else "current"
                mounts = [b for b in read_binds(generate.service(m, helper)) if f":{paths.JOBS_RUN}" in b]
                self.assertEqual(mounts, [f"{paths.JOBS_STORE}/{selector}:{paths.JOBS_RUN}",
                                          f"{paths.JOBS_PRIVATE_STORE}/reporter/{selector}:{paths.JOBS_RUN}/reporter"])

    def test_shell_inheriting_test_settings_still_pins_current(self):
        class ShellUsesTest(Plugin):
            def shell_helper(self, m):
                return "test"

        with mock.patch.object(registry, "extensions", return_value=[ShellUsesTest()]):
            props = generate.unit_properties(schema.parse(self.manifest()))
        self.assertIn(f"{paths.JOBS_CURRENT}:{paths.JOBS_RUN}", read_binds("\n".join(props)))
        self.assertTrue(all(paths.JOBS_CANDIDATE not in prop for prop in props))

    def test_agent_brief_can_come_from_its_declared_code_root(self):
        example = Path(__file__).resolve().parents[1] / "examples/classes/agent-weekly/job.toml"
        text = render.fill(example.read_text(encoding="utf-8"), config.site(), str(example))
        manifest = tomllib.loads(text)
        manifest["sandbox"] = {"code_roots": ["reports"],
                               "hardening_opt_out": manifest["sandbox"]["hardening_opt_out"]}
        brief = f"{paths.JOBS_RUN}/reports/brief.md"
        manifest["agent"]["brief"] = brief
        unit = generate.service(schema.parse(manifest), "test")
        self.assertIn(f"Environment={config.site().env_prefix}_AGENT_BRIEF={brief}\n", unit)
        self.assertIn(f"{paths.JOBS_CANDIDATE}:{paths.JOBS_RUN}", read_binds(unit))
        manifest["agent"]["brief"] = f"{paths.JOBS_RUN}/other/brief.md"
        with self.assertRaisesRegex(schema.ManifestError, r"agent\.brief.*sandbox.code_roots"):
            schema.parse(manifest)

    def test_current_environment_data_uses_the_same_snapshot_as_the_unit(self):
        manifest = self.manifest(code=False)
        manifest["command"] = ["/usr/bin/true"]
        manifest["helpers"] = {"test": ["/usr/bin/true", "--test"]}
        manifest["environment"] = {"DATA": paths.JOBS_CURRENT + "/reports/settings.json",
                                   "UNRELATED": paths.JOBS_STORE + "-extra/settings.json"}
        m = schema.parse(manifest)
        for helper, source in ((None, paths.JOBS_CURRENT), ("test", paths.JOBS_CANDIDATE)):
            with self.subTest(helper=helper):
                unit = generate.service(m, helper)
                self.assertIn(f"{source}:{paths.JOBS_RUN}", read_binds(unit))
                self.assertIn(f"Environment=DATA={paths.JOBS_RUN}/reports/settings.json\n", unit)
                self.assertIn(f"Environment=UNRELATED={paths.JOBS_STORE}-extra/settings.json\n", unit)
        with config.using(settings(False)), self.assertRaisesRegex(schema.ManifestError, "enabled jobs store"):
            schema.parse(manifest)
        for rel in ("collector/settings.json", "reporter/settings.json", "../run/settings.json"):
            with self.subTest(rel=rel):
                manifest["environment"]["DATA"] = paths.JOBS_CURRENT + "/" + rel
                with self.assertRaisesRegex(schema.ManifestError, "normalized public release data path"):
                    schema.parse(manifest)
        manifest["environment"]["DATA"] = paths.JOBS_CURRENT + "/reports/settings.json"
        del manifest["helpers"]["test"]
        with self.assertRaisesRegex(schema.ManifestError, "explicit helpers.test"):
            schema.parse(manifest)

    def test_code_roots_require_the_standard_sandbox(self):
        class Display(Plugin):
            name = "display"
            own_unit = True

            def parse(self, ctx):
                return {}

        with mock.patch.object(registry, "extensions", return_value=[Display()]):
            with self.assertRaisesRegex(schema.ManifestError, "standard job sandbox"):
                schema.parse(self.manifest())

        manifest = self.manifest()
        manifest["class"] = "backup"
        entry = [config.site().python, "-I", config.site().fw_lib + "/backup/run.py"]
        manifest["command"] = entry
        manifest["helpers"] = {"test": [*entry, "--dry-run"]}
        manifest["sandbox"].update(read_everything=True, private_network=False, ip_address_allow=["192.0.2.10"])
        manifest["credentials"] = {"raw": ["restic"]}
        with self.assertRaisesRegex(schema.ManifestError, "without read_everything"):
            schema.parse(manifest)
