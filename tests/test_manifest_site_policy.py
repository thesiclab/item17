"""The site can describe narrow exceptions without changing core class ownership."""
import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import tomllib
import unittest

from cli import klass
from common import config, paths
from manifest import generate, newjob, schema
from tools import jobctl


PROFILE = '''schema = 1
[site]
name = "fixture"
[operator]
job_code_dirs = ["/srv/jobs"]
forbidden_bind_paths = ["/srv/private/restricted"]
[jobs_store]
enabled = true
[classes]
read_everything = ["sample-worker"]
[classes.release_data_binds]
sample-reader = ["/srv/jobs/records/", "/srv/private/restricted", "/srv/pub", "/usr/local/lib/i17-jobs/run",
                 "/usr/local/lib/i17-jobs-private/sample-reader"]
[classes.site_managed.sample-worker]
manifest_keys = ["installer_metadata"]
sandbox_keys = ["installer_hint"]
[classes.site_managed.sample-other]
[credentials]
raw = ["fixture-secret"]
'''

MANAGED = '''schema = 1
class = "sample-worker"
uid = 20000
command = ["/usr/local/bin/sample-worker"]

[helpers]
test = ["/usr/local/bin/sample-probe"]

[installer_metadata]
settings = { checks = [1, true, "custom"] }

[sandbox]
installer_hint = "opaque"
'''


def reader():
    executable = paths.JOBS_RUN + "/sample-reader/read"
    return {"schema": 1, "class": "sample-reader", "uid": 20001, "command": [executable],
            "helpers": {"test": [executable, "--test"]},
            "sandbox": {"code_roots": ["sample-reader"], "bind_read_only": ["/srv/jobs/records"]}}


class ManifestSitePolicy(unittest.TestCase):
    def setUp(self):
        self.site = config.loads(PROFILE)
        self.enterContext(config.using(self.site))

    def test_release_data_bind_is_exact_read_only_and_class_specific(self):
        for spelling in ("/srv/jobs/records", "/srv/jobs/records/"):
            with self.subTest(spelling=spelling):
                data = reader()
                data["sandbox"]["bind_read_only"] = [spelling]
                unit = generate.service(schema.parse(data))
                binds = next(line.removeprefix("BindReadOnlyPaths=").split() for line in unit.splitlines()
                             if line.startswith("BindReadOnlyPaths="))
                self.assertIn(spelling, binds)

        for bind in ("/srv/jobs/records/child", "/srv/jobs/other"):
            with self.subTest(bind=bind), self.assertRaisesRegex(schema.ManifestError, "cannot bind legacy job code"):
                data = reader()
                data["sandbox"]["bind_read_only"] = [bind]
                schema.parse(data)

        data = reader()
        data["class"] = "sample-unlisted"
        with self.assertRaisesRegex(schema.ManifestError, "cannot bind legacy job code"):
            schema.parse(data)

        # A parent that passes general sandbox validation is still too broad.
        profile = PROFILE.replace("[classes.release_data_binds]", '[classes.state_binds]\nsample-reader = ["/srv/jobs"]\n'
                                  "[classes.release_data_binds]")
        with config.using(config.loads(profile)):
            data = reader()
            data["sandbox"]["bind_read_only"] = ["/srv/jobs"]
            with self.assertRaisesRegex(schema.ManifestError, "cannot bind legacy job code"):
                schema.parse(data)

        for ro in ([], ["/srv/jobs/records"]):
            with self.subTest(read_only=ro), self.assertRaisesRegex(schema.ManifestError, "must not be writable"):
                data = reader()
                data["sandbox"].update(bind_read_only=ro, bind_read_write=["/srv/jobs/records/"])
                schema.parse(data)

    def test_a_whole_job_code_folder_is_readable_only_when_the_site_lists_it(self):
        def parse(folder, listed, **changes):
            profile = PROFILE.replace('job_code_dirs = ["/srv/jobs"]', f'job_code_dirs = ["{folder}"]')
            profile = profile.replace('sample-reader = ["/srv/jobs/records/",', f'sample-reader = ["{listed}",')
            data = reader()
            data["sandbox"].update({"bind_read_only": [folder]} | changes)
            with config.using(config.loads(profile)):
                return schema.parse(data)

        legacy = "/home/operator/jobs"
        self.assertEqual(parse(legacy, legacy).bind_read_only, [legacy])
        for folder, listed, changes, error in (
                (legacy, "/home/operator/other", {}, "is outside"),
                (legacy, legacy + "/data", {}, "is outside"),
                (legacy, legacy, {"code_roots": []}, "is outside"),
                (legacy, legacy, {"bind_read_only": [], "bind_read_write": [legacy]}, "is outside"),
                (legacy, legacy, {"bind_read_write": [legacy]}, "must not be writable")):
            with self.subTest(folder=folder, listed=listed, changes=changes), \
                    self.assertRaisesRegex(schema.ManifestError, error):
                parse(folder, listed, **changes)

    def test_a_listed_folder_cannot_hold_a_forbidden_path(self):
        data = reader()
        data["sandbox"]["bind_read_only"] = ["/srv/pub/records"]
        for forbidden, refused in (("/srv/pub/other", False), ("/srv/pub/records/restricted", True)):
            profile = PROFILE.replace('forbidden_bind_paths = ["/srv/private/restricted"]',
                                      f'forbidden_bind_paths = ["{forbidden}"]')
            profile = profile.replace('sample-reader = ["/srv/jobs/records/",', 'sample-reader = ["/srv/pub/records",')
            with self.subTest(forbidden=forbidden), config.using(config.loads(profile)):
                if refused:
                    with self.assertRaisesRegex(schema.ManifestError, "a path no job may bind"):
                        schema.parse(data)
                else:
                    self.assertEqual(schema.parse(data).bind_read_only, ["/srv/pub/records"])

    def test_a_state_folder_cannot_hold_the_home_or_a_forbidden_path(self):
        def parse(folder):
            data = reader()
            data["sandbox"] = {"bind_read_write": [folder]}
            profile = PROFILE.replace("[classes.release_data_binds]", f'[classes.state_binds]\nsample-reader = ["{folder}"]\n'
                                      "[classes.release_data_binds]")
            with config.using(config.loads(profile)):
                data["command"] = data["helpers"]["test"] = ["/usr/local/bin/sample-reader"]
                return schema.parse(data)

        for folder in ("/etc/sample", "/run/sample", "/var/lib/sample", "/srv/state/sample"):
            with self.subTest(folder=folder):
                self.assertEqual(parse(folder).bind_read_write, [folder])
        for folder in ("/etc", "/run", "/var", "/var/lib", "/home", "/home/operator"):
            with self.subTest(folder=folder), \
                    self.assertRaisesRegex(schema.ManifestError, "holds the operator's home or a path no job may bind"):
                parse(folder)
        with self.assertRaisesRegex(schema.ManifestError, "is not normalized"):
            parse("//etc")

    def test_a_job_code_folder_cannot_hold_the_home_or_a_forbidden_path(self):
        def load(folder, forbidden=""):
            profile = PROFILE.replace('job_code_dirs = ["/srv/jobs"]', f'job_code_dirs = ["/srv/jobs", "{folder}"]')
            # Without a value of its own the site has the default forbidden paths.
            return config.loads(profile.replace('forbidden_bind_paths = ["/srv/private/restricted"]\n', forbidden))

        for folder in ("/home/operator/jobs", "~/jobs", "/srv/work", "/var/lib/sample"):
            with self.subTest(folder=folder):
                load(folder)
        for folder in ("", "/", "//", "/etc", "//etc", "/etc/", "/srv/../etc", "/run", "/var", "/var/lib", "/home",
                       "/home/operator", "~"):
            with self.subTest(folder=folder), self.assertRaisesRegex(config.SiteError, "operator.job_code_dirs"):
                load(folder)
        with self.assertRaisesRegex(config.SiteError, "operator.job_code_dirs"):
            load("/srv/work", 'forbidden_bind_paths = ["/srv/work/restricted"]\n')

    def test_a_site_can_name_one_more_code_folder_for_privileged_classes(self):
        profile = PROFILE.replace('read_everything = ["sample-worker"]',
                                  'read_everything = ["sample-reader"]\nprivileged_code_dir = "/usr/local/lib/site-code"')
        profile += '[credentials.rotating]\nfixture-secret = "sample-rotator"\n'

        def parse(script, site=profile, **changes):
            data = {"schema": 1, "class": "sample-reader", "uid": 20001, "command": ["/usr/bin/python3", "-I", script],
                    "sandbox": {"read_everything": True, "private_network": False, "ip_address_allow": ["192.0.2.7"]}}
            with config.using(config.loads(site)):
                return schema.parse(data | changes)

        script = "/usr/local/lib/site-code/run.py"
        self.assertEqual(parse(script).command[2], script)
        rotating = {"class": "sample-rotator", "sandbox": {}, "credentials": {"raw": ["fixture-secret"]}}
        self.assertEqual(parse(script, **rotating).command[2], script)
        self.assertEqual(parse("/usr/local/lib/i17-fw/run.py").command[2], "/usr/local/lib/i17-fw/run.py")
        unset = profile.replace('privileged_code_dir = "/usr/local/lib/site-code"', "")
        for bad, site in ((script, unset), ("/usr/local/lib/site-code-2/run.py", profile),
                          ("/usr/local/lib/site-code/../other/run.py", profile), ("/usr/local/lib/site-code", profile)):
            with self.subTest(script=bad), self.assertRaisesRegex(schema.ManifestError, "expected"):
                parse(bad, site)
        for folder in ("site-code", "~/code", "/", "/home", "/etc", "/usr/local/lib/../lib/code", "/usr/local/lib/code/",
                       "//usr/local/lib/code", "/usr/local/lib/*"):
            with self.subTest(folder=folder), self.assertRaisesRegex(config.SiteError, "classes.privileged_code_dir"):
                config.loads(profile.replace("/usr/local/lib/site-code", folder))

    def test_a_rotating_credential_gets_a_writable_state_folder_for_its_hook(self):
        profile = PROFILE + '[credentials.rotating]\nfixture-secret = "sample-rotator"\n'
        command = ["/usr/bin/python3", "-I", "/usr/local/lib/i17-fw/run.py"]
        data = {"schema": 1, "class": "sample-rotator", "uid": 20001, "command": command,
                "helpers": {"test": command}, "credentials": {"raw": ["fixture-secret"]}}
        with config.using(config.loads(profile)):
            state = generate.paths.ROTATING_STATE
            files = generate.files_for(schema.parse(data))
            plain = generate.files_for(schema.parse({k: v for k, v in data.items() if k != "credentials"}))
        hooked = [text for text in files.values() if "--capture" in text]
        self.assertEqual(len(hooked), 2)        # the main unit and its TEST
        for text in hooked:
            binds = [line for line in text.splitlines() if line.startswith("BindPaths=")]
            self.assertIn(state, " ".join(binds).replace("=", " ").split())
        self.assertIn(f"d {state} 0700 root root -\n", "".join(files.values()))
        self.assertNotIn(state, "".join(plain.values()))

    def test_hidden_paths_may_start_with_the_operators_home(self):
        site = config.loads(PROFILE.replace("[classes]\n", '[classes]\nread_everything_hidden = ["~/vault", "/srv/vault"]\n'))
        hidden = generate.read_everything_inaccessible(site)
        self.assertIn("-/home/operator/vault", hidden)
        self.assertIn("-/srv/vault", hidden)

    def test_read_only_allowance_does_not_authorize_a_write_bind_of_the_same_path(self):
        profile = PROFILE.replace('job_code_dirs = ["/srv/jobs"]', 'job_code_dirs = ["/srv/pub/data/legacy"]')
        profile = profile.replace('sample-reader = ["/srv/jobs/records/",', 'sample-reader = ["/srv/pub/data/",')
        data = reader()
        data["sandbox"]["bind_read_only"] = ["/srv/pub/data/"]
        with config.using(config.loads(profile)):
            self.assertEqual(schema.parse(data).bind_read_only, ["/srv/pub/data/"])
            data["sandbox"]["bind_read_write"] = ["/srv/pub/data"]
            with self.assertRaisesRegex(schema.ManifestError, "cannot bind legacy job code"):
                schema.parse(data)

    def test_release_data_bind_cannot_bypass_other_checks(self):
        for bind, error in (("/srv/private/restricted", "may never be bound"),
                            ("/srv/pub", "is outside"),
                            (paths.JOBS_RUN, "release store is bound by the generator"),
                            (paths.JOBS_PRIVATE_STORE + "/sample-reader", "release store is bound by the generator")):
            with self.subTest(bind=bind), self.assertRaisesRegex(schema.ManifestError, error):
                data = reader()
                data["sandbox"]["bind_read_only"] = [bind]
                schema.parse(data)

        for field in ("command", "helpers.test", "stop_post", "agent.brief"):
            with self.subTest(field=field), self.assertRaisesRegex(schema.ManifestError, "cannot use legacy job code"):
                data = reader()
                path = "/srv/jobs/records/script"
                if field == "helpers.test":
                    data["helpers"]["test"] = [path]
                elif field == "agent.brief":
                    data.update(agent={"engine": "claude", "brief": path, "time_limit_sec": 120}, io={"publishes": True})
                else:
                    data[field] = [path]
                schema.parse(data)

    def test_data_bind_does_not_allow_an_entry_point_in_the_operators_home(self):
        data = reader()
        data["sandbox"]["bind_read_only"] = ["/home/operator/shared"]
        data["command"] = ["/usr/bin/python3", "/home/operator/shared/tool.py"]
        profile = PROFILE.replace("[classes.release_data_binds]", '[classes.state_binds]\n'
                                  'sample-reader = ["/home/operator/shared"]\n[classes.release_data_binds]')
        with config.using(config.loads(profile)):
            with self.assertRaisesRegex(schema.ManifestError, "cannot run code from the operator's home"):
                schema.parse(data)

    def test_private_root_still_requires_site_registration(self):
        data = reader()
        data["sandbox"]["private_code"] = "sample-reader"
        with self.assertRaisesRegex(schema.ManifestError, "configured private code root"):
            schema.parse(data)
        with config.using(config.loads(PROFILE.replace("enabled = true", 'enabled = true\nprivate_parts = ["sample-reader"]'))):
            self.assertEqual(schema.parse(data).private_code, "sample-reader")

    def test_managed_metadata_is_loaded_and_reserves_class_and_uid(self):
        with tempfile.TemporaryDirectory() as tmp:
            system = newjob.System(tmp)
            folder = Path(system.p(paths.MANIFEST_DIR))
            folder.mkdir(parents=True)
            file = folder / "sample-worker.toml"
            file.write_text(MANAGED)
            manifests = schema.load_dir(folder)
            m = manifests["sample-worker"]
            self.assertTrue(m.site_managed)
            self.assertNotEqual(m.command[0], m.helpers["test"][0])
            self.assertEqual(m.raw["installer_metadata"]["settings"], {"checks": [1, True, "custom"]})
            self.assertEqual(m.raw["sandbox"]["installer_hint"], "opaque")
            self.assertEqual(m.source_text, MANAGED)
            self.assertEqual(newjob.next_free_uid(system, manifests), m.uid + 1)

            for render in (generate.files_for, generate.service, generate.unit_properties, generate.sysusers,
                           generate.tmpfiles, generate.timer, generate.path_unit, generate.queue_path_unit,
                           generate.ingress_units, generate.forward_units, jobctl.shell_command):
                with self.subTest(render=render.__name__), self.assertRaisesRegex(schema.ManifestError, "private installer"):
                    render(m)
            with self.assertRaisesRegex(schema.ManifestError, "private installer"):
                klass.build_add(self.site, system, jobs=[file])
            with self.assertRaisesRegex(schema.ManifestError, "private installer"):
                klass.build_remove_class(self.site, m.job_class, system)
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(jobctl.main(["shell", m.job_class, "--manifests", str(folder)]), 2)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("private installer", err.getvalue())

            duplicate = folder / "sample-reader.toml"
            duplicate.write_text(f'schema = 1\nclass = "sample-reader"\nuid = {m.uid}\ncommand = ["/bin/true"]\n')
            with self.assertRaisesRegex(schema.ManifestError, "used by .*sample-reader.*sample-worker"):
                schema.load_dir(folder)

    def test_checker_checks_site_units_without_native_rendering(self):
        with tempfile.TemporaryDirectory() as tmp:
            system = newjob.System(tmp)
            manifests = Path(system.p(paths.MANIFEST_DIR))
            manifests.mkdir(parents=True)
            (manifests / "sample-worker.toml").write_text(MANAGED)
            units = Path(system.p("/etc/systemd/system"))
            units.mkdir(parents=True)
            (units / "i17-job-sample-worker.service").write_text("[Service]\nExecStart=/usr/local/bin/sample-worker\n")

            self.assertEqual(newjob.check(system),
                             ["/etc/systemd/system/i17-job-sample-worker-test.service: missing site-managed unit"])
            (units / "i17-job-sample-worker-test.service").write_text("[Service]\nExecStart=/usr/local/bin/sample-probe\n")
            self.assertEqual(newjob.check(system), [])

    def test_checker_reports_missing_relay_units_of_a_site_class(self):
        with tempfile.TemporaryDirectory() as tmp:
            system = newjob.System(tmp)
            manifests = Path(system.p(paths.MANIFEST_DIR))
            manifests.mkdir(parents=True)
            (manifests / "sample-worker.toml").write_text(MANAGED + '''
[service]
heartbeat_sec = 60
ingress = { web = "127.0.0.1:8090" }

[sandbox.forward.api]
to = "api.example.com:443"
allow = ["192.0.2.20"]
''')
            units = Path(system.p("/etc/systemd/system"))
            units.mkdir(parents=True)
            for name in ("sample-worker", "sample-worker-test"):
                (units / f"i17-job-{name}.service").write_text("[Service]\n")
            relays = [f"i17-job-sample-worker-{name}" for name in
                      ("in-web.socket", "in-web.service", "fwd-api.socket", "fwd-api.service")]
            self.assertEqual(newjob.check(system),
                             [f"/etc/systemd/system/{unit}: missing site-managed unit" for unit in relays])
            for unit in relays:
                (units / unit).write_text("[Unit]\n")
            self.assertEqual(newjob.check(system), [])

    def test_newjob_refuses_to_prepare_a_site_class(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "jobs/sample-worker/job.toml"
            file.parent.mkdir(parents=True)
            file.write_text(MANAGED)
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(newjob.main(["sample-worker", "--jobs-dir", f"{tmp}/jobs", "--root", tmp]), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("private installer", err.getvalue())

    def test_extension_keys_are_scoped_by_class_and_namespace(self):
        for cls in ("sample-unlisted", "sample-other"):
            for keep in ("installer_metadata", "installer_hint"):
                with self.subTest(cls=cls, keep=keep), self.assertRaisesRegex(schema.ManifestError, f"unknown key.*{keep}"):
                    data = tomllib.loads(MANAGED)
                    data["class"] = cls
                    if keep == "installer_metadata":
                        del data["sandbox"]["installer_hint"]
                    else:
                        del data["installer_metadata"]
                    schema.parse(data)
        data = tomllib.loads(MANAGED)
        data["sandbox"]["installer_metadata"] = data.pop("installer_metadata")
        with self.assertRaisesRegex(schema.ManifestError, "unknown key.*installer_metadata"):
            schema.parse(data)
        data = tomllib.loads(MANAGED)
        data["installer_hint"] = data["sandbox"].pop("installer_hint")
        with self.assertRaisesRegex(schema.ManifestError, "unknown key.*installer_hint"):
            schema.parse(data)

    def test_managed_metadata_keeps_control_character_checks(self):
        for scope, key, value in (("installer_metadata", "settings", [{"bad\tkey": "value"}]),
                                  ("sandbox", "installer_hint", "unsafe\nvalue")):
            with self.subTest(scope=scope), self.assertRaisesRegex(schema.ManifestError, "control character"):
                data = tomllib.loads(MANAGED)
                data[scope][key] = value
                schema.parse(data)

    def test_managed_classes_cannot_request_core_grants(self):
        for key, value, error in (("routes", {"sample-door": {}}, "public door grants"),
                                  ("credentials", {"raw": ["fixture-secret"]}, "raw credentials"),
                                  ("sandbox", {"read_everything": True}, "read_everything: not allowed")):
            with self.subTest(key=key), self.assertRaisesRegex(schema.ManifestError, error):
                data = tomllib.loads(MANAGED)
                data.setdefault(key, {}).update(value)
                schema.parse(data)

    def test_managed_test_executable_still_gets_the_noexec_check(self):
        data = tomllib.loads(MANAGED)
        data["helpers"]["test"] = ["/var/lib/sample-worker/state/probe"]
        with self.assertRaisesRegex(schema.ManifestError, "helpers.test:.*non-executable"):
            schema.parse(data)

    def test_site_policy_rejects_invalid_paths_and_field_declarations(self):
        for value in ('["relative"]', '["~/data"]', '["/srv/jobs/*"]', '["/srv/jobs/[ab]"]',
                      '["/srv/jobs/../data"]', '"/srv/jobs"', '[3]'):
            with self.subTest(value=value), self.assertRaisesRegex(config.SiteError, "release_data_binds"):
                config.loads(PROFILE.replace('[classes.release_data_binds]',
                                             f'[classes.release_data_binds]\nsample-other = {value}'))
        for rule in ('manifest_keys = "bad"', 'sandbox_keys = [42]', 'manifest_keys = ["bad-name"]',
                     'manifest_keys = ["repeat", "repeat"]', 'sandbox_keys = ["read_everything"]',
                     'manifest_keys = ["routes"]', 'loader = "/path"'):
            with self.subTest(rule=rule), self.assertRaisesRegex(config.SiteError, "site_managed"):
                config.loads(PROFILE.replace('[classes.site_managed.sample-other]',
                                             f'[classes.site_managed.sample-other]\n{rule}'))
