"""Native install and reverse enrollment on a scratch root, never the host."""
import errno
import json
import os
from pathlib import Path
import pty
import select
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from argparse import Namespace
from unittest.mock import patch

from cli import door, native, notice
from common import doors, tokens
from tests.test_doors import definition

REPO = Path(__file__).resolve().parents[1]
OPERATOR = "nobody"
SITE = (REPO / "templates/install/trailcam-native.toml").read_text().replace("@OPERATOR@", OPERATOR).replace(
    "@PREFIX@", "trailcam").replace("[operator]", """[operator]
job_code_dirs = ["/srv/jobs", "/home/nobody/jobs"]
max_connections = 16
requests_per_minute = 120""") + """
[network]
ingress_cidrs = ["127.0.0.1/32", "192.0.2.10/32"]
lan_cidrs = ["192.0.2.0/24"]

[jobs_store]
enabled = true

[classes]
read_everything = ["backup"]
on_failure = "site-alert@%n.service"
privileged_code_dir = "/usr/local/lib/site-code"

[classes.state_binds]
sample-reader = ["/srv/state/notes"]

[classes.release_data_binds]
sample-reader = ["/home/nobody/jobs"]

[classes.site_managed.sample-worker]
manifest_keys = ["screen"]
"""


class NativeTests(unittest.TestCase):
    def setUp(self):
        sandbox = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = sandbox / "root"
        self.root.mkdir(mode=0o700)
        self.gateway = sandbox / "gateway"
        self.gateway.write_bytes(b"simulated gateway payload")
        self.definition = sandbox / "staged-definition"
        self.definition.write_text(json.dumps(definition()))
        self.job = sandbox / "staged-class.toml"
        self.job.write_text('''schema = 1
class = "report-writer"
uid = 20042
enabled = false
command = ["/usr/local/lib/trailcam-fw/tools/gw", "reports", "POST", "/Reports"]

[helpers]
test = ["/usr/local/lib/trailcam-fw/tools/gw", "reports", "GET", "/Reports"]

[routes.reports]
options = { period = ["week", "month"] }

[token.test_rows]
reports = ["reports-read"]
''')
        self.etc = self.root / "etc/trailcam"
        self.fw = self.root / "usr/local/lib/trailcam-fw"
        self.seals = self.root / "etc/credstore.encrypted/trailcam-agw"
        self.state = self.root / "usr/local/lib/trailcam-native-install"

    def run_native(self, *args, expected=0, answer="y", installed=False):
        tool = (self.fw if installed else REPO) / "tools/item17-native"
        p = subprocess.run([sys.executable, "-B", str(tool), *map(str, args), "--operator", OPERATOR,
                            "--simulate", "--root", str(self.root)], cwd=REPO, input=answer + "\n", text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8)
        self.assertEqual(p.returncode, expected, p.stdout)
        return p.stdout

    def install_with_site(self, text, *args, expected=0):
        site = self.root.parent / "site.toml"
        site.write_text(text)
        # The file sits below the world-writable /tmp, which the real reader refuses.
        program = """
import sys
from pathlib import Path
from common import config
from cli import native
config.read_trusted = lambda path: Path(path).read_text()
sys.exit(native.main(sys.argv[1:], repo=Path.cwd()))
"""
        p = subprocess.run([sys.executable, "-B", "-c", program, "install", "--gateway", str(self.gateway),
                            "--site", str(site), "--operator", OPERATOR, "--simulate", "--root", str(self.root),
                            "--release-version", "v0.3.0", *args],
                           cwd=REPO, input="y\n", text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8)
        self.assertEqual(p.returncode, expected, p.stdout)
        return p.stdout

    def route_rows(self):
        return json.loads((self.etc / "agentgateway/config.yaml").read_text().split("\n", 1)[1])["routes"]

    def test_cli_starts_with_no_site_config(self):
        program = """
import sys
from pathlib import Path
from common import config
config.SITE_POINTER = Path(sys.argv[1])
from cli import native
from manifest import schema
# Exercise the missing-attribute probe Python 3.15 dataclasses makes, even on older Python.
assert getattr(schema, "Path", None) is None
native.main(["install", "--help"], repo=Path.cwd())
"""
        env = os.environ.copy()
        env.pop("ITEM17_SITE", None)
        result = subprocess.run([sys.executable, "-B", "-c", program, str(self.root / "SITE")],
                                cwd=REPO, env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--gateway", result.stdout)

    def test_native_lock_allows_read_search_for_the_trusted_group_only(self):
        owner, group = self.root.stat().st_uid, self.root.stat().st_gid
        self.root.chmod(0o550)
        os.close(native._open_lock_directory(self.root, owner, group))
        with self.assertRaisesRegex(ValueError, "expected private"):
            native._open_lock_directory(self.root, owner, group + 1)
        for mode in (0o770, 0o755):
            with self.subTest(mode=oct(mode)):
                self.root.chmod(mode)
                with self.assertRaisesRegex(ValueError, "expected private"):
                    native._open_lock_directory(self.root, owner, group)

    def test_direct_install_shows_the_beta_notice_once_before_the_question(self):
        out = self.run_native("install", "--gateway", self.gateway, "--decline-code", "3", expected=3, answer="n")
        self.assertEqual(out.count(notice.TEXT), 1)
        self.assertLess(out.index(notice.TEXT), out.index("Go ahead? [y/N]"))
        self.assertFalse(self.etc.exists())
        # item17 install shows the notice itself and passes the release version.
        self.assertNotIn(notice.TEXT, self.run_native("install", "--gateway", self.gateway, "--release-version", "v9.8.7"))
        self.assertNotIn(notice.TEXT, self.run_native("uninstall", installed=True))

    def test_reenrollment_rejects_previous_door_revision(self):
        self.run_native("install", "--gateway", self.gateway)
        installed = self.etc / "doors/reports.json"
        self.run_native("door", "add", self.definition, installed=True)
        before = tokens.door_version(doors.load_dir(installed.parent, trusted=False)["reports"])
        self.run_native("door", "remove", "reports", installed=True)
        time.sleep(1)       # undo names have the time in seconds
        self.run_native("door", "add", self.definition, installed=True)
        after = tokens.door_version(doors.load_dir(installed.parent, trusted=False)["reports"])
        self.assertNotEqual(before, after)
        rule = self.route_rows()[0]["policies"]["authorization"]["rules"][0]["require"]
        self.assertNotIn(before, rule)
        self.assertIn(after, rule)

    def test_a_typed_credential_is_not_shown(self):
        program = "from cli import door; print('read', len(door.read_secret('reports-reader', None)))"
        pid, tty = pty.fork()
        if pid == 0:
            os.chdir(REPO)
            os.execv(sys.executable, [sys.executable, "-B", "-c", program])
        output = bytearray()
        deadline = time.monotonic() + 5

        def read_until(prompt):
            while prompt not in output:
                readable, _, _ = select.select([tty], [], [], max(0, deadline - time.monotonic()))
                try:
                    data = os.read(tty, 4096) if readable else b""
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    data = b""
                self.assertTrue(data, output.decode(errors="replace"))
                output.extend(data)

        try:
            read_until(b"Credential for reports-reader (hidden): ")
            os.write(tty, b"test-not-a-real-credential\n")
            read_until(b"read 26")
            self.assertNotIn(b"test-not-a-real-credential", output)
        finally:
            os.close(tty)
            os.waitpid(pid, 0)

    def test_confirmed_flag_skips_the_door_question_for_root_only(self):
        args = Namespace(operation="remove", name="reports")
        with patch("cli.door.Host"), patch("cli.native.native_state"), patch("cli.door.Pipeline") as pipeline, \
                patch("cli.native.open", create=True, side_effect=OSError("asked")), patch.dict(os.environ):
            change = pipeline.return_value.remove
            os.environ.pop("ITEM17_CONFIRMED", None)
            with self.assertRaisesRegex(OSError, "asked"):
                native.door_main(args, None, self.root, False)
            change.assert_not_called()
            os.environ["ITEM17_CONFIRMED"] = "1"
            self.assertEqual(native.door_main(args, None, self.root, False), 0)
            change.assert_called_once()
            for operation, target in (("add", self.definition), ("remove", "reports")):
                with self.subTest(operation=operation), patch("os.geteuid", return_value=1000), \
                        patch("cli.native.door_main") as door_main, patch("cli.native.run_bundle") as run_bundle:
                    self.assertEqual(native.main(["door", operation, str(target), "--operator", OPERATOR], repo=REPO), 1)
                    door_main.assert_not_called()
                    run_bundle.assert_not_called()

    def test_secret_fd_preserves_bytes_except_one_final_line_ending(self):
        for source, expected in (
            (b"\xffr\\n \n\n", b"\xffr\\n \n"),
            (b"\x00 \r\r\n", b"\x00 \r"),
            (b"secret\\r\\n", b"secret\\r\\n"),
            (b"secret\r", b"secret\r"),
            (b"x" * (64 * 1024) + b"\r\n", b"x" * (64 * 1024)),
        ):
            with self.subTest(ending=source[-12:]), tempfile.TemporaryFile() as secret:
                secret.write(source)
                secret.seek(0)
                self.assertEqual(door.read_secret("reports-reader", secret.fileno()), expected)

    def test_catalog_door_without_probe_enrolls_after_confirmation(self):
        self.run_native("install", "--gateway", self.gateway)
        proposal = json.loads(self.definition.read_text())
        proposal.pop("test", None)
        self.definition.write_text(json.dumps(proposal))
        self.run_native("door", "add", self.definition, "--template", "reports", "--decline-code", "3",
                        expected=3, answer="n", installed=True)
        self.assertFalse((self.etc / "doors/reports.json").exists())
        out = self.run_native("door", "add", self.definition, "--template", "reports", installed=True)
        self.assertIn("No test call for this door; the first real request is the test.", out)
        self.assertEqual(json.loads((self.etc / "doors/reports.json").read_text())["template"], "reports")

    def test_standalone_phone_setup_accepts_crlf_site_config(self):
        self.run_native("install", "--gateway", self.gateway, "--prefix", "item17")
        etc = self.root / "etc/item17"
        site = etc / "site.toml"
        site.write_bytes((site.read_text() + '\ncert_tool = ""\n').replace("\n", "\r\n").encode())
        tls = etc / "approve/tls"
        tls.mkdir()
        for name in ("cert.pem", "key.pem"):
            (tls / name).write_text("simulation fixture")
        listen = "10.0.0.0/8".partition("/")[0]
        self.run_native("approve-page", "setup", "--prefix", "item17", "--phone-hostname", "approve.example.org",
                        "--listen", listen)
        self.assertIn('rp_id = "approve.example.org"', site.read_text())
        self.assertTrue((self.root / "etc/systemd/system/item17-approve-web.socket").is_file())

    def test_uninstall_snapshot_allows_inactive_static_service(self):
        units = self.root / "etc/systemd/system"
        units.mkdir(parents=True)
        unit = "trailcam-approve-cert.service"
        (units / unit).write_text("[Service]\nType=oneshot\nExecStart=/bin/true\n")
        # Read actual systemd unit-file states from scratch. Only runtime activation is simulated.
        program = r'''
set -eu
SIMULATE=0
APPROVAL_UNITS=("$1")
die() { echo "$*" >&2; exit 1; }
systemctl() {
    if [[ "$1" == is-active ]]; then [[ "$ACTIVE" == 1 ]]; else command systemctl --root="$ROOT" "$@"; fi
}
'''
        for mode in ("static", "active", "enabled", "enabled-runtime"):
            with self.subTest(mode=mode):
                if mode.startswith("enabled"):
                    where = units if mode == "enabled" else self.root / "run/systemd/system"
                    link = where / "multi-user.target.wants" / unit
                    link.parent.mkdir(parents=True, exist_ok=True)
                    link.symlink_to(f"/etc/systemd/system/{unit}")
                try:
                    result = subprocess.run(["bash", "-c", program + native.APPROVAL_SNAPSHOT_CHECK, "bash", unit],
                                            env={**native.ENV, "ROOT": str(self.root), "ACTIVE": str(int(mode == "active"))},
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, int(mode != "static"), result.stderr)
                    if mode != "static":
                        self.assertIn(f"disable and stop {unit}", result.stderr)
                finally:
                    if mode.startswith("enabled"):
                        link.unlink()

    def undo_refresh(self, expected=0):
        undo, = self.state.glob("undo-native-refresh-*.sh")
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NATIVE_SIM_PY": sys.executable,
               "SIMULATE": "1", "ROOT": str(self.root)}
        result = subprocess.run(["bash", str(undo), "--yes"], env=env, capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def age_installed_software(self):
        """Make the installed code stand in for a version from before max_body_bytes and [monitor]."""
        for name, field, error in (("common/doors.py", "max_body_bytes", "DoorError"),
                                   ("manifest/schema.py", "monitor", "ManifestError")):
            with (self.fw / name).open("a") as f:
                f.write(f'''
_parse = parse
def parse(doc, *args, **kwargs):
    if "{field}" in doc:
        raise {error}("unknown field")
    return _parse(doc, *args, **kwargs)
''')

    def add_large_upload_door(self):
        door = json.loads(json.dumps(definition()).replace("reports", "uploads"))
        self.definition.write_text(json.dumps({**door, "max_body_bytes": doors.MAX_BODY_CEILING}))
        self.run_native("door", "add", self.definition, installed=True)

    def host(self):
        return {p: (p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else None) for p in self.root.rglob("*")}

    def test_update_stops_while_the_new_version_cannot_read_a_job(self):
        self.run_native("install", "--gateway", self.gateway, "--release-version", "v0.3.0")
        with (self.fw / "manifest/schema.py").open("a") as f:     # a version that still knows the key "retired"
            f.write('''
_parse = parse
def parse(doc, *args, **kwargs):
    return _parse({k: v for k, v in doc.items() if k != "retired"}, *args, **kwargs)
''')
        self.run_native("door", "add", self.definition, installed=True)
        self.job.write_text(self.job.read_text().replace("enabled = false", "enabled = false\nretired = true"))
        self.run_native("klass", "add", self.job, installed=True)

        before = self.host()
        out = self.run_native("refresh", "--release-version", "v0.3.1", expected=1)
        self.assertRegex(out, "job report-writer: .*retired")
        self.assertIn("remove them first: job report-writer (nothing was changed)", out)
        self.assertEqual(self.host(), before)

        self.run_native("klass", "remove", "report-writer", installed=True)
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.1\n")

    def test_refresh_undo_stops_while_a_job_needs_the_newer_version(self):
        self.run_native("install", "--gateway", self.gateway, "--release-version", "v0.3.0")
        self.age_installed_software()
        self.run_native("door", "add", self.definition, installed=True)
        self.run_native("klass", "add", self.job, installed=True)
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.job.write_text(self.job.read_text().replace("report-writer", "report-reader").replace("20042", "20043")
                            .replace('"POST"', '"GET"') + '\n[monitor]\nnone = "started by hand"\n')
        self.run_native("klass", "add", self.job, installed=True)
        self.add_large_upload_door()

        before = self.host()
        self.assertIn("remove them first: job report-reader, door uploads (nothing was changed)",
                      self.undo_refresh(expected=1))
        self.assertEqual(self.host(), before)

        self.run_native("klass", "remove", "report-reader", installed=True)
        self.run_native("door", "remove", "uploads", installed=True)
        self.undo_refresh()
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.0\n")
        self.assertTrue((self.etc / "jobs/report-writer.toml").is_file())

    def test_refresh_undo_stops_while_a_door_needs_the_newer_version(self):
        self.run_native("install", "--gateway", self.gateway, "--release-version", "v0.3.0")
        self.age_installed_software()
        self.run_native("door", "add", self.definition, installed=True)
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.add_large_upload_door()

        before = self.host()
        self.assertIn("remove them first: door uploads (nothing was changed)", self.undo_refresh(expected=1))
        self.assertEqual(self.host(), before)

        self.run_native("door", "remove", "uploads", installed=True)
        self.undo_refresh()
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.0\n")
        self.assertTrue((self.etc / "doors/reports.json").is_file())

    def test_site_settings_stay_through_update_undo_and_uninstall(self):
        self.install_with_site(SITE)
        site = self.etc / "site.toml"
        self.assertEqual(site.read_text(), SITE)
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.assertEqual(site.read_text(), SITE)
        self.undo_refresh()
        self.assertEqual(site.read_text(), SITE)
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())
        self.run_undo("undo-native-uninstall-*.sh")
        self.assertEqual(site.read_text(), SITE)

    def test_an_own_name_works_from_install_to_uninstall(self):
        site_text = SITE.replace("trailcam", "example")
        self.assertIn("the installer sets site.name, site.prefix,", self.install_with_site(site_text, expected=1))
        self.assertEqual(self.host(), {})
        self.etc = self.root / "etc/example"
        self.fw = self.root / "usr/local/lib/example-fw"
        self.state = self.root / "usr/local/lib/example-native-install"
        name = ("--prefix", "example")
        self.install_with_site(site_text, *name)
        self.assertEqual((self.etc / "site.toml").read_text(), site_text)
        accounts, = self.state.glob("accounts-*")
        self.assertEqual({line.split("-")[0] for line in accounts.read_text().splitlines()}, {"example"})
        self.assertFalse((self.root / "etc/trailcam").exists())
        self.run_native("door", "add", self.definition, *name, installed=True)
        self.assertIn('"name": "reports"', self.run_native("door", "list", *name, installed=True))

        self.run_native("refresh", "--release-version", "v0.3.1", *name)
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.1\n")
        self.undo_refresh()
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.0\n")
        self.run_native("door", "remove", "reports", *name, installed=True)
        self.run_native("uninstall", *name, installed=True)
        self.assertFalse(self.etc.exists() or self.fw.exists())
        self.run_undo("undo-native-uninstall-*.sh")
        self.assertEqual((self.etc / "site.toml").read_text(), site_text)

    def test_the_command_newjob_prints_installs_the_job_under_an_own_name(self):
        name = ("--prefix", "example")
        self.run_native("install", "--gateway", self.gateway, *name)
        self.fw = self.root / "usr/local/lib/example-fw"
        self.run_native("door", "add", self.definition, *name, installed=True)
        draft = self.root.parent / "jobs/report-writer/job.toml"
        draft.parent.mkdir(parents=True)
        draft.write_text(self.job.read_text().replace("trailcam", "example"))
        printed = subprocess.run([sys.executable, "-B", str(self.fw / "manifest/newjob.py"), "report-writer",
                                  "--jobs-dir", str(draft.parents[1]), "--root", str(self.root)],
                                 env={**os.environ, "ITEM17_SITE": str(self.root / "etc/example/site.toml")},
                                 capture_output=True, text=True, timeout=8)
        self.assertEqual(printed.returncode, 0, printed.stderr)
        command = shlex.split(printed.stdout.partition("&& ")[2])
        self.assertEqual(command[:2], ["sudo", "/usr/local/lib/example-fw/tools/item17-native"])
        self.run_native(*command[2:], installed=True)
        self.assertTrue((self.root / "etc/example/jobs/report-writer.toml").is_file())

    def test_the_install_undo_removes_an_own_name(self):
        self.run_native("install", "--gateway", self.gateway, "--prefix", "example")
        self.state = self.root / "usr/local/lib/example-native-install"
        self.run_undo("undo-native-install-*.sh")
        self.assertFalse((self.root / "etc/example").exists())
        self.assertFalse((self.root / "usr/local/lib/example-fw").exists())

    def test_bad_names_are_refused_before_any_change(self):
        for name in ("", "Example", "1example", "example-one", "example_one", "example.d", "../etc", "a/b", "example\n",
                     "exämple", "a" * 16, "job", "pub", "q"):
            with self.subTest(name=name):
                self.assertIn("--prefix: the name must be", self.run_native(
                    "install", "--gateway", self.gateway, "--prefix", name, expected=2))
        self.assertIn("FAIL no account or group is named nobody", self.run_native(
            "install", "--gateway", self.gateway, "--prefix", "nobody", expected=1))
        self.assertEqual(self.host(), {})
        for folder in ("etc/ssh", "usr/local/lib/ssh-fw", "var/lib/ssh-mint"):
            with self.subTest(folder=folder):
                (self.root / folder).mkdir(parents=True)
                before = self.host()
                self.assertIn("nothing was changed", self.run_native(
                    "install", "--gateway", self.gateway, "--prefix", "ssh", expected=1))
                self.assertEqual({p: v[1] for p, v in self.host().items()}, {p: v[1] for p, v in before.items()})
                (self.root / folder).rmdir()

    def test_wrong_site_settings_are_refused_before_any_change(self):
        for old, new, setting in (
            ('"192.0.2.0/24"', '"192.0.2.1/24"', "network.lan_cidrs"),
            ('["backup"]', '"backup"', "classes.read_everything"),
            ('["/srv/state/notes"]', '["srv/state/notes"]', "classes.state_binds"),
            ("enabled = true", 'enabled = "yes"', "jobs_store.enabled"),
            ('"/home/nobody/jobs"', '"jobs"', "operator.job_code_dirs"),
            ("agw = 16100", "agw = 16101", "the installer sets ports.agw;"),
            ("[operator]", '[operator]\nhome = "/srv/nobody"', "the installer sets operator.home"),
        ):
            with self.subTest(setting=setting):
                self.assertIn(old, SITE)
                self.assertIn(setting, self.install_with_site(SITE.replace(old, new), expected=1))
                self.assertEqual(self.host(), {})

    def test_update_and_its_undo_stop_when_that_version_cannot_read_the_site(self):
        self.run_native("install", "--gateway", self.gateway, "--release-version", "v0.3.0")
        site = self.etc / "site.toml"
        good = site.read_text()
        with (self.fw / "common/config.py").open("a") as f:     # a version from before [jobs_store]
            f.write('\ndel SCHEMA["jobs_store"]\n')
        site.write_text(good + '\n[network]\nlan_cidrs = ["192.0.2.1/24"]\n')
        before = self.host()
        self.assertIn("network.lan_cidrs", self.run_native("refresh", "--release-version", "v0.3.1", expected=1))
        self.assertEqual(self.host(), before)

        site.write_text(good)
        self.run_native("refresh", "--release-version", "v0.3.1")
        site.write_text(good + "\n[jobs_store]\nenabled = true\n")
        before = self.host()
        self.assertIn("unknown section [jobs_store]", self.undo_refresh(expected=1))
        self.assertEqual(self.host(), before)

    def test_uninstall_accepts_site_settings_changed_after_the_install(self):
        self.run_native("install", "--gateway", self.gateway)
        site = self.etc / "site.toml"
        good = site.read_text() + '\n[network]\nlan_cidrs = ["192.0.2.0/24"]\n'
        site.write_text(good.replace("agw = 16100", "agw = 16101"))
        self.assertIn("changed: ports.agw", self.run_native("uninstall", expected=1, installed=True))
        self.assertTrue(self.fw.exists())
        site.write_text(good)
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())

    def test_replace_regenerates_units_after_site_model_changes(self):
        site_text = SITE + '\n[models]\ndefault = "sample/reader"\n'
        self.install_with_site(site_text)
        job = self.root.parent / "reader.toml"
        job.write_text('schema = 1\nclass = "sample-reader"\nuid = 20042\ncommand = ["/bin/true"]\n'
                       '[helpers]\ntest = ["/bin/true"]\n')
        legacy = self.root.parent / "legacy.toml"
        legacy.write_text('schema = 1\nclass = "legacy-job"\nuid = 20043\ncommand = ["/bin/true"]\n'
                          '[agent]\nengine = "hermes"\nmodel = "_local"\n')
        self.run_native("klass", "add", job, legacy, installed=True)
        units = [self.root / f"etc/systemd/system/trailcam-job-sample-reader{s}.service" for s in ("", "-test")]
        for unit in units:
            self.assertIn("Environment=TRAILCAM_MODEL=sample/reader\n", unit.read_text())
        (self.etc / "site.toml").write_text(SITE)
        self.run_native("klass", "add", job, "--replace", installed=True)
        for unit in units:
            self.assertNotIn("Environment=TRAILCAM_MODEL=", unit.read_text())

    def test_kubernetes_settings_are_accepted_at_install_and_uninstall(self):
        kubernetes = """
[kubernetes]
api = "https://192.0.2.10:6443"
issuer = "https://kubernetes.default.svc"
audience = "example"
ca_file = "/etc/trailcam/kubernetes/ca.crt"
reviewer_file = "/etc/trailcam/kubernetes/reviewer"

[kubernetes.workloads.alice]
namespace = "agents"
service_account = "agent-alice"
uid = "0f6c5c2e-1d0b-4f5e-9a7e-3b1f2a9d8c11"
"""
        site = self.etc / "site.toml"
        self.install_with_site(SITE + kubernetes)
        self.assertEqual(site.read_text(), SITE + kubernetes)
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())
        self.run_native("install", "--gateway", self.gateway)
        site.write_text(site.read_text() + kubernetes)
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())

    def test_failed_refresh_rolls_back_even_when_the_older_version_cannot_read_a_door(self):
        self.run_native("install", "--gateway", self.gateway, "--release-version", "v0.3.0")
        self.add_large_upload_door()
        self.age_installed_software()
        old = (self.fw / "common/doors.py").read_bytes()
        record, = self.state.glob("payload-*.sha256")
        with record.open("a") as f:
            f.write(f"0  {self.root}/missing\n")  # makes the last apply step fail
        out = self.run_native("refresh", "--release-version", "v0.3.1", expected=123)
        self.assertIn("TEST: host software restored", out)
        self.assertEqual((self.fw / "common/doors.py").read_bytes(), old)
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.0\n")

    def test_refresh_keeps_doors_and_undo_and_uninstall_leave_nothing(self):
        self.run_native("install", "--gateway", self.gateway, "--release-version", "v0.3.0")
        relay = self.root / "etc/systemd/system/trailcam-provider-relay.service"
        relay.unlink()  # a v0.3.0 host had no relay unit
        self.run_native("door", "add", self.definition, installed=True)
        door = (self.etc / "doors/reports.json").read_bytes()
        restart = "systemctl restart trailcam-mint.service trailcam-agw.service trailcam-gate.service"
        out = self.run_native("refresh", "--release-version", "v0.3.1")
        self.assertIn("Restart trailcam-mint.service, trailcam-agw.service and trailcam-gate.service", out)
        self.assertIn(restart, out)
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.1\n")
        self.assertTrue(relay.is_file())
        self.assertEqual((self.etc / "doors/reports.json").read_bytes(), door)
        self.assertTrue((self.seals / "reports-reader").is_file())

        self.assertIn(restart, self.undo_refresh())
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.0\n")
        self.assertFalse(relay.exists())

        time.sleep(1)  # undo names carry a one-second timestamp
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.run_undo("undo-native-door-add-reports-*.sh")
        self.run_native("uninstall", installed=True)
        self.assertFalse(relay.exists())
        self.assertFalse(self.fw.exists())
        self.assertFalse(self.etc.exists())

    def test_an_install_without_a_version_number_can_be_removed_after_an_update(self):
        self.run_native("install", "--gateway", self.gateway)
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.assertEqual((self.etc / "release-version").read_text(), "v0.3.1\n")
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())

    def test_an_install_without_a_version_number_can_be_removed_after_an_undone_update(self):
        self.run_native("install", "--gateway", self.gateway)
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.undo_refresh()
        self.assertFalse((self.etc / "release-version").exists())
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())

    def test_an_update_repairs_a_record_without_the_version_file(self):
        self.run_native("install", "--gateway", self.gateway)
        (self.etc / "release-version").write_text("v0.3.0\n")  # an older update wrote it but did not record it
        self.assertIn("installed paths changed", self.run_native("uninstall", expected=1, installed=True))
        self.run_native("refresh", "--release-version", "v0.3.1")
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())

    def test_uninstall_notices_a_changed_version_file_after_an_update(self):
        self.run_native("install", "--gateway", self.gateway)
        self.run_native("refresh", "--release-version", "v0.3.1")
        version, other = self.etc / "release-version", self.root / "version"
        version.write_text("v9.9.9\n")
        self.assertIn("preserve changed native files", self.run_native("uninstall", expected=1, installed=True))
        version.chmod(0o600)
        time.sleep(1)  # undo names carry a one-second timestamp
        self.run_native("refresh", "--release-version", "v0.3.2")
        self.assertIn("installed paths changed", self.run_native("uninstall", expected=1, installed=True))
        version.rename(other)
        version.symlink_to(other)
        time.sleep(1)
        self.run_native("refresh", "--release-version", "v0.3.3")
        self.assertIn("installed paths changed", self.run_native("uninstall", expected=1, installed=True))
        version.unlink()
        time.sleep(1)
        self.run_native("refresh", "--release-version", "v0.3.4")
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.etc.exists())

    def test_removing_a_class_deletes_the_groups_it_was_installed_with(self):
        self.run_native("install", "--gateway", self.gateway)
        site = self.etc / "site.toml"
        good = site.read_text()
        site.write_text(good + '\n[classes.queue_names]\nreport-writer = "reports"\n')
        self.job.write_text('''schema = 1
class = "report-writer"
uid = 20042
enabled = false
command = ["/usr/local/bin/report-writer"]

[io]
consumes_queue = true
''')
        self.run_native("klass", "add", self.job, installed=True)
        site.write_text(good + '\n[classes.queue_names]\nreport-writer = "letters"\n')
        out = self.run_native("klass", "remove", "report-writer", installed=True)
        self.assertIn("groupdel q-reports", out)
        self.assertNotIn("q-letters", out)

    def test_a_privileged_class_runs_the_sites_own_code_only_from_a_trusted_folder(self):
        self.install_with_site(SITE)
        self.job.write_text('''schema = 1
class = "backup"
uid = 20042
enabled = false
command = ["/usr/bin/python3", "-I", "/usr/local/lib/site-code/backup/run.py"]

[sandbox]
read_everything = true
private_network = false
ip_address_allow = ["192.0.2.7"]
''')
        code = self.root / "usr/local/lib/site-code"
        folder, script, other = code / "backup", code / "backup/run.py", code / "shared.py"

        def refused(path):
            before = self.host()
            out = self.run_native("klass", "add", self.job, expected=1, installed=True)
            self.assertIn(f"{path}: must be a", out)
            self.assertEqual(self.host(), before)

        out = self.run_native("klass", "add", self.job, expected=1, installed=True)
        self.assertIn("site-code: No such file or directory", out)
        folder.mkdir(parents=True)
        for file in (script, other):
            file.write_text("pass\n")
            file.chmod(0o644)
        for path in (code, folder, script, other):        # one the class does not name counts too
            mode = path.stat().st_mode & 0o777
            for writable in (0o020, 0o002):
                with self.subTest(path=path.name, writable=oct(writable)):
                    path.chmod(mode | writable)
                    refused(path)
            path.chmod(mode)
        link = folder / "link.py"
        link.symlink_to(other)
        refused(link)
        link.unlink()
        self.run_native("klass", "add", self.job, installed=True)
        self.assertTrue((self.etc / "jobs/backup.toml").is_file())

    def run_undo(self, pattern):
        undo = max(self.state.glob(pattern))
        result = subprocess.run(["bash", str(undo), "--yes"], env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                "NATIVE_SIM_PY": sys.executable, "SIMULATE": "1", "ROOT": str(self.root)},
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_an_enrolled_connector_and_the_touch_circle_are_gone_after_uninstall(self):
        self.run_native("install", "--gateway", self.gateway)
        self.assertTrue((self.fw / "adapt/approve_connector.py").is_file())
        self.assertTrue((self.fw / "connector/trailcam_connector.py").is_file())
        (self.etc / "approve/connectors.json").write_text("{}")
        (self.etc / "approve/connectors.json.before-1").write_text("{}")
        circle = self.root / "srv/pub/trailcam-approve"            # made by the touch service when it starts
        circle.mkdir(parents=True)
        (circle / "indicator.json").write_text("{}")
        self.run_native("uninstall", installed=True)
        for path in (circle, self.etc, self.fw):
            self.assertFalse(path.exists(), path)
        self.run_undo("undo-native-uninstall-*.sh")
        self.assertEqual((self.etc / "approve/connectors.json").read_text(), "{}")

    def test_an_install_refuses_an_approve_folder_that_was_there_before(self):
        install = ("install", "--gateway", self.gateway, "--prefix", "example")
        circle = self.root / "srv/pub/example-approve"
        circle.mkdir(parents=True)
        (circle / "notes.json").write_text("{}")
        before = self.host()
        self.assertIn("nothing was changed", self.run_native(*install, expected=1))
        self.assertEqual(self.host(), before)

        (circle / "notes.json").unlink()
        circle.rmdir()
        self.run_native(*install)
        circle.mkdir()                                             # made by the touch service when it starts
        self.fw = self.root / "usr/local/lib/example-fw"
        self.run_native("uninstall", "--prefix", "example", installed=True)
        time.sleep(1)  # undo names carry a one-second timestamp
        self.run_native(*install)

    def test_phone_alerts_setup_undo_and_uninstall_leave_nothing(self):
        self.run_native("install", "--gateway", self.gateway)
        self.assertIn("FAIL the approval page is set up",
                      self.run_native("approve-push", "setup", expected=1, installed=True))
        units = self.root / "etc/systemd/system"
        (units / "trailcam-approve-web.socket").write_text("[Socket]\n")
        approve, unit = self.etc / "approve", units / "trailcam-approve-push.service"
        accounts, = self.state.glob("accounts-*")
        before = accounts.read_text()
        self.run_native("approve-push", "setup", answer="n", installed=True)
        self.assertFalse(unit.exists())
        self.run_native("approve-push", "setup", installed=True)
        first = json.loads((approve / "push.json").read_text())["vapid_public"]
        self.assertRegex(first, r"^B[A-Za-z0-9_-]{86}$")        # an uncompressed P-256 point
        self.assertTrue(unit.is_file())
        self.assertIn("trailcam-approve-push ", accounts.read_text())
        self.assertIn("already set up", self.run_native("approve-push", "setup", expected=1, installed=True))

        phones = self.root / "var/lib/trailcam-approve/push-subscriptions.json"
        phones.write_text("{}")
        self.assertIn("userdel trailcam-approve-push", self.run_undo("undo-native-approve-push-*.sh"))
        for path in (unit, approve / "push", approve / "push.json", phones):
            self.assertFalse(path.exists(), path)
        self.assertEqual(accounts.read_text(), before)

        time.sleep(1)  # undo names carry a one-second timestamp
        self.run_native("approve-push", "setup", installed=True)
        self.assertNotEqual(json.loads((approve / "push.json").read_text())["vapid_public"], first)
        self.assertIn("userdel trailcam-approve-push", self.run_native("uninstall", installed=True))
        for path in (unit, self.etc, self.fw, self.root / "var/lib/trailcam-approve"):
            self.assertFalse(path.exists(), path)
        self.run_undo("undo-native-approve-push-*.sh")          # nothing left to undo: it says so by doing nothing

    def job_file(self, name, uid, rows='["reports-read"]', extra=""):
        file = self.root.parent / f"{name}.toml"
        file.write_text(f'''schema = 1
class = "{name}"
uid = {uid}
command = ["/usr/bin/true"]
{extra}
[helpers]
test = ["/usr/bin/true"]

[schedule]
on_calendar = ["daily"]

[routes.reports]
rows = {rows}
''')
        return file

    def door_file(self, name="reports", **changes):
        doc = json.loads(json.dumps(definition()).replace("reports-", f"{name}-"))
        doc.update(door=name, **changes)
        doc["rows"] = [row for row in doc["rows"] if row["tier"] == "free"]
        file = self.root.parent / f"{name}.json"
        file.write_text(json.dumps(doc))
        return file

    def host_files(self):
        """Every installed file with its mode; the install's own undo records are not part of the host's setup."""
        return {str(f.relative_to(self.root)): (f.stat().st_mode, f.read_bytes()) for f in self.root.rglob("*")
                if f.is_file() and self.state not in f.parents and "__pycache__" not in f.parts}

    def install_shared_door(self):
        self.run_native("install", "--gateway", self.gateway)
        self.run_native("klass", "add", self.job_file("first-reader", 20051), self.job_file("second-reader", 20052),
                        "--doors", self.door_file(), installed=True)

    def test_a_door_used_by_several_jobs_is_replaced_and_the_undo_restores_it(self):
        self.install_shared_door()
        seal = self.seals / "reports-reader"
        seal.write_bytes(b"the first seal")
        before = self.host_files()
        changed = self.door_file(account="second account")
        self.assertIn("--replace", self.run_native("door", "add", changed, expected=1, installed=True))
        self.assertEqual(self.host_files(), before)

        out = self.run_native("door", "add", changed, "--replace", installed=True)
        self.assertIn("used by: first-reader, second-reader", out)
        self.assertNotIn("systemctl stop", out)
        self.assertEqual(json.loads((self.etc / "doors/reports.json").read_text())["account"], "second account")
        self.assertEqual(seal.read_bytes(), b"the first seal")
        self.run_undo("undo-native-door-add-reports-*.sh")
        self.assertEqual(self.host_files(), before)

    def test_a_replaced_door_takes_a_new_credential_when_one_is_given(self):
        self.install_shared_door()
        seal = self.seals / "reports-reader"
        seal.write_bytes(b"the first seal")
        before = self.host_files()
        out = self.run_native("door", "add", self.door_file(), "--replace", "--secret-fd", "0", installed=True)
        self.assertIn("Replace the sealed credential reports-reader", out)
        self.assertNotEqual(seal.read_bytes(), b"the first seal")
        self.run_undo("undo-native-door-add-reports-*.sh")
        self.assertEqual(self.host_files(), before)

    def test_a_door_change_that_breaks_a_grant_names_the_job_and_changes_nothing(self):
        self.install_shared_door()
        before = self.host_files()
        narrowed = self.door_file(users=["session", "job:first-reader"])
        out = self.run_native("door", "add", narrowed, "--replace", expected=1, installed=True)
        self.assertIn("second-reader", out)
        self.assertEqual(self.host_files(), before)

    def list_address(self, *cidrs):
        site = self.etc / "site.toml"
        site.write_text(site.read_text().partition("\n[network]")[0] + f"\n[network]\nlan_cidrs = {json.dumps(cidrs)}\n")

    def test_plain_http_needs_a_listed_address_for_a_new_and_a_replaced_door(self):
        self.run_native("install", "--gateway", self.gateway)
        self.list_address("10.20.0.5/32")

        def refused(*args):
            before = self.host_files()
            unlisted = self.door_file(upstream="http://10.30.0.5:3000")
            self.assertIn("lan_cidrs", self.run_native("door", "add", unlisted, *args, expected=1, installed=True))
            self.assertEqual(self.host_files(), before)

        refused()
        listed = self.door_file(upstream="http://10.20.0.5:3000")
        self.assertIn("unencrypted", self.run_native("door", "add", listed, installed=True))
        refused("--replace")

    def test_an_undo_does_not_put_back_plain_http_to_an_address_no_longer_listed(self):
        self.run_native("install", "--gateway", self.gateway)
        self.list_address("10.20.0.5/32")
        self.run_native("door", "add", self.door_file(upstream="http://10.20.0.5:3000"), installed=True)
        time.sleep(1)       # undo names have the time in seconds
        out = self.run_native("door", "add", self.door_file(address="192.0.2.20"), "--replace", installed=True)
        self.assertIn("always connect to 192.0.2.20", out)
        self.list_address()
        before = self.host_files()
        undo = max(self.state.glob("undo-native-door-add-reports-*.sh"))
        result = subprocess.run(["bash", str(undo), "--yes"], env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                "NATIVE_SIM_PY": sys.executable, "SIMULATE": "1", "ROOT": str(self.root)},
                                capture_output=True, text=True, timeout=8)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("lan_cidrs", result.stderr)
        self.assertEqual(self.host_files(), before)

    def test_every_new_and_replaced_job_in_a_run_needs_a_trusted_code_folder(self):
        self.install_with_site(SITE)
        script = self.root / "usr/local/lib/site-code/run.py"
        script.parent.mkdir()
        script.write_text("pass\n")
        plain, privileged = self.root.parent / "plain.toml", self.root.parent / "backup.toml"
        plain.write_text('schema = 1\nclass = "plain-job"\nuid = 20051\ncommand = ["/usr/bin/true"]\n')
        privileged.write_text('''schema = 1
class = "backup"
uid = 20042
command = ["/usr/bin/python3", "-I", "/usr/local/lib/site-code/run.py"]

[sandbox]
read_everything = true
private_network = false
ip_address_allow = ["192.0.2.7"]
''')

        def refused(*args):
            script.chmod(0o666)
            before = self.host_files()
            out = self.run_native("klass", "add", plain, privileged, *args, expected=1, installed=True)
            self.assertIn("run.py: must be a", out)
            self.assertEqual(self.host_files(), before)
            script.chmod(0o644)

        refused()
        self.run_native("klass", "add", plain, privileged, installed=True)
        refused("--replace")

    def test_several_doors_and_jobs_restart_the_services_once_doors_first(self):
        self.run_native("install", "--gateway", self.gateway)
        out = self.run_native("klass", "add", self.job_file("first-reader", 20051), self.job_file("second-reader", 20052),
                              "--doors", self.door_file(), self.door_file("notes"), installed=True)
        self.assertEqual(out.count("systemctl restart"), 1)
        self.assertEqual(out.count("Go ahead?"), 1)
        steps = [out.index(step) for step in ("systemctl restart", "door reports TEST", "door notes TEST",
                                              "TEST: trailcam-job-first-reader-test", "TEST: trailcam-job-second-reader-test")]
        self.assertEqual(steps, sorted(steps))
        self.assertEqual({r["name"] for r in self.route_rows()}, {"reports", "notes"})
        self.assertEqual(len(list(self.state.glob("undo-native-add-several-*.sh"))), 1)

    def test_a_seal_without_a_door_is_refused_before_any_change(self):
        self.install_shared_door()
        stray = self.seals / "notes-reader"
        stray.write_bytes(b"placed ahead of its door")
        before = self.host_files()
        changed = self.job_file("first-reader", 20051, extra='description = "changed"')
        for args in ((changed, "--replace"), (self.job_file("third-reader", 20053),)):
            out = self.run_native("klass", "add", *args, expected=1, installed=True)
            self.assertIn("gateway seal without a door: notes-reader", out)
            self.assertNotIn("systemctl stop", out)
            self.assertEqual(self.host_files(), before)
        self.run_native("klass", "add", changed, "--replace", "--doors", self.door_file("notes"), installed=True)
        self.assertEqual(stray.read_bytes(), b"placed ahead of its door")

    def test_a_replaced_job_keeps_its_identity_and_loses_what_the_new_file_leaves_out(self):
        self.install_shared_door()
        before = self.host_files()
        self.assertIn("keeps uid 20051", self.run_native(
            "klass", "add", self.job_file("first-reader", 20059), "--replace", expected=1, installed=True))
        file = self.job_file("first-reader", 20051, extra='description = "changed"')
        file.write_text(file.read_text().replace('[schedule]\non_calendar = ["daily"]\n', ""))
        out = self.run_native("klass", "add", file, "--replace", installed=True)
        self.assertNotIn("userdel", out)
        self.assertFalse((self.root / "etc/systemd/system/trailcam-job-first-reader.timer").exists())
        self.assertIn('"changed"', (self.etc / "jobs/first-reader.toml").read_text())
        self.assertNotIn("userdel", self.run_undo("undo-native-klass-add-first-reader-*.sh"))
        self.assertEqual(self.host_files(), before)

    def test_a_failed_test_of_the_last_job_puts_every_file_back(self):
        self.install_shared_door()
        before = self.host_files()
        # A simulation only prints system commands, so the last job's TEST is made to fail here.
        program = """
import sys
from pathlib import Path
from cli import klass, native
klass.APPLY = '''root_cmd() { echo "SIM (not run): $*"; [[ "$*" != *start*last-reader-test.service ]]; }
''' + klass.APPLY
sys.exit(native.main(sys.argv[1:], repo=Path.cwd()))
"""
        time.sleep(1)       # undo names have the time in seconds
        files = [self.job_file("first-reader", 20051, extra='description = "changed"'), self.job_file("last-reader", 20053),
                 "--doors", self.door_file(account="second account"), self.door_file("notes")]
        result = subprocess.run([sys.executable, "-B", "-c", program, "klass", "add", *map(str, files), "--replace",
                                 "--operator", OPERATOR, "--simulate", "--root", str(self.root)], cwd=REPO,
                                input="y\n", capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("TEST of last-reader failed", result.stderr, result.stdout)
        self.assertNotIn("rollback did not finish", result.stderr)
        self.assertEqual(self.host_files(), before)

    def test_an_undo_stops_when_a_later_change_touched_its_files(self):
        self.install_shared_door()
        self.run_native("door", "add", self.door_file(account="second account"), "--replace", installed=True)
        first = max(self.state.glob("undo-native-door-add-reports-*.sh"))
        time.sleep(1)
        self.run_native("door", "add", self.door_file(account="third account"), "--replace", installed=True)
        before = self.host_files()
        result = subprocess.run(["bash", str(first), "--yes"], env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                "NATIVE_SIM_PY": sys.executable, "SIMULATE": "1", "ROOT": str(self.root)},
                                capture_output=True, text=True, timeout=8)
        self.assertIn("undo the later change first", result.stderr)
        self.assertEqual(self.host_files(), before)

    def test_empty_install_door_and_class_then_undo(self):
        self.run_native("install", "--gateway", self.gateway)
        self.assertEqual(self.route_rows(), [])
        for folder in (self.etc / "jobs", self.etc / "doors", self.seals):
            self.assertEqual(list(folder.iterdir()), [])

        self.run_native("door", "add", self.definition, answer="n", installed=True)
        self.assertFalse((self.etc / "doors/reports.json").exists())
        self.run_native("door", "add", self.definition, installed=True)
        self.assertTrue((self.seals / "reports-reader").is_file())
        self.assertEqual([route["name"] for route in self.route_rows()], ["reports"])
        dropin = self.root / "etc/systemd/system/trailcam-agw.service.d/20-doors.conf"
        self.assertIn("LoadCredentialEncrypted=reports-reader:", dropin.read_text())

        out = self.run_native("klass", "add", self.job, installed=True)
        self.assertIn("TEST: trailcam-job-report-writer-test.service", out)
        self.assertTrue((self.etc / "jobs/report-writer.toml").is_file())
        rule = self.route_rows()[0]["policies"]["authorization"]["rules"][0]["require"]
        read, write = rule.split("(request.method in ")[1:]
        self.assertIn("trailcam-job-report-writer-test.service", read)
        self.assertNotIn("trailcam-job-report-writer-test.service", write)
        self.assertIn("remove the class first", self.run_native("door", "remove", "reports", expected=1, installed=True))
        self.run_native("uninstall", expected=1, installed=True)

        undo, = self.state.glob("undo-native-klass-add-report-writer-*.sh")
        result = subprocess.run(["bash", str(undo), "--yes"], env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                "NATIVE_SIM_PY": sys.executable, "SIMULATE": "1", "ROOT": str(self.root)},
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.etc / "jobs/report-writer.toml").exists())
        self.assertNotIn("trailcam-job-report-writer-test.service", str(self.route_rows()))

        self.run_undo("undo-native-door-add-reports-*.sh")
        self.assertFalse(dropin.exists())
        self.assertEqual(list(self.seals.iterdir()), [])
        self.assertEqual(self.route_rows(), [])
        self.run_native("uninstall", installed=True)
        self.assertFalse(self.fw.exists())
        self.assertFalse(self.etc.exists())
