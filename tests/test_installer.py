import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from cli import installer, key_migrate, notice


class InstallerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "system"
        self.home = Path(temp.name) / "home"
        self.root.mkdir()
        self.home.mkdir()
        self.addCleanup(patch.stopall)
        patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home / "state"),
                                "XDG_CONFIG_HOME": str(self.home / "config")}).start()

    def fixture(self, name, text):
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text)
        return path

    def host(self, prefix, version=None, *, omit=()):
        units = self.root / "etc/systemd/system"
        units.mkdir(parents=True, exist_ok=True)
        for name in ("mint", "gate", "agw"):
            if name not in omit:
                (units / f"{prefix}-{name}.service").touch()
        framework = self.root / f"usr/local/lib/{prefix}-fw/mint"
        framework.mkdir(parents=True, exist_ok=True)
        (framework / "server.py").touch()
        etc = self.root / "etc" / prefix
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "jobs").mkdir(exist_ok=True)
        (self.root / "etc/credstore.encrypted" / (prefix + "-agw")).mkdir(parents=True, exist_ok=True)
        (etc / "stage1-signoff").touch()
        if version:
            (etc / "release-version").write_text(version + "\n")

    def invoke(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), patch("os.geteuid", return_value=1000):
            rc = installer.main(args, root=self.root, home=self.home)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_absent_status_does_not_scan_or_write(self):
        self.fixture("project/.env", b"API_KEY=fixture-fixture\n")
        rc, stdout, stderr = self.invoke("status", "--json")
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), {"schema": 1, "installed": False, "version": None,
                                             "components": dict.fromkeys(installer.COMPONENTS, False),
                                             "unsecured_keys": {"schema": 1, "state": "not_scanned", "count": None}})
        self.assertFalse(installer.warning_path(self.home).exists())

    def test_real_markers_distinguish_current_and_legacy_installs(self):
        self.host("example")
        rc, stdout, _ = self.invoke("status", "--json")
        report = json.loads(stdout)
        self.assertEqual(rc, 0)
        self.assertTrue(report["installed"])
        self.assertIsNone(report["version"])
        self.host("trailcam", "v9.8.7")
        report = json.loads(self.invoke("status", "--json")[1])
        self.assertEqual(report["version"], "v9.8.7")
        self.assertEqual(report["components"], dict.fromkeys(installer.COMPONENTS, True))

    def test_host_enrollment_uses_detected_standalone_prefix(self):
        self.host("item17", "v9.8.7")
        with patch("cli.install_host.stage", return_value=0) as stage:
            self.assertEqual(self.invoke("approvals", "enroll", "hermes")[0], 0)
        stage.assert_called_once_with("enroll", ["hermes"], profile="item17")

    def test_an_install_under_its_own_name_is_found_and_managed(self):
        self.host("example", "v9.8.7")
        with patch("cli.install_host.stage", return_value=0) as stage:
            # A private build has the same layout but no owner record: it is reported and never managed.
            self.assertTrue(json.loads(self.invoke("status", "--json")[1])["installed"])
            for command in (("approvals", "enroll", "phone"), ("doors", "remove", "reports"), ("doors", "list", "--json")):
                self.assertIn("requires the public Item 17 host profile", self.invoke(*command)[2])
            stage.assert_not_called()
            (self.root / "etc/example/native-owner").write_text(pwd.getpwuid(os.getuid()).pw_name + "\n")
            self.assertEqual(self.invoke("approvals", "enroll", "phone")[0], 0)
            stage.assert_called_once_with("enroll", ["phone"], profile="example")

    def test_an_interrupted_install_under_its_own_name_is_not_installed_over(self):
        (self.root / "usr/local/lib/example-native-install").mkdir(parents=True)
        self.assertIsNone(installer.partial_profile(self.root))     # the undo records an uninstall leaves behind
        (self.root / "etc/example").mkdir(parents=True)
        self.assertEqual(installer.partial_profile(self.root), "example")
        with patch("cli.install_host.install", side_effect=AssertionError("partial host must not elevate")):
            rc, _, error = self.invoke("install", "--terminal")
        self.assertEqual(rc, 1)
        self.assertIn("incomplete", error)

    def test_partial_install_is_not_combined_or_overwritten(self):
        self.host("trailcam", "v9.8.7", omit=("gate",))
        self.host("example", omit=("mint",))
        with patch("cli.install_host.install", side_effect=AssertionError("partial host must not elevate")):
            rc, _, error = self.invoke("install", "--client", "trailcam")
        self.assertEqual(rc, 1)
        self.assertIn("incomplete", error)
        self.assertFalse(installer.client_record(self.home, "trailcam").exists())
        rc, stdout, _ = self.invoke("status", "--json")
        self.assertEqual(rc, 0)
        self.assertFalse(json.loads(stdout)["installed"])

    def test_existing_host_client_only_and_idempotent(self):
        self.host("trailcam", "v9.8.7")
        self.fixture("project/.env", b"TOKEN=fixture-fixture\n")
        with patch("cli.install_host.install", side_effect=AssertionError("existing host must not elevate")), \
                patch("cli.installer.confirm", return_value=False):
            self.assertEqual(self.invoke("install", "--client", "hermes")[0], 3)
        self.assertFalse(installer.client_record(self.home, "hermes").exists())
        with patch("cli.install_host.install", side_effect=AssertionError("existing host must not elevate")), \
                patch("cli.installer.confirm", side_effect=[True]):
            for _ in range(2):
                self.assertEqual(self.invoke("install", "--client", "hermes")[0], 0)
        self.assertEqual(json.loads(installer.client_record(self.home, "hermes").read_text()),
                         {"schema": 1, "client": "hermes"})
        self.assertFalse(installer.warning_path(self.home).exists())

    def test_beta_notice_precedes_the_question_and_stays_off_stdout(self):
        self.host("trailcam", "v9.8.7")
        shown = []

        def decline(*_):
            shown.append(sys.stderr.getvalue())
            return False

        with patch("cli.installer.confirm", side_effect=decline):
            rc, stdout, _ = self.invoke("install", "--client", "hermes", "--terminal")
        self.assertEqual((rc, shown), (3, [notice.TEXT]))
        self.assertNotIn("Beta software", stdout)
        self.assertEqual(self.invoke("status", "--json")[2], "")

    def test_interrupted_host_onboarding_resumes_without_reinstalling(self):
        self.host("trailcam", "v9.8.7")
        (self.root / "etc/trailcam/native-owner").write_text(pwd.getpwuid(os.getuid()).pw_name + "\n")
        self.fixture("project/.env", b"TOKEN=fixture-fixture\n")
        with patch("cli.install_host.install", side_effect=AssertionError("do not reinstall the host")):
            with patch("cli.installer.sweep", side_effect=OSError("scan unavailable")):
                self.assertEqual(self.invoke("install", "--client", "trailcam")[0], 1)
            with patch("cli.installer.confirm", side_effect=[False, False]):
                rc, output, _ = self.invoke("install", "--client", "trailcam")
            self.assertEqual(rc, 0)
            self.assertIn("item17 approve-phone --hostname HOSTNAME --listen PRIVATE_IPV4", output)
            self.assertEqual(installer.read_warning(self.home)["state"], "unsecured")
            with patch("cli.installer.sweep", side_effect=AssertionError("do not rescan a completed host")):
                self.assertEqual(self.invoke("install", "--client", "trailcam")[0], 0)

    def test_bootstrap_decline_does_not_install_cli(self):
        if os.geteuid() == 0:
            self.skipTest("bootstrap never runs as root")
        scripts = self.root / "framework/tools"
        scripts.mkdir(parents=True)
        entry = scripts / "item17"
        entry.write_text("#!/bin/bash\n[[ $* == 'install --client trailcam' ]] || exit 2\nexit 3\n")
        entry.chmod(0o755)
        archive = self.root / "fixture.tar"
        with tarfile.open(archive, "w") as tar:
            tar.add(self.root / "framework", arcname="framework")
        # The release endpoint isn't contacted: serve the fixture archive to the real bootstrap.
        curl = self.root / "curl"
        curl.write_text('#!/bin/bash\nwhile [[ $1 != -o ]]; do shift; done\ncp -- "$FIXTURE_ARCHIVE" "$2"\n')
        curl.chmod(0o755)
        source = Path(__file__).resolve().parents[1] / "install/bootstrap.sh.in"
        script = source.read_text().replace("@VERSION@", "v9.8.7").replace(
            "@SHA256@", hashlib.sha256(archive.read_bytes()).hexdigest()).replace(
                "export PATH=/usr", 'export PATH="$FIXTURE_ROOT":/usr')
        result = subprocess.run(["bash", "-s", "--", "--client", "trailcam"], input=script,
                                env={**os.environ, "HOME": str(self.home), "FIXTURE_ROOT": str(self.root),
                                     "FIXTURE_ARCHIVE": str(archive)}, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertFalse((self.home / ".local").exists())

    def test_scan_detects_plaintext_agent_db_in_active_wal_without_returning_values(self):
        database = self.home / ".trailcam/agent/agent.db"
        database.parent.mkdir(parents=True)
        db = sqlite3.connect(database)
        self.addCleanup(db.close)
        db.execute("PRAGMA journal_mode=WAL")
        for table in ("auth_credentials", "user_secrets"):
            db.execute(f"CREATE TABLE {table} (data TEXT, salt TEXT)")
            db.execute(f"INSERT INTO {table} VALUES (?, ?)", ("fixture-sealed", "fixture-salt"))
        db.commit()
        self.assertEqual(json.loads(self.invoke("scan", "--json")[1])["findings"], [])
        for table in ("auth_credentials", "user_secrets"):
            with self.subTest(table=table):
                db.execute(f"INSERT INTO {table} VALUES (?, NULL)", ("fixture-fixture-fixture",))
                db.commit()
                rc, output, error = self.invoke("scan", "--json")
                self.assertEqual((rc, error), (0, ""))
                self.assertEqual(json.loads(output)["findings"],
                                 [{"path": str(database), "line": None, "type": "app-credential"}])
                self.assertNotIn("fixture-fixture-fixture", output + error)
                db.execute(f"DELETE FROM {table} WHERE salt IS NULL")
                db.commit()

    def test_scan_reports_only_locations_and_types_and_updates_startup_warning(self):
        fixture_value = b"fixture-fixture-fixture"
        fixtures = {".bashrc": (b"# local settings\nexport SOMETHING_TOKEN=" + fixture_value, 2, "environment"),
                    "work/deep/.env.local": (b"SERVICE_API_KEY='" + fixture_value + b"'\r\n", 1, "environment"),
                    ".ssh/work": (b"PuTTY-User-Key-File-3: ssh-ed25519\n" + fixture_value, None, "ssh-private-key"),
                    ".aws/credentials": (b"[default]\naws_access_key_id=" + fixture_value, None, "cloud-credential"),
                    ".config/gh/hosts.yml": (b"example.invalid:\n  oauth_token: " + fixture_value, None, "app-credential"),
                    ".netrc": (b"machine example.invalid login test password " + fixture_value, None, "app-credential")}
        expected = []
        for name, (data, line, kind) in fixtures.items():
            path = self.fixture(name, data)
            expected.append({"path": str(path), "line": line, "type": kind})
        self.fixture("work/.env.example", b"API_KEY=changeme\nexport OTHER_TOKEN=$FROM_ENV\n")
        self.fixture("work/node_modules/pkg/.env", b"API_KEY=" + fixture_value)
        outside = self.root / "outside.env"
        outside.write_bytes(b"API_KEY=" + fixture_value)
        (self.home / "link.env").symlink_to(outside)
        (self.home / "outside-dir").symlink_to(self.root, target_is_directory=True)
        os.mkfifo(self.home / "fifo.env")
        rc, stdout, stderr = self.invoke("scan", "--json")
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), {"schema": 1, "findings": sorted(expected, key=lambda f: f["path"])})
        self.assertNotIn(fixture_value.decode(), stdout)
        warning = json.loads(installer.warning_path(self.home).read_text())
        self.assertEqual(warning, {"schema": 1, "state": "unsecured", "count": len(expected)})
        self.assertEqual(json.loads(self.invoke("status", "--json")[1])["unsecured_keys"], warning)
        for name in fixtures:
            (self.home / name).unlink()
        self.assertEqual(json.loads(self.invoke("scan", "--json")[1])["findings"], [])
        self.assertEqual(json.loads(installer.warning_path(self.home).read_text()),
                         {"schema": 1, "state": "clear", "count": 0})

    def test_migration_only_replaces_after_sealing_and_undo_preserves_other_lines(self):
        example = b"fixture-fixture-fixture"
        original = b"OTHER=keep-me\r\nexport REPORTS_TOKEN='" + example + b"'\r\n"
        source = self.fixture("project/.env", original)
        inode = source.stat().st_ino
        proposal = self.fixture("door.json", json.dumps({"v": 2, "door": "reports", "service": "Reports",
            "account": "reports-reader", "upstream": "https://reports.example.invalid",
            "auth": {"type": "bearer", "credential": "reports"}, "users": ["session"], "rows": [
                {"id": "reports-read", "methods": ["GET"], "path": {"exact": "/reports"}, "tier": "free"}]}).encode())
        finding, = installer.sweep(self.home)
        with patch("cli.install_host.secret_stage", return_value=(3, None)):
            self.assertEqual(key_migrate.migrate(self.home, finding, proposal, profile="item17"), 3)
        self.assertEqual(source.read_bytes(), original)
        printed = io.StringIO()
        with patch("cli.install_host.secret_stage", return_value=(0, None)) as stage, contextlib.redirect_stdout(printed):
            self.assertEqual(key_migrate.migrate(self.home, finding, proposal, profile="item17"), 0)
        self.assertEqual(stage.call_args.kwargs["payload"][2], example)
        self.assertEqual(stage.call_args.kwargs["profile"], "item17")
        self.assertNotIn(example, source.read_bytes())
        self.assertNotIn(example.decode(), printed.getvalue())
        self.assertIn(b"item17-door reports", source.read_bytes())
        self.assertEqual(source.stat().st_ino, inode)
        self.assertEqual(list(source.parent.iterdir()), [source])
        self.assertEqual(installer.sweep(self.home), [])
        tag, = stage.call_args.args[1]
        backup = stage.call_args.kwargs["payload"][1]
        with patch("cli.install_host.secret_stage", return_value=(0, backup)), patch("cli.key_migrate.confirm", return_value=True):
            self.assertEqual(key_migrate.undo(self.home, tag, profile="item17"), 0)
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(installer.read_warning(self.home)["state"], "unsecured")
