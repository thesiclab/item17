import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cli import ops
from common import config, paths
from install import reseal_credential as reseal
from manifest import generate, schema
from tools import jobctl


SITE = '''schema = 1
[site]
name = "host1"
prefix = "demo"
[credentials]
raw = ["cli-session", "alt-session", "read-key"]
'''
ROTATION = 'rotating = { cli-session = "example-job", alt-session = "example-job" }\n'


def job(**overrides):
    command = ["/usr/bin/python3", "-I", "/usr/local/lib/demo-fw/example/run.py"]
    return {"schema": 1, "class": "example-job", "uid": 20100, "command": command,
            "helpers": {"test": command + ["--test"], "check": command + ["--check"]},
            "credentials": {"raw": ["cli-session", "read-key"]}, **overrides}


class Configuration(unittest.TestCase):
    def test_opt_in_and_seal_destination(self):
        with config.using(config.loads(SITE)):
            unit = generate.service(schema.parse(job()))
            self.assertNotIn("ROTATING_DIR", unit)
            self.assertNotIn("ExecStopPost=", unit)
            self.assertIn("LoadCredentialEncrypted=cli-session:", unit)
        s = config.loads(SITE + ROTATION)
        self.assertEqual(ops.seal_target(s, "cli-session", "class:example-job")["path"],
                         "/etc/credstore.encrypted/job-example-job/cli-session")
        with self.assertRaisesRegex(ops.OpError, "example-job only"):
            ops.seal_target(s, "cli-session", "class:other-job")

    def test_invalid_site_map(self):
        for mapping in ('[]', '{ missing = "example-job" }', '{ cli-session = 42 }',
                        '{ cli-session = "../other" }', '{ cli-session = "ab" }',
                        '{ cli-session = "other-" }'):
            with self.subTest(mapping=mapping), self.assertRaisesRegex(config.SiteError, "credentials.rotating"):
                config.loads(SITE + f"rotating = {mapping}\n")
        for reserved in (".", "..", "run-token"):
            with self.subTest(reserved=reserved), self.assertRaisesRegex(config.SiteError, "credentials.rotating"):
                config.loads(SITE.replace('"read-key"', json.dumps(reserved)) +
                             f'rotating = {{ "{reserved}" = "example-job" }}\n')

    def test_manifest_refusals(self):
        with config.using(config.loads(SITE + ROTATION)):
            other_code = ["/usr/bin/python3", "-I", "/srv/jobs/example-job/run.py"]
            for changes, message in (
                ({"class": "other-job"}, "example-job only"),
                ({"credentials": {"raw": ["cli-session", "alt-session"]}}, "at most one"),
                ({"command": other_code}, "root-owned framework code"),
                ({"helpers": {"check": other_code}}, "root-owned framework code"),
                ({"stop_post": job()["command"]}, "stop_post"),
                ({"service": {"heartbeat_sec": 30, "ingress": {"web": "127.0.0.1:8080"}}}, "service.ingress"),
                ({"environment": {"DEMO_ROTATING_DIR": "/tmp"}}, "DEMO_ROTATING_DIR"),
                ({"environment": {"LD_AUDIT": "/tmp/audit.so"}}, "LD_AUDIT"),
                ({"environment": {"GLIBC_TUNABLES": "example"}}, "GLIBC_TUNABLES"),
            ):
                with self.subTest(changes=changes), self.assertRaisesRegex(schema.ManifestError, message):
                    schema.parse(job(**changes))
            with patch.object(schema, "own_unit", return_value=True):
                with self.assertRaisesRegex(schema.ManifestError, "standard job unit"):
                    schema.parse(job())

    def test_generated_main_and_helpers_and_debug_shell(self):
        with config.using(config.loads(SITE + ROTATION)):
            m = schema.parse(job())
            for helper in (None, "test", "check"):
                with self.subTest(helper=helper):
                    folder = "/run/demo-cred-example-job" + (f"-{helper}" if helper else "")
                    lines = generate.service(m, helper).splitlines()
                    self.assertIn(f"RuntimeDirectory={folder[5:]}", lines)
                    self.assertIn("RuntimeDirectoryMode=0700", lines)
                    self.assertIn(f"Environment=DEMO_ROTATING_DIR={folder}", lines)
                    self.assertIn(f"BindPaths={folder}", lines)
                    self.assertIn(folder, next(line for line in lines if line.startswith("NoExecPaths=")).split())
                    self.assertIn("LoadCredentialEncrypted=cli-session:/etc/credstore.encrypted/job-example-job/cli-session", lines)
                    self.assertIn("ExecStopPost=+/usr/bin/env -i /usr/bin/python3 -I "
                                  "/usr/local/lib/demo-fw/install/reseal_credential.py "
                                  f"--class example-job --name cli-session --dir {folder}", lines)
            cmd = " ".join(jobctl.shell_command(m))
            self.assertIn("LoadCredentialEncrypted=read-key:", cmd)
            for absent in ("cli-session", "demo-cred-example-job", "ROTATING_DIR", "reseal_credential"):
                self.assertNotIn(absent, cmd)


FAKE = '''
import pathlib
import sys

root = pathlib.Path(__file__).parent
operation, *args = sys.argv[1:]
with (root / "trace").open("a") as trace:
    print(operation, *args, file=trace)
mode = (root / "mode").read_text()
if operation == "has-tpm2":
    sys.exit(mode != "tpm")
data = sys.stdin.buffer.read()
if operation == "encrypt":
    if mode == "encrypt-error":
        sys.stderr.buffer.write(data)
        sys.exit(1)
    sys.stdout.buffer.write(b"new:" + data)
elif operation == "decrypt" and data[:4] in (b"old:", b"new:"):
    if data.startswith(b"new:") and mode == "decrypt-error":
        sys.stderr.buffer.write(data)
        sys.exit(1)
    sys.stdout.buffer.write(b"different" if data.startswith(b"new:") and mode == "mismatch" else data[4:])
else:
    sys.exit(1)
'''

OLD = b'{"userKeyPassword":"example passphrase","session":{"uid":"u1","accessToken":"a1","refreshToken":"r1"}}'
NEW = OLD.replace(b'"r1"', b'"r2"')


class Reseal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.runtime = self.tmp / "demo-cred-example-job"
        self.session = self.runtime / "session"
        self.session.mkdir(parents=True, mode=0o700)
        self.runtime.chmod(0o700)
        self.candidate = self.session / "auth-session.json"
        self.loaded = self.runtime / "loaded"
        store = self.tmp / "credstore"
        self.store = store / "job-example-job"
        self.store.mkdir(parents=True, mode=0o700)
        self.target = self.store / "cli-session"
        self.target.write_bytes(b"old:" + OLD)
        self.target.chmod(0o600)
        tool = self.tmp / "systemd-creds"
        tool.write_text(f"#!{sys.executable}\n" + FAKE)
        tool.chmod(0o700)
        self.mode = self.tmp / "mode"
        self.mode.write_text("host")
        self.trace = self.tmp / "trace"
        site_file = self.tmp / "site.toml"
        site_file.write_text(SITE + ROTATION)
        self.uid = os.getuid()
        layout = paths.table(config.load(str(site_file)))
        layout.update(CREDSTORE=str(store), ROTATING_RUNTIME=str(self.tmp / "demo-cred"))
        for mock in (patch.object(reseal, "CREDS", str(tool)), patch.object(paths, "table", return_value=layout),
                     patch.object(config, "pointer_path", return_value=str(site_file)),
                     patch.object(reseal.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=self.uid + 1000)),
                     patch.object(reseal.resource, "setrlimit")):
            mock.start()
            self.addCleanup(mock.stop)

    def call(self, expected, *, directory=None, cls="example-job", name="cli-session"):
        err = io.StringIO()
        real_fstat = os.fstat

        def fstat(fd):
            info = real_fstat(fd)
            if os.readlink(f"/proc/self/fd/{fd}").startswith(str(self.runtime)):
                return SimpleNamespace(st_uid=self.uid + 1000, st_mode=info.st_mode, st_nlink=info.st_nlink)
            return info

        args = ["--class", cls, "--name", name, "--dir", str(directory or self.runtime)]
        with (patch.object(os, "geteuid", side_effect=[0, self.uid]), patch.object(os, "fstat", side_effect=fstat),
              contextlib.redirect_stderr(err)):
            rc = reseal.main(args)
        self.assertEqual(json.loads(err.getvalue()), {"svc": "reseal", "ev": expected})
        self.assertEqual(rc, int(expected in {"refused", "error"}))

    def assert_old_seal(self):
        self.assertEqual(self.target.read_bytes(), b"old:" + OLD)
        self.assertEqual(set(self.store.iterdir()), {self.target})

    def test_reseals_then_unchanged_for_both_key_modes(self):
        for mode, key in (("host", "host"), ("tpm", "host+tpm2")):
            with self.subTest(mode=mode):
                self.mode.write_text(mode)
                self.target.write_bytes(b"old:" + OLD)
                self.loaded.write_bytes(OLD)
                self.candidate.write_bytes(NEW)
                self.call("resealed")
                self.assertEqual(self.target.read_bytes(), b"new:" + NEW)
                self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
                self.assertIn(f"encrypt --with-key={key} --name=cli-session - -\n", self.trace.read_text())
                self.assertFalse(self.candidate.exists())
                inode = self.target.stat().st_ino
                self.candidate.write_bytes(NEW)
                self.call("unchanged")
                self.assertEqual(self.target.stat().st_ino, inode)
                self.trace.unlink()

    def test_stale_run_does_not_roll_back(self):
        self.target.write_bytes(b"old:" + NEW)
        self.loaded.write_bytes(OLD)
        self.candidate.write_bytes(OLD)
        self.call("unchanged")
        self.assertFalse(self.trace.exists())
        self.candidate.write_bytes(NEW.replace(b'"r2"', b'"r3"'))
        self.call("refused")
        self.assertEqual(self.target.read_bytes(), b"old:" + NEW)
        self.assertNotIn("encrypt", self.trace.read_text())

    def test_sealing_failures_do_not_replace_the_old_seal(self):
        self.loaded.write_bytes(OLD)
        self.candidate.write_bytes(NEW)
        for mode in ("encrypt-error", "decrypt-error", "mismatch"):
            with self.subTest(mode=mode):
                self.mode.write_text(mode)
                self.call("error")
                self.assert_old_seal()
                self.assertEqual(self.candidate.read_bytes(), NEW)
        self.target.write_bytes(b"bad ciphertext")
        self.call("error")
        self.assertEqual(self.target.read_bytes(), b"bad ciphertext")

    def test_absent_at_each_runtime_path(self):
        self.call("absent")
        self.session.rmdir()
        self.call("absent")
        self.runtime.rmdir()
        self.call("absent")
        self.assertFalse(self.trace.exists())
        self.assert_old_seal()

    def test_bad_session_values(self):
        invalid = (b"", b"x" * (reseal.MAX_VALUE + 1), b"not json", b"\xff", b"[]", b'{"session":{}}',
                   NEW.replace(b'"uid":"u1",', b''), NEW.replace(b'"a1"', b'null'),
                   NEW.replace(b'"a1"', b'"a 1"'), NEW.replace(b'"r2"', b'""'),
                   NEW.replace(b'"u1"', b'"u1","uid":"u2"'), NEW[:-1] + b',"unknown":0}',
                   NEW[:-1] + b',"cachePassword":null}')
        for index, data in enumerate(invalid):
            with self.subTest(case=index):
                self.candidate.write_bytes(data)
                self.call("refused")
                self.assert_old_seal()
        self.assertFalse(self.trace.exists())

    def test_refused_file_types_and_permissions(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.write_bytes(NEW)
        for make in (lambda: self.candidate.symlink_to(elsewhere), lambda: os.link(elsewhere, self.candidate),
                     lambda: os.mkfifo(self.candidate), lambda: self.candidate.mkdir()):
            make()
            self.call("refused")
            if self.candidate.is_dir():
                self.candidate.rmdir()
            else:
                self.candidate.unlink()
        self.candidate.write_bytes(NEW)
        self.candidate.chmod(0o622)
        self.call("refused")
        self.candidate.chmod(0o600)
        self.loaded.symlink_to(elsewhere)
        self.call("refused")
        self.assertFalse(self.trace.exists())
        self.assert_old_seal()

    def test_refused_directories_and_mismatched_arguments(self):
        self.candidate.write_bytes(NEW)
        self.runtime.chmod(0o755)
        self.call("refused")
        self.runtime.chmod(0o700)
        self.session.chmod(0o777)
        self.call("refused")
        self.session.chmod(0o700)
        real_session = self.runtime / "other-session"
        self.session.rename(real_session)
        self.session.symlink_to(real_session, target_is_directory=True)
        self.call("refused")
        self.session.unlink()
        real_session.rename(self.session)
        for directory in (str(self.runtime) + "x", str(self.runtime) + "/../x", str(self.runtime) + "-Bad"):
            self.call("refused", directory=directory)
        self.call("refused", cls="other-job")
        self.call("refused", name="read-key")
        with patch.object(reseal.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=self.uid + 2000)):
            self.call("refused")
        self.assert_no_crypto()

    def assert_no_crypto(self):
        self.assertFalse(self.trace.exists())
        self.assert_old_seal()

    def test_refuses_root_job_or_missing_site_pointer(self):
        with patch.object(reseal.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=0)):
            self.call("refused")
        with patch.object(config, "pointer_path", return_value=None):
            self.call("refused")
        self.assert_no_crypto()

    def test_refuses_untrusted_seal_directory_or_file(self):
        self.candidate.write_bytes(NEW)
        self.store.chmod(0o755)
        self.call("refused")
        self.store.chmod(0o700)
        self.target.chmod(0o640)
        self.call("refused")
        self.assert_no_crypto()

    def test_helper_and_missing_old_seal(self):
        self.target.unlink()
        self.candidate.write_bytes(NEW[:-1] + b',"cachePassword":"example"}')
        helper = Path(f"{self.runtime}-test")
        self.runtime.rename(helper)
        self.call("resealed", directory=helper)
        self.assertIn(b'"cachePassword":"example"', self.target.read_bytes())

    def test_waits_for_the_store_lock_before_reading(self):
        self.candidate.write_bytes(NEW)
        attempted = threading.Event()
        real_flock = fcntl.flock

        def flock(fd, op):
            if op == fcntl.LOCK_EX:
                attempted.set()
            return real_flock(fd, op)

        fd = os.open(self.store, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        real_flock(fd, fcntl.LOCK_EX)
        results = []
        t = threading.Thread(target=lambda: results.append(reseal._replace_seal(self.store, "cli-session", NEW, OLD)))
        with patch.object(fcntl, "flock", side_effect=flock):
            t.start()
            try:
                self.assertTrue(attempted.wait(5))
                self.assert_no_crypto()
            finally:
                real_flock(fd, fcntl.LOCK_UN)
                t.join(5)
        self.assertEqual(results, ["resealed"])
        self.assertEqual(self.target.read_bytes(), b"new:" + NEW)
