import base64
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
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
                                  f"--class example-job --name cli-session --dir {folder} "
                                  "--invocation ${INVOCATION_ID} --other read-key", lines)
            cmd = " ".join(jobctl.shell_command(m))
            self.assertIn("LoadCredentialEncrypted=read-key:", cmd)
            for absent in ("cli-session", "demo-cred-example-job", "ROTATING_DIR", "reseal_credential"):
                self.assertNotIn(absent, cmd)

    def test_debug_shell_is_ordered_against_every_credential_consumer(self):
        with config.using(config.loads(SITE + ROTATION)):
            m = schema.parse(job())
            props = generate.unit_properties(m)
            self.assertIn("Conflicts=" + " ".join(m.units), props)
            self.assertIn("After=" + " ".join(m.units), props)

    def test_generated_rotating_units_capture_a_baseline_before_running_the_job(self):
        with config.using(config.loads(SITE + ROTATION)):
            m = schema.parse(job())
            for helper in (None, *m.helpers):
                with self.subTest(helper=helper):
                    lines = generate.service(m, helper).splitlines()
                    pre = next((line for line in lines if line.startswith("ExecStartPre=+")), "")
                    self.assertIn("reseal_credential.py", pre)
                    self.assertIn("--capture", pre)
                    self.assertIn("%d", pre)
                    self.assertNotIn(pre, generate.unit_properties(m))

FAKE = '''
import base64
import struct
import pathlib
import sys

root = pathlib.Path(__file__).parent
operation, *args = sys.argv[1:]
with (root / "trace").open("a") as trace:
    print(operation, *args, file=trace)
mode = (root / "mode").read_text()
data = sys.stdin.buffer.read()
if operation == "encrypt":
    if mode == "encrypt-error":
        sys.stderr.buffer.write(data)
        sys.exit(1)
    key = next(a.split("=", 1)[1] for a in args if a.startswith("--with-key="))
    ident = "5a1c6a86df9d4096b1d5a65e0862f19a" if key == "host" else "93a894094874449090caf2fc93cab553"
    pcrs = next((a.split("=", 1)[1] for a in args if a.startswith("--tpm2-pcrs=")), "7")
    mask = sum(1 << int(p) for p in pcrs.split("+") if p)
    if mode == "pcr-mismatch":
        mask = 0x80
    policy = b"H" * 32 if mode != "policy-mismatch" else b"X" * 32
    header = bytes.fromhex(ident) + struct.pack("<IIII", 32, 1, 12, 16) + bytes(16)
    header += struct.pack("<QHHII", mask, 11, 35, 4, len(policy)) + b"blob" + policy
    sys.stdout.buffer.write(base64.b64encode(header + b"new:" + data))
elif operation == "decrypt":
    raw = base64.b64decode(data)
    marker, value = raw[104:108], raw[108:]
    if marker not in (b"old:", b"new:"):
        sys.exit(1)
    if marker == b"new:" and mode == "decrypt-error":
        sys.stderr.buffer.write(value)
        sys.exit(1)
    sys.stdout.buffer.write(b"different" if marker == b"new:" and mode == "mismatch" else value)
else:
    sys.exit(1)
'''

OLD = b'{"userKeyPassword":"example passphrase","session":{"uid":"u1","accessToken":"a1","refreshToken":"r1"}}'
NEW = OLD.replace(b'"r1"', b'"r2"')


INVOCATION = "01" * 16
HOST_ID = "5a1c6a86df9d4096b1d5a65e0862f19a"
TPM_ID = "93a894094874449090caf2fc93cab553"


def seal_bytes(value, mask=None, *, refreshed=False, key_id=None):
    return base64.b64encode(bytes.fromhex(key_id or (HOST_ID if mask is None else TPM_ID)) +
                            struct.pack("<IIII", 32, 1, 12, 16) + bytes(16) +
                            struct.pack("<QHHII", 0x80 if mask is None else mask, 11, 35, 4, 32) + b"blob" + b"H" * 32 +
                            (b"new:" if refreshed else b"old:") + value)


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
        self.state = self.tmp / "state"
        self.manager = self.tmp / "manager"
        self.manager.mkdir()
        store = self.tmp / "credstore"
        self.store = store / "job-example-job"
        self.store.mkdir(parents=True, mode=0o700)
        self.target = self.store / "cli-session"
        self.target.write_bytes(seal_bytes(OLD))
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
        layout.update(CREDSTORE=str(store), ROTATING_RUNTIME=str(self.tmp / "demo-cred"),
                      ROTATING_STATE=str(self.state))
        for mock in (patch.object(reseal, "CREDS", str(tool)), patch.object(paths, "table", return_value=layout),
                     patch.object(config, "pointer_path", return_value=str(site_file)),
                     patch.object(reseal.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=self.uid + 1000)),
                     patch.object(reseal.resource, "setrlimit")):
            mock.start()
            self.addCleanup(mock.stop)

    def capture(self, value=OLD, *, directory=None):
        credential = self.manager / self.target.name
        credential.unlink(missing_ok=True)
        credential.write_bytes(value)
        credential.chmod(0o400)
        self.assertEqual(reseal._capture(self.store, self.target.name, self.uid, self.manager, self.state,
                                         (directory or self.runtime).name, bytes.fromhex(INVOCATION)), "captured")
        self.trace.unlink()

    def call(self, expected, *, directory=None, cls="example-job", name="cli-session", invocation=INVOCATION,
             others=()):
        err = io.StringIO()
        real_fstat = os.fstat

        def fstat(fd):
            info = real_fstat(fd)
            if os.readlink(f"/proc/self/fd/{fd}").startswith(str(self.runtime)):
                return SimpleNamespace(st_uid=self.uid + 1000, st_mode=info.st_mode, st_nlink=info.st_nlink)
            if os.readlink(f"/proc/self/fd/{fd}").startswith(str(self.state)):
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_nlink=info.st_nlink)
            return info

        args = ["--class", cls, "--name", name, "--dir", str(directory or self.runtime), "--invocation", invocation]
        if others:
            args += ["--other", *others]
        with (patch.object(os, "geteuid", side_effect=[0, self.uid]), patch.object(os, "fstat", side_effect=fstat),
              contextlib.redirect_stderr(err)):
            rc = reseal.main(args)
        self.assertEqual(json.loads(err.getvalue()), {"svc": "reseal", "ev": expected})
        self.assertEqual(rc, int(expected in {"refused", "error"}))

    def assert_old_seal(self):
        self.assertEqual(self.target.read_bytes(), seal_bytes(OLD))
        self.assertEqual(set(self.store.iterdir()), {self.target})

    def test_reseals_then_unchanged_for_both_key_modes(self):
        for mask, key, arg in ((None, "host", ""), (0x80, "host+tpm2", " --tpm2-pcrs=7"),
                               (0, "host+tpm2", " --tpm2-pcrs=")):
            with self.subTest(mask=mask):
                self.target.write_bytes(seal_bytes(OLD, mask))
                self.capture()
                self.candidate.write_bytes(NEW)
                self.call("resealed")
                self.assertEqual(self.target.read_bytes(), seal_bytes(NEW, mask, refreshed=True))
                self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
                self.assertIn(f"encrypt --with-key={key}{arg} --name=cli-session - -\n", self.trace.read_text())
                self.assertFalse(self.candidate.exists())
                self.capture(NEW)
                inode = self.target.stat().st_ino
                self.candidate.write_bytes(NEW)
                self.call("unchanged")
                self.assertEqual(self.target.stat().st_ino, inode)
                self.assertFalse(self.trace.exists())

    def test_stale_run_does_not_roll_back(self):
        self.capture()
        self.target.write_bytes(seal_bytes(NEW))
        self.candidate.write_bytes(OLD)
        self.call("unchanged")
        self.assertFalse(self.trace.exists())
        self.target.write_bytes(seal_bytes(OLD))
        self.capture()
        self.target.write_bytes(seal_bytes(NEW))
        self.candidate.write_bytes(NEW.replace(b'"r2"', b'"r3"'))
        self.call("refused")
        self.assertEqual(self.target.read_bytes(), seal_bytes(NEW))
        self.assertFalse(self.trace.exists())

    def test_sealing_failures_do_not_replace_the_old_seal(self):
        self.candidate.write_bytes(NEW)
        for mode in ("encrypt-error", "decrypt-error", "mismatch"):
            with self.subTest(mode=mode):
                self.capture()
                self.mode.write_text(mode)
                self.call("error")
                self.assert_old_seal()
                self.assertEqual(self.candidate.read_bytes(), NEW)
        self.capture()
        self.target.write_bytes(b"bad ciphertext")
        self.call("refused")
        self.assertEqual(self.target.read_bytes(), b"bad ciphertext")

    def test_no_reseal_without_a_manager_baseline(self):
        (self.runtime / "loaded").write_bytes(OLD)  # the job's legacy file is not authoritative
        self.candidate.write_bytes(NEW)
        self.call("refused")
        (self.runtime / "loaded").unlink()
        self.call("refused")
        self.assert_old_seal()
        self.assertFalse(self.trace.exists())

    def test_stop_leaves_a_removed_seal_absent(self):
        self.capture()
        self.target.unlink()
        self.candidate.write_bytes(NEW)
        self.call("refused")
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.store.iterdir()), [])

    def test_reseal_keeps_the_seed_pcr_selection(self):
        self.target.write_bytes(seal_bytes(OLD, 0x81))
        self.capture()
        self.candidate.write_bytes(NEW)
        self.call("resealed")
        self.assertIn("--tpm2-pcrs=0+7", self.trace.read_text())
        self.assertEqual(self.target.read_bytes(), seal_bytes(NEW, 0x81, refreshed=True))

    def test_reseal_refuses_changed_or_unknown_pcr_policy(self):
        self.target.write_bytes(seal_bytes(OLD, 0x81))
        for mode in ("pcr-mismatch", "policy-mismatch"):
            with self.subTest(mode=mode):
                self.capture()
                self.mode.write_text(mode)
                self.candidate.write_bytes(NEW)
                self.call("error")
                self.assertEqual(self.target.read_bytes(), seal_bytes(OLD, 0x81))

        unknown = seal_bytes(OLD, key_id="00" * 16)
        self.target.write_bytes(unknown)
        self.capture()
        self.call("refused")
        self.assertEqual(self.target.read_bytes(), unknown)
        self.assertNotIn("encrypt", self.trace.read_text())

    def test_reseal_checks_the_combined_credential_size(self):
        self.capture()
        static = self.store / "read-key"
        static.write_bytes(seal_bytes(b"a" * (400 << 10)))
        static.chmod(0o600)
        self.candidate.write_bytes(NEW.replace(b'"a1"', b'"' + b'a' * (750 << 10) + b'"'))
        self.call("refused", others=("read-key",))
        self.assertEqual(self.target.read_bytes(), seal_bytes(OLD))
        self.assertNotIn("encrypt", self.trace.read_text())
        self.capture()
        left = config.UNIT_CREDENTIAL_BYTES - config.RUN_TOKEN_BYTES - (400 << 10)
        value = NEW.replace(b'"a1"', b'"' + b'a' * (left - len(NEW) + 2) + b'"')
        self.candidate.write_bytes(value + b" ")
        self.call("refused", others=("read-key",))
        self.assertEqual(self.target.read_bytes(), seal_bytes(OLD))
        self.capture()
        self.candidate.write_bytes(value)
        self.call("resealed", others=("read-key",))
        self.assertEqual(self.target.read_bytes(), seal_bytes(value, refreshed=True))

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
        self.capture()
        (self.state / self.runtime.name).chmod(0o640)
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
        self.capture()
        self.candidate.write_bytes(NEW)
        self.store.chmod(0o755)
        self.call("refused")
        self.store.chmod(0o700)
        self.capture()
        self.target.chmod(0o640)
        self.call("refused")
        self.assert_no_crypto()

    def test_helper_reseals_its_own_session(self):
        self.candidate.write_bytes(NEW[:-1] + b',"cachePassword":"example"}')
        helper = Path(f"{self.runtime}-test")
        self.runtime.rename(helper)
        self.capture(directory=helper)
        self.call("resealed", directory=helper)
        self.assertIn(b'"cachePassword":"example"', base64.b64decode(self.target.read_bytes()))

    def test_baseline_is_not_reused_by_another_invocation(self):
        self.capture()
        self.candidate.write_bytes(NEW)
        self.call("refused", invocation="02" * 16)
        self.assert_no_crypto()
        self.call("resealed")
        self.candidate.write_bytes(OLD)
        self.call("refused")
        self.assertEqual(self.target.read_bytes(), seal_bytes(NEW, refreshed=True))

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
        baseline = hashlib.sha256(self.target.read_bytes()).digest()
        t = threading.Thread(target=lambda: results.append(reseal._replace_seal(self.store, "cli-session", NEW, baseline)))
        with patch.object(fcntl, "flock", side_effect=flock):
            t.start()
            try:
                self.assertTrue(attempted.wait(5))
                self.assert_no_crypto()
            finally:
                real_flock(fd, fcntl.LOCK_UN)
                t.join(5)
        self.assertEqual(results, ["resealed"])
        self.assertEqual(self.target.read_bytes(), seal_bytes(NEW, refreshed=True))
