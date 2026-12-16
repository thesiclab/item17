# SPDX-License-Identifier: Apache-2.0
"""Offline SSH coverage: real OpenSSH keys, synthetic ownership and a fake unit manager."""
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

from common import config, paths
from sasmode import ssh_lease as ssh, ssh_signer as signer, status
from tests.sasmode.fixtures import BOOT, LeaseFiles

REPO = Path(__file__).resolve().parents[2]
UID = 2101
NS = status.NS
EPOCH = 1800000000


class SSHLeaseTests(LeaseFiles):
    def setUp(self):
        super().setUp()
        self.site = config.load(str(REPO / "tests/site/generic.toml"))
        self.names = paths.table(self.site)
        self.site.data["sas"]["ssh_certificates"] = True
        self.config = self.root / "run/ssh/ssh_config"
        real_stat = os.stat
        self.release_link_uid = 0

        def installed_stat(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if kwargs.get("dir_fd") is not None and path in (self.seal.name, "fw"):
                fields = list(info)
                fields[4] = self.release_link_uid if path == "fw" else 0
                return os.stat_result(fields)
            return info

        self.enterContext(patch.object(os, "stat", side_effect=installed_stat))
        self.state = self.root / "state"
        self.etc = self.root / "etc"
        self.creds = self.root / "credentials"
        self.seal = self.etc / "seal"
        for directory in (self.config.parent.parent, self.state, self.etc, self.creds):
            directory.mkdir(mode=0o700)
        # The production parent walk is exercised through the virtual / from LeaseFiles.
        self.names.update(SAS_SSH_CONFIG=str(self.config), SAS_SSH_STATE=str(self.state),
                          SAS_SSH_ETC=str(self.etc), SAS_SSH_SEAL=str(self.seal),
                          FW_LIB=str(self.root / "fw"), PY=sys.executable)
        self.script = self.root / "fw/sasmode/ssh_signer.py"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(REPO / "sasmode/ssh_signer.py", self.script)
        self.root_lookup = status.root_directory

        def directory(path):
            candidate = Path(path)
            return self.root_lookup(Path("/") / candidate.relative_to(self.root) if candidate.is_relative_to(self.root)
                                    else candidate)

        self.enterContext(patch.object(status, "root_directory", side_effect=directory))
        self.enterContext(patch.object(paths, "table", return_value=self.names))
        account = SimpleNamespace(pw_dir=str(self.root / "home"))
        self.enterContext(patch.object(ssh.pwd, "getpwuid", return_value=account))
        self.enterContext(patch.object(ssh.pwd, "getpwall", return_value=[account]))
        self.boot_ns = 100 * NS
        self.lease = status.Status(7, "sas", self.boot_ns + 1800 * NS, self.boot_ns, BOOT)
        self.write_lease()
        self.signed = []
        self.ca_key = self.creds / signer.CREDENTIAL
        self.dispatch = Mock(side_effect=self.manager)

    def keys(self):
        self.generate(self.ca_key)
        ca_public = self.ca_key.with_suffix(".pub").read_bytes()
        (self.etc / "user_ca.pub").write_bytes(ca_public)
        self.seal.touch(mode=0o600)
        host_key = self.root / "host"
        self.generate(host_key)
        self.doc = {"principal": "existing-login", "sources": ["192.0.2.23/32"], "hosts": {
            "fixture": {"address": "198.51.100.9", "port": 2222, "user": "testuser",
                        "host_key": host_key.with_suffix(".pub").read_text().strip()}}}
        self.write_hosts()

    def write_hosts(self):
        (self.etc / "hosts.json").write_text(json.dumps(self.doc))

    def generate(self, path):
        subprocess.run([signer.KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)

    def write_lease(self):
        status.write_status(self.lease, self.path)

    def read(self):
        return status.read_status(self.path, now_ns=self.boot_ns)

    def wall(self):
        return EPOCH * NS + self.boot_ns

    def rows(self):
        return [json.loads(line) for line in (self.state / "issued.jsonl").read_bytes().splitlines()]

    def manager(self, unit, properties, argv, public):
        row = self.rows()[-1]  # The reservation is already visible to the unit manager.
        self.assertEqual(int(argv[5]), row["serial"])
        self.assertIn("PrivateNetwork=yes", properties)
        self.assertIn("Type=oneshot", properties)
        self.assertIn(f"BindsTo={self.names['SAS_ELEVATE_UNIT']}", properties)
        self.assertIn(f"LoadCredentialEncrypted={signer.CREDENTIAL}:{self.seal}", properties)
        self.assertEqual(Path(argv[2]), self.script)
        self.assertEqual(public, signer.public_key(public)[0])
        result = io.BytesIO()
        signer.sign_one(argv[3:], io.BytesIO(public), result, self.creds)
        raw = result.getvalue()
        self.signed.append((public, raw))
        return raw

    def mint(self):
        return ssh._mint(self.names, UID, self.lease, self.read, clock=lambda: self.boot_ns,
                         wall=self.wall, dispatch=self.dispatch)

    def worker(self, wait):
        ssh.run(self.site, UID, read=self.read, clock=lambda: self.boot_ns, wall=self.wall,
                wait=wait, dispatch=self.dispatch)

    def test_certificate_policy_pins_and_expiry(self):
        self.keys()
        end = self.mint()
        self.assertEqual(end, self.wall() // NS + 300)
        row, = self.rows()
        self.assertEqual(row["sas_lease"], f"{BOOT}:7")
        config_text = self.config.read_text()
        key = Path(next(line.split()[1] for line in config_text.splitlines() if line.strip().startswith("IdentityFile /")))
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(key.parent.parent.stat().st_mode & 0o777, 0o700)
        issued = key.with_name("id-cert.pub")
        details = subprocess.check_output([signer.KEYGEN, "-Lf", str(issued)], text=True,
                                          env=dict(os.environ, TZ="UTC", LC_ALL="C"))
        for expected in ("user certificate", 'Serial: 1', f'Key ID: "{row["key_id"]}"', "existing-login",
                         "source-address 192.0.2.23/32", "permit-pty", row["ca_sha256"]):
            self.assertIn(expected, details)
        start = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.wall() // NS - 60))
        finish = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(end))
        self.assertIn(f"Valid: from {start} to {finish}", details)
        self.assertNotIn("permit-port-forwarding", details)
        self.assertNotIn("permit-agent-forwarding", details)
        pin_text = key.with_name("known_hosts").read_text()
        host = self.doc["hosts"]["fixture"]
        public = signer.public_key(host["host_key"].encode())[0].decode()
        self.assertEqual(pin_text, f"[{host['address']}]:{host['port']} {public}")
        effective = subprocess.check_output(["/usr/bin/ssh", "-G", "-F", str(self.config), "fixture"],
                                            text=True, stderr=subprocess.DEVNULL)
        for line in ("hostname 198.51.100.9", "port 2222", "stricthostkeychecking true",
                     "globalknownhostsfile none", "identityagent none", "forwardagent no",
                     f"identityfile {key}", f"certificatefile {issued}"):
            self.assertIn(line, effective.splitlines())

    def test_wrong_ca_or_returned_key_reserves_but_never_publishes(self):
        self.keys()
        self.mint()
        first = self.config.read_bytes()
        old_cert = self.signed[0][1]
        self.dispatch.side_effect = None
        self.dispatch.return_value = old_cert
        with self.assertRaisesRegex(ssh.Refused, "isolated signer"):
            self.mint()
        self.dispatch.side_effect = self.manager
        (self.etc / "user_ca.pub").write_text(self.doc["hosts"]["fixture"]["host_key"] + "\n")
        with self.assertRaisesRegex(ssh.Refused, "isolated signer"):
            self.mint()
        self.assertEqual(self.config.read_bytes(), first)
        self.assertEqual([row["serial"] for row in self.rows()], [1, 2, 3])
        self.assertEqual(len(list(self.config.parent.glob("issue-*"))), 1)

    def test_signer_refuses_non_public_input_and_invalid_window(self):
        self.keys()
        self.mint()
        _, _, argv, public = self.dispatch.call_args.args
        for args, data in ((argv[3:], b"/some/private/path\n"),
                           (argv[3:], self.ca_key.read_bytes()),
                           (argv[3:6] + ["0", "7200"] + argv[8:], public)):
            out = io.BytesIO()
            with self.assertRaises(ValueError):
                signer.sign_one(args, io.BytesIO(data), out, self.creds)
            self.assertEqual(out.getvalue(), b"")

    def test_untrusted_signer_path_is_not_dispatched(self):
        self.keys()
        original = self.script.with_suffix(".original")
        self.script.rename(original)
        self.script.symlink_to(original)
        with self.assertRaisesRegex(ssh.Refused, "isolated signer"):
            self.mint()
        self.dispatch.assert_not_called()
        self.assertFalse(self.config.exists())

    def test_release_link_uses_only_the_root_owned_install_core_layout(self):
        self.keys()
        fw = self.root / "fw"
        release = self.root / "fw.d" / "fixture-v1"
        release.parent.mkdir()
        fw.rename(release)
        self.script = release / self.script.relative_to(fw)
        fw.symlink_to("fw.d/fixture-v1")
        self.mint()
        self.assertTrue(self.config.is_file())
        self.assertEqual(Path(self.dispatch.call_args.args[2][2]), self.script)
        self.dispatch.reset_mock()

        self.release_link_uid = UID
        with self.assertRaisesRegex(ssh.Refused, "isolated signer"):
            self.mint()
        self.release_link_uid = 0
        fw.unlink()
        fw.symlink_to(release)  # Even an absolute reference to the same release is not our install-core link.
        with self.assertRaisesRegex(ssh.Refused, "isolated signer"):
            self.mint()
        fw.unlink()
        fw.symlink_to("fw.d/fixture-v1")
        release.chmod(0o775)
        with self.assertRaisesRegex(ssh.Refused, "isolated signer"):
            self.mint()
        self.dispatch.assert_not_called()

    def test_deadline_clips_certificate_and_expires_worker(self):
        self.keys()
        self.lease = replace(self.lease, deadline=self.boot_ns + 70 * NS)
        self.write_lease()

        def wait(seconds):
            self.boot_ns += int(seconds * NS)
            if self.boot_ns < self.lease.deadline:
                self.lease = replace(self.lease, heartbeat=self.boot_ns)
                self.write_lease()

        self.worker(wait)
        self.dispatch.assert_called_once()
        row, = self.rows()
        self.assertEqual(row["valid_before"], EPOCH + 170)
        self.assertFalse(self.config.exists())
        ssh.stop(self.site)
        self.assertFalse(self.config.parent.exists())

    def test_no_setup_off_and_bad_hosts_do_not_generate_keys(self):
        self.site.data["sas"]["ssh_certificates"] = False
        with patch.object(ssh.pwd, "getpwall", side_effect=AssertionError("passwd read")):
            ssh.run(self.site, UID, read=Mock(side_effect=AssertionError("lease read")), dispatch=self.dispatch)
            ssh.stop(self.site)
        self.assertFalse(self.config.parent.exists())
        self.assertEqual(list(self.state.iterdir()), [])
        self.site.data["sas"]["ssh_certificates"] = True
        with self.assertRaisesRegex(ssh.Refused, "SSH setup"):
            self.mint()
        self.keys()
        for field, value in (("address", "198.51.100.9\nProxyCommand bad"), ("port", True),
                             ("host_key", "ssh-ed25519 invalid"), ("user", "-F")):
            host = self.doc["hosts"]["fixture"]
            original = host[field]
            host[field] = value
            self.write_hosts()
            with self.assertRaisesRegex(ssh.Refused, "SSH setup"):
                self.mint()
            host[field] = original
        self.doc["sources"] = ["192.0.2.0/24"]
        self.write_hosts()
        with self.assertRaisesRegex(ssh.Refused, "SSH setup"):
            self.mint()
        self.dispatch.assert_not_called()
        self.assertFalse(self.config.parent.exists())

    def test_wrong_or_shortened_lease_in_flight_never_publishes(self):
        self.keys()
        original = self.lease
        changes = ({"generation": 8}, {"deadline": self.boot_ns + 300 * NS},
                   {"mode": "off", "deadline": None}, {"deadline": self.boot_ns + NS})
        for change in changes:
            with self.subTest(change=change):
                self.lease = original
                self.write_lease()

                def superseded(*args):
                    cert = self.manager(*args)
                    self.lease = replace(original, **change)
                    self.write_lease()
                    return cert

                self.dispatch.side_effect = superseded
                with self.assertRaisesRegex(ssh.Refused, "lease changed"):
                    self.mint()
                self.assertFalse(self.config.exists())
                self.assertEqual(list(self.config.parent.iterdir()), [])
        self.assertEqual([row["serial"] for row in self.rows()], [1, 2, 3, 4])

    def test_backward_wall_clock_step_during_sign_blocks_publication(self):
        self.keys()
        self.mint()
        original_config = self.config.read_bytes()
        original_wall = self.wall
        offset = 0
        self.wall = lambda: original_wall() + offset

        def step_clock(*args):
            nonlocal offset
            cert = self.manager(*args)
            offset = -60 * NS
            return cert

        self.dispatch.side_effect = step_clock
        with self.assertRaisesRegex(ssh.Refused, "lease changed"):
            self.mint()
        self.assertEqual(self.config.read_bytes(), original_config)
        self.assertEqual(len(list(self.config.parent.glob("issue-*"))), 1)
        ssh.stop(self.site)
        self.assertEqual((self.state / "revocations.txt").read_bytes(), b"serial: 1\nserial: 2\n")

    def test_renewal_shortening_and_stop_post(self):
        self.keys()
        self.mint()  # Simulate a prior service instance whose stop hook did not run.
        self.config.unlink()
        first_deadline = self.lease.deadline
        observed = []
        calls = 0

        def wait(seconds):
            nonlocal calls
            calls += 1
            self.assertLessEqual(seconds, 1)
            self.boot_ns += int(seconds * NS)
            self.lease = replace(self.lease, heartbeat=self.boot_ns)
            if calls in (1, 2, 242, 243):
                observed.append((self.config.read_bytes(), self.rows()[-1]))
            if calls == 1:
                self.assertEqual((self.state / "revocations.txt").read_text(), "serial: 1\n")
                self.lease = replace(self.lease, deadline=self.boot_ns + 300 * NS)
            if calls == 243:
                self.lease = replace(self.lease, mode="off", deadline=None)
            self.write_lease()

        self.worker(wait)
        (_, initial), (_, shortened), (short_config, _), (renewed_config, renewed) = observed
        self.assertLess(self.lease.heartbeat, first_deadline)
        self.assertEqual((initial["serial"], shortened["serial"], renewed["serial"]), (2, 3, 3))
        self.assertEqual(shortened["valid_before"], EPOCH + 401)
        self.assertEqual(short_config, renewed_config)  # No churn when already covered to the shortened deadline.
        self.assertFalse(self.config.exists())
        ssh.stop(self.site)
        self.assertFalse(self.config.parent.exists())
        self.assertEqual((self.state / "revocations.txt").read_text(), "serial: 1\nserial: 2\nserial: 3\n")
        ssh.stop(self.site)
        self.assertEqual((self.state / "revocations.txt").read_text(), "serial: 1\nserial: 2\nserial: 3\n")
        krl = self.root / "revoked.krl"
        ca_public = self.etc / "user_ca.pub"
        subprocess.run([signer.KEYGEN, "-k", "-f", str(krl), "-s", str(ca_public),
                        str(self.state / "revocations.txt")], check=True, stdout=subprocess.DEVNULL)
        certificate = self.root / "issued.pub"
        certificate.write_bytes(self.signed[-1][1])
        result = subprocess.run([signer.KEYGEN, "-Q", "-f", str(krl), str(certificate)],
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"REVOKED", result.stdout)

    def test_heartbeat_renews_key_and_rejects_reuse_and_counter_rollback(self):
        self.keys()
        rounds = []

        def wait(seconds):
            rows = self.rows()
            if len(rows) > len(rounds):
                rounds.append(self.config.read_bytes())
            self.boot_ns += int(seconds * NS)
            self.lease = replace(self.lease, heartbeat=self.boot_ns)
            if len(rounds) == 2:
                self.lease = replace(self.lease, mode="off", deadline=None)
            self.write_lease()

        self.worker(wait)
        first, second = self.rows()
        self.assertNotEqual(rounds[0], rounds[1])
        self.assertNotEqual(first["pub_sha256"], second["pub_sha256"])
        self.assertEqual(second["valid_before"] - first["valid_before"], 240)
        with self.assertRaisesRegex(ssh.Refused, "reused key"):
            ssh._reserve(self.state, dict(first, id="different"))
        (self.state / "serial").write_text("1\n")
        with self.assertRaisesRegex(ValueError, "rollback"):
            ssh._reserve(self.state, dict(first, id="different", pub_sha256="different"))

    def test_standing_key_scan_follows_passwd_home_but_not_ssh_or_key_links(self):
        self.keys()
        account_home = self.root / "home"
        actual = self.root / "actual-home"
        dotssh = actual / ".ssh"
        dotssh.mkdir(parents=True)
        account_home.symlink_to(actual, target_is_directory=True)
        public = self.ca_key.with_suffix(".pub").read_bytes()
        blob = signer.public_key(public)[1]
        authorized = dotssh / "authorized_keys"
        authorized.write_bytes(b'command="something with spaces" ' + public)
        self.assertTrue(ssh._standing(UID, blob))
        authorized.unlink()
        authorized.symlink_to(self.ca_key.with_suffix(".pub"))
        with self.assertRaises(OSError):
            ssh._standing(UID, blob)
        authorized.unlink()
        dotssh.rename(actual / "original")
        dotssh.symlink_to(actual / "original", target_is_directory=True)
        with self.assertRaises(OSError):
            ssh._standing(UID, blob)
