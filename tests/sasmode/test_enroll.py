# SPDX-License-Identifier: Apache-2.0
"""Exercise terminal commissioning with synthetic CTAP, TPM and a private tree."""
import base64
import hashlib
import io
import os
import stat
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cli.main import parser
from common import approve_canon as canon, approve_verify as av, config, paths
from sasmode import enroll
from sasmode.envelope import Envelope, EnvelopeError
from sasmode.factors import PassphraseFactor, SystemdTPM
from sasmode.status import NS

RP = "approve.example.com"
CREDENTIAL = b"fixture-provider-credential"
PHRASE = b"fixture safe recovery phrase"
FACTOR = b"D" * 32
WEB_UID = 900
B64 = canon.b64u_encode


def auth(flags, trailing=b""):
    return hashlib.sha256(RP.encode()).digest() + bytes([flags]) + bytes(4) + trailing


def registration(key, cid, flags):
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    cose = b"\xa4\x01\x01\x03\x27\x20\x06\x21\x58\x20" + pub
    return auth(flags | av.FLAG_AT | av.FLAG_ED, bytes(16) + bytes([0, len(cid)]) + cid + cose
                + b"\xa1\x6bhmac-secret\xf5")


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        site = config.loads('''schema=1
[site]
name="fixture"
prefix="test"
[approve]
rp_id="approve.example.com"
[vault]
vaults={ personal="op:vaultid" }
[sas]
vault_provider="op"
provider_sha256="''' + "f" * 64 + '''"
vaults=["personal"]
tpm_pcrs="7+11"
''')
        self.enterContext(config.using(site))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.approve = self.root / "approve"
        self.approve.mkdir()
        self.state = self.root / "install"
        self.seal = self.root / "credstore" / "sas" / "seal"
        self.envelopes = self.approve / "envelopes"
        self.registry = self.approve / "devices.json"
        key = self.root / "systemd-host-key"
        key.write_bytes(b"test host key placeholder")
        self.enterContext(patch.object(enroll, "HOST_KEY", key))
        real_get = paths.get
        mapped = {"APPROVE_ETC": self.approve, "SAS_TPM_SHARE": self.seal,
                  "SAS_ENVELOPES": self.envelopes, "SAS_DEVICES": self.registry}
        self.enterContext(patch.object(paths, "get", side_effect=lambda key: str(mapped[key]) if key in mapped
                                else real_get(key)))
        self.enterContext(patch.object(enroll, "state_dir", return_value=str(self.state)))
        root_dir = lambda p: os.open(p, os.O_RDONLY | os.O_DIRECTORY)
        self.enterContext(patch.object(enroll, "root_directory", side_effect=root_dir))
        self.enterContext(patch("sasmode.factors.root_directory", side_effect=root_dir))
        # Only the synthetic tree stands in for root's private files.
        for name in ("fstat", "lstat", "stat"):
            real_stat = getattr(os, name)

            def root_owner(*args, fn=real_stat, **kwargs):
                fields = list(fn(*args, **kwargs))
                fields[stat.ST_UID] = 0
                return os.stat_result(fields)

            self.enterContext(patch.object(os, name, side_effect=root_owner))
        self.provider = self.enterContext(patch.object(enroll.providers, "configured")).return_value
        self.stop = self.enterContext(patch.object(enroll.service, "stop"))
        self.enterContext(patch.object(enroll, "_ordinary_ids", side_effect=lambda _: set()))
        self.run_creds = self.enterContext(patch.object(SystemdTPM, "_run", side_effect=self.fake_systemd_creds))
        self.enterContext(patch.object(enroll, "read_secret", side_effect=self.fake_secret))
        self.enterContext(patch.object(enroll.desk, "list_devices", return_value=["/dev/hidraw1"]))
        self.enterContext(patch.object(enroll.desk, "_tool", side_effect=self.make_desk))
        self.enterContext(patch.object(enroll.desk, "get_prf_assertion", side_effect=self.prove_desk))
        self.key, self.web_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.cid, self.web_cid = b"fixture-desk-id", b"fixture-web-id"
        self.buffers = []
        self.repeat = PHRASE
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.shares = {}

    def fake_systemd_creds(self, op, data, *opts):
        if op == "encrypt":
            self.assertIn("--tpm2-pcrs=7+11", opts)
            blob = b"test-encrypted-share-" + str(len(self.shares)).encode()
            self.shares[blob] = data
            return blob
        return self.shares[data]

    @contextmanager
    def fake_secret(self, tty, prompt, limit):
        data = bytearray(CREDENTIAL if prompt.startswith("Provider") else
                         self.repeat if prompt.startswith("Repeat") else PHRASE)
        self.buffers.append(data)
        try:
            yield memoryview(data)
        finally:
            enroll.wipe(data)

    def make_desk(self, argv, data, *_):
        self.assertIn("-h", argv)
        nonce, rp = data.splitlines()[:2]
        ad = registration(self.key, self.cid, av.FLAG_UP)
        return b"\n".join((nonce, rp, b"unused", base64.b64encode(ad), base64.b64encode(self.cid)))

    def prove_desk(self, device, rp, digest, cid):
        self.assertEqual((device, rp, cid), ("/dev/hidraw1", RP, self.cid))
        ad = auth(av.FLAG_UP | av.FLAG_ED, b"\xa1\x6bhmac-secret\x58\x20" + bytes(32))
        return ad, self.key.sign(ad + digest), FACTOR

    def browser(self, ceremony, *, flags=av.FLAG_UP | av.FLAG_UV, wrong_nonce=False, missing_prf=False):
        token = ceremony.token
        start, _ = ceremony.handle(WEB_UID, dict(v=1, op="enroll-begin", body={"token": token}))
        attested = registration(self.web_key, self.web_cid, flags)
        attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" + bytes([len(attested)]) + attested
        origin = "https://" + RP
        reg = canon.canonical(dict(type="webauthn.create", origin=origin, challenge=start["registration"]))
        proof = canon.canonical(dict(type="webauthn.get", origin=origin,
                                     challenge=B64(bytes(32)) if wrong_nonce else start["challenge"]))
        ad = auth(av.FLAG_UP | av.FLAG_UV)
        assertion = dict(credential_id=B64(self.web_cid), authenticator_data=B64(ad), client_data_json=B64(proof),
                         signature=B64(self.web_key.sign(ad + hashlib.sha256(proof).digest())), user_handle=None)
        finish = dict(v=1, op="enroll-finish", body=dict(token=token, credential_id=B64(self.web_cid),
                      attestation_object=B64(attestation), client_data_json=B64(reg), assertion=assertion,
                      prf="" if missing_prf else B64(FACTOR)))
        try:
            return ceremony.handle(WEB_UID, finish)[1]
        finally:
            self.assertEqual(ceremony.handle(WEB_UID, finish)[0].get("error"), "enrollment_refused")

    def enroll(self, *answers, replace=False, browser=None):
        responses = iter(answers or ("y", "desk", "Spare desk key 1", ""))
        enroll.commission(replace, None, lambda _: next(responses), browser=browser, web_uid=WEB_UID)

    def files(self):
        return {p: p.read_bytes() for p in (self.seal, self.registry, *self.envelopes.iterdir())}

    def test_desk_and_browser_have_dedicated_envelopes_and_recovery(self):
        pub = self.web_key.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        finger = hashlib.sha256(pub).hexdigest()[:8]
        self.enroll("y", "desk", "Desk key: spare", "web-touch-uv", "Travel key", finger, "", browser=self.browser)
        registry = canon.parse_canonical(self.registry.read_bytes())
        tpm = SystemdTPM.from_site(registry["tpm_sealed_sha256"], enrolled_pcrs=tuple(registry["tpm_pcrs"]))
        self.assertEqual([entry["policy"] for entry in registry["credentials"]], ["desk-touch", "web-touch-uv"])
        self.assertEqual([entry["label"] for entry in registry["credentials"]], ["Desk key: spare", "Travel key"])
        for cid in (self.cid, self.web_cid):
            envelope = Envelope.decode((self.envelopes / (hashlib.sha256(cid).hexdigest() + ".bin")).read_bytes())
            self.assertEqual(envelope.unwrap(tpm, FACTOR), CREDENTIAL)
            with self.assertRaises(EnvelopeError):
                envelope.unwrap(tpm, bytes(32))
        recovery = Envelope.decode((self.envelopes / "recovery.bin").read_bytes())
        self.assertEqual(PassphraseFactor(PHRASE).open(recovery, tpm), CREDENTIAL)
        self.assertEqual(stat.S_IMODE(self.envelopes.stat().st_mode), 0o700)
        for p, data in self.files().items():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertNotIn(CREDENTIAL, data)
            self.assertNotIn(PHRASE, data)
        for value in (CREDENTIAL, PHRASE):
            self.assertNotIn(value.decode(), self.output.getvalue())
        self.assertIn("TEST passed", self.output.getvalue())
        self.assertFalse(any(any(data) for data in self.buffers))
        self.stop.assert_called_once()

    def test_recovery_replaces_lost_device_without_asking_for_provider_credential(self):
        self.enroll()
        old = self.files()
        legacy = canon.parse_canonical(self.registry.read_bytes())
        legacy['v'] = 1
        del legacy['tpm_pcrs']
        self.registry.write_bytes(canon.canonical(legacy))
        original_prompts = self.fake_secret

        def secret(tty, prompt, limit):
            self.assertFalse(prompt.startswith('Provider'))
            return original_prompts(tty, prompt, limit)

        self.cid = b'replacement desk after loss'
        self.stop.reset_mock()
        answers = iter(('y', 'desk', 'Replacement desk', ''))
        with (patch.object(enroll, 'read_secret', side_effect=secret),
              patch.object(enroll.ceremony.status, 'root_directory',
                           side_effect=lambda path: os.open(path, os.O_RDONLY | os.O_DIRECTORY)),
              patch.object(av, 'read_checked', side_effect=lambda path, *_args, **_kwargs: Path(path).read_bytes())):
            with self.assertRaises(ValueError):
                enroll.ceremony.Registry().tpm()
            enroll.commission(False, None, lambda _: next(answers), recover=True)
        self.stop.assert_called_once()
        self.assertNotEqual(self.files(), old)
        self.assertEqual(len(list(self.envelopes.glob('*.bin'))), 2)
        envelope = Envelope.decode((self.envelopes / (hashlib.sha256(self.cid).hexdigest() + '.bin')).read_bytes())
        registry = canon.parse_canonical(self.registry.read_bytes())
        tpm = SystemdTPM.from_site(registry['tpm_sealed_sha256'], enrolled_pcrs=tuple(registry['tpm_pcrs']))
        self.assertEqual(envelope.unwrap(tpm, FACTOR), CREDENTIAL)
        self.assertNotIn(CREDENTIAL.decode(), self.output.getvalue())

    def test_undo_is_saved_before_the_initial_publication(self):
        def check_before_stop():
            self.assertFalse(self.seal.parent.exists())
            self.assertFalse(self.registry.exists())
            scripts = list(self.state.glob("undo-sas-enroll-*.sh"))
            self.assertEqual(len(scripts), 1)
            self.assertEqual(stat.S_IMODE(scripts[0].stat().st_mode), 0o700)

        self.stop.side_effect = check_before_stop
        self.enroll()

    def test_decline_and_bad_executable_do_not_ask_for_secrets_or_change_the_host(self):
        self.enroll("")
        self.provider.check_executable.side_effect = OSError("pin mismatch")
        with self.assertRaises(OSError):
            self.enroll()
        self.assertFalse(self.buffers)
        self.assertFalse(self.registry.exists())
        self.assertFalse(self.state.exists())
        self.stop.assert_not_called()

    def test_failed_local_test_rolls_back_new_set_and_new_directories(self):
        with patch.object(SystemdTPM, "unseal", side_effect=EnvelopeError("rejected saved seal")):
            with self.assertRaises(EnvelopeError):
                self.enroll()
        self.assertFalse(self.registry.exists())
        self.assertFalse(self.envelopes.exists())
        self.assertFalse(self.seal.parent.parent.exists())
        self.assertEqual(len(list(self.state.glob("undo-sas-enroll-*.sh"))), 1)

    def test_replacement_test_failure_restores_old_enrollment(self):
        self.enroll()
        first = self.files()
        with self.assertRaisesRegex(enroll.Refused, "already exists"):
            self.enroll()
        with patch.object(SystemdTPM, "unseal", side_effect=EnvelopeError("rejected saved seal")):
            with self.assertRaises(EnvelopeError):
                self.enroll(replace=True)
        self.assertEqual(self.files(), first)
        self.cid = b"replacement id"
        self.enroll(replace=True)
        current = self.files()
        self.assertNotEqual(current, first)
        self.assertEqual(set(canon.parse_canonical(self.registry.read_bytes())["credentials"][0]) - {"policy"},
                         av.CREDENTIAL_KEYS)
        self.assertNotIn(self.envelopes / (hashlib.sha256(b"fixture-desk-id").hexdigest() + ".bin"), current)

    def test_browser_refuses_backup_eligible_credentials_and_bad_assertions(self):
        for opts, error in (({"flags": av.FLAG_UP | av.FLAG_UV | av.FLAG_BE}, enroll.Refused),
                            ({"wrong_nonce": True}, av.Refused), ({"missing_prf": True}, av.Refused)):
            with self.subTest(opts=opts), self.assertRaises(error):
                self.enroll("y", "web-touch-uv", "Travel key", "", browser=lambda c: self.browser(c, **opts))
        self.assertFalse(self.registry.exists())
        self.stop.assert_not_called()


class BrowserCeremonyTests(unittest.TestCase):
    def test_peer_token_timeout_and_single_attempt(self):
        now = 0
        ceremony = enroll.BrowserCeremony("web-touch-uv", WEB_UID, lambda *_: self.fail("unexpected proof"),
                                           clock=lambda: now)
        token = ceremony.token
        begin = dict(v=1, op="enroll-begin", body={"token": token})
        self.assertNotIn("ok", ceremony.handle(WEB_UID + 1, begin)[0])
        self.assertNotIn("ok", ceremony.handle(WEB_UID, begin | {"body": {"token": "wrong"}})[0])
        start = ceremony.handle(WEB_UID, begin)[0]
        self.assertNotEqual(start["registration"], start["challenge"])
        self.assertNotIn("ok", ceremony.handle(WEB_UID, begin)[0])
        now += enroll.TTL * NS
        finish = {**begin, "op": "enroll-finish"}
        self.assertNotIn("ok", ceremony.handle(WEB_UID, finish)[0])

        ceremony = enroll.BrowserCeremony("web-touch-uv", WEB_UID, lambda *_: self.fail("unexpected proof"))
        begin["body"]["token"] = ceremony.token
        ceremony.handle(WEB_UID, begin)
        with self.assertRaises(enroll.Refused):
            ceremony.handle(WEB_UID, finish)
        self.assertNotIn("ok", ceremony.handle(WEB_UID, finish)[0])

    def test_cli_accepts_site_on_command_or_action(self):
        for args in (("sas", "--site", "fixture.toml", "enroll"), ("sas", "enroll", "--site", "fixture.toml")):
            value = parser().parse_args((*args, "--re-enroll"))
            self.assertEqual((value.cmd, value.site, value.re_enroll), ("sas", "fixture.toml", True))
