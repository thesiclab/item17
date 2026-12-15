# SPDX-License-Identifier: Apache-2.0
import hashlib
import subprocess
import unittest
from dataclasses import replace
from unittest.mock import patch

from common import config
from sasmode.envelope import MAX_CREDENTIAL_SIZE, Envelope, EnvelopeError, FactorType, Metadata
from sasmode.factors import PassphraseFactor, SystemdTPM, VerifiedPRF, hmac_secret_salt, prf_input

T = b"T" * 32
F = b"F" * 32
VALUE = b"synthetic provider credential"


class FakeTPM:
    def __init__(self, share=T):
        self.share = share
        self.calls = 0

    def unseal(self):
        self.calls += 1
        return self.share


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.proof = VerifiedPRF(b"C" * 32, b"dedicated credential", F)
        self.sealed = self.proof.seal("test", 1, VALUE, T)

    def test_both_shares_and_authenticated_metadata_are_required(self):
        encoded = self.sealed.encode()
        self.assertNotIn(VALUE, encoded)
        self.assertNotIn(F, encoded)
        sealed = Envelope.decode(encoded)
        self.assertEqual(sealed.unwrap(FakeTPM(), F), VALUE)
        for tpm_share, factor_share in ((T, b"W" * 32), (b"W" * 32, F)):
            with self.assertRaises(EnvelopeError):
                sealed.unwrap(FakeTPM(tpm_share), factor_share)
        tpm = FakeTPM()
        with self.assertRaises(EnvelopeError):
            sealed.unwrap(tpm, F[:-1])
        self.assertEqual(tpm.calls, 0)
        for change in ({"generation": 2}, {"installation_id": "another"}, {"factor_id": "another"}):
            with self.subTest(change=change), self.assertRaises(EnvelopeError):
                replace(sealed, metadata=replace(sealed.metadata, **change)).unwrap(tpm, F)
        for change in ({"salt": b"Z" * 32}, {"nonce": b"Z" * 12},
                       {"credential_ciphertext": b"Z" * len(sealed.credential_ciphertext)}):
            with self.subTest(change=change), self.assertRaises(EnvelopeError):
                replace(sealed, **change).unwrap(tpm, F)

    def test_decode_refuses_wrong_versions_lengths_and_trailing_data(self):
        encoded = self.sealed.encode()
        for blob in (encoded[:-1], encoded + b"\0", encoded[:3] + b"\xff" + encoded[4:],
                     encoded[:4] + bytes(10) + encoded[14:], encoded[:17] + b"\xff" + encoded[18:]):
            with self.assertRaises(EnvelopeError):
                Envelope.decode(blob)
        for size in (0, MAX_CREDENTIAL_SIZE + 1):
            with self.assertRaises(EnvelopeError):
                self.proof.seal("test", 1, bytes(size), T)

    def test_recovery_requires_the_passphrase_and_the_tpm(self):
        owner = PassphraseFactor(b"fixture paper recovery phrase")
        metadata = Metadata("test", 1, "recovery", FactorType.PASSPHRASE)
        sealed = Envelope.decode(owner.seal(metadata, VALUE, T).encode())
        self.assertEqual(owner.open(sealed, FakeTPM()), VALUE)
        with self.assertRaises(EnvelopeError):
            owner.open(sealed, FakeTPM(bytes(32)))
        tpm = FakeTPM()
        with self.assertRaises(EnvelopeError):
            PassphraseFactor(b"wrong recovery phrase").open(sealed, tpm)
        self.assertEqual(tpm.calls, 0)


class SystemdTPMTests(unittest.TestCase):
    def test_site_modes_and_pin_refuse_substitution_before_decryption(self):
        blob = b"test systemd ciphertext"
        pin = hashlib.sha256(blob).hexdigest()
        for pcrs in ("", "7+11"):
            site = config.loads(f'schema=1\n[site]\nname="fixture"\nprefix="lab"\n[sas]\ntpm_pcrs="{pcrs}"\n')
            with self.subTest(pcrs=pcrs), config.using(site), patch("sasmode.factors.subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0, blob), subprocess.CompletedProcess([], 0, T),
            ]) as run:
                tpm = SystemdTPM.from_site(pin, enrolled_pcrs=(7, 11) if pcrs else ())
                self.assertEqual(tpm.seal(T), blob)
                with self.assertRaises(EnvelopeError):
                    tpm.unseal_blob(b"substituted ciphertext")
                with self.assertRaises(EnvelopeError):
                    SystemdTPM.from_site().unseal_blob(blob)
                self.assertEqual(tpm.unseal_blob(blob), T)
                encrypt, decrypt = run.call_args_list
                self.assertIn("--name=lab-sas-tpm-share", encrypt.args[0])
                self.assertIn("--with-key=" + ("host+tpm2" if pcrs else "host"), encrypt.args[0])
                self.assertEqual([arg for arg in encrypt.args[0] if arg.startswith("--tpm2-pcrs=")],
                                 [f"--tpm2-pcrs={pcrs}"] if pcrs else [])
                self.assertEqual(encrypt.kwargs["input"], T)
                self.assertEqual(decrypt.kwargs["input"], blob)
                self.assertIn("--newline=no", decrypt.args[0])

    def test_prf_domain_uses_the_current_site(self):
        for value in ("first input", "other input"):
            with config.using(config.loads(f'schema=1\n[site]\nname="fixture"\n[sas]\nprf_input="{value}"\n')):
                self.assertEqual(prf_input(), value.encode())
                self.assertEqual(hmac_secret_salt(), hashlib.sha256(b"WebAuthn PRF\0" + value.encode()).digest())
