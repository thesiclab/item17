# SPDX-License-Identifier: Apache-2.0
"""Vault Sas On through the approval socket handler, with software keys and a fake TPM."""

import base64
import hashlib
import os
from pathlib import Path
import subprocess
from unittest import mock

from adapt import approve_touch as touch
from common import approve_canon as canon, approve_desk as desk, approve_verify as av, paths
from sasmode import ceremony, service
from sasmode.challenge import TTL
from sasmode.envelope import Envelope, EnvelopeError, FactorType, Metadata
from sasmode.factors import hmac_secret_salt
from tests import test_approve_gate as gate_tests
from tests.helpers import quiet_log
from tests.test_approve_verify import ORIGIN, RP_ID, SoftAuthenticator

TPM_SHARE, FACTOR, DESK_FACTOR = b"t" * 32, b"f" * 32, b"d" * 32
CREDENTIAL = b"test provider credential"


class TPM:
    def unseal(self):
        return TPM_SHARE


class SasCeremony(gate_tests.Base):
    def setUp(self):
        super().setUp()
        self.web = SoftAuthenticator(self.w.root, av.ALG_EDDSA, "Test phone passkey")
        self.desk = SoftAuthenticator(self.w.root, av.ALG_ES256, "Test desk key", kind="desk")
        self.signer = SoftAuthenticator(self.w.root, av.ALG_EDDSA, "Test touch service")
        Path(self.w.paths.desk_pub).write_text(self.signer.entry()["spki_pem"])
        root = Path(self.w.root)
        self.devices = root / "devices.json"
        self.envelopes = root / "envelopes"
        self.envelopes.mkdir(mode=0o700)
        self.w.ex.sas_registry = ceremony.Registry(path=str(self.devices), envelopes=str(self.envelopes),
                                                  approval_dir=str(root), owner=os.geteuid())
        self.now_ns = 0
        self.w.ex.sas_ceremony = ceremony.Ceremony(clock_ns=lambda: self.now_ns)
        document = {"v": 2, "rp_id": RP_ID, "tpm_sealed_sha256": "42" * 32, "tpm_pcrs": [7], "credentials": [
            self.web.entry(policy="web-fingerprint-only", enrolled_by="page", proven="page-add"),
            self.desk.entry(policy="desk-touch"),
        ]}
        self.devices.write_bytes(canon.canonical(document))
        self.devices.chmod(0o600)
        self.save_envelope(self.desk, DESK_FACTOR)
        self.save_envelope(self.web, FACTOR)
        self.enterContext(mock.patch.object(ceremony, "enabled", return_value=True))
        self.enterContext(mock.patch.object(ceremony.status, "root_directory",
                                          side_effect=lambda path: os.open(path, os.O_DIRECTORY | os.O_RDONLY)))
        self.enterContext(mock.patch.object(ceremony.status, "operator_status", return_value={"on": False}))
        self.session = ('/fixture.scope', 11, 19)
        self.enterContext(mock.patch('sasmode.broker.capture_session', return_value=self.session))
        self.start = self.enterContext(mock.patch.object(service, "start", side_effect=self.open_vault))

    def save_envelope(self, key, factor, generation=1):
        factor_id = hashlib.sha256(key.raw_id).hexdigest()
        meta = Metadata(paths.PREFIX, generation, factor_id, FactorType.PRF)
        target = self.envelopes / (factor_id + ".bin")
        target.write_bytes(Envelope.seal(meta, CREDENTIAL, TPM_SHARE, factor).encode())
        target.chmod(0o600)

    def open_vault(self, activation, envelope, factor, *, session, still_current, commit_guard, minutes):
        self.assertEqual(session, self.session)
        self.assertTrue(still_current())
        try:
            opened = envelope.unwrap(TPM(), factor)
        except EnvelopeError:
            raise OSError("test credential authentication failed") from None
        self.assertEqual(opened, CREDENTIAL)

    def begin(self, key=None):
        return self.ok(self.op("sas/begin", {"credential_id": (key or self.web).id}))

    def finish(self, card, *, key=None, factor=FACTOR, flags=None):
        record = canon.parse_canonical(canon.b64u_decode(card["record_b64u"]))
        return self.op("finish", {"request": card["request"], "prf": canon.b64u_encode(factor),
                                  "assertion": (key or self.web).assert_record(record, flags=flags)}, uid=0)

    def result(self, card):
        return self.op("status", {"request": card["request"]})["line"]

    def test_web_factor_starts_one_activation_and_never_enters_approval_state(self):
        devices = self.ok(self.op("sas/devices"))["devices"]
        self.assertEqual(devices[0], {"id": self.web.id, "label": "Test phone passkey",
                                      "policy": "web-fingerprint-only"})
        card = self.begin()
        self.refused("busy", self.op("sas/begin", {"credential_id": self.desk.id}))
        self.ok(self.finish(card))
        self.assertEqual(self.result(card), "SAS on")
        self.assertEqual(self.start.call_args.args[0], card["activation"])
        self.refused("not_eligible", self.finish(card))
        self.start.assert_called_once()
        needle = canon.b64u_encode(FACTOR).encode()
        for path in (Path(self.state_path), *Path(self.w.paths.state).glob("*.json")):
            self.assertNotIn(needle, path.read_bytes())
        self.assertNotIn(needle.decode(), str(self.w.log.events))

    def test_wrong_device_spends_attempt_and_wrong_factor_cannot_unwrap(self):
        card = self.begin()
        self.ok(self.finish(card, key=self.w.key))
        self.assertEqual(self.result(card), "unknown_credential")
        self.refused("not_eligible", self.finish(card))
        self.start.assert_not_called()
        wrong_factor = self.begin()
        self.ok(self.finish(wrong_factor, factor=DESK_FACTOR))
        self.assertEqual(self.result(wrong_factor), "busy")
        self.start.assert_called_once()

    def test_vault_renew_requires_the_authenticated_factor_and_never_reopens_provider(self):
        lease = service.Lease(clock=lambda: self.now_ns)
        registry = self.w.ex.sas_registry
        broker = mock.Mock()
        broker.renew_deadline.side_effect = lambda session, deadline, arm: arm()
        with mock.patch.object(ceremony.status, "read_status", return_value=mock.Mock(
                mode="sas", generation=lease.generation)), mock.patch.object(service, "_require_root"), \
                mock.patch.object(service.wire, "exchange", side_effect=lambda path, req, **kw:
                                  service._renew(req, lease, broker)), \
                mock.patch.object(ceremony, "Registry", return_value=registry), \
                mock.patch.object(registry, "tpm", return_value=TPM()), \
                mock.patch.object(lease, "arm") as arm, \
                mock.patch.object(lease, "refresh", return_value=True):
            def request():
                return self.ok(self.op("sas/renew", {"credential_id": self.web.id, "minutes": 20}))

            bad = request()
            self.ok(self.finish(bad, factor=DESK_FACTOR))
            self.assertEqual(self.result(bad), "not_eligible")
            arm.assert_not_called()
            good = request()
            self.ok(self.finish(good))
            self.assertEqual(self.result(good), "SAS renewed")
            broker.renew_deadline.assert_called_once()
            self.assertEqual(broker.renew_deadline.call_args.args[:2], (self.session, 20 * 60 * 10**9))
            arm.assert_called_once_with(20 * 60 * 10**9)
            self.refused("not_eligible", self.finish(good))
        self.start.assert_not_called()

    def test_boottime_expiry_and_replacement_reject_old_proofs(self):
        card = self.begin()
        self.now_ns += TTL * 10**9
        # Simulate suspend or wall-clock rollback without advancing the record's wall clock.
        self.refused("expired", self.finish(card))
        current = self.begin()
        self.save_envelope(self.web, FACTOR, generation=2)
        self.ok(self.finish(current))
        self.assertEqual(self.result(current), "expired")
        self.start.assert_not_called()

    def test_revocation_before_finish_refuses_the_selected_device(self):
        card = self.begin()
        with self.w.ex.state.locked() as lock:
            self.w.ex.state.write(lock, "revoked.json", {"v": 1, "revoked": [
                {"credential_id": self.web.id, "at": self.w.now, "by": "page", "record_nonce": "ab" * 16},
            ]})
        self.ok(self.finish(card))
        self.assertEqual(self.result(card), "revoked")
        self.start.assert_not_called()

    def test_off_cancels_pending_and_lock_up_invalidates_inflight_start(self):
        with mock.patch.object(service, "stop") as stop:
            pending = self.begin()
            self.ok(self.op("sas/off"))
            self.refused("expired", self.finish(pending))
            inflight = self.begin()

            def start(_activation, _envelope, _factor, *, session, still_current, commit_guard, minutes):
                self.assertTrue(still_current())
                self.now_ns += TTL * 10**9
                self.assertTrue(still_current())  # the proof was fresh when consumed
                self.ok(self.op("lock_up"))
                self.assertFalse(still_current())
                with self.assertRaises(OSError), commit_guard():
                    self.fail('cancelled activation reached the commit boundary')
                raise OSError("test activation cancelled")

            self.start.side_effect = start
            self.ok(self.finish(inflight))
            self.assertEqual(self.result(inflight), "busy")
            self.assertEqual(stop.call_count, 2)

    def test_desk_touch_requests_hmac_secret_and_covers_result_with_its_signature(self):
        def fido(argv, **kwargs):
            if argv[0] == desk.FIDO_TOKEN:
                return subprocess.CompletedProcess(argv, 0, b"/dev/hidraw0: test key\n", b"")
            if argv[0] != desk.FIDO_ASSERT:
                return subprocess.run(argv, **kwargs)
            self.assertEqual(argv[1:], ["-G", "-h", "-t", "up=true", "/dev/hidraw0"])
            digest, rp, cid, salt = kwargs["input"].splitlines()
            self.assertEqual(base64.b64decode(cid), self.desk.raw_id)
            self.assertEqual(base64.b64decode(salt), hmac_secret_salt())
            self.desk.count += 1
            ad = (hashlib.sha256(rp).digest() + bytes([av.FLAG_UP | av.FLAG_ED])
                  + self.desk.count.to_bytes(4, "big") + b"\xa1\x6bhmac-secret\x58\x20" + b"e" * 32)
            signature = self.desk.raw_sign(ad + base64.b64decode(digest))
            fields = (digest, rp, base64.b64encode(bytes((0x58, len(ad))) + ad), base64.b64encode(signature),
                      base64.b64encode(DESK_FACTOR))
            return subprocess.CompletedProcess(argv, 0, b"\n".join(fields) + b"\n", b"")

        class SignerClient:
            def call(_, op, **body):
                return self.op(op, body, uid=0)

        bad = self.begin(self.desk)
        proof = desk.sas_proof(canon.b64u_decode(bad["challenge"]), RP_ID, ORIGIN, self.desk.id, self.signer.key,
                               run=fido)
        proof["prf"] = canon.b64u_encode(FACTOR)
        self.ok(self.op("finish", {"request": bad["request"], "desk": proof}, uid=0))
        self.assertEqual(self.result(bad), "desk_sig")
        self.start.assert_not_called()
        card = self.begin(self.desk)
        touch.Touch(SignerClient(), RP_ID, self.signer.key, quiet_log("desk"), str(self.devices.parent / "indicator.json"),
                    run=fido).step()
        self.assertEqual(self.result(card), "SAS on")
        self.start.assert_called_once()
