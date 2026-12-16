"""The desk proof (common/approve_desk.py): a YubiKey's presence-only assertion over the record, co-signed by the touch
service's Ed25519 key, with the libfido2 command-line boundary simulated; and how the verifier admits it."""

import base64
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from common import approve_canon as canon, approve_desk as desk, approve_verify as av
from tests.test_approve_verify import Fixture, NOW, ORIGIN, RP_ID, SoftAuthenticator, b64u, envelope


class DeskTools(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = SoftAuthenticator(tmp.name, av.ALG_ES256, "device", kind="desk")
        self.service = SoftAuthenticator(tmp.name, av.ALG_EDDSA, "service")
        self.fx = Fixture(self, [self.key])
        self.record = self.fx.record()
        self.raw = canon.canonical(self.record)
        self.creds = [(self.key.id, self.key.label)]
        self.mode = self.root / "mode"
        self.mode.write_text("ok")
        self.devices = self.root / "devices"
        self.devices.write_text("/dev/hidraw0: vendor=0x1050, product=0x0407 (YubiKey)\n")
        self.calls = self.root / "calls"
        token = self.tool("token", f'''import sys
assert sys.argv[1:] == ["-L"]
sys.stdout.write(open({str(self.devices)!r}).read())
''')
        assertion = self.tool("assert", f'''import base64, hashlib, subprocess, sys, time
assert sys.argv[1:] == ["-G", "-t", "up=true", "/dev/hidraw0"]
h, rp, cid = sys.stdin.buffer.read().splitlines()
with open({str(self.calls)!r}, "ab") as f:
    f.write(cid + b"\\n")
if base64.b64decode(cid, validate=True) != {self.key.raw_id!r}:
    sys.exit("fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS")
mode = open({str(self.mode)!r}).read()
if mode == "timeout":
    time.sleep(10)
ad = hashlib.sha256(rp).digest() + bytes.fromhex("0100000001")
sig = subprocess.check_output(["/usr/bin/openssl", "dgst", "-sha256", "-sign", {self.key.key!r}],
                              input=ad + base64.b64decode(h, validate=True))
auth = b"\\x58\\x25" + ad if mode != "bare" else ad
if mode == "trailing":
    auth += b"\\x00"
if mode == "echo":
    h = base64.b64encode(bytes(32))
sys.stdout.buffer.write(b"\\n".join([h, rp, base64.b64encode(auth), base64.b64encode(sig)]) + b"\\n")
''')
        for name, path in (("FIDO_TOKEN", token), ("FIDO_ASSERT", assertion)):
            p = patch.object(desk, name, str(path))
            p.start()
            self.addCleanup(p.stop)

    def tool(self, name, code):
        path = self.root / name
        path.write_text("#!/usr/bin/python3\n" + code)
        path.chmod(0o700)
        return path

    def proof(self, raw=None):
        return desk.desk_proof(canon.b64u_encode(self.raw if raw is None else raw), RP_ID, ORIGIN,
                               self.creds, self.service.key, timeout_s=1 if self.mode.read_text() == "timeout" else 5)

    def test_the_verifier_checks_the_service_key_on_every_proof(self):
        env = canon.canonical({"v": 2, "record": self.record, "proof": self.proof()})
        v = av.verify(env, self.fx.cfg, self.fx.approvers, self.fx.state, av.Expect(), NOW,
                      desk_spki_der=self.service.spki_der)
        self.assertEqual((v.proof, v.credential.id, v.uv), ("desk", self.key.id, False))
        for spki in (None, self.key.spki_der):
            with self.assertRaises(av.Refused) as cm:
                av.verify(env, self.fx.cfg, self.fx.approvers, self.fx.state, av.Expect(), NOW, desk_spki_der=spki)
            self.assertEqual(cm.exception.reason, "desk_sig")

    def test_next_credential_and_bare_authdata(self):
        first = b"different credential"
        self.creds.insert(0, (canon.b64u_encode(first), "other"))
        self.mode.write_text("bare")
        a = self.proof()["assertion"]
        self.assertEqual(a["credential_id"], self.key.id)
        self.assertEqual(self.calls.read_bytes().splitlines(), list(map(base64.b64encode, [first, self.key.raw_id])))

    def test_tool_refusals(self):
        for mode, reason in (("timeout", "timeout"), ("echo", "bad_output"), ("trailing", "bad_output")):
            with self.subTest(mode=mode), self.assertRaises(desk.DeskError) as cm:
                self.mode.write_text(mode)
                self.proof()
            self.assertEqual(cm.exception.reason, reason)

    def test_no_device(self):
        self.devices.write_text("/dev/hidraw1000: not allowed\n/tmp/hidraw0: not allowed\n")
        with self.assertRaises(desk.DeskError) as cm:
            self.proof()
        self.assertEqual(cm.exception.reason, "no_device")
        self.assertFalse(self.calls.exists())

    def test_noncanonical_record_is_never_sent_to_the_key(self):
        with self.assertRaises(desk.DeskError) as cm:
            self.proof(self.raw + b"\n")
        self.assertEqual(cm.exception.reason, "bad_output")
        self.assertFalse(self.calls.exists())


class AssertArgv(unittest.TestCase):
    """The proof's fido2-assert call: no uv option at all (a YubiKey without built-in UV answers any uv option with
    FIDO_ERR_UNSUPPORTED_OPTION), and a failure keeps only a safe detail."""

    def call(self, code, stderr=b"", stdout=b""):
        seen = []

        def run(argv, **kw):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, code, stdout, stderr)

        try:
            desk.get_assertion("/dev/hidraw3", RP_ID, bytes(32), b"cred", 5, run=run)
        except desk.DeskError as exc:
            return seen, exc
        return seen, None

    def test_no_uv_option(self):
        seen, _ = self.call(1)
        argv, = seen
        self.assertEqual(argv[1:], ["-G", "-t", "up=true", "/dev/hidraw3"])
        self.assertFalse([a for a in argv if "uv" in a])

    def test_tool_failed_detail_is_error_names_or_a_short_safe_line(self):
        _, exc = self.call(1, b"fido2-assert: fido_dev_get_assert: FIDO_ERR_UNSUPPORTED_OPTION\n")
        self.assertEqual((exc.reason, exc.detail), ("tool_failed", "FIDO_ERR_UNSUPPORTED_OPTION"))
        _, exc = self.call(1, b"fido2-assert: input error\n")
        self.assertEqual(exc.detail, "fido2-assert: input error")
        for noisy in (b"key " + b"A" * 30 + b"\n", b"bad \x01 byte\n", b"x" * 101 + b"\n"):
            _, exc = self.call(1, noisy)
            self.assertEqual((exc.reason, exc.detail), ("tool_failed", ""))
        _, exc = self.call(1, b"fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS\n")
        self.assertEqual(exc.reason, "no_credential")

    def test_the_keys_own_touch_timeout_is_a_timeout_not_a_tool_failure(self):
        # fido2-assert gives up on its own ~30 s touch wait just before our deadline (libfido2 names).
        for name in (b"FIDO_ERR_ACTION_TIMEOUT", b"FIDO_ERR_USER_ACTION_TIMEOUT"):
            _, exc = self.call(1, b"fido2-assert: fido_dev_get_assert: " + name + b"\n")
            self.assertEqual((exc.reason, exc.detail), ("timeout", name.decode()))
        # Any other libfido2 error, alone or alongside, stays a tool failure with its names.
        _, exc = self.call(1, b"fido2-assert: FIDO_ERR_ACTION_TIMEOUT FIDO_ERR_INTERNAL\n")
        self.assertEqual((exc.reason, exc.detail), ("tool_failed", "FIDO_ERR_ACTION_TIMEOUT FIDO_ERR_INTERNAL"))
        _, exc = self.call(1, b"fido2-assert: fido_dev_get_assert: FIDO_ERR_TIMEOUT_X\n")
        self.assertEqual(exc.reason, "tool_failed")


class TestDeskProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.desk = SoftAuthenticator(work.name, av.ALG_ES256, "desk-key", kind="desk")
        cls.page = SoftAuthenticator(work.name, av.ALG_EDDSA, "page-key", kind="security-key")
        cls.service = SoftAuthenticator(work.name, av.ALG_EDDSA, "touch-service")

    def setUp(self):
        self.desk.count = self.page.count = 0
        self.fx = Fixture(self, [self.desk, self.page])
        self.record = self.fx.record()

    def desk_env(self, *, key=None, signer=None, record=None, flags=av.FLAG_UP, client_extra=None, **kw):
        key, record = key or self.desk, record or self.record
        assertion = key.assert_record(record, flags=flags, **kw,
                                      client_extra={"item17_desk": True} if client_extra is None else client_extra)
        # Independent wire-format oracle; do not share the message builder with the verifier.
        ad = canon.b64u_decode(assertion["authenticator_data"])
        cdj = canon.b64u_decode(assertion["client_data_json"])
        signed = ad + hashlib.sha256(cdj).digest()
        message = b"item17-approve-desk/v1\n" + hashlib.sha256(key.raw_id).digest() + hashlib.sha256(signed).digest()
        sig = (signer or self.service).raw_sign(message)
        return {"v": 2, "record": record, "proof": {"kind": "desk", "assertion": assertion, "desk_sig": b64u(sig)}}

    def admit(self, env, **kw):
        fx = self.fx
        kw.setdefault("desk_spki_der", self.service.spki_der)
        ex = fx.expect()
        v = av.verify(canon.canonical(env), fx.cfg, fx.approvers, fx.state, ex, NOW, **kw)
        with fx.state.locked() as lock:
            av.commit(v, fx.state, lock, NOW)
        return v

    def refused(self, reason, env, **kw):
        with self.assertRaises(av.Refused) as cm:
            self.admit(env, **kw)
        self.assertEqual(cm.exception.reason, reason, cm.exception.detail)

    def test_desk_requires_presence_not_verification(self):
        for uv in (False, True):
            with self.subTest(uv=uv):
                flags = av.FLAG_UP | (av.FLAG_UV if uv else 0)
                v = self.admit(self.desk_env(record=self.fx.record(), flags=flags))
                self.assertEqual((v.proof, v.credential.kind, v.uv), ("desk", "desk", uv))
        self.refused("no_up", self.desk_env(flags=av.FLAG_UV))

    def test_service_signature_requires_the_right_key_and_assertion(self):
        self.refused("desk_sig", self.desk_env(signer=self.page))
        good = self.desk_env()
        # Same credential and record, but the authenticator has incremented its counter.
        other = self.desk_env()
        other["proof"]["desk_sig"] = good["proof"]["desk_sig"]
        self.refused("desk_sig", other)
        for spki in (None, b"not DER", self.desk.spki_der):
            with self.subTest(spki=spki):
                self.refused("desk_sig", good, desk_spki_der=spki)

    def test_marker_must_be_true_for_desk_and_absent_for_page(self):
        for extra in ({}, {"item17_desk": False}, {"item17_desk": "true"}, {"item17_desk": 1}):
            with self.subTest(extra=extra):
                self.refused("bad_shape", self.desk_env(client_extra=extra))
        for marker in (True, False, None):
            with self.subTest(page_marker=marker):
                assertion = self.page.assert_record(self.record, client_extra={"item17_desk": marker})
                self.fx.refused("bad_shape", envelope(self.record, assertion))

    def test_credential_kind_must_match_channel(self):
        self.refused("desk_only", self.desk_env(key=self.page, flags=av.FLAG_UP | av.FLAG_UV))
        self.fx.refused("desk_only", envelope(self.record, self.desk.assert_record(self.record)))

    def test_desk_proof_shape(self):
        env = self.desk_env()
        proof = env["proof"]
        for bad in (dict(proof, desk_sig=b64u(b"x" * 63)), dict(proof, extra=1),
                    {k: v for k, v in proof.items() if k != "desk_sig"}):
            with self.subTest(keys=sorted(bad)):
                self.refused("bad_shape", dict(env, proof=bad))

    def test_desk_enrollment_requires_desk_provenance_and_no_be(self):
        for changes in ({"enrolled_by": "page", "proven": "page-add"}, {"be": True}):
            with self.subTest(changes=changes):
                doc = dict(self.fx.approvers_doc, credentials=[self.desk.entry(**changes)])
                with self.assertRaises(av.Refused) as cm:
                    av.load_approvers(canon.canonical(doc), RP_ID)
                self.assertEqual(cm.exception.reason, "bad_shape")

    def test_commit_spends_nonce_and_advances_counter(self):
        env = self.desk_env(count=7)
        self.admit(env)
        self.refused("nonce_used", env)
        self.refused("clone_signal", self.desk_env(record=self.fx.record(), count=7))


if __name__ == "__main__":
    unittest.main()
