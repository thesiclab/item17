"""Canonical JSON and the approval verifier (common/approve_canon.py, common/approve_verify.py; docs/approve.md).

Offline. The software authenticator below makes real key pairs and real signatures with the openssl binary (the
same /usr/bin/openssl the verifier calls): ES256 (P-256) and Ed25519. Every key, id and token here is made in the
test and thrown away; none is a real credential. Other approval tests import the helpers from here.
"""

import ast
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest

from common import approve_canon as canon
from common import approve_verify as av
from tests.helpers import ROOT

OPENSSL = "/usr/bin/openssl"
NOW = 1893600000
RP_ID = "approve.example.com"
ORIGIN = "https://" + RP_ID
HOST = "laptop"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _run(*argv, data=None):
    subprocess.run([OPENSSL, *argv], check=True, capture_output=True, input=data, env={})


class SoftAuthenticator:
    """A software authenticator (the test credential): one key pair made by openssl, one credential id, a counter."""

    def __init__(self, workdir: str, alg: int, label: str, be: bool = False, kind: str = "platform"):
        self.dir = tempfile.mkdtemp(dir=workdir)
        self.alg, self.label, self.backup, self.kind = alg, label, be, kind
        self.key = os.path.join(self.dir, "key.pem")
        if alg == av.ALG_ES256:
            _run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.key)
        else:
            _run("genpkey", "-algorithm", "ED25519", "-out", self.key)
        der_path = os.path.join(self.dir, "pub.der")
        _run("pkey", "-in", self.key, "-pubout", "-outform", "DER", "-out", der_path)
        with open(der_path, "rb") as f:
            self.spki_der = f.read()
        self.raw_id = os.urandom(32)
        self.id = b64u(self.raw_id)
        self.count = 0

    def raw_sign(self, data: bytes) -> bytes:
        dp, sp = os.path.join(self.dir, "data.bin"), os.path.join(self.dir, "sig.bin")
        with open(dp, "wb") as f:
            f.write(data)
        if self.alg == av.ALG_ES256:
            _run("dgst", "-sha256", "-sign", self.key, "-out", sp, dp)
        else:
            _run("pkeyutl", "-sign", "-inkey", self.key, "-rawin", "-in", dp, "-out", sp)
        with open(sp, "rb") as f:
            return f.read()

    def entry(self, alg=None, **over) -> dict:
        pem_body = base64.b64encode(self.spki_der).decode()
        pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(pem_body[i:i + 64] for i in range(0, len(pem_body), 64)) + \
              "\n-----END PUBLIC KEY-----\n"
        e = {"id": self.id, "label": self.label, "kind": self.kind, "alg": self.alg if alg is None else alg,
             "spki_pem": pem, "spki_sha256": hashlib.sha256(self.spki_der).hexdigest(),
             "aaguid": "00000000-0000-0000-0000-000000000000", "be": self.backup, "bs_at_enroll": False,
             "enrolled": NOW - 86400, "enrolled_by": "desk", "proven": "enroll-desk"}
        e.update(over)
        return e

    def assert_record(self, record, *, flags=None, count=None, rp_id=RP_ID, origin=ORIGIN, cdj=None,
                      client_extra=None, challenge=None, sign_with=None, bump=True) -> dict:
        """A get() assertion over the challenge of `record`, as a browser and authenticator would return it."""
        if bump:
            self.count += 1
        chal = av.challenge_of(record) if challenge is None else challenge
        if cdj is None:
            c = {"type": "webauthn.get", "challenge": b64u(chal), "origin": origin, "crossOrigin": False}
            c.update(client_extra or {})
            cdj = json.dumps(c, separators=(",", ":")).encode()
        if flags is None:
            flags = av.FLAG_UP | av.FLAG_UV | (av.FLAG_BE if self.backup else 0)
        n = self.count if count is None else count
        ad = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + n.to_bytes(4, "big")
        sig = (sign_with or self).raw_sign(ad + hashlib.sha256(cdj).digest())
        return {"credential_id": self.id, "authenticator_data": b64u(ad), "client_data_json": b64u(cdj),
                "signature": b64u(sig), "user_handle": None}


def _default_new_key(record):
    if isinstance(record, dict) and record.get("kind") == "key-add" and isinstance(record.get("subject"), dict):
        return {"credential_id": record["subject"].get("credential_id"), "attestation_object": b64u(b"a" * 300),
                "client_data_json": b64u(b"{}")}
    return None


def envelope(record, assertion, new_key=None, batch=None) -> bytes:
    """new_key None: the default one for kind key-add (none for other kinds); False: leave it out."""
    proof = {"kind": "webauthn", "assertion": assertion}
    if batch is not None:
        proof["batch"] = [b64u(c) for c in batch]
    env = {"v": 2, "record": record, "proof": proof}
    nk = _default_new_key(record) if new_key is None else (new_key or None)
    if nk is not None:
        env["new_key"] = nk
    return canon.canonical(env)


def master_envelope(record, password="correct horse battery staple") -> bytes:
    env = {"v": 2, "record": record, "proof": {"kind": "master", "password": password}}
    nk = _default_new_key(record)
    if nk is not None:
        env["new_key"] = nk
    return canon.canonical(env)


SUBJECTS = {
    "touch": {"action": "github-write", "actions": ["github-write"], "args_sha256": "ab" * 32, "door": "github",
              "summary": ["open an issue on example/repo", "title: a test"]},
    "window-open": {"window_s": 28800},
    "tier-change": {"row": "route-write", "from": "window", "to": "free"},
    "sas-on": {"action": "sas-on", "card": "short", "text": "Sas Mode on: touch YubiKey"},
}


def make_record(kind="touch", *, host=HOST, now=NOW, **over) -> dict:
    """A record as the approval service makes it."""
    rec = {"v": 2, "kind": kind, "request": None, "host": host, "target_credential": None, "subject": None,
           "issued": now - 10, "not_after": now + 290, "nonce": os.urandom(16).hex(), "rp_id": RP_ID,
           "origin": ORIGIN}
    if kind in SUBJECTS:
        rec["subject"] = json.loads(json.dumps(SUBJECTS[kind]))
    if kind == "key-add":
        rec["subject"] = {"credential_id": b64u(b"n" * 32), "spki_sha256": "cd" * 32, "label": "spare-key",
                          "enroll_token": "A" * 22}
    rec.update(over)
    if "request" not in over:
        if kind in av.SUBJECT_KINDS:
            rec["request"] = "q20300102120000-" + av.subject_id8(rec["subject"])
        elif isinstance(rec["target_credential"], str):
            raw = canon.b64u_decode(rec["target_credential"])
            rec["request"] = "q20300102120000-" + hashlib.sha256(raw).hexdigest()[:8]
    return rec


class Fixture:
    """One executor's world: config, approvers and a state folder."""

    def __init__(self, tc: unittest.TestCase, keys, host=HOST):
        self.tc = tc
        self.keys = keys
        self.cfg = av.Config(host=host, rp_id=RP_ID, origin=ORIGIN, window_s=28800)
        self.statedir = tempfile.mkdtemp()
        os.chmod(self.statedir, 0o700)
        tc.addCleanup(shutil.rmtree, self.statedir, True)
        self.state = av.State(self.statedir)
        self.approvers_doc = {"v": 1, "rp_id": RP_ID, "credentials": [k.entry() for k in keys]}

    @property
    def approvers(self):
        return av.load_approvers(canon.canonical(self.approvers_doc), RP_ID)

    def record(self, kind="touch", **over):
        return make_record(kind, **{"host": self.cfg.host, **over})

    @staticmethod
    def expect(kind="touch", **over):
        e = av.Expect(tier_now="window", fixed=False) if kind == "tier-change" else av.Expect()
        for k, v in over.items():
            setattr(e, k, v)
        return e

    def verify(self, env_bytes, kind="touch", now=NOW, expect=None):
        return av.verify(env_bytes, self.cfg, self.approvers, self.state, expect or self.expect(kind), now)

    def run(self, env_bytes, kind="touch", now=NOW, expect=None):
        v = self.verify(env_bytes, kind, now, expect)
        with self.state.locked() as lock:
            return av.commit(v, self.state, lock, now)

    def refused(self, reason, env_bytes, kind="touch", now=NOW, expect=None):
        with self.tc.assertRaises(av.Refused) as cm:
            self.run(env_bytes, kind, now, expect)
        self.tc.assertEqual(cm.exception.reason, reason, cm.exception.detail)
        return cm.exception

    def snapshot(self):
        out = {}
        for n in sorted(os.listdir(self.statedir)):
            if n == "lock":
                continue
            with open(os.path.join(self.statedir, n), "rb") as f:
                out[n] = f.read()
        return out

    def put_state(self, name, doc):
        with self.state.locked() as lock:
            self.state.write(lock, name, doc)


def setUpModule():
    if not os.path.isfile(OPENSSL):
        raise unittest.SkipTest("no /usr/bin/openssl")


class KeysMixin:
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp()
        cls.es256 = SoftAuthenticator(cls.work, av.ALG_ES256, "key-ring", kind="security-key")
        cls.ed = SoftAuthenticator(cls.work, av.ALG_EDDSA, "key-drawer", kind="security-key")
        cls.phone = SoftAuthenticator(cls.work, av.ALG_ES256, "phone", be=True)
        cls.mallory = SoftAuthenticator(cls.work, av.ALG_ES256, "mallory")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, True)

    def setUp(self):
        for k in (self.es256, self.ed, self.phone, self.mallory):
            k.count = 0
        self.fx = Fixture(self, [self.es256, self.ed, self.phone])


# ------------------------------------------------------------------ canonical JSON


class TestCanon(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(canon.canonical({"b": 1, "a": [True, None, "x"]}), b'{"a":[true,null,"x"],"b":1}')
        self.assertEqual(canon.canonical({"é": "é", "z": " "}), '{"z":" ","é":"é"}'.encode())
        self.assertEqual(canon.canonical({"B": 0, "a": 0, "_": 0}), b'{"B":0,"_":0,"a":0}')   # code point order
        self.assertEqual(canon.canonical("a\"b\\c\n\x01"), b'"a\\"b\\\\c\\n\\u0001"')
        self.assertEqual(canon.canonical(2 ** 53 - 1), b"9007199254740991")
        self.assertEqual(canon.canonical({}), b"{}")
        rec = {"v": 1, "nonce": "00" * 16, "issued": 1893600000}
        self.assertEqual(canon.parse_canonical(canon.canonical(rec)), rec)

    def test_writer_refusals(self):
        for x in (1.5, float("nan"), 2 ** 53, -(2 ** 53), {1: 2}, "\ud800", {"a": {1, 2}}, b"x"):
            with self.assertRaises(canon.CanonError, msg=repr(x)):
                canon.canonical(x)
        deep = []
        for _ in range(40):
            deep = [deep]
        with self.assertRaises(canon.CanonError):
            canon.canonical(deep)

    def test_reader_refusals(self):
        for b in (b'{"a":1,"a":2}', b'{"a":1.0}', b'{"a":1e3}', b"NaN", b"Infinity", b"-Infinity",
                  b"9007199254740992", b"-9007199254740992", b"\xef\xbb\xbf{}", b'"\xff"', b'"\\ud800"',
                  b"[" * 40 + b"]" * 40, b"", b"{", b"'a'", "x"):
            with self.assertRaises(canon.CanonError, msg=repr(b)):
                canon.parse(b)

    def test_parse_canonical_refuses_other_spellings(self):
        for b in (b'{"b":1,"a":2}', b'{"a": 1}', b' {"a":1}', b'{"a":1}\n', b"-0", b'"\\u0061"', b'"\\/"',
                  b"01"):
            with self.assertRaises(canon.CanonError, msg=repr(b)):
                canon.parse_canonical(b)

    def test_b64u(self):
        self.assertEqual(canon.b64u_decode("AQID"), b"\x01\x02\x03")
        self.assertEqual(canon.b64u_decode("_-8"), b"\xff\xef")
        for s in ("AQ==", "AQ=", "A", "AR", "a+b/", "AQID ", "é"):   # padding, stray bits, wrong alphabet
            with self.assertRaises(canon.CanonError, msg=s):
                canon.b64u_decode(s)

    def test_challenge_domain_separated(self):
        self.assertEqual(av.challenge_of({"v": 2}), hashlib.sha256(b"item17-approve/v2\n" + b'{"v":2}').digest())
        self.assertEqual(av.enroll_challenge("A" * 22),
                         hashlib.sha256(b"item17-approve-enroll/v1\n" + b"A" * 22).digest())
        self.assertEqual(av.batch_challenge([b"\x01" * 32]),
                         hashlib.sha256(b"item17-approve-batch/v1\n" + b"\x01" * 32).digest())

    def test_dependency_free(self):
        for path, allowed in (
            ("common/approve_canon.py", {"__future__", "base64", "hashlib", "json", "re"}),
            ("common/approve_verify.py", {"__future__", "base64", "errno", "fcntl", "hashlib", "os", "re",
                                          "stat", "subprocess", "tempfile", "time", "dataclasses",
                                          "common", "approve_canon", "sasmode.lease"}),
            # The verifier only needs signed lease terms, not any of the Sas service code.
            ("sasmode/__init__.py", set()),
            ("sasmode/lease.py", {"dataclasses"}),
        ):
            with open(os.path.join(ROOT, path)) as f:
                tree = ast.parse(f.read())
            mods = set()
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    mods |= {a.name for a in n.names}
                elif isinstance(n, ast.ImportFrom):
                    mods.add(n.module)
            self.assertLessEqual(mods, allowed, path)


# ------------------------------------------------------------------ what passes


class TestAccepted(KeysMixin, unittest.TestCase):
    def test_es256_and_eddsa_and_synced_passkey(self):
        for key in (self.es256, self.ed, self.phone):
            rec = self.fx.record()
            done = self.fx.run(envelope(rec, key.assert_record(rec)))
            self.assertEqual(done.credential_label, key.label)
            self.assertFalse(done.already_revoked)
        counters = self.fx.state.read("counters.json")["credentials"]
        self.assertEqual(counters[self.es256.id]["count"], 1)
        self.assertEqual(len(self.fx.state.read("used_nonces.json")["nonces"]), 3)

    def test_state_files_mode_and_canonical(self):
        rec = self.fx.record()
        self.fx.run(envelope(rec, self.es256.assert_record(rec)))
        for n in ("used_nonces.json", "counters.json"):
            p = os.path.join(self.fx.statedir, n)
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            with open(p, "rb") as f:
                b = f.read()
            self.assertEqual(canon.canonical(canon.parse(b)), b)

    def test_zero_counter_stays_allowed(self):
        for _ in range(2):
            rec = self.fx.record()
            self.fx.run(envelope(rec, self.phone.assert_record(rec, count=0)))

    def test_each_kind(self):
        for kind in ("touch", "window-open", "tier-change", "key-add", "sas-on"):
            rec = self.fx.record(kind)
            self.fx.run(envelope(rec, self.es256.assert_record(rec)), kind)


# ------------------------------------------------------------------ each check fails alone


class TestAssertionRefusals(KeysMixin, unittest.TestCase):
    def go(self, reason, rec=None, kind="touch", key=None, **akw):
        rec = rec or self.fx.record(kind)
        key = key or self.es256
        before = self.fx.snapshot()
        e = self.fx.refused(reason, envelope(rec, key.assert_record(rec, **akw)), kind)
        self.assertEqual(self.fx.snapshot(), before, "a refusal wrote state")
        return e

    def test_uv_clear(self):
        self.go("no_uv", flags=av.FLAG_UP)

    def test_up_clear(self):
        self.go("no_up", flags=av.FLAG_UV)

    def test_wrong_rpid_hash(self):
        self.go("bad_rpid", rp_id="other.example.com")

    def test_wrong_origin(self):
        self.go("bad_origin", origin="https://evil.example.com")
        self.go("bad_origin", origin=ORIGIN + ":443")

    def test_cross_origin_true(self):
        self.go("cross_origin", client_extra={"crossOrigin": True})
        self.go("cross_origin", client_extra={"crossOrigin": "false"})

    def test_top_origin_present(self):
        self.go("top_origin", client_extra={"topOrigin": ORIGIN})

    def test_wrong_type(self):
        self.go("bad_type", client_extra={"type": "webauthn.create"})

    def test_challenge_of_another_record(self):
        self.go("bad_challenge", challenge=av.challenge_of(self.fx.record()))

    def test_client_data_not_json(self):
        self.go("bad_shape", cdj=b"\xff\xfe not json")
        self.go("bad_shape", cdj=b'{"type":"webauthn.get","type":"webauthn.get"}')

    def test_desk_marker_on_a_page_assertion(self):
        self.go("bad_shape", client_extra={"item17_desk": True})

    def test_be_changed(self):
        self.go("be_changed", key=self.phone, flags=av.FLAG_UP | av.FLAG_UV)
        self.go("be_changed", flags=av.FLAG_UP | av.FLAG_UV | av.FLAG_BE)

    def test_bs_without_be(self):
        self.go("bad_shape", flags=av.FLAG_UP | av.FLAG_UV | av.FLAG_BS)

    def test_attested_data_or_extensions_flag(self):
        self.go("bad_shape", flags=av.FLAG_UP | av.FLAG_UV | av.FLAG_AT)
        self.go("bad_shape", flags=av.FLAG_UP | av.FLAG_UV | av.FLAG_ED)

    def test_unknown_credential(self):
        self.go("unknown_credential", key=self.mallory)

    def test_forged_signature_other_key(self):
        """Mallory signs with her own key but names an enrolled credential id."""
        self.go("bad_signature", sign_with=self.mallory)

    def test_eddsa_forged(self):
        other = SoftAuthenticator(self.work, av.ALG_EDDSA, "x")
        self.go("bad_signature", key=self.ed, sign_with=other)

    def test_revoked(self):
        self.fx.put_state("revoked.json", {"v": 1, "revoked": [{"credential_id": self.es256.id, "at": NOW - 5,
                                                                "by": "desk", "record_nonce": None}]})
        self.go("revoked")

    def test_alg_rs256_refused(self):
        self.fx.approvers_doc["credentials"][0] = self.es256.entry(alg=-257)
        self.go("bad_alg")

    def test_key_type_must_match_alg(self):
        self.fx.approvers_doc["credentials"][0] = self.es256.entry(alg=av.ALG_EDDSA)
        rec = self.fx.record()
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)))

    def test_a_desk_key_cannot_sign_through_the_page(self):
        desk = SoftAuthenticator(self.work, av.ALG_ES256, "desk-key", kind="desk")
        fx = Fixture(self, [desk])
        rec = fx.record()
        fx.refused("desk_only", envelope(rec, desk.assert_record(rec)))

    def _mutate(self, field, fn, reason="bad_signature"):
        rec = self.fx.record()
        a = self.es256.assert_record(rec)
        a[field] = b64u(fn(canon.b64u_decode(a[field])))
        before = self.fx.snapshot()
        self.fx.refused(reason, envelope(rec, a))
        self.assertEqual(self.fx.snapshot(), before)

    def test_bit_flipped(self):
        flip = lambda i: (lambda b: b[:i] + bytes([b[i] ^ 0x01]) + b[i + 1:])   # noqa: E731
        self._mutate("signature", flip(10))
        self._mutate("signature", flip(-1))
        self._mutate("authenticator_data", flip(36))                 # counter byte
        self._mutate("authenticator_data", flip(0), "bad_rpid")      # rpIdHash
        self._mutate("client_data_json", lambda b: b.replace(b'"challenge":"', b'"challenge":"A', 1),
                     "bad_challenge")
        self._mutate("client_data_json", lambda b: b + b" ")      # a byte the checks do not read: signature fails

    def test_truncated(self):
        self._mutate("signature", lambda b: b[:-1])
        self._mutate("signature", lambda b: b[:20])
        self._mutate("authenticator_data", lambda b: b[:36], "bad_shape")
        self._mutate("authenticator_data", lambda b: b + b"\x00", "bad_shape")
        self._mutate("client_data_json", lambda b: b[:-1], "bad_shape")

    def test_base64url_padding_and_alphabet(self):
        rec = self.fx.record()
        for field, bad in (("signature", "="), ("authenticator_data", "=="), ("credential_id", "+")):
            a = self.es256.assert_record(rec)
            a[field] = a[field] + bad
            self.fx.refused("bad_shape", envelope(rec, a))

    def test_assertion_shape(self):
        rec = self.fx.record()
        a = self.es256.assert_record(rec)
        for mut in ({"extra": "x"}, {"user_handle": "==="}, {"credential_id": "AAAA"},
                    {"signature": "A" * 600}, {"client_data_json": None}):
            b = dict(a)
            b.update(mut)
            self.fx.refused("bad_shape", envelope(rec, b))
        b = dict(a)
        del b["user_handle"]
        self.fx.refused("bad_shape", envelope(rec, b))


class TestRecordRefusals(KeysMixin, unittest.TestCase):
    def go(self, reason, kind="touch", now=NOW, **over):
        rec = self.fx.record(kind, **over)
        return self.fx.refused(reason, envelope(rec, self.es256.assert_record(rec)), kind, now)

    def test_extra_or_missing_record_key(self):
        for extra in ({"extra": 1}, {"run": None}, {"bundle": None}):
            rec = dict(self.fx.record(), **extra)
            self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)))
        rec = self.fx.record()
        del rec["subject"]
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)))

    def test_version(self):
        self.go("bad_version", v=1)
        self.go("bad_version", v=3)

    def test_unknown_kind(self):
        for k in ("apply", "upgrade", "Touch", None):
            rec = self.fx.record()
            rec["kind"] = k
            self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)))

    def test_wrong_host(self):
        self.go("wrong_host", host="other-box")
        self.go("wrong_host", host="*")
        self.go("wrong_host", host=None)
        for over in ({"host": "Bad Host"}, {"host": ""}, {"window_s": 10}, {"window_s": 13 * 3600},
                     {"window_s": True}, {"origin": "http://" + RP_ID}):
            args = dict({"host": HOST, "rp_id": RP_ID, "origin": ORIGIN}, **over)
            with self.assertRaises(av.Refused, msg=over):
                av.Config(**args).check()

    def test_rp_and_origin_in_record(self):
        self.go("bad_rpid", rp_id="other.example.com")
        self.go("bad_origin", origin="http://" + RP_ID)

    def test_expired_and_not_yet(self):
        self.go("expired", now=NOW + 290)
        self.go("not_yet", now=NOW - 11)

    def test_life_too_long(self):
        self.go("bad_shape", not_after=NOW - 10 + 301)
        self.go("bad_shape", not_after=NOW - 10)

    def test_types(self):
        self.go("bad_shape", issued=True)
        self.go("bad_shape", nonce="00" * 15)
        self.go("bad_shape", nonce="ZZ" * 16)
        self.go("bad_shape", target_credential=self.ed.id)
        self.go("bad_shape", subject={"anything": 1})

    def test_ids_bind_the_content(self):
        self.go("bad_shape", request="q20300102120000-00000000")
        self.go("bad_shape", request="r20300102120000-00000000")

    def test_envelope(self):
        rec = self.fx.record()
        a = self.es256.assert_record(rec)
        good = envelope(rec, a)
        self.fx.refused("bad_shape", good.replace(b'{"proof"', b'{ "proof"', 1))
        wa = {"kind": "webauthn", "assertion": a}
        self.fx.refused("bad_shape", canon.canonical({"v": 2, "record": rec, "proof": wa, "x": 1}))
        self.fx.refused("bad_shape", canon.canonical({"v": 2, "record": rec, "assertion": a}))     # v1 shape
        self.fx.refused("bad_version", canon.canonical({"v": 1, "record": rec, "proof": wa}))
        self.fx.refused("bad_shape", canon.canonical({"v": 2, "record": rec, "proof": dict(wa, x=1)}))
        self.fx.refused("bad_shape", canon.canonical({"v": 2, "record": rec, "proof": {"kind": "tap"}}))
        self.fx.refused("bad_shape", canon.canonical({"v": 2, "record": rec, "proof": wa,
                                                      "new_key": {"credential_id": "x"}}))
        for pw in ("", "x" * 257, "line\nbreak", 12345):
            self.fx.refused("bad_shape", canon.canonical({"v": 2, "record": rec,
                                                          "proof": {"kind": "master", "password": pw}}))
        self.fx.refused("too_big", good + b" " * 16384)
        self.fx.refused("bad_shape", b"not json")

    def test_signature_is_over_this_record(self):
        """A record edited after signing (another summary swapped in by a relay) changes the challenge."""
        rec = self.fx.record()
        a = self.es256.assert_record(rec)
        rec2 = dict(rec, subject=dict(rec["subject"], summary=["something else"]))
        rec2["request"] = "q20300102120000-" + av.subject_id8(rec2["subject"])
        self.fx.refused("bad_challenge", envelope(rec2, a))


# ------------------------------------------------------------------ order and state


class TestOrderAndState(KeysMixin, unittest.TestCase):
    def test_replay_returns_nonce_used_and_changes_nothing(self):
        rec = self.fx.record()
        env = envelope(rec, self.es256.assert_record(rec))
        self.fx.run(env)
        before = self.fx.snapshot()
        self.fx.refused("nonce_used", env)
        self.assertEqual(self.fx.snapshot(), before)

    def test_older_unsubmitted_assertion_is_a_clone_signal(self):
        rec_old = self.fx.record()
        env_old = envelope(rec_old, self.es256.assert_record(rec_old))        # count 1, held back
        rec_new = self.fx.record()
        self.fx.run(envelope(rec_new, self.es256.assert_record(rec_new)))      # count 2, accepted
        before = self.fx.snapshot()
        e = self.fx.refused("clone_signal", env_old)
        self.assertTrue(e.alert)
        self.assertEqual(self.fx.snapshot(), before)
        self.assertEqual(self.fx.state.read("revoked.json")["revoked"], [])
        rec = self.fx.record()                                              # the key still works afterwards
        self.fx.run(envelope(rec, self.es256.assert_record(rec)))

    def test_equal_count_is_a_clone_signal(self):
        rec = self.fx.record()
        self.fx.run(envelope(rec, self.es256.assert_record(rec, count=7)))
        rec = self.fx.record()
        self.fx.refused("clone_signal", envelope(rec, self.es256.assert_record(rec, count=7)))

    def test_two_concurrent_connections_start_at_most_one(self):
        rec = self.fx.record()
        env = envelope(rec, self.es256.assert_record(rec))
        barrier = threading.Barrier(4)
        results = []

        def conn():
            barrier.wait()
            try:
                self.fx.run(env)
                results.append("ok")
            except av.Refused as e:
                results.append(e.reason)

        ts = [threading.Thread(target=conn) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(60)
        self.assertEqual(sorted(results), ["nonce_used"] * 3 + ["ok"])

    def test_commit_needs_the_lock(self):
        rec = self.fx.record()
        v = self.fx.verify(envelope(rec, self.es256.assert_record(rec)))
        with self.assertRaises(av.Refused):
            av.commit(v, self.fx.state, None, NOW)
        other = av.State(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other.path, True)
        os.chmod(other.path, 0o700)
        with other.locked() as lock:
            with self.assertRaises(av.Refused):
                av.commit(v, self.fx.state, lock, NOW)

    def test_expiry_rechecked_inside_the_lock(self):
        rec = self.fx.record()
        v = self.fx.verify(envelope(rec, self.es256.assert_record(rec)))
        with self.fx.state.locked() as lock:
            with self.assertRaises(av.Refused) as cm:
                av.commit(v, self.fx.state, lock, NOW + 300)
        self.assertEqual(cm.exception.reason, "expired")

    def test_revocation_rechecked_inside_the_lock(self):
        rec = self.fx.record()
        v = self.fx.verify(envelope(rec, self.es256.assert_record(rec)))
        self.fx.put_state("revoked.json", {"v": 1, "revoked": [{"credential_id": self.es256.id, "at": NOW,
                                                                "by": "desk", "record_nonce": None}]})
        with self.fx.state.locked() as lock:
            with self.assertRaises(av.Refused) as cm:
                av.commit(v, self.fx.state, lock, NOW)
        self.assertEqual(cm.exception.reason, "revoked")

    def test_unreadable_or_bad_state_refuses(self):
        p = os.path.join(self.fx.statedir, "used_nonces.json")
        with open(p, "wb") as f:
            f.write(b'{"v":1,"nonces":{}} ')
        os.chmod(p, 0o600)
        rec = self.fx.record()
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)))
        os.chmod(p, 0o644)
        with open(p, "wb") as f:
            f.write(b'{"nonces":{},"v":1}')
        rec = self.fx.record()
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)))

    def test_state_folder_mode(self):
        os.chmod(self.fx.statedir, 0o755)
        self.addCleanup(os.chmod, self.fx.statedir, 0o700)
        rec = self.fx.record()
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)))

    def test_old_nonces_pruned(self):
        old = "11" * 16
        self.fx.put_state("used_nonces.json", {"v": 1, "nonces": {old: NOW - av.NONCE_KEEP_S - 1,
                                                                   "22" * 16: NOW - 5}})
        rec = self.fx.record()
        self.fx.run(envelope(rec, self.es256.assert_record(rec)))
        n = self.fx.state.read("used_nonces.json")["nonces"]
        self.assertNotIn(old, n)
        self.assertIn("22" * 16, n)
        self.assertEqual(n[rec["nonce"]], rec["not_after"])

    def test_state_never_written_past_the_reader_limit(self):
        # a file the reader would refuse is never written: the old one stays and commit refuses with nothing spent
        big = {f"{i:032x}": NOW + 100 for i in range(av.STATE_FILE_MAX // 40)}
        with self.assertRaises(av.Refused) as cm:
            self.fx.put_state("used_nonces.json", {"v": 1, "nonces": big})
        self.assertEqual(cm.exception.reason, "too_big")
        self.assertFalse(os.path.exists(os.path.join(self.fx.statedir, "used_nonces.json")))
        self.assertEqual([n for n in os.listdir(self.fx.statedir) if n.startswith(".")], [])


# ------------------------------------------------------------------ the kinds


class TestKeyRemove(KeysMixin, unittest.TestCase):
    def rec(self, fx, target, **over):
        return fx.record("key-remove", target_credential=target.id, **over)

    def test_removed_with_another_key(self):
        rec = self.rec(self.fx, self.ed)
        done = self.fx.run(envelope(rec, self.es256.assert_record(rec)), "key-remove")
        self.assertFalse(done.already_revoked)
        self.assertEqual([e["credential_id"] for e in self.fx.state.read("revoked.json")["revoked"]], [self.ed.id])
        r = self.fx.record()
        self.fx.refused("revoked", envelope(r, self.ed.assert_record(r)))

    def test_life_is_the_ordinary_300_s(self):
        rec = self.rec(self.fx, self.ed, not_after=NOW - 10 + 301)
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)), "key-remove")

    def test_delivered_after_a_newer_count(self):
        rec_rev = self.rec(self.fx, self.ed)
        env_rev = envelope(rec_rev, self.es256.assert_record(rec_rev))         # count 1
        rec = self.fx.record()
        self.fx.run(envelope(rec, self.es256.assert_record(rec)))              # count 2 accepted first
        self.fx.run(env_rev, "key-remove")                                  # still accepted
        self.assertEqual(self.fx.state.read("counters.json")["credentials"][self.es256.id]["count"], 2)

    def test_removal_keeps_the_signers_counter(self):
        # the removal's count is observed: an older assertion by the same (still enrolled) key is a clone signal
        rec_old = self.fx.record()
        env_old = envelope(rec_old, self.es256.assert_record(rec_old))          # count 1, held back
        rec_rev = self.rec(self.fx, self.ed)
        self.fx.run(envelope(rec_rev, self.es256.assert_record(rec_rev)), "key-remove")   # count 2
        self.assertEqual(self.fx.state.read("counters.json")["credentials"][self.es256.id]["count"], 2)
        self.fx.refused("clone_signal", env_old)

    def test_already_revoked_answers_ok_and_changes_nothing(self):
        self.fx.put_state("revoked.json", {"v": 1, "revoked": [{"credential_id": self.ed.id, "at": NOW - 5,
                                                                "by": "desk", "record_nonce": None}]})
        before = self.fx.snapshot()
        rec = self.rec(self.fx, self.ed)
        done = self.fx.run(envelope(rec, self.es256.assert_record(rec)), "key-remove")
        self.assertTrue(done.already_revoked)
        self.assertEqual(self.fx.snapshot(), before)

    def test_not_itself_not_unknown_not_the_last_by_webauthn(self):
        rec = self.rec(self.fx, self.es256)
        self.fx.refused("last_credential", envelope(rec, self.es256.assert_record(rec)), "key-remove")
        rec = self.rec(self.fx, self.mallory)
        self.fx.refused("unknown_credential", envelope(rec, self.es256.assert_record(rec)), "key-remove")
        two = Fixture(self, [self.es256, self.ed])
        r1 = self.rec(two, self.ed)
        r2 = self.rec(two, self.es256)
        e1 = envelope(r1, self.es256.assert_record(r1))
        e2 = envelope(r2, self.ed.assert_record(r2))
        two.run(e1, "key-remove")
        two.refused("revoked", e2, "key-remove")      # the signer of the second was removed by the first

    def test_the_last_key_goes_only_with_the_recovery_phrase(self):
        one = Fixture(self, [self.es256])
        rec = self.rec(one, self.es256)
        v = one.verify(master_envelope(rec), "key-remove")
        self.assertEqual(v.proof, "master")
        self.assertIs(v.credential, av.MASTER)
        with one.state.locked() as lock:
            av.commit(v, one.state, lock, NOW)
        self.assertEqual([e["credential_id"] for e in one.state.read("revoked.json")["revoked"]], [self.es256.id])

    def test_request_id_names_the_target(self):
        rec = self.fx.record("key-remove", target_credential=self.ed.id, request="q20300102120000-00000000")
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)), "key-remove")


class TestGateKinds(KeysMixin, unittest.TestCase):
    def test_request_id_names_the_subject(self):
        for kind in av.SUBJECT_KINDS:
            rec = self.fx.record(kind, request="q20300102120000-00000000")
            self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)), kind)

    def test_subject_shapes(self):
        S = SUBJECTS
        bad = [
            ("touch", dict(S["touch"], extra=1)), ("touch", dict(S["touch"], summary=[])),
            ("touch", dict(S["touch"], summary=["x"] * 13)), ("touch", dict(S["touch"], summary=["a\nb"])),
            ("touch", dict(S["touch"], action="Bad Row")), ("touch", dict(S["touch"], args_sha256="x")),
            ("touch", dict(S["touch"], action="github-read")),           # the grant's row is not one it matched
            ("touch", dict(S["touch"], actions=[])), ("touch", dict(S["touch"], actions=["a"] * 2)),
            ("touch", {k: v for k, v in S["touch"].items() if k != "actions"}),
            ("touch", dict(S["touch"], door="Gh")),
            ("window-open", {"window_s": 9 * 3600}), ("window-open", {"window_s": "8h"}),
            ("tier-change", dict(S["tier-change"], to="bogus")),
            ("sas-on", dict(S["sas-on"], action="window-open")),
            ("sas-on", dict(S["sas-on"], card="full")),  # short text cannot sign a full card
            ("sas-on", dict(S["sas-on"], text="Sas Mode on: touch YubiKey.")),
            ("sas-on", dict(S["sas-on"], card=["short"])),
            ("key-add", {"credential_id": "short", "spki_sha256": "cd" * 32, "label": "x", "enroll_token": "A" * 22}),
            ("key-add", {"credential_id": b64u(b"n" * 32), "spki_sha256": "cd" * 32, "label": "Bad",
                         "enroll_token": "A" * 22}),
            ("key-add", {"credential_id": b64u(b"n" * 32), "spki_sha256": "cd" * 32, "label": "x",
                         "enroll_token": "short"}),
        ]
        for kind, subj in bad:
            rec = self.fx.record(kind, subject=subj)
            self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)), kind)
        rec = self.fx.record("key-remove", target_credential=self.ed.id, subject={"window_s": 28800})
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec)), "key-remove")

    def test_tier_change_only_loosens_and_never_a_fixed_row(self):
        S = SUBJECTS["tier-change"]
        rec = self.fx.record("tier-change", subject=dict(S, **{"from": "free", "to": "touch"}))
        self.fx.refused("not_loosening", envelope(rec, self.es256.assert_record(rec)), "tier-change")
        rec = self.fx.record("tier-change", subject=dict(S, **{"from": "window", "to": "window"}))
        self.fx.refused("not_loosening", envelope(rec, self.es256.assert_record(rec)), "tier-change")
        for reason, ex in (("fixed_row", self.fx.expect("tier-change", fixed=True)),
                           ("tier_moved", self.fx.expect("tier-change", tier_now="touch")),
                           ("bad_shape", av.Expect())):
            rec = self.fx.record("tier-change")
            self.fx.refused(reason, envelope(rec, self.es256.assert_record(rec)), "tier-change", expect=ex)

    def test_key_add_refuses_an_enrolled_key_or_label(self):
        rec = self.fx.record("key-add", subject={"credential_id": self.ed.id, "spki_sha256": "cd" * 32,
                                                 "label": "new-one", "enroll_token": "A" * 22})
        self.fx.refused("already_enrolled", envelope(rec, self.es256.assert_record(rec)), "key-add")
        rec = self.fx.record("key-add", subject={"credential_id": b64u(b"z" * 32), "spki_sha256": "cd" * 32,
                                                 "label": self.ed.label, "enroll_token": "A" * 22})
        self.fx.refused("already_enrolled", envelope(rec, self.es256.assert_record(rec)), "key-add")

    def test_key_add_envelope_carries_the_new_key(self):
        rec = self.fx.record("key-add")
        nk = {"credential_id": rec["subject"]["credential_id"], "attestation_object": b64u(b"a" * 300),
              "client_data_json": b64u(b"{}")}
        v = self.fx.verify(envelope(rec, self.es256.assert_record(rec), new_key=nk), "key-add")
        self.assertEqual(v.new_key, nk)
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec), new_key=False), "key-add")
        big = dict(nk, attestation_object=b64u(b"a" * 9000))
        self.fx.refused("bad_shape", envelope(rec, self.es256.assert_record(rec), new_key=big), "key-add")


class TestMasterProof(KeysMixin, unittest.TestCase):
    """The recovery phrase as a proof (proof kind "master"): the executor checks the phrase, not this module."""

    def test_recovery_proof_for_the_kinds_other_than_sas_on(self):
        for kind in ("touch", "window-open", "tier-change", "key-add"):
            rec = self.fx.record(kind)
            v = self.fx.verify(master_envelope(rec), kind)
            self.assertEqual((v.proof, v.credential.kind), ("master", "master"))
            self.assertEqual(v.master_password, "correct horse battery staple")
            with self.fx.state.locked() as lock:
                done = av.commit(v, self.fx.state, lock, NOW)
            self.assertEqual(done.credential_label, "master")

    def test_no_counter_but_the_nonce_is_spent(self):
        rec = self.fx.record("window-open")
        env = master_envelope(rec)
        self.fx.run(env, "window-open")
        self.assertEqual(self.fx.state.read("counters.json")["credentials"], {})
        self.fx.refused("nonce_used", env, "window-open")

    def test_the_phrase_never_shows_in_repr(self):
        rec = self.fx.record("window-open")
        v = self.fx.verify(master_envelope(rec, "do-not-print-me"), "window-open")
        self.assertNotIn("do-not-print-me", repr(v))

    def test_proof_and_credential_must_agree(self):
        rec = self.fx.record("window-open")
        v = self.fx.verify(master_envelope(rec), "window-open")
        v.proof = "webauthn"
        with self.fx.state.locked() as lock:
            with self.assertRaises(av.Refused):
                av.commit(v, self.fx.state, lock, NOW)


class TestApprovers(KeysMixin, unittest.TestCase):
    def load(self, doc):
        return av.load_approvers(canon.canonical(doc), RP_ID)

    def test_refusals(self):
        good = self.fx.approvers_doc
        self.assertEqual(len(self.load(good)), 3)
        bad_docs = [dict(good, v=2), dict(good, rp_id="other"), dict(good, extra=1),
                    dict(good, credentials=[self.es256.entry()] * 2),
                    dict(good, credentials=[self.es256.entry(spki_sha256="0" * 64)]),
                    dict(good, credentials=[self.es256.entry(label="Bad Label")]),
                    dict(good, credentials=[self.es256.entry(proven="page")]),
                    dict(good, credentials=[self.es256.entry(enrolled_by="agent")]),
                    dict(good, credentials=[self.es256.entry(enrolled_by="page")]),     # desk + page-add mix
                    dict(good, credentials=[self.es256.entry(), self.ed.entry(label=self.es256.label)])]
        for d in bad_docs:
            with self.assertRaises(av.Refused):
                self.load(d)
        with self.assertRaises(av.Refused):
            av.load_approvers(b'{"v":1,"v":1}', RP_ID)

    def test_a_desk_key_is_never_backup_eligible(self):
        desk = SoftAuthenticator(self.work, av.ALG_ES256, "desk-key", kind="desk")
        self.load(dict(self.fx.approvers_doc, credentials=[desk.entry()]))
        for over in ({"be": True}, {"enrolled_by": "page", "proven": "page-add"}):
            with self.assertRaises(av.Refused):
                self.load(dict(self.fx.approvers_doc, credentials=[desk.entry(**over)]))

    def test_no_count_cap(self):
        """Any number of keys; only the 64 KiB file size limits them."""
        many = [self.es256.entry()] + [SoftAuthenticator(self.work, av.ALG_EDDSA, f"k{i}").entry(
            enrolled_by="page", proven="page-add") for i in range(12)]
        self.assertEqual(len(self.load(dict(self.fx.approvers_doc, credentials=many))), 13)


# ------------------------------------------------------------------ one touch for several items


def touch_record(fx, n, action="github-write"):
    return fx.record("touch", subject=dict(SUBJECTS["touch"], action=action, actions=[action],
                                           summary=[f"open issue #{n}"]))


class TestBatch(KeysMixin, unittest.TestCase):
    def members(self, n=3):
        recs = [touch_record(self.fx, i) for i in range(n - 1)] + [self.fx.record("window-open")]
        return recs, [av.challenge_of(r) for r in recs]

    def ex(self, kind):
        return self.fx.expect(kind, fixed=False) if kind == "touch" else self.fx.expect(kind)

    def test_one_assertion_approves_every_member_once(self):
        recs, chals = self.members(3)
        a = self.es256.assert_record(None, challenge=av.batch_challenge(chals))      # a security key: count 1 for all
        for r in recs:
            v = self.fx.verify(envelope(r, a, batch=chals), r["kind"], expect=self.ex(r["kind"]))
            self.assertEqual(v.batch, av.batch_challenge(chals).hex())
            with self.fx.state.locked() as lock:
                av.commit(v, self.fx.state, lock, NOW)
        self.fx.refused("nonce_used", envelope(recs[0], a, batch=chals), "touch", expect=self.ex("touch"))
        self.assertEqual(self.fx.state.read("counters.json")["credentials"][self.es256.id]["count"], 1)
        self.assertEqual(len(self.fx.state.read("batches.json")["batches"]), 1)

    def test_the_count_pass_is_for_this_batch_only(self):
        recs, chals = self.members(2)
        a = self.es256.assert_record(None, challenge=av.batch_challenge(chals))
        self.fx.run(envelope(recs[0], a, batch=chals), "touch", expect=self.ex("touch"))
        other = touch_record(self.fx, 9)
        oc = [av.challenge_of(other)]
        b = self.es256.assert_record(None, challenge=av.batch_challenge(oc), count=1)
        self.fx.refused("clone_signal", envelope(other, b, batch=oc), "touch", expect=self.ex("touch"))

    def test_synced_passkey_zero_counts(self):
        recs, chals = self.members(2)
        a = self.phone.assert_record(None, challenge=av.batch_challenge(chals), count=0)
        for r in recs:
            self.fx.run(envelope(r, a, batch=chals), r["kind"], expect=self.ex(r["kind"]))

    def test_only_touch_and_window_open_and_never_a_fixed_row(self):
        for kind in ("tier-change", "key-add"):
            rec = self.fx.record(kind)
            chals = [av.challenge_of(rec)]
            a = self.es256.assert_record(None, challenge=av.batch_challenge(chals))
            self.fx.refused("not_eligible", envelope(rec, a, batch=chals), kind)
        rec = touch_record(self.fx, 1)
        chals = [av.challenge_of(rec)]
        a = self.es256.assert_record(None, challenge=av.batch_challenge(chals))
        self.fx.refused("fixed_row", envelope(rec, a, batch=chals), "touch", expect=self.fx.expect("touch"))
        self.fx.refused("fixed_row", envelope(rec, a, batch=chals), "touch",
                        expect=self.fx.expect("touch", fixed=True))
        # the same record with a single touch of its own is fine (the fixed flag is read for batches only)
        self.fx.run(envelope(rec, self.es256.assert_record(rec)), "touch", expect=self.fx.expect("touch", fixed=True))

    def test_record_must_be_in_the_batch_and_the_batch_signed(self):
        recs, chals = self.members(2)
        stranger = touch_record(self.fx, 7)
        a = self.es256.assert_record(None, challenge=av.batch_challenge(chals))
        self.fx.refused("bad_challenge", envelope(stranger, a, batch=chals), "touch", expect=self.ex("touch"))
        single = self.es256.assert_record(recs[0])
        self.fx.refused("bad_challenge", envelope(recs[0], single, batch=chals), "touch", expect=self.ex("touch"))
        self.fx.refused("bad_challenge", envelope(recs[0], a, batch=chals[::-1]), "touch", expect=self.ex("touch"))

    def test_batch_shapes(self):
        rec = touch_record(self.fx, 1)
        c = av.challenge_of(rec)
        a = self.es256.assert_record(None, challenge=av.batch_challenge([c]))
        for bad in ([], [b64u(c)] * 2, [b64u(c[:31])], [b64u(c) + "A"], "x",
                    [b64u(c)] + [b64u(os.urandom(32)) for _ in range(av.BATCH_MAX)]):
            env = canon.canonical({"v": 2, "record": rec, "proof": {"kind": "webauthn", "assertion": a,
                                                                    "batch": bad}})
            self.fx.refused("bad_shape", env, "touch", expect=self.ex("touch"))
        env = canon.canonical({"v": 2, "record": rec, "proof": {"kind": "master", "password": "x" * 20,
                                                                "batch": [b64u(c)]}})
        self.fx.refused("bad_shape", env, "touch", expect=self.ex("touch"))

    def test_batches_state_file_is_checked(self):
        self.fx.put_state("batches.json", {"v": 1, "batches": {}})
        with self.assertRaises(av.Refused):
            self.fx.put_state("batches.json", {"v": 1, "batches": {"zz": {"credential_id": "x", "count": 1,
                                                                          "until": 1}}})


if __name__ == "__main__":
    unittest.main()
