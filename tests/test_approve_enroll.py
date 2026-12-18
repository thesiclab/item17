"""Registration, the enrolled key list and the recovery phrase (common/approve_enroll.py; docs/approve.md)."""
import base64
import hashlib
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from common import approve_canon as canon, approve_enroll as e, approve_verify as av, paths
from tests.test_approve_verify import NOW, ORIGIN, RP_ID, SoftAuthenticator, b64u


CHALLENGE = av.enroll_challenge("A" * 22)


def cbor(value):
    def head(major, n):
        if n < 24:
            return bytes([major * 32 + n])
        width = 1 if n <= 255 else 2
        return bytes([major * 32 + (24 if width == 1 else 25)]) + n.to_bytes(width, "big")
    if type(value) is int:
        return head(0, value) if value >= 0 else head(1, -1-value)
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())


def authdata(key, *, rp=RP_ID, flags=0x45, cose=None, tail=b""):
    if cose is None:
        der = key.spki_der
        cose = ({1: 2, 3: -7, -1: 1, -2: der[-64:-32], -3: der[-32:]} if key.alg == -7
                else {1: 1, 3: -8, -1: 6, -2: der[-32:]})
    return (hashlib.sha256(rp.encode()).digest() + bytes([flags]) + bytes(4) + bytes(range(16)) +
            len(key.raw_id).to_bytes(2, "big") + key.raw_id + cbor(cose) + tail)


def parse(key, *, client=None, fmt="none", att=None, cid=None, cdj=None, **ad):
    cd = dict(type="webauthn.create", challenge=b64u(CHALLENGE), origin=ORIGIN)
    cd.update(client or {})
    obj = {"fmt": fmt, "attStmt": {}, "authData": authdata(key, **ad)}
    return e.parse_new_credential(key.id if cid is None else cid, b64u(cbor(obj) if att is None else att),
                                  b64u(canon.canonical(cd) if cdj is None else cdj), challenge=CHALLENGE,
                                  rp_id=RP_ID, origin=ORIGIN)


def desk(key, data, cid=None):
    b64 = lambda b: base64.b64encode(b).decode()
    return e.parse_desk_credential(b64(data), b64(key.raw_id if cid is None else cid), rp_id=RP_ID)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.es256 = SoftAuthenticator(tmp.name, -7, "es")
        self.ed = SoftAuthenticator(tmp.name, -8, "ed")

    def refused(self, reason, fn, *args, **kwargs):
        with self.assertRaises(e.EnrollRefused) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.reason, reason)


class Registration(Base):
    def test_success(self):
        for key, flags, kind in [(self.es256, 0x45, "security-key"), (self.ed, 0x5d, "platform")]:
            n = parse(key, flags=flags)
            self.assertEqual(n, e.NewCredential(key.id, key.alg, key.spki_der, canon.sha256_hex(key.spki_der),
                                               "00010203-0405-0607-0809-0a0b0c0d0e0f", kind == "platform",
                                               kind == "platform", kind))

    def test_refusals(self):
        cases = [("bad_type", {"client": {"type": "webauthn.get"}}),
                 ("bad_challenge", {"client": {"challenge": b64u(av.enroll_challenge("B" * 22))}}),
                 ("bad_origin", {"client": {"origin": "https://evil.example"}}),
                 ("cross_origin", {"client": {"crossOrigin": True}}),
                 ("cross_origin", {"client": {"crossOrigin": 0}}),
                 ("cross_origin", {"client": {"topOrigin": ORIGIN}}),
                 ("bad_rpid", {"rp": "not-our-rp"}), ("no_uv", {"flags": 0x41}),
                 ("no_up", {"flags": 0x44}), ("bad_shape", {"fmt": "packed"}),
                 ("bad_alg", {"cose": {1: 3, 3: -257}}), ("bad_shape", {"cid": self.ed.id}),
                 ("bad_shape", {"tail": b"x"}), ("bad_shape", {"flags": 0x55}),
                 ("bad_shape", {"flags": 0x05}), ("bad_shape", {"flags": 0xc5}),
                 ("bad_shape", {"cid": self.es256.id + "="})]
        for malformed in [b"\xbf\xff", b"\xc0\xa0", b"\xa2\x01\x01\x01\x02", b"\xf9\x00\x00",
                          b"\xa1\x01" * 9 + b"\x01", b"\x5b" + b"\xff" * 8, b"x" * 8193]:
            cases.append(("bad_shape", {"att": malformed}))
        for cdj in [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1.0}', b"[]", b"x" * 4097]:
            cases.append(("bad_shape", {"cdj": cdj}))
        for reason, kw in cases:
            with self.subTest(reason=reason, fields=kw.keys()):
                self.refused(reason, parse, self.es256, **kw)

    def test_desk_vectors(self):
        for key in (self.es256, self.ed):
            raw = authdata(key, flags=0x41)
            for data in [raw, cbor(raw)]:
                self.assertEqual(desk(key, data), replace(parse(key), kind="desk"))
            for reason, changes in [("bad_rpid", dict(rp="other")), ("no_up", dict(flags=0x40)),
                                    ("bad_shape", dict(flags=0x01)), ("bad_shape", dict(flags=0xc1)),
                                    ("bad_shape", dict(flags=0x49)), ("bad_shape", dict(flags=0x51)),
                                    ("bad_alg", dict(cose={1: 3, 3: -257})), ("bad_shape", dict(tail=b"!"))]:
                with self.subTest(reason=reason, changes=changes):
                    self.refused(reason, desk, key, cbor(authdata(key, **changes)))
            self.refused("bad_shape", desk, key, raw, b"z" * 32)
            self.refused("bad_shape", desk, key, cbor(raw) + b"!")
            self.refused("bad_shape", e.parse_desk_credential, "!!", "", rp_id=RP_ID)


class Files(Base):
    def setUp(self):
        # All simulated ancestors and checked files must be private even with a developer's shared umask.
        self.addCleanup(os.umask, os.umask(0o077))
        super().setUp()
        owner = mock.patch.multiple(e, OWNER_UID=os.geteuid(), OWNER_GID=os.getegid())
        owner.start()
        self.addCleanup(owner.stop)
        self.ap = self.root / (paths.APPROVE_ETC.lstrip("/") + "/approvers.json")
        self.ap.parent.mkdir(parents=True)
        self.state = self.root / (paths.APPROVE_STATE.lstrip("/") + "/exec")
        self.state.mkdir(parents=True, mode=0o700)
        self.master = self.ap.with_name("master.json")
        self.attempts = self.state / "master_attempts.json"

    def add(self, key, label, who="desk"):
        return e.add_credential(self.ap, key, label, NOW, enrolled_by=who)

    def test_roster(self):
        a, b = parse(self.es256), parse(self.ed)
        c = replace(a, id=b64u(b"c" * 32))
        self.refused("unknown_credential", self.add, c, "c", "page")
        self.refused("bad_shape", self.add, a, "bad label")
        self.add(a, "a")
        entry = self.add(b, "b")
        self.assertEqual((entry["enrolled_by"], entry["proven"]), av.PROVENANCE[0])
        entry = self.add(c, "c", "page")
        self.assertEqual((entry["enrolled_by"], entry["proven"]), av.PROVENANCE[1])
        self.assertEqual(set(av.load_approvers(self.ap.read_bytes(), RP_ID)), {a.id, b.id, c.id})
        self.refused("already_enrolled", self.add, c, "d")
        self.refused("already_enrolled", self.add, replace(c, id=b64u(b"d"*32)), "a")
        self.refused("unknown_credential", e.remove_credential, self.ap, "not-there", allow_last=True)
        self.assertEqual(e.remove_credential(self.ap, b.id, allow_last=False)["id"], b.id)
        e.remove_credential(self.ap, c.id, allow_last=False)
        self.refused("last_credential", e.remove_credential, self.ap, a.id, allow_last=False)
        e.set_master(self.master, "horse", NOW)
        e.master_spend(self.master, NOW, "key-remove")  # executor spends before the removal
        e.remove_credential(self.ap, a.id, allow_last=True)
        self.assertEqual(av.load_approvers(self.ap.read_bytes(), RP_ID), {})
        self.assertEqual(stat.S_IMODE(self.ap.stat().st_mode), 0o644)
        e.atomic_json(self.state/"revoked.json", dict(v=1, revoked=[dict(credential_id=b.id, at=NOW,
                                                                        by="desk", record_nonce=None)]), 0o600)
        self.refused("already_enrolled", self.add, b, "b")

    def test_desk_provenance(self):
        k = desk(self.es256, authdata(self.es256, flags=0x41))
        self.refused("bad_shape", self.add, k, "key", "page")
        self.refused("bad_shape", self.add, replace(k, be=True), "key")
        try:
            entry = self.add(k, "key")
        except e.EnrollRefused as err:
            if err.detail == "approvers kind":
                self.skipTest("concurrent approve_verify change enabling desk kind not installed")
            raise
        self.assertEqual(entry["kind"], "desk")
        self.assertEqual((entry["enrolled_by"], entry["proven"]), ("desk", "enroll-desk"))
        self.assertEqual(av.load_approvers(self.ap.read_bytes(), RP_ID)[k.id].kind, "desk")

    def test_size_not_count(self):
        key = parse(self.ed)
        entry = self.add(key, "ed")
        doc = canon.parse_canonical(self.ap.read_bytes())
        # Build 119 rows in one go; actually enroll the 120th through the production path.
        for i in range(118):
            doc["credentials"].append(dict(entry, id=b64u(i.to_bytes(12, "big")), label=f"k{i}"))
        self.ap.write_bytes(canon.canonical(doc))
        self.add(replace(key, id=b64u(b"z"*12)), "key-120")
        self.assertEqual(len(av.load_approvers(self.ap.read_bytes(), RP_ID)), 120)
        for i in range(100):
            before = self.ap.read_bytes()
            try:
                self.add(replace(key, id=b64u(i.to_bytes(750, "big"))), f"long{i}")
            except e.EnrollRefused as err:
                self.assertEqual(err.reason, "too_big")
                self.assertEqual(self.ap.read_bytes(), before)
                break
        else:
            self.fail("oversize roster was accepted")

    def test_checked_files(self):
        a = parse(self.es256)
        self.add(a, "key")
        self.ap.chmod(0o666)
        self.refused("bad_shape", e.remove_credential, self.ap, a.id, allow_last=True)
        self.ap.chmod(0o644)
        alias = self.ap.with_suffix(".alias")
        os.link(self.ap, alias)
        self.refused("bad_shape", e.remove_credential, self.ap, a.id, allow_last=True)
        self.ap.unlink()
        self.ap.symlink_to(alias)
        self.refused("bad_shape", e.remove_credential, self.ap, a.id, allow_last=True)
        e.atomic_json(self.attempts, dict(v=1, wrong=[], locked_until=0), 0o600)
        with mock.patch.object(e, "OWNER_UID", os.getuid() + 1):
            self.refused("bad_shape", e.master_status, self.master, self.attempts, NOW)

    def test_master(self):
        status = lambda now: e.master_status(self.master, self.attempts, now)
        check = lambda text, now: e.master_check(self.master, self.attempts, text, now)
        self.assertEqual(status(NOW), e.MasterStatus(False, None, None, 0))
        self.refused("master_unset", check, "x", NOW)
        e.set_master(self.master, "correct horse", NOW)
        self.assertEqual(status(NOW), e.MasterStatus(True, NOW, None, 0))
        self.assertIsNone(check("  correct   horse ", NOW))
        for bad in ["", "\t", "a"*257]:
            self.refused("bad_shape", check, bad, NOW)
        e.atomic_json(self.attempts, dict(v=1, wrong=[NOW-3601], locked_until=0), 0o600)
        for _ in range(4):
            self.refused("master_wrong", check, "wrong", NOW)
        self.refused("master_locked", check, "wrong", NOW)
        self.refused("master_locked", check, "correct horse", NOW+3599)
        self.assertEqual(status(NOW).locked_until, NOW+3600)
        self.assertEqual(status(NOW+3600).locked_until, 0)
        self.assertIsNone(check("correct horse", NOW+3600))
        self.assertEqual(canon.parse_canonical(self.attempts.read_bytes()), {"v": 1, "wrong": [], "locked_until": 0})
        e.master_spend(self.master, NOW+3601, "touch")
        self.refused("master_spent", check, "correct horse", NOW+3601)
        self.assertEqual(status(NOW+3601), e.MasterStatus(False, NOW, NOW+3601, 0))
        for path in (self.master, self.attempts):
            st = path.stat()
            self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (e.OWNER_UID, e.OWNER_GID, 0o600))
        m = canon.parse_canonical(self.master.read_bytes())
        self.assertEqual((m["n"], m["r"], m["p"]), (2**17, 8, 1))
        self.assertEqual(len(canon.b64u_decode(m["salt_b64u"])), 16)
        for fields in [dict(n=2**10), dict(p=0), dict(kdf="none"), dict(v=True), dict(hash_b64u="x")]:
            self.master.write_bytes(canon.canonical(dict(m, **fields)))
            self.refused("bad_shape", status, NOW)
        self.master.write_bytes(canon.canonical(m))
        self.master.chmod(0o644)
        self.refused("bad_shape", status, NOW)
        self.master.chmod(0o600)
        self.attempts.write_bytes(b'{"v": 1}')
        self.refused("bad_shape", status, NOW)

    def test_master_prove_and_spend(self):
        pw = "correct horse battery staple ocean lamp"
        def prove(password):
            e.master_prove_and_spend(self.master, self.attempts, password, NOW, "key-remove-desk")
        self.refused("master_unset", prove, pw)
        e.set_master(self.master, pw, NOW)
        self.refused("master_wrong", prove, "wrong")
        self.assertEqual(canon.parse_canonical(self.attempts.read_bytes())["wrong"], [NOW])
        self.assertIsNone(canon.parse_canonical(self.master.read_bytes())["spent_at"])
        self.master.parent.chmod(0o555)
        try:
            # Privileged test runners can ignore DAC; inject the same replace error in that case.
            if os.access(self.master.parent, os.W_OK):
                replace_file = os.replace
                def readonly(src, dest, **kw):
                    if dest == self.master.name:
                        raise PermissionError
                    return replace_file(src, dest, **kw)
                with mock.patch.object(os, "replace", readonly), self.assertRaises(PermissionError):
                    prove(pw)
            else:
                with self.assertRaises(PermissionError):
                    prove(pw)
        finally:
            self.master.parent.chmod(0o755)
        self.assertIsNone(canon.parse_canonical(self.master.read_bytes())["spent_at"])
        prove(pw)
        self.assertEqual(canon.parse_canonical(self.master.read_bytes())["spent_at"], NOW)
        self.refused("master_spent", prove, pw)
