"""tools/approve-enroll in a private temporary root: real files, software keys, binary stubs and a stand-in approval
service socket for the TEST."""

import base64
import contextlib
import io
import json
import os
import runpy
import socket
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import common
from common import approve_canon as canon, approve_enroll as enroll, approve_verify as av, paths
from tests.test_approve_enroll import authdata, cbor
from tests.test_approve_verify import NOW, RP_ID, SoftAuthenticator

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "approve-enroll"
PHRASE = "correct horse battery staple ocean lamp"   # a real scrypt hash (about 0.3 s a derivation)


class EnrollToolTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.etc = self.root / paths.APPROVE_ETC.lstrip("/")
        self.state = self.root / (paths.APPROVE_STATE.lstrip("/") + "/exec")
        self.bin = self.root / "bin"
        self.sock = self.root / paths.APPROVE_SOCKET.lstrip("/")
        for p in (self.etc, self.state, self.bin, self.sock.parent):
            p.mkdir(parents=True, mode=0o700)
        self.path = self.etc / "approvers.json"
        self.key = SoftAuthenticator(tmp.name, -7, "one", kind="security-key")
        self.stub("logger", f"import sys\nwith open({str(self.root / 'alerts')!r}, 'a') as f: "
                            "f.write(' '.join(sys.argv[1:]) + '\\n')")
        self.listed = None          # what the stand-in service answers; None: the approvers file
        self.service()
        self.main = runpy.run_path(str(SCRIPT))["main"]
        for field in ("OWNER_UID", "OWNER_GID"):
            self.addCleanup(setattr, enroll, field, getattr(enroll, field))

    def service(self):
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock))
        srv.listen(4)
        self.addCleanup(srv.close)

        def loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    asked = conn.makefile("rb").readline()
                    if asked != canon.canonical({"v": 1, "op": "approvers", "body": {}}) + b"\n":
                        continue
                    ids = self.listed if self.listed is not None else \
                        [c["id"] for c in json.loads(self.path.read_bytes())["credentials"]]
                    conn.sendall(canon.canonical({"v": 1, "ok": True, "approvers": [
                        {"id": i, "label": "x", "kind": "desk"} for i in ids]}) + b"\n")

        threading.Thread(target=loop, daemon=True).start()

    def stub(self, name, body):
        p = self.bin / name
        p.write_text("#!/usr/bin/python3 -I\n" + body + "\n")
        p.chmod(0o700)

    def seed(self, keys):
        self.path.write_bytes(canon.canonical({"v": 1, "rp_id": RP_ID, "credentials": [k.entry() for k in keys]}))

    def alerts(self):
        p = self.root / "alerts"
        return p.read_text() if p.exists() else ""

    def invoke(self, *args, answers="", expected=0, on_secret=None):
        out, err, stdin = io.StringIO(), io.StringIO(), io.StringIO(answers)

        def prompt(s=""):
            print(s, end="")
            line = stdin.readline()
            if not line:
                raise EOFError
            if on_secret is not None and s.startswith("Recovery phrase"):
                on_secret()
            return line.rstrip("\n")

        env = {"SIMULATE": "1", "ROOT": str(self.root), "ITEM17_SITE": os.environ["ITEM17_SITE"]}
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err), mock.patch("sys.stdin", stdin), mock.patch("builtins.input", prompt):
            rc = self.main(list(args))
        self.assertEqual(rc, expected, err.getvalue() + out.getvalue())
        return out.getvalue() + err.getvalue()

    def master(self):
        path = self.etc / "master.json"
        with mock.patch.multiple(enroll, OWNER_UID=os.geteuid(), OWNER_GID=os.getegid()):
            enroll.set_master(path, PHRASE, NOW)
        return path

    def unchanged(self, before):
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse((self.state / "revoked.json").exists())
        self.assertFalse(list(self.root.rglob("*.before-*")))

    def test_list(self):
        self.seed([self.key])
        self.assertIn("one security-key -7", self.invoke("--list"))
        self.assertEqual(self.alerts(), "")

    def test_remove_last_with_the_recovery_phrase(self):
        self.seed([self.key])
        master = self.master()
        text = self.invoke("--remove", "one", answers="y\n" + PHRASE + "\n")
        self.assertIn("recovery phrase is spent", text)
        self.assertIsNotNone(json.loads(master.read_bytes())["spent_at"])
        self.assertEqual(av.revoked_ids(av.State(str(self.state))), {self.key.id})
        self.assertEqual(av.load_approvers(self.path.read_bytes(), RP_ID), {})
        for counter in ("approver_revoked", "master_used"):
            self.assertIn(f"-t {paths.PREFIX}-approve alert {counter}", self.alerts())
        self.assertNotIn(PHRASE, text)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertFalse(PHRASE.encode() in path.read_bytes(), str(path))
        self.seed([SoftAuthenticator(str(self.root), -8, "other")])
        denied = self.invoke("--remove-all", answers="y\n" + PHRASE + "\n", expected=1)
        self.assertIn("master_spent", denied)
        self.assertNotIn("Go ahead?", denied)

    def test_the_phrase_is_asked_before_the_lock(self):
        self.seed([self.key])
        self.master()
        events = []
        locked = av.State.locked

        @contextlib.contextmanager
        def traced(state):
            events.append("lock")
            with locked(state) as held:
                yield held

        with mock.patch.object(av.State, "locked", traced):
            self.invoke("--remove", "one", answers="y\n  correct   horse battery staple ocean lamp \n",
                        on_secret=lambda: events.append("phrase"))
        self.assertEqual(events, ["phrase", "lock"])
        self.assertEqual(av.revoked_ids(av.State(str(self.state))), {self.key.id})

    def test_wrong_phrase_and_eof_leave_keys_intact(self):
        self.seed([self.key])
        before = self.path.read_bytes()
        master = self.master()
        for answers in ("y\n", "y\nwrong\n"):
            with self.subTest(eof=answers == "y\n"):
                text = self.invoke("--remove", "one", answers=answers, expected=1)
                self.unchanged(before)
                self.assertIsNone(json.loads(master.read_bytes())["spent_at"])
        self.assertIn("refused; nothing removed", text)
        self.assertEqual(len(json.loads((self.state / "master_attempts.json").read_bytes())["wrong"]), 1)
        self.assertIn("master_wrong", self.alerts())

    def test_no_phrase_or_locked_refused_before_confirmation(self):
        self.seed([self.key])
        before = self.path.read_bytes()
        denied = self.invoke("--remove", "one", expected=1)
        self.assertIn("no recovery phrase set", denied)
        self.assertNotIn("Go ahead?", denied)
        self.unchanged(before)
        self.master()
        attempts = self.state / "master_attempts.json"
        attempts.write_bytes(canon.canonical(dict(v=1, wrong=[], locked_until=int(time.time()) + 500)))
        attempts.chmod(0o600)
        denied = self.invoke("--remove", "one", expected=1)
        self.assertIn("locked until", denied)
        self.unchanged(before)

    def test_remove_one_of_several(self):
        other = SoftAuthenticator(str(self.root), -8, "other")
        self.seed([self.key, other])
        before = self.path.read_bytes()
        self.assertNotIn("Recovery phrase:", self.invoke("--remove", "other", answers="y\n"))
        self.assertEqual(next(self.etc.glob("approvers.json.before-*")).read_bytes(), before)
        self.assertEqual(list(av.load_approvers(self.path.read_bytes(), RP_ID)), [self.key.id])

    def test_remove_all(self):
        other = SoftAuthenticator(str(self.root), -8, "other")
        self.seed([self.key, other])
        before = self.path.read_bytes()
        self.assertIn("no recovery phrase set", self.invoke("--remove-all", expected=1))
        self.unchanged(before)
        master = self.master()
        self.invoke("--remove-all", answers="y\n" + PHRASE + "\n")
        self.assertIsNotNone(json.loads(master.read_bytes())["spent_at"])
        self.assertEqual(av.revoked_ids(av.State(str(self.state))), {self.key.id, other.id})
        self.assertEqual(self.alerts().count("approver_revoked"), 2)

    def test_the_service_must_list_the_same_keys(self):
        other = SoftAuthenticator(str(self.root), -8, "other")
        self.seed([self.key, other])
        self.listed = [self.key.id, other.id]
        self.assertIn("lists other keys", self.invoke("--remove", "other", answers="y\n", expected=1))

    def desk(self, bad):
        self.stub("fido2-token", "print('/dev/hidraw2: software device\\n/dev/hidraw1: another device')")
        b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
        self.stub("fido2-cred", f"""import base64, sys
assert sys.argv[1:] == ['-M','/dev/hidraw2','es256']
h,rp,user,uid = sys.stdin.read().splitlines()
assert len(base64.b64decode(h)) == 32 and len(base64.b64decode(uid)) == 16
assert rp == {RP_ID!r} and user == 'item17-desk'
print(h,rp,'packed',{b64(cbor(authdata(self.key, flags=0x41)))!r},{b64(self.key.raw_id)!r},sep='\\n')""")
        self.stub("fido2-assert", "import sys\nsys.exit(1)")

        events = []
        locked = av.State.locked

        @contextlib.contextmanager
        def traced(state):
            events.append("lock")
            with locked(state) as held:
                yield held

        def assertion(dev, rp, h, raw_id, timeout, run):
            self.assertEqual((dev, rp, raw_id), ("/dev/hidraw2", RP_ID, self.key.raw_id))
            # the proof comes first: nothing enrolled yet, the executor lock not taken
            self.assertEqual(self.path.read_bytes(), before)
            events.append("proof")
            ad = __import__("hashlib").sha256(rp.encode()).digest() + bytes([1, 0, 0, 0, 1])
            return ad, self.key.raw_sign(ad + h + (b"x" if bad else b""))

        original = av.load_approvers

        def compatible(raw, rp):
            # the software key stands in for a desk key: let the listing accept it as one
            doc = canon.parse(raw)
            for c in doc["credentials"]:
                if c["kind"] == "desk":
                    c["kind"] = "security-key"
            return original(canon.canonical(doc), rp)

        other = SoftAuthenticator(str(self.root), -8, "other")
        self.seed([other])
        before = self.path.read_bytes()
        with mock.patch.object(common, "approve_desk", types.SimpleNamespace(get_assertion=assertion), create=True), \
                mock.patch.object(av, "load_approvers", compatible), mock.patch.object(av.State, "locked", traced):
            text = self.invoke("--desk", "desk", answers="/dev/hidraw2\ny\n", expected=int(bad))
        self.assertIn("Touch your YubiKey now.", text)
        self.assertEqual(events, ["proof"] if bad else ["proof", "lock"])
        if bad:
            self.assertRegex(text, r"Proof failed \(bad_signature at approve_verify\.py:\d+ verify_signature\): "
                                   r"nothing enrolled")
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(self.alerts(), "")
            self.assertFalse(list(self.etc.glob("approvers.json.before-*")))
            return
        else:
            entry = canon.parse(self.path.read_bytes())["credentials"][-1]
            self.assertEqual((entry["id"], entry["kind"], entry["proven"]), (self.key.id, "desk", "enroll-desk"))
            self.assertIn("approver_enrolled", self.alerts())
            self.assertIn("TEST passed: 2 key(s).", text)
        self.assertEqual(next(self.etc.glob("approvers.json.before-*")).read_bytes(), before)

    def test_desk_key(self):
        self.desk(False)

    def test_desk_key_rollback(self):
        self.desk(True)

    def test_refused_outside_a_terminal_or_a_simulation(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"ITEM17_SITE": os.environ["ITEM17_SITE"]}, clear=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(self.main(["--list"]), 1)
        self.assertIn("live operation requires root", err.getvalue())


if __name__ == "__main__":
    unittest.main()
