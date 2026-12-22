import base64
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from agent_mail import mailbox
from agent_mail.mailbox import Refused, Store
from manifest.schema import ManifestIndex
from tests.fakes import unix_http, wait_for

REPO = Path(__file__).resolve().parents[1]


def who(kind, ident):
    return base64.urlsafe_b64encode(json.dumps({"kind": kind, "id": ident}).encode()).decode()


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.clock = Clock()
        self.store = Store(self.tmp, self.clock)
        self.addCleanup(self.store.close)
        for name in ("alice", "bob"):
            self.store.claim(name, "session:owner")

    def send(self, sender, to, text="hi", **extra):
        return self.store.submit(sender, {"to": to, "text": text, **extra})["id"]

    def test_both_directions_and_the_answer_comes_back_once(self):
        first = self.send("alice", "bob", "what is 2 + 2?")
        got = self.store.receive("bob", {})["message"]
        self.assertEqual((got["id"], got["from"], got["text"], got["auto"]), (first, "alice", "what is 2 + 2?", False))
        answer = self.store.complete("bob", {"id": first, "status": "settled", "reply": "4"})["reply_id"]
        back = self.store.receive("alice", {})["message"]
        self.assertEqual((back["id"], back["text"], back["in_reply_to"], back["auto"]), (answer, "4", first, True))
        # An automatic answer is never routed back again.
        self.assertIsNone(self.store.complete("alice", {"id": answer, "status": "settled", "reply": "thanks"})["reply_id"])
        self.assertIsNone(self.store.receive("bob", {})["message"])
        second = self.send("bob", "alice", "and you?")
        self.assertEqual(self.store.receive("alice", {})["message"]["id"], second)
        self.assertEqual(self.store.status("bob", {"id": first})["status"], "done")

    def test_a_restarted_receiver_gets_the_same_message_and_completion_is_idempotent(self):
        sent = self.send("alice", "bob")
        self.assertEqual(self.store.receive("bob", {})["message"]["id"], sent)
        self.assertEqual(self.store.receive("bob", {})["message"]["id"], sent)
        self.store.complete("bob", {"id": sent, "status": "settled", "reply": "ok"})
        again = self.store.complete("bob", {"id": sent, "status": "settled", "reply": "ok"})
        self.assertEqual((again["status"], again["reply_id"]), ("done", None))
        answer = self.store.receive("alice", {})["message"]
        self.store.complete("alice", {"id": answer["id"], "status": "settled"})
        self.assertIsNone(self.store.receive("alice", {})["message"])  # one answer, not two

    def test_a_failed_delivery_tells_the_sender(self):
        sent = self.send("alice", "bob")
        self.store.complete("bob", {"id": sent, "status": "failed", "error": "ambiguous"})
        note = self.store.receive("alice", {})["message"]
        self.assertIn("did not get a confirmed answer (ambiguous)", note["text"])

    def test_only_the_recipient_completes_and_only_the_two_read_status(self):
        sent = self.send("alice", "bob")
        self.store.claim("carol", "session:owner")
        with self.assertRaises(Refused):
            self.store.complete("alice", {"id": sent, "status": "settled"})
        with self.assertRaises(Refused):
            self.store.status("carol", {"id": sent})

    def test_unknown_recipient_names_the_known_agents(self):
        with self.assertRaisesRegex(Refused, "known agents: alice, bob"):
            self.send("alice", "nobody")

    def test_loop_protection_stops_a_ping_pong_and_resets(self):
        for i in range(mailbox.LOOP_LIMIT):
            self.send("alice" if i % 2 else "bob", "bob" if i % 2 else "alice")
        with self.assertRaises(Refused) as caught:
            self.send("alice", "bob")
        self.assertEqual(caught.exception.status, 429)
        self.store.claim("carol", "session:owner")
        self.send("alice", "carol")  # other pairs keep working
        self.clock.now += mailbox.LOOP_WINDOW + 1
        self.send("alice", "bob")

    def test_kill_switch_stops_sending_receiving_and_uploads(self):
        sent = self.send("alice", "bob")
        (self.tmp / "disabled").touch()
        for call in (lambda: self.send("alice", "bob"), lambda: self.store.receive("bob", {}),
                     lambda: self.store.upload({"upload": None, "data": "", "done": True})):
            with self.assertRaises(Refused) as caught:
                call()
            self.assertEqual(caught.exception.status, 503)
        (self.tmp / "disabled").unlink()
        self.assertEqual(self.store.receive("bob", {})["message"]["id"], sent)

    def test_large_file_travels_in_chunks_and_arrives_whole(self):
        data = os.urandom(mailbox.CHUNK * 2 + 12345)
        upload = None
        for start in range(0, len(data), mailbox.CHUNK):
            chunk = data[start:start + mailbox.CHUNK]
            out = self.store.upload({"upload": upload, "data": base64.b64encode(chunk).decode(),
                                     "done": start + mailbox.CHUNK >= len(data)})
            upload = out.get("upload", upload)
        self.assertEqual(out["size"], len(data))
        self.send("alice", "bob", "picture", files=[{"file": out["file"], "name": "photo.png"}])
        item = self.store.receive("bob", {})["message"]["files"][0]
        self.assertEqual((item["name"], item["size"]), ("photo.png", len(data)))
        got = b""
        while len(got) < item["size"]:
            got += base64.b64decode(self.store.fetch({"file": item["file"], "offset": len(got)})["data"])
        self.assertEqual(got, data)
        with self.assertRaises(Refused):
            self.send("alice", "bob", files=[{"file": "0" * 64, "name": "missing"}])

    def test_names_belong_to_the_identity_that_proved_them(self):
        with self.assertRaisesRegex(Refused, "belongs to another agent"):
            self.store.claim("alice", "session:someone-else")
        # A job class or pod owns its name, even over a profile that used it first ...
        self.store.claim("alice", "job:alice")
        with self.assertRaisesRegex(Refused, "belongs to another agent"):
            self.store.claim("alice", "session:owner")
        # ... and two strong identities never take each other's name.
        with self.assertRaisesRegex(Refused, "belongs to another agent"):
            self.store.claim("alice", "workload:alice")

    def test_receive_waits_for_mail(self):
        timer = threading.Timer(0.2, self.send, ("alice", "bob"))
        timer.start()
        self.addCleanup(timer.join)
        self.assertIsNotNone(self.store.receive("bob", {"wait": 5})["message"])


class CallerTest(unittest.TestCase):
    def test_sender_comes_from_the_gate_headers_only(self):
        self.assertEqual(mailbox.caller(who("session", "pat"), None, {"as": "alice", "from": "bob"}),
                         ("alice", "session:pat"))
        context = base64.urlsafe_b64encode(json.dumps({"agent": "scout"}).encode()).decode()
        self.assertEqual(mailbox.caller(who("job", "scout-job"), context, {"as": "bob"}), ("scout", "job:scout-job"))
        self.assertEqual(mailbox.caller(who("job", "writer"), None, {}), ("writer", "job:writer"))
        self.assertEqual(mailbox.caller(who("workload", "bob"), None, {"as": "alice"}), ("bob", "workload:bob"))
        for header, args in ((None, {"as": "alice"}), ("e30=", {"as": "alice"}), (who("root", "x"), {}),
                             (who("session", "pat"), {}), (who("session", "pat"), {"as": "Bad Name"})):
            with self.subTest(header=header, args=args), self.assertRaises(Refused):
                mailbox.caller(header, None, args)


class HttpTest(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = Store(tmp / "state")
        self.sock = str(tmp / "agw.sock")
        server = mailbox.Server(self.sock, mailbox.handler_for(self.store, "item17", threading.Event()))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.store.close)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.assertTrue(wait_for(self.sock))

    def post(self, op, args, caller):
        headers = {"Content-Type": "application/json"}
        if caller:
            headers["X-Item17-Door-Caller"] = caller
        status, _, body = unix_http(self.sock, "POST", "/v1/" + op, headers, json.dumps(args).encode())
        return status, json.loads(body)

    def test_profiles_on_one_account_message_each_other_and_a_forged_sender_is_ignored(self):
        pat = who("session", "pat")
        self.assertEqual(self.post("receive", {"as": "bob", "display": "Bob the Builder"}, pat)[1], {"message": None})
        status, out = self.post("submit", {"as": "alice", "to": "bob", "text": "hello", "from": "mallory"}, pat)
        self.assertEqual(status, 200, out)
        message = self.post("receive", {"as": "bob"}, pat)[1]["message"]
        self.assertEqual(message["from"], "alice")
        self.assertEqual(self.post("agents", {"as": "alice"}, pat)[1]["agents"],
                         [{"name": "alice", "display": "alice"}, {"name": "bob", "display": "Bob the Builder"}])
        self.assertEqual(self.post("submit", {"as": "alice", "to": "bob", "text": "x"}, None)[0], 403)
        self.assertEqual(self.post("submit", {"as": "bob", "to": "alice", "text": "x"}, who("session", "eve"))[0], 403)
        status, _, body = unix_http(self.sock, "GET", "/v1/health")
        self.assertEqual((status, json.loads(body)), (200, {"ok": True, "enabled": True}))

    def test_self_test(self):
        mailbox.self_test()


class GateHeaderTest(unittest.TestCase):
    def test_gateway_strips_caller_headers_for_remote_doors(self):
        from agentgateway import gen
        from common import doors, paths
        from tests.test_doors import definition
        door = doors.parse(definition())
        removed = gen.generate({}, doors={door.name: door})["routes"][0]["policies"]["requestHeaderModifier"]["remove"]
        self.assertIn(f"x-{paths.PREFIX}-door-caller", removed)
        local = doors.parse(json.loads(Path(mailbox.__file__).with_name("templates").joinpath("agent-mail.json")
                                       .read_text().replace("@PREFIX@", paths.PREFIX)))
        route = gen.generate({}, doors={local.name: local})["routes"][0]
        self.assertNotIn(f"x-{paths.PREFIX}-door-caller", route["policies"]["requestHeaderModifier"]["remove"])

    def test_caller_value_names_the_session_or_the_class(self):
        from common import config, doors, tokens
        from gate.server import caller_value
        session = json.loads(base64.urlsafe_b64decode(caller_value({"req_wl": doors.SESSION_UNIT})))
        self.assertEqual(session, {"kind": "session", "id": config.site().operator})
        job = json.loads(base64.urlsafe_b64decode(caller_value({"req_wl": "x.service",
                                                                 "sub": tokens.sub_prefix() + "scout"})))
        self.assertEqual(job, {"kind": "job", "id": "scout"})


class GateCallerTest(unittest.TestCase):
    """The gate tells the mailbox who called, and mail has its own connection bucket."""

    def setUp(self):
        from gate.server import Caps, Gate
        from mint.server import Mint
        from tests.fakes import FakeUpstream
        from tests.helpers import quiet_log, signer
        from manifest.schema import UID_MIN, parse
        from common import doors
        self.signer = signer()
        self.job = parse({"schema": 1, "class": "reporter", "uid": UID_MIN, "command": ["/usr/bin/true"],
                          "helpers": {"test": ["/usr/bin/true"]}, "routes": {"agent-mail": {"agent": "scout"}}})
        self.uid = os.getuid() or self.job.uid
        self.job.uid = self.uid
        mail = json.loads(Path(mailbox.__file__).with_name("templates").joinpath("agent-mail.json").read_text()
                          .replace("@PREFIX@", "fixture"))
        mail["users"] = ["session", "job:reporter"]
        self.catalog = {"agent-mail": doors.parse(mail)}
        jobs = {self.job.job_class: self.job}
        self.index = lambda: ManifestIndex(jobs)
        self.mint = Mint(self.signer, self.index, invocation_id=lambda _: None, uid_of=lambda _: self.uid,
                         log=quiet_log(), catalog=lambda: self.catalog)
        self.up = self.enterContext(FakeUpstream())
        options = {"peer_uid": lambda _: self.uid} if os.getuid() == 0 else {}
        self.gate = Gate(self.signer.keyset, ("127.0.0.1", self.up.port), operator_uid=lambda: self.uid,
                         catalog=lambda: self.catalog, index=self.index, log=quiet_log(),
                         caps=Caps(default_conns=1, default_rpm=1), **options)

    def test_caller_header_for_a_job_and_mail_does_not_use_the_door_bucket(self):
        from common import paths
        from tests.test_gate import gate_request
        token = self.mint.mint_for(self.job, self.job.unit)
        forged = who("session", "someone")
        for _ in range(3):  # the ordinary bucket allows one request a minute; mail has its own
            status, _, body = gate_request(self.gate, "POST", "/agent-mail/v1/agents", token,
                                           headers={f"X-{paths.PREFIX.capitalize()}-Door-Caller": forged,
                                                    "Content-Type": "application/json"}, body=b"{}")
            self.assertNotEqual(status, 429, body)
        seen = self.up.seen[-1]["headers"]
        caller = json.loads(base64.urlsafe_b64decode(seen[f"x-{paths.PREFIX}-door-caller"]))
        self.assertEqual(caller, {"kind": "job", "id": "reporter"})
        params = json.loads(base64.urlsafe_b64decode(seen[f"x-{paths.PREFIX}-door-context"]))
        self.assertEqual(params["agent"], "scout")


if __name__ == "__main__":
    unittest.main()


class InstallToolTest(unittest.TestCase):
    def test_install_on_a_host_without_sysusers_d(self):
        # Stock Ubuntu 24.04 ships no /etc/sysusers.d; the install stopped at its first write there.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fw = root / "usr/local/lib/trailcam-fw"
        (fw / "tools").mkdir(parents=True)
        shutil.copytree(REPO / "agent_mail/templates", fw / "agent_mail/templates")
        shutil.copy2(REPO / "tools/item17-agent-mail", fw / "tools")
        (fw / "tools/item17-native").touch(mode=0o755)
        for d in ("etc/trailcam/doors", "etc/systemd/system"):
            (root / d).mkdir(parents=True)
        run = subprocess.run(["bash", str(fw / "tools/item17-agent-mail"), "install", "--operator", "pat"],
                             env={**os.environ, "SIMULATE": "1", "ROOT": str(root)}, input="y\n",
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("u trailcam-agent-mail ", (root / "etc/sysusers.d/trailcam-agent-mail.conf").read_text())
        self.assertIn("ListenStream=/run/trailcam-agent-mail/agw.sock",
                      (root / "etc/systemd/system/trailcam-agent-mail.socket").read_text())
        self.assertIn("SIM (not run): /usr/local/lib/trailcam-fw/tools/item17-native door add", run.stdout)
