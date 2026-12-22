"""Two pods message each other and send a file through the real mint, gate, agentgateway, mailbox and workload relay;
only Kubernetes is a stand-in (tests/test_workload.FakeCluster)."""
import base64
import http.client
import json
import os
import ssl
import subprocess
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path

from agent_mail import mailbox
from agentgateway import gen
from bridge.workload import Relay
from common import config, paths, tokens
from gate.server import Gate, serve as serve_gate
from mint.server import Mint, serve as serve_mint
from tests.fakes import unix_http, wait_for
from tests.helpers import TmpDir, quiet_log, signer
from tests.test_agentgateway_live import BIN, free_port
from tests.test_workload import FakeCluster, mail_door


@unittest.skipUnless(BIN.is_file() and os.access(BIN, os.X_OK), "fetch the pinned agentgateway binary to run the live hop")
class WorkloadMailLive(unittest.TestCase):
    def setUp(self):
        tmp = self.tmp = Path(self.enterContext(TmpDir()))
        self.cluster = FakeCluster(tmp)
        self.addCleanup(self.cluster.close)
        self.cluster.account("agent-alice")
        self.cluster.account("agent-bob")
        self.enterContext(config.using(self.cluster.site(tmp, {"alice": "agent-alice", "bob": "agent-bob"})))
        uid = os.getuid()
        stop = threading.Event()
        self.addCleanup(stop.set)

        store = mailbox.Store(tmp / "mail")
        self.addCleanup(store.close)
        mail_sock = str(tmp / "mail.sock")
        mail = mailbox.Server(mail_sock, mailbox.handler_for(store, config.site().prefix, stop))
        self.daemon(mail.serve_forever)
        self.addCleanup(mail.server_close)
        self.addCleanup(mail.shutdown)
        catalog = {"agent-mail": replace(mail_door(), upstream=f"unix:{mail_sock}")}

        key = signer()
        jwks = tmp / "jwks.json"
        tokens.write_jwks(str(jwks), [key.key.public_key()])
        mint = Mint(key, lambda: None, uid_of=lambda _: uid, log=quiet_log(), catalog=lambda: catalog)
        mint_sock, refresh_sock = str(tmp / "mint.sock"), str(tmp / "refresh.sock")
        self.daemon(serve_mint, mint, mint_sock, refresh_sock, stop)

        port = free_port()
        cfg = gen.generate({}, doors=catalog, port=port, jwks_path=str(jwks), creds_dir=str(tmp),
                           readiness=f"unix:{tmp / 'ready.sock'}")
        (tmp / "agw.yaml").write_text(gen.render(cfg))
        log = self.enterContext((tmp / "agw.log").open("wb"))
        proc = subprocess.Popen([BIN, "-f", tmp / "agw.yaml"], cwd=tmp, stdout=log, stderr=subprocess.STDOUT)
        self.addCleanup(proc.wait, 5)
        self.addCleanup(proc.terminate)

        gate = Gate(key.keyset, ("127.0.0.1", port), catalog=lambda: catalog, index=lambda: None, log=quiet_log(),
                    relay_uid=lambda: uid, operator_uid=lambda: uid,
                    **({"peer_uid": lambda _: uid} if uid == 0 else {"agw_uid": uid}))
        self.session = lambda: mint.issue_session(uid, {"op": "issue"})["token"]
        gate_sock = str(tmp / "gate.sock")
        self.daemon(serve_gate, gate, gate_sock, stop)

        cert, private = tmp / "relay.crt", tmp / "relay.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(private), "-out", str(cert)],
                       capture_output=True, check=True, timeout=30)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, private)
        relay = Relay(("127.0.0.1", 0), tls, refresh_sock, gate_sock)
        self.daemon(relay.serve_forever)
        self.addCleanup(relay.server_close)
        self.addCleanup(relay.shutdown)
        self.relay, self.tls = relay.server_address, ssl.create_default_context(cafile=str(cert))
        self.gate_sock = gate_sock
        self.assertTrue(all(wait_for(p) for p in (mail_sock, refresh_sock, gate_sock)))
        self.wait_port(port, proc, tmp / "agw.log")

    def daemon(self, fn, *args):
        threading.Thread(target=fn, args=args, daemon=True).start()

    def wait_port(self, port, proc, log):
        import socket
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                return
            except OSError:
                time.sleep(0.025)
        raise AssertionError(log.read_text())

    def pod(self, account, op, args):
        """What a pod's relay sidecar sends: the projected token and the request, nothing else."""
        conn = http.client.HTTPSConnection(*self.relay, context=self.tls, timeout=30)
        try:
            conn.request("POST", f"/agent-mail/v1/{op}", json.dumps(args),
                         {"Authorization": f"Bearer {self.cluster.token(account)}", "Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_two_pods_exchange_a_message_and_a_file(self):
        self.assertEqual(self.pod("agent-bob", "receive", {"wait": 0}), (200, {"message": None}))
        status, up = self.pod("agent-alice", "upload", {"upload": None, "data": base64.b64encode(b"report").decode(),
                                                         "done": True})
        self.assertEqual(status, 200, up)
        status, sent = self.pod("agent-alice", "submit", {"to": "bob", "text": "see attached", "as": "bob",
                                                           "files": [{"file": up["file"], "name": "report.txt"}]})
        self.assertEqual(status, 200, sent)
        status, got = self.pod("agent-bob", "receive", {"wait": 0})
        message = got["message"]
        self.assertEqual((message["id"], message["from"], message["text"]), (sent["id"], "alice", "see attached"))
        data = self.pod("agent-bob", "fetch", {"file": message["files"][0]["file"], "offset": 0})[1]["data"]
        self.assertEqual(base64.b64decode(data), b"report")
        self.assertEqual(self.pod("agent-bob", "complete", {"id": sent["id"], "status": "settled", "reply": "got it"})[0], 200)
        back = self.pod("agent-alice", "receive", {"wait": 0})[1]["message"]
        self.assertEqual((back["from"], back["text"], back["in_reply_to"]), ("bob", "got it", sent["id"]))

    def test_an_account_cannot_use_a_pods_name(self):
        self.assertEqual(self.pod("agent-alice", "agents", {})[0], 200)
        headers = {paths.TOKEN_HEADER_NAME: self.session(), "Content-Type": "application/json"}
        body = json.dumps({"as": "alice", "to": "bob", "text": "it is me, alice"}).encode()
        status, _, data = unix_http(self.gate_sock, "POST", "/agent-mail/v1/submit", headers, body)
        self.assertEqual(status, 403, data)
        self.assertIn("belongs to another agent", json.loads(data)["error"])
        self.assertIsNone(self.pod("agent-bob", "receive", {"wait": 0})[1]["message"])

    def test_a_silent_connection_does_not_hold_up_other_pods(self):
        import socket
        with socket.create_connection(self.relay, timeout=5):      # connects, never starts TLS
            started = time.monotonic()
            self.assertEqual(self.pod("agent-bob", "receive", {"wait": 0}), (200, {"message": None}))
            self.assertLess(time.monotonic() - started, 10)

    def test_an_unenrolled_pod_reaches_nothing(self):
        self.cluster.account("stranger")
        status, body = self.pod("stranger", "agents", {})
        self.assertEqual((status, body["hop"]), (401, "workload-relay"))


if __name__ == "__main__":
    unittest.main()
