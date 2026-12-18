import base64
import json
import os
import socket
import threading
import unittest
from unittest.mock import patch

from adapt import door_wire
from common import doors, paths, tokens
from gate.server import APPROVAL_HEADER, Gate, context_header
from manifest.schema import ManifestIndex
from mint.server import Mint
from tests.fakes import FakeUpstream, parse_response
from tests.helpers import quiet_log, signer
from tests.test_mint import reporter, reports_door


def gate_request(gate, method, target, token=None, *, headers=None, body=b"", raw=None):
    def handle(peer):
        with peer:
            gate.handle(peer)

    client, peer = socket.socketpair()
    worker = threading.Thread(target=handle, args=(peer,), daemon=True)
    worker.start()
    with client, client.makefile("rb") as stream:
        client.settimeout(3)
        if raw is None:
            head = [f"{method} {target} HTTP/1.1", "Host: gate", f"Content-Length: {len(body)}"]
            if token is not None:
                head.append(f"{paths.TOKEN_HEADER_NAME}: {token}")
            head.extend(f"{k}: {v}" for k, v in (headers or {}).items())
            raw = ("\r\n".join(head) + "\r\n\r\n").encode() + body
        client.sendall(raw)
        client.shutdown(socket.SHUT_WR)
        response = parse_response(stream.read())
    worker.join(2)
    return response


class TestGate(unittest.TestCase):
    def setUp(self):
        self.signer = signer()
        self.job = reporter()
        self.uid = self.job.uid = os.getuid() or self.job.uid
        self.door = reports_door()
        self.catalog = {"reports": self.door}
        self.jobs = {self.job.job_class: self.job}
        self.mint = Mint(self.signer, self.index, invocation_id=lambda _: None,
                         uid_of=lambda _: self.uid, log=quiet_log(), catalog=lambda: self.catalog)
        self.up = self.enterContext(FakeUpstream())
        options = {"peer_uid": lambda _: self.uid} if os.getuid() == 0 else {}
        self.gate = Gate(self.signer.keyset, ("127.0.0.1", self.up.port), operator_uid=lambda: self.uid,
                         catalog=lambda: self.catalog, index=self.index, log=quiet_log(), **options)
        self.token = self.mint.mint_for(self.job, self.job.unit)

    def index(self):
        return ManifestIndex(self.jobs)

    def request(self, token=None, path="/reports/reports", method="GET", **kwargs):
        if token is None:
            token = self.token
        return gate_request(self.gate, method, path, token, **kwargs)

    def signed(self, **changes):
        c = tokens.verify(self.token, self.signer.keyset())
        return self.signer.sign(dict(c, **changes))

    def test_granted_row_and_params_sent_to_gateway_only_after_checks(self):
        st, headers, body = self.request(path="/reports/reports/monthly?limit=2", headers={
            context_header(): "forged", "Authorization": "caller-owned", "Accept": "application/json",
        })
        self.assertEqual(st, 200, body)
        received = self.up.seen.pop()
        self.assertEqual(received["path"], "/reports/reports/monthly?limit=2")
        self.assertEqual(received["headers"][paths.TOKEN_HEADER], self.token)
        self.assertEqual(json.loads(base64.urlsafe_b64decode(received["headers"][context_header()])),
                         self.job.tctx_for(self.job.unit)["reports"]["params"])
        self.assertNotIn("authorization", received["headers"])
        self.assertNotIn("x-secret-upstream", headers)

    def test_wrong_identity_scope_or_row_does_not_reach_gateway(self):
        for tok, method, target, status in (
            (self.signed(uid=self.uid + 1), "GET", "/reports/reports", 403),
            (self.signed(sub=tokens.sub_prefix() + "outsider"), "GET", "/reports/reports", 403),
            (self.signed(req_wl="other.service"), "GET", "/reports/reports", 403),
            (self.signed(scope="", tctx={}, drev={}), "GET", "/reports/reports", 403),
            (self.mint.mint_for(self.job, self.job.test_unit), "POST", "/reports/publish", 403),
            (self.token, "POST", "/reports/report", 403),
            (self.token, "POST", "/reports/reports", 404),
            (self.token, "GET", "/reports/reports-export", 404),
            (self.token, "GET", "/reports/reports/%2e%2e/publish", 400),
            (self.signed(exp=0), "GET", "/reports/reports", 401),
            (self.signed(aud="unrelated"), "GET", "/reports/reports", 401),
            (self.signed(tctx={}), "GET", "/reports/reports", 401),
        ):
            with self.subTest(method=method, target=target, status=status):
                self.assertEqual(self.request(tok, target, method)[0], status)
        self.assertEqual(self.up.seen, [])

    def test_revoked_class_grant_and_stale_or_removed_door(self):
        self.jobs["reporter"] = reporter(rows=["reports-read"])
        self.jobs["reporter"].uid = self.uid
        self.assertEqual(self.request(path="/reports/publish", method="POST")[0], 403)
        self.jobs["reporter"] = reporter(params={"changed": True})
        self.jobs["reporter"].uid = self.uid
        self.assertEqual(self.request()[0], 403)
        self.jobs["reporter"] = self.job
        self.catalog["reports"] = reports_door({"type": "bearer", "credential": "new-seal"})
        self.assertEqual(self.request()[0], 403)
        self.catalog.clear()
        self.assertEqual(self.request()[0], 404)
        self.assertEqual(self.up.seen, [])

    def test_pass_header_required_and_unambiguous(self):
        self.assertEqual(gate_request(self.gate, "GET", "/reports/reports")[0], 401)
        self.assertEqual(self.request(headers={paths.TOKEN_HEADER: self.token})[0], 401)
        self.assertEqual(self.request(headers={"Connection": paths.TOKEN_HEADER})[0], 401)
        self.assertEqual(self.up.seen, [])

    def test_approval_parks_and_replay_binds_target_headers_body_and_caller(self):
        tok = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        seen = {}

        def decisions(row, caller, digest, *, approval, summary):
            self.assertEqual(row, ("reports-delete", "touch"))
            self.assertEqual(caller, doors.subject())
            self.assertEqual(summary, "POST /reports/report")
            if approval is None:
                seen["digest"] = digest
                return {"verdict": "needs_touch", "request": "test-approval", "link": "https://example.invalid/approve"}
            if approval == "test-approval" and seen.get("digest") == digest:
                del seen["digest"]
                return {"verdict": "allow"}
            raise door_wire.ProtocolError("denied")

        with patch.object(door_wire, "decide", side_effect=decisions):
            path = "/reports/report?name=first"
            headers = {"Content-Type": "application/json", "If-Match": '"3"'}
            status, _, response = self.request(tok, path, "POST", body=b'{}', headers=headers)
            self.assertEqual(status, 423)
            self.assertEqual(json.loads(response)["request"], "test-approval")
            self.assertEqual(self.up.seen, [])
            headers[APPROVAL_HEADER] = "test-approval"
            self.assertEqual(self.request(tok, path + "x", "POST", body=b'{}', headers=headers)[0], 403)
            self.assertEqual(self.request(tok, path, "POST", body=b'[]', headers=headers)[0], 403)
            self.assertEqual(self.request(tok, path, "POST", body=b'{}', headers={**headers, "If-Match": '"4"'})[0], 403)
            self.assertEqual(self.up.seen, [])
            self.assertEqual(self.request(tok, path, "POST", body=b'{}', headers=headers)[0], 200)
            self.assertNotIn(APPROVAL_HEADER.lower(), self.up.seen[0]["headers"])
            self.assertEqual(self.request(tok, path, "POST", body=b'{}', headers=headers)[0], 403)
            self.assertEqual(len(self.up.seen), 1)

    def test_blocks_unexpected_gateway_listener_before_sending_pass(self):
        self.gate.agw_uid = self.uid + 1
        self.assertEqual(self.request()[0], 502)
        self.assertEqual(self.up.seen, [])
