import base64
import http.client
import json
import os
import socket
import threading
import time
import tracemalloc
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from adapt import door_wire
from common import doors, paths, tokens
from gate import server
from gate.server import APPROVAL_HEADER, LARGE_BODIES, Gate, context_header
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

    def raise_limit(self, limit=doors.MAX_BODY_CEILING):
        self.catalog["reports"] = doors.parse(dict(self.door.doc, max_body_bytes=limit))

    def test_large_body_passes_only_where_the_door_file_allows_it(self):
        body = b"x" * (doors.MAX_BODY + 1)
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=body)[0], 413)
        self.assertEqual(self.up.seen, [])
        self.raise_limit(len(body))
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=body)[0], 200)
        self.assertTrue(self.up.seen.pop()["body"] == body)
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=body + b"x")[0], 413)
        self.assertEqual(self.up.seen, [])

    def test_large_upload_is_refused_without_a_pass_before_its_body_is_sent(self):
        self.raise_limit()
        head = f"POST /reports/publish HTTP/1.1\r\nHost: gate\r\nContent-Length: {doors.MAX_BODY + 1}\r\n\r\n"
        self.assertEqual(gate_request(self.gate, "POST", "/reports/publish", raw=head.encode())[0], 401)

    def start_upload(self, body, length):
        """Send `body` as (part of) an upload of `length` bytes and return the caller's open socket."""
        client, peer = socket.socketpair()

        def handle():
            with peer:
                self.gate.handle(peer)

        worker = threading.Thread(target=handle, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(client.close)
        client.settimeout(3)
        client.sendall((f"POST /reports/publish HTTP/1.1\r\nHost: gate\r\nContent-Length: {length}\r\n"
                        f"{paths.TOKEN_HEADER_NAME}: {self.token}\r\n\r\n").encode() + body)
        return client

    def test_large_uploads_at_once_are_capped_and_the_slot_returns(self):
        self.raise_limit()
        body = b"x" * (doors.MAX_BODY + 1)
        # All but one byte is far more than a socket buffers, so the gate is reading both bodies when this returns.
        held = [self.start_upload(body[:-1], len(body)) for _ in range(LARGE_BODIES)]
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=body)[0], 429)
        self.assertEqual(self.request()[0], 200)
        for client in held:
            client.sendall(b"x")
            with client.makefile("rb") as stream:
                self.assertEqual(parse_response(stream.read())[0], 200)
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=body)[0], 200)

    def test_large_upload_gets_through_while_earlier_callers_leave_their_answers_unread(self):
        self.raise_limit()
        body = b"x" * (doors.MAX_BODY + 1)
        self.up.routes["/reports/publish"] = (200, {}, b"y" * (8 * 1024 * 1024))
        waiting = [self.start_upload(body, len(body)) for _ in range(LARGE_BODIES)]
        for client in waiting:
            self.assertEqual(client.recv(8, socket.MSG_PEEK), b"HTTP/1.1")  # the answer is there and stays unread
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=body)[0], 200)

    def trickle(self, size, seconds):
        """Send a body of `size` one byte at a time for `seconds`, then return the response."""
        client, peer = socket.socketpair()

        def handle():
            with peer:
                self.gate.handle(peer)

        worker = threading.Thread(target=handle, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        with client, client.makefile("rb") as stream:
            client.settimeout(3)
            client.sendall((f"POST /reports/publish HTTP/1.1\r\nHost: gate\r\nContent-Length: {size}\r\n"
                            f"{paths.TOKEN_HEADER_NAME}: {self.token}\r\n\r\n").encode())
            end = time.monotonic() + seconds
            for _ in range(size):
                if time.monotonic() >= end:
                    break
                client.sendall(b"x")
                time.sleep(0.05)
            return parse_response(stream.read())

    def test_large_upload_has_an_overall_time_limit_and_its_place_returns(self):
        self.raise_limit()
        size = doors.MAX_BODY + 1
        with patch.object(server, "LARGE_SECONDS", 0.3), ThreadPoolExecutor(LARGE_BODIES) as pool:
            slow = [pool.submit(self.trickle, size, 0.6) for _ in range(LARGE_BODIES)]
            self.assertEqual([f.result()[0] for f in slow], [408] * LARGE_BODIES)
        self.assertEqual(self.up.seen, [])
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=b"x" * size)[0], 200)

    def test_place_of_a_late_upload_is_free_while_its_sender_continues(self):
        self.raise_limit()
        size = doors.MAX_BODY + 1
        with ThreadPoolExecutor(LARGE_BODIES) as pool:
            with patch.object(server, "LARGE_SECONDS", 0.3):
                slow = [pool.submit(self.trickle, size, 2) for _ in range(LARGE_BODIES)]
                time.sleep(0.8)
            self.assertEqual(self.request(path="/reports/publish", method="POST", body=b"x" * size)[0], 200)
            self.assertFalse(any(f.done() for f in slow))
            self.assertEqual([f.result()[0] for f in slow], [408] * LARGE_BODIES)

    def test_ordinary_body_has_no_overall_time_limit(self):
        with patch.object(server, "LARGE_SECONDS", 0.1):
            self.assertEqual(self.trickle(8, 3)[0], 200)

    def test_large_upload_gets_the_answer_when_the_door_files_are_broken(self):
        body = b"x" * (doors.MAX_BODY + 1)
        for error in (doors.DoorError("invalid"), PermissionError("not root-owned")):
            with self.subTest(error=type(error)), patch.object(self.gate, "catalog", side_effect=error):
                self.assertEqual(self.request(path="/reports/publish", method="POST", body=body)[0], 503)

    def test_door_or_grant_removed_during_a_large_upload_denies_it(self):
        self.raise_limit()
        body = b"x" * (doors.MAX_BODY + 1)
        narrowed = reporter(rows=["reports-read"])
        narrowed.uid = self.uid
        for name, before, after, status in (
            ("catalog", self.catalog, {}, 404),
            ("index", self.index(), ManifestIndex({narrowed.job_class: narrowed}), 403),
        ):
            # The gate reads both again after the body arrived.
            with self.subTest(changed=name), patch.object(self.gate, name, Mock(side_effect=[before, after])):
                self.assertEqual(self.request(path="/reports/publish", method="POST", body=body)[0], status)
        self.assertEqual(self.up.seen, [])

    def test_approval_covers_the_whole_large_body(self):
        self.raise_limit()
        tok = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        body = b"x" * (doors.MAX_BODY + 1)
        approved = []

        def decisions(row, caller, digest, *, approval, summary):
            if approval is None:
                approved.append(digest)
                return {"verdict": "needs_touch", "request": "test-approval", "link": "https://example.invalid/approve"}
            if digest in approved:
                return {"verdict": "allow"}
            raise door_wire.ProtocolError("denied")

        with patch.object(door_wire, "decide", side_effect=decisions):
            replay = {APPROVAL_HEADER: "test-approval"}
            self.assertEqual(self.request(tok, "/reports/report", "POST", body=body)[0], 423)
            self.assertEqual(self.request(tok, "/reports/report", "POST", body=body[:-1] + b"y", headers=replay)[0], 403)
            self.assertEqual(self.up.seen, [])
            self.assertEqual(self.request(tok, "/reports/report", "POST", body=body, headers=replay)[0], 200)

    def set_rules(self, row_id, rules, **changes):
        doc = json.loads(json.dumps(dict(self.door.doc, **changes)))
        next(row for row in doc["rows"] if row["id"] == row_id)["rules"] = rules
        self.catalog["reports"] = doors.parse(doc)
        self.token = self.mint.mint_for(self.job, self.job.unit)

    def test_rules_refuse_before_approval_and_the_upstream(self):
        self.set_rules("reports-delete", {"body": {"json": {"fields": {"id": {"int": [1, 9]}}}}})
        tok = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        kind = {"Content-Type": "application/json"}
        waiting = {"verdict": "needs_touch", "request": "test-approval", "link": "https://example.invalid/approve"}
        with patch.object(door_wire, "decide", return_value=waiting) as decide:
            for path, body, headers in (("/reports/report", b'{"id": 10}', kind), ("/reports/report", b"", {}),
                                        ("/reports/report?x=1", b'{"id": 1}', kind)):
                with self.subTest(path=path, body=body):
                    status, _, answer = self.request(tok, path, "POST", body=body, headers=headers)
                    self.assertEqual(status, 403)
                    self.assertIn("reports-delete", json.loads(answer)["error"])
            decide.assert_not_called()
            self.assertEqual(self.request(tok, "/reports/report", "POST", body=b'{"id": 1}', headers=kind)[0], 423)
            decide.assert_called_once()
        self.assertEqual(self.up.seen, [])

    def test_rules_pass_on_the_checked_bytes_and_only_listed_headers(self):
        self.set_rules("reports-publish", {
            "query": {"q": {"text": 9}}, "headers": {"x-version": {"in": ["2"]}},
            "body": {"json": {"fields": {"n": {"any": True}}}}})
        body = b'{ "n" :\t[1.50, "\\u00e9"]}\n'
        headers = {"Content-Type": "application/json", "X-Version": "2", "X-Other": "dropped"}
        path = "/reports/publish?q=a%20b"
        self.assertEqual(self.request(path=path, method="POST", body=body, headers=headers)[0], 200)
        sent = self.up.seen.pop()
        self.assertEqual((sent["path"], sent["body"], sent["headers"]["x-version"]), (path, body, "2"))
        self.assertNotIn("x-other", sent["headers"])
        for wrong in ({"X-Version": "3"}, {"Connection": "x-version"}):
            with self.subTest(wrong=wrong):
                self.assertEqual(self.request(path=path, method="POST", body=body, headers=headers | wrong)[0], 403)
        self.assertEqual(self.up.seen, [])

    def test_job_rules_and_door_rules_must_both_accept(self):
        self.set_rules("reports-publish", {"body": {"json": {"fields": {
            "to": {"match": "[a-f]{1,3}"}, "text": {"text": 9}, "in": {"fields": {"n": {"text": 9}}, "optional": True}}}}})

        def send(text, to="abc", **more):
            body = json.dumps({"to": to, "text": text, **more}).encode()
            status, _, answer = self.request(path="/reports/publish", method="POST", body=body,
                                             headers={"Content-Type": "application/json"})
            return status, answer

        def rules(fields):
            self.job.routes["reports"]["rules"] = {"reports-publish": {"body": {"json": {"fields": fields}}}}

        self.assertEqual(send("other")[0], 200)
        with patch.object(door_wire, "decide", return_value={"verdict": "allow"}) as decide:
            rules({"text": {"in": ["on it", "nice"]}, "to": {"match": "[a-z]{2}"}})  # the same pass, issued before
            self.assertEqual(send("on it", "ab")[0], 200)
            decide.reset_mock()
            self.up.seen.clear()
            for text, to, by_job in (("other", "ab", True), ("on it", "abc", True), ("on it", "xy", False)):
                with self.subTest(text=text, to=to):
                    status, answer = send(text, to)
                    self.assertEqual((status, b"job rules" in answer), (403, by_job))
            rules({"text": {"in": ["nice"]}})
            self.assertEqual(send("on it")[0], 403)
            rules({"in": {"fields": {}}})
            self.assertEqual(send("nice")[0], 403)
            rules({"gone": {"text": 1}})
            self.assertIn(b"do not fit the door", send("nice")[1])
            decide.assert_not_called()
            self.assertEqual(self.up.seen, [])
            rules({"in": {"fields": {}}})
            self.assertEqual(send("nice", **{"in": {"n": "x"}})[0], 200)

    def test_large_upload_needs_a_row_whose_rules_allow_its_size(self):
        size = doors.MAX_BODY + 1
        self.set_rules("reports-publish", {"body": "any", "max_bytes": size}, max_body_bytes=doors.MAX_BODY_CEILING)
        self.assertEqual(self.request(path="/reports/publish", method="POST", body=b"x" * size)[0], 200)
        self.up.seen.clear()
        head = (f"POST /reports/publish HTTP/1.1\r\nHost: gate\r\nContent-Length: {size + 1}\r\n"
                f"{paths.TOKEN_HEADER_NAME}: {self.token}\r\n\r\n")
        # Refused on the head alone: the body is never sent.
        self.assertEqual(gate_request(self.gate, "POST", "", raw=head.encode())[0], 413)
        self.assertEqual(self.up.seen, [])

    def answer(self, size, *, length):
        """Let the upstream answer `size` bytes from one small block, with or without a Content-Length."""
        def respond(h, _):
            h.send_response(200)
            h.send_header(*(("Content-Length", str(size)) if length else ("Transfer-Encoding", "chunked")))
            h.end_headers()
            block, left = b"y" * 65536, size
            try:
                while left:
                    part = block[:left]
                    h.wfile.write(part if length else b"%x\r\n%s\r\n" % (len(part), part))
                    left -= len(part)
                if not length:
                    h.wfile.write(b"0\r\n\r\n")
            except OSError:
                h.close_connection = True  # the gate stopped reading
        self.up.routes["/reports/reports"] = respond

    def fetch(self):
        """(status, bytes received) of one answer, read piece by piece; raises when it was cut off."""
        client, peer = socket.socketpair()

        def handle():
            with peer:
                self.gate.handle(peer)

        worker = threading.Thread(target=handle, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        with client:
            client.settimeout(10)
            client.sendall(f"GET /reports/reports HTTP/1.1\r\n{paths.TOKEN_HEADER_NAME}: {self.token}\r\n\r\n".encode())
            response = http.client.HTTPResponse(client)
            response.begin()
            size, got = response.length, 0
            while chunk := response.read1(65536):
                got += len(chunk)
            if size is not None and got < size:
                raise http.client.IncompleteRead(b"")
            return response.status, got

    def test_larger_answer_passes_only_where_the_door_file_allows_it(self):
        size = doors.MAX_BODY + 1
        for length in (True, False):
            with self.subTest(length=length):
                self.catalog["reports"] = self.door
                self.answer(size, length=length)
                self.assertEqual(self.fetch()[0], 502)
                self.catalog["reports"] = doors.parse(dict(self.door.doc, max_answer_bytes=size))
                self.assertEqual(self.fetch(), (200, size))
                self.answer(size + 1, length=length)
                if length:
                    self.assertEqual(self.fetch()[0], 502)
                else:  # its size shows only on the way, so it is cut off where the caller can tell
                    with self.assertRaises(http.client.IncompleteRead):
                        self.fetch()

    def test_larger_answers_at_once_are_not_held_in_memory(self):
        size = 2 * doors.MAX_BODY
        self.catalog["reports"] = doors.parse(dict(self.door.doc, max_answer_bytes=size))
        self.answer(size, length=True)
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        with ThreadPoolExecutor(4) as pool:
            answers = [f.result() for f in [pool.submit(self.fetch) for _ in range(4)]]
        self.assertEqual(answers, [(200, size)] * 4)
        self.assertLess(tracemalloc.get_traced_memory()[1], 4 * 1024 * 1024)

    def share_path(self, **make):
        """Two tiers on one path: reports-look is free, reports-make needs a touch. A job may only look."""
        doc = json.loads(json.dumps(self.door.doc))
        base = {"methods": ["POST"], "path": {"exact": "/mcp"}}
        doc["rows"] += [
            {**base, "id": "reports-look", "tier": "free",
             "rules": {"max_bytes": 200, "body": {"mcp": {"handshake": True, "tools": ["look"]}}}},
            {**base, "id": "reports-make", "tier": "touch", "users": ["session"], "rules": {
                "max_bytes": 400,
                "body": {"mcp": {"tools": ["make"], "arguments": {"make": {"fields": {"n": {"any": True}}}}}}, **make}}]
        self.catalog["reports"] = doors.parse(doc)
        self.token = self.mint.mint_for(self.job, self.job.unit)
        return self.mint.handle_request(self.uid, {"op": "issue"})["token"]

    def call(self, token, tool, arguments=None, **headers):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments or {}}}).encode()
        headers = {"Content-Type": "application/json", **{k.replace("_", "-"): v for k, v in headers.items()}}
        return self.request(token, "/reports/mcp", "POST", body=body, headers=headers), body

    def test_the_body_picks_the_row_and_its_tier(self):
        session = self.share_path()
        waiting = {"verdict": "needs_touch", "request": "test-approval", "link": "https://example.invalid/approve"}

        def decisions(row, *args, **kwargs):
            return {"verdict": "allow"} if row[1] == "free" else waiting

        with patch.object(door_wire, "decide", side_effect=decisions) as decide:
            (status, _, _), body = self.call(session, "look")
            self.assertEqual((status, self.up.seen.pop()["body"]), (200, body))
            self.assertEqual(self.call(session, "make", {"n": 1})[0][0], 423)
            self.assertEqual([c.args[0] for c in decide.call_args_list],
                             [("reports-look", "free"), ("reports-make", "touch")])
            decide.reset_mock()
            for token, tool, arguments, want in (
                (session, "drop", {}, 403), (session, "make", {"x": 1}, 403), (session, "look", {"n": "x" * 200}, 413),
                (session, "make", {"n": "x" * 400}, 413), (self.token, "make", {"n": 1}, 403),
            ):
                with self.subTest(tool=tool, want=want):
                    self.assertEqual(self.call(token, tool, arguments)[0][0], want)
            self.assertEqual(self.request(session, "/reports/mcp", "POST")[0], 400)
            decide.assert_not_called()
        self.assertEqual(self.up.seen, [])
        self.assertEqual(self.call(self.token, "look")[0][0], 200)

    def approvals(self):
        """A stand-in for the approval service: the first request waits, and one approval covers its digest."""
        asked = []

        def decide(row, caller, digest, *, approval=None, summary=None, **card):
            if approval is None:
                asked.append((digest, card))
                return {"verdict": "needs_touch", "request": "test-approval", "link": "https://example.invalid/approve"}
            if digest == asked[-1][0]:
                return {"verdict": "allow"}
            raise door_wire.ProtocolError("denied")

        self.enterContext(patch.object(door_wire, "decide", side_effect=decide))
        return asked

    def test_approval_of_a_call_fits_the_same_call_sent_again_and_nothing_else(self):
        session = self.share_path()
        self.approvals()

        def send(n='{"x": 1}', *, call='"id": 1', meta="{}", tool="make", url="/reports/mcp", **headers):
            body = (f'{{"jsonrpc": "2.0", {call}, "method": "tools/call", '
                    f'"params": {{"name": "{tool}", "_meta": {meta}, "arguments": {{"n": {n}}}}}}}').encode()
            sent = {"Content-Type": "application/json", "Mcp-Session-Id": "one", "MCP-Protocol-Version": "1",
                    **{k.replace("_", "-"): v for k, v in headers.items()}}
            return self.request(session, url, "POST", body=body, headers=sent)[0], body

        self.assertEqual(send()[0], 423)
        approved = {APPROVAL_HEADER.replace("-", "_"): "test-approval"}
        for change in ({"n": '{"x": 2}'}, {"n": '{"x": 1.0}'}, {"n": '{"x": "1"}'}, {"n": '{"x": 1, "id": 2}'},
                       {"n": '{"x": 1, "_meta": {}}'}, {"tool": "drop"}, {"If_Match": '"4"'},
                       {"MCP_Protocol_Version": "2"}, {"Mcp_Name": "make"}):
            with self.subTest(change=change):
                self.assertEqual(send(**change, **approved)[0], 403)
        self.assertEqual(self.up.seen, [])
        status, body = send(call='"id": "again"', meta='{"progressToken": 7}', Mcp_Session_Id="two", **approved)
        self.assertEqual((status, self.up.seen.pop()["body"]), (200, body))

    def test_approval_covers_the_answer_to_a_question(self):
        rules = {"body": {"mcp": {"tools": ["make"], "answers": True}}}
        session = self.share_path(**rules)
        asked = self.approvals()

        def send(tool="make", call=1, approved=False, **answer):
            body = json.dumps({"jsonrpc": "2.0", "id": call, "method": "tools/call",
                               "params": {"name": tool, "arguments": {"n": 1}, **answer}}).encode()
            headers = {"Content-Type": "application/json", **({APPROVAL_HEADER: "test-approval"} if approved else {})}
            return self.request(session, "/reports/mcp", "POST", body=body, headers=headers)[0]

        yes, no = ({"q": {"action": action}} for action in ("accept", "decline"))
        self.assertEqual(send("look", inputResponses=yes), 403)  # this row has no opt-in
        self.assertEqual(asked, [])
        self.assertEqual(send(), 423)
        self.assertEqual(send(approved=True, inputResponses=yes, requestState="s"), 403)
        self.assertEqual(send(inputResponses=yes, requestState="s"), 423)
        self.assertEqual([card for _, card in asked], [{"calls": ["make"]}, {
            "calls": ["make"], "shown": ["answers to a question from the service, not shown"]}])
        for change in ({}, {"inputResponses": no, "requestState": "s"}, {"inputResponses": yes, "requestState": "t"},
                       {"inputResponses": yes}):
            with self.subTest(change=change):
                self.assertEqual(send(call=2, approved=True, **change), 403)
        self.assertEqual(self.up.seen, [])
        self.assertEqual(send(call=2, approved=True, inputResponses=yes, requestState="s"), 200)

    def test_approval_of_an_rpc_call_leaves_out_only_the_id(self):
        self.set_rules("reports-delete", {"body": {"rpc": {"methods": ["get", "drop"]}}})
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        asked = self.approvals()

        def send(message, **headers):
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "drop", **message}).encode()
            return self.request(session, "/reports/report", "POST", body=body,
                                headers={"Content-Type": "application/json", **headers})[0]

        self.assertEqual(send({"params": {"_meta": 1}}), 423)
        self.assertEqual(asked[0][1], {"calls": ["drop"]})
        for change in ({"params": {"_meta": 2}}, {}, {"method": "get", "params": {"_meta": 1}}):
            with self.subTest(change=change):
                self.assertEqual(send({"id": 2, **change}, **{APPROVAL_HEADER: "test-approval"}), 403)
        self.assertEqual(send({"id": 2, "params": {"_meta": 1}}, **{APPROVAL_HEADER: "test-approval"}), 200)

    def test_card_gets_the_call_and_the_shown_fields(self):
        asked = self.approvals()
        self.call(self.share_path(), "make", {"n": "Week 3"})
        self.call(self.share_path(show=["n"]), "make", {"n": "Week 3"})
        self.set_rules("reports-delete", {"body": {"json": {"any": True}}})
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        self.request(session, "/reports/report", "POST", body=b'{"n": 1}', headers={"Content-Type": "application/json"})
        self.assertEqual([card for _, card in asked],
                         [{"calls": ["make"]}, {"calls": ["make"], "shown": ['n = "Week 3"']}, {}])

    def test_card_gets_the_path_only_when_the_row_declares_more_than_one(self):
        doc = json.loads(json.dumps(self.door.doc))
        doc["rows"] = [{"id": f"reports-{i}", "methods": ["POST"], "path": path, "tier": tier, **more}
                       for i, (path, tier, more) in enumerate((
                           ({"prefix": "/"}, "window", {}), ({"prefix": "/a", "contains": ["secret"]}, "touch", {}),
                           ({"pattern": "/sites/*/stats"}, "touch", {"rules": {"query": "any"}}),
                           ({"exact": "/one"}, "touch", {})))]
        doc["users"] = ["session"]
        self.catalog["reports"] = doors.parse(doc)
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]
        asked = self.approvals()
        for path in ("/a/7", "/a/secret?x=1", "/sites/7/stats?x=1", "/one?x=1"):
            self.assertEqual(self.request(session, "/reports" + path, "POST")[0], 423)
        self.assertEqual([card for _, card in asked], [
            {"shown": ['Path of this request: "/a/7"']},
            {"shown": ['Path of this request: "/a/secret", with a query, not shown']},
            {"shown": ['Path of this request: "/sites/7/stats", with a query, not shown']}, {}])

    def test_mcp_session_headers_pass_both_ways_only_on_mcp_rows(self):
        self.share_path()
        answer = {"Mcp-Session-Id": "session-2", "X-Other": "dropped"}
        self.up.routes["/reports"] = (200, answer, b"{}")
        (status, headers, _), _ = self.call(self.token, "look", Mcp_Session_Id="session-1",
                                            MCP_Protocol_Version="2025-06-18", X_Other="dropped")
        self.assertEqual((status, headers["mcp-session-id"]), (200, "session-2"))
        self.assertNotIn("x-other", headers)
        sent = self.up.seen.pop()["headers"]
        self.assertEqual((sent["mcp-session-id"], sent["mcp-protocol-version"]), ("session-1", "2025-06-18"))
        self.assertNotIn("x-other", sent)
        _, headers, _ = self.request(path="/reports/publish", method="POST", headers={"Mcp-Session-Id": "session-1"})
        self.assertNotIn("mcp-session-id", headers)
        self.assertNotIn("mcp-session-id", self.up.seen.pop()["headers"])

    def test_a_stricter_row_is_never_replaced_by_the_free_one(self):
        doc = json.loads(json.dumps(self.door.doc))
        doc["rows"].append({"id": "reports-private", "methods": ["GET"], "tier": "window",
                            "path": {"prefix": "/reports", "contains": ["secret"]}})
        self.catalog["reports"] = doors.parse(doc)
        waiting = {"verdict": "needs_window", "request": "test-approval", "link": "https://example.invalid/approve"}
        with patch.object(door_wire, "decide", return_value=waiting) as decide:
            token = self.mint.mint_for(self.job, self.job.unit)
            self.assertEqual(self.request(token, "/reports/reports/Secrets")[0], 423)
            self.assertEqual(decide.call_args.args[0], ("reports-private", "window"))
            # A job that was granted the free row only.
            self.jobs["reporter"] = only_free = reporter(rows=["reports-read"])
            only_free.uid = self.uid
            decide.reset_mock()
            token = self.mint.mint_for(only_free, only_free.unit)
            self.assertEqual(self.request(token, "/reports/reports/secret")[0], 403)
            decide.assert_not_called()
        self.assertEqual(self.up.seen, [])
        self.assertEqual(self.request(token, "/reports/reports/a?q=secret")[0], 200)

    def test_blocks_unexpected_gateway_listener_before_sending_pass(self):
        self.gate.agw_uid = self.uid + 1
        self.assertEqual(self.request()[0], 502)
        self.assertEqual(self.up.seen, [])
