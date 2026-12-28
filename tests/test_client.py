import io
import os
import re
import socketserver
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from item17_client import gw
from common import doors, paths
from tests.test_mint import reports_door
from tools import door as session, gw as command


class ClientTests(unittest.TestCase):
    def test_door_target_keeps_query_and_sends_the_callers_headers(self):
        seen = []

        class Bridge(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization"), self.headers.get("Accept")))
                self.send_response(200)
                self.send_header(gw.HOP_HEADER, "upstream")
                self.end_headers()
                self.wfile.write(b"monthly report")

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Bridge) as server:
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            with patch.dict(os.environ, {gw.ENV: f"http://127.0.0.1:{server.server_port}"}):
                status, _, body = gw.request("reports", "GET", "/latest?month=1",
                                             headers={"Authorization": "Bearer example", "Accept": "text/plain"})
            thread.join(timeout=2)
        self.assertEqual((status, body), (200, b"monthly report"))
        self.assertEqual(seen, [("/reports/latest?month=1", "Bearer example", "text/plain")])

    def test_local_refusal_is_not_an_upstream_reply_or_retried(self):
        class Bridge(BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(429)
                self.end_headers()
                self.wfile.write(b'{"error":"busy", "hop":"gate"}')

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Bridge) as server:
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            with patch.dict(os.environ, {gw.ENV: f"http://127.0.0.1:{server.server_port}"}), self.assertRaises(gw.Refused) as err:
                gw.request("reports", "POST", "/update", body=b"{}", timeout=1)
            thread.join(timeout=2)
        self.assertEqual((err.exception.status, err.exception.hop), (429, "gate"))

    def test_command_sends_a_large_body_only_to_a_door_that_allows_it(self):
        ordinary = reports_door()
        larger = doors.parse(dict(ordinary.doc, max_body_bytes=doors.MAX_BODY + 1))
        sent = []

        def run(door, size):
            stdin = SimpleNamespace(isatty=lambda: False, buffer=io.BytesIO(b"x" * size))
            stdout = io.TextIOWrapper(io.BytesIO())
            with patch.object(doors, "load", side_effect=[door]), patch("sys.stdin", stdin), \
                    patch.object(gw, "request", side_effect=lambda *a, body, **k: sent.append(len(body)) or (200, {}, b"")), \
                    redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                return command.main(["reports", "POST", "/publish"])

        self.assertEqual(run(larger, doors.MAX_BODY + 1), 0)
        self.assertEqual(sent, [doors.MAX_BODY + 1])
        for door, size in ((larger, doors.MAX_BODY + 2), (ordinary, gw.MAX_BODY + 1), (OSError(), gw.MAX_BODY + 1)):
            with self.subTest(size=size), self.assertRaises(SystemExit):
                run(door, size)
        self.assertEqual(len(sent), 1)


class SessionCommandTests(unittest.TestCase):
    def setUp(self):
        seen = self.seen = []

        class Gate(BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                seen.append((self.command, self.path, self.headers.get("Content-Type"), len(body)))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            do_GET = do_POST = answer

            def log_message(self, *args):
                pass

        path = self.enterContext(tempfile.TemporaryDirectory()) + "/gate.sock"
        server = self.enterContext(socketserver.ThreadingUnixStreamServer(path, Gate))
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(server.shutdown)
        self.enterContext(patch.object(paths, "GATE_SOCKET", path))
        self.enterContext(patch.object(session, "door_pass", return_value="pass"))

    def run_door(self, *argv, size=0, door=None):
        stdin = SimpleNamespace(isatty=lambda: False, buffer=io.BytesIO(b"x" * size))
        stdout, stderr = io.TextIOWrapper(io.BytesIO()), io.StringIO()
        with patch.object(doors, "load", side_effect=[door or OSError()]), patch("sys.stdin", stdin), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = session.main(list(argv))
        return code, stderr.getvalue(), stdout.buffer.getvalue()

    def test_plain_call_sends_json_and_reports_the_status(self):
        self.assertEqual(self.run_door("reports", "GET", "/latest"), (0, "HTTP 200\n", b"ok"))
        self.assertEqual(self.run_door("reports", "POST", "/publish", size=session.BODY_MAX), (0, "HTTP 200\n", b"ok"))
        self.assertEqual(self.seen, [("GET", "/reports/latest", None, 0),
                                     ("POST", "/reports/publish", "application/json", session.BODY_MAX)])

    def test_large_body_and_its_content_type_go_only_to_a_door_that_allows_it(self):
        ordinary = reports_door()
        larger = doors.parse(dict(ordinary.doc, max_body_bytes=doors.MAX_BODY + 1))
        kind = "multipart/form-data; boundary=example"
        call = ("--content-type", kind, "reports", "POST", "/publish")
        self.assertEqual(self.run_door(*call, size=doors.MAX_BODY + 1, door=larger)[0], 0)
        self.assertEqual(self.seen, [("POST", "/reports/publish", kind, doors.MAX_BODY + 1)])
        for door, size, limit in ((larger, doors.MAX_BODY + 2, 16), (ordinary, session.BODY_MAX + 1, 1),
                                  (None, session.BODY_MAX + 1, 1)):
            with self.subTest(size=size, limit=limit):
                self.assertEqual(self.run_door(*call, size=size, door=door)[:2], (1, f"HTTP 0\nbody over {limit} MiB\n"))
        self.assertEqual(len(self.seen), 1)


class HeaderTests(unittest.TestCase):
    """Both clients against one gate socket that keeps the exact bytes of every request."""

    def setUp(self):
        seen = self.seen = []

        class Gate(socketserver.StreamRequestHandler):
            def handle(self):
                head = b""
                while not head.endswith(b"\r\n\r\n"):
                    line = self.rfile.readline()
                    if not line:
                        break
                    head += line
                length = re.search(rb"(?i)\r\ncontent-length: (\d+)", head)
                seen.append(head + self.rfile.read(int(length[1]) if length else 0))
                self.wfile.write(f"HTTP/1.1 200 OK\r\n{gw.HOP_HEADER}: upstream\r\n"
                                 "Content-Length: 2\r\n\r\nok".encode())

        folder = self.enterContext(tempfile.TemporaryDirectory())
        Path(folder, "run-token").write_text("pass")
        path = folder + "/gate.sock"
        server = self.enterContext(socketserver.ThreadingUnixStreamServer(path, Gate))
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(server.shutdown)
        self.enterContext(patch.dict(os.environ, {gw.ENV: "", gw.GATE: path, "CREDENTIALS_DIRECTORY": folder}))
        self.enterContext(patch.object(paths, "GATE_SOCKET", path))
        self.door_pass = self.enterContext(patch.object(session, "door_pass", return_value="pass"))

    def run_command(self, client, *argv, body=b""):
        stdin = SimpleNamespace(isatty=lambda: False, buffer=io.BytesIO(body))
        stdout, stderr = io.TextIOWrapper(io.BytesIO()), io.StringIO()
        with patch("sys.stdin", stdin), redirect_stdout(stdout), redirect_stderr(stderr):
            return client.main(list(argv)), stderr.getvalue()

    def test_calls_without_extra_headers_send_the_same_bytes_as_before(self):
        for client in (command, session):
            self.run_command(client, "reports", "GET", "/latest")
            self.run_command(client, "reports", "POST", "/publish", body=b"{}")
        get = b"GET /reports/latest HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\n"
        post = (b"POST /reports/publish HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\n"
                b"Content-Length: 2\r\n")
        job = f"Connection: close\r\n{gw.TOKEN_HEADER}: pass\r\n\r\n".encode()
        operator = f"{paths.TOKEN_HEADER}: pass\r\nAccept: application/json\r\n".encode()
        kind = b"Content-Type: application/json\r\n"
        self.assertEqual(self.seen, [get + job, post + kind + job + b"{}",
                                     get + operator + b"\r\n", post + operator + kind + b"\r\n{}"])

    def test_given_headers_reach_the_gate_and_replace_the_commands_own(self):
        for client in (command, session):
            with self.subTest(client=client.__name__):
                self.seen.clear()
                code, _ = self.run_command(client, "--header", "X-Example: one: two", "--header", "Accept: text/plain",
                                           "--header", "Content-Type: text/csv", "reports", "POST", "/publish",
                                           body=b"a,b")
                self.assertEqual(code, 0)
                lines = self.seen[0].lower().split(b"\r\n")
                self.assertIn(b"x-example: one: two", lines)
                self.assertEqual([line for line in lines if line.startswith((b"accept:", b"content-type:"))],
                                 [b"accept: text/plain", b"content-type: text/csv"])

    def test_refused_headers_stop_the_call_before_anything_is_sent(self):
        shared = ["X-Item17-Approval: example", "x-item17-other: 1", "Host: example.com", "Content-Length: 1",
                  "Transfer-Encoding: chunked", "Connection: close", "Keep-Alive: 1", "Proxy-Connection: close",
                  "Proxy-Authorization: example", "Proxy-Authenticate: example", "TE: trailers", "Trailer: x",
                  "Upgrade: example", "X-Example: a\r\nX-Other: b", "X-Example: a\nb", "X-Example: a\x00b",
                  "X-Example: a\x7fb", "X-Example: caf\u00e9", "X-Exam\nple: a", "X-Example : a", ": a", "X-Example"]
        own = {command: [gw.TOKEN_HEADER, "X-I17-Other"], session: [paths.TOKEN_HEADER, f"X-{paths.PREFIX}-Other"]}
        for client, names in own.items():
            for header in shared + [f"{name}: example" for name in names]:
                with self.subTest(client=client.__name__, header=header):
                    code, error = self.run_command(client, "--header", header, "reports", "GET", "/latest")
                    self.assertEqual(code, 1)
                    self.assertIn("header", error)
            twice = ("--header", "X-Example: a", "--header", "x-example: b")
            self.assertEqual(self.run_command(client, *twice, "reports", "GET", "/latest")[0], 1)
        for name, value in (("Connection", "close"), ("X-Example", "a\r\nb")):
            with self.assertRaises(ValueError):
                gw.request("reports", "GET", "/latest", headers={name: value})
            with self.assertRaises(ValueError):
                session.call("reports", "GET", "/latest", extra={name: value})
        self.assertEqual(self.seen, [])
        self.door_pass.assert_not_called()
