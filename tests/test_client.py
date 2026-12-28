import io
import os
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
    def test_door_target_keeps_query_and_does_not_forward_user_tokens(self):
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
                                             headers={"Authorization": "Bearer reject", "Accept": "text/plain"})
            thread.join(timeout=2)
        self.assertEqual((status, body), (200, b"monthly report"))
        self.assertEqual(seen, [("/reports/latest?month=1", None, "text/plain")])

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
