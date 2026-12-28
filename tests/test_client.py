import io
import os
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
from common import doors
from tests.test_mint import reports_door
from tools import gw as command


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
