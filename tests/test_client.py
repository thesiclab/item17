import os
from pathlib import Path
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from item17_client import gw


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
