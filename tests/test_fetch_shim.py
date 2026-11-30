"""Fetch shim (Finding B): resolve once, refuse unless every address is public, connect to the
validated IP, TLS with SNI = host, no redirects followed. Real TLS against a local test CA."""

import datetime
import json
import os
import socket
import ssl
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from adapt.fetch_shim import Fetcher, Refuse, serve
from tests.helpers import TmpDir, quiet_log

PUBLIC = "93.184.216.34"


def make_ca_and_leaf(d, host):
    """A test CA and a leaf for `host` that pass strict RFC 5280 checking (key usage, key identifiers): Python 3.13 and
    later turn on VERIFY_X509_STRICT in ssl.create_default_context(), which refuses a leaf without an Authority Key
    Identifier."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tbx test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    paths = {k: os.path.join(d, k) for k in ("ca.pem", "leaf.pem", "leaf.key")}
    with open(paths["ca.pem"], "wb") as f:
        f.write(ca.public_bytes(serialization.Encoding.PEM))
    with open(paths["leaf.pem"], "wb") as f:
        f.write(leaf.public_bytes(serialization.Encoding.PEM))
    with open(paths["leaf.key"], "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return paths


class HTTPSUpstream:
    def __init__(self, certfile, keyfile):
        self.seen = []
        self.sni = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/x")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"x" * 5000 if self.path == "/big" else b"hello"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        ctx.sni_callback = lambda sock, name, c: outer.sni.append(name)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestFetchShim(unittest.TestCase):
    def setUp(self):
        self.tmp = TmpDir()
        d = self.tmp.__enter__()
        self.paths = make_ca_and_leaf(d, "fetch.test")
        self.up = HTTPSUpstream(self.paths["leaf.pem"], self.paths["leaf.key"])
        self.connected = []
        self.answers = []

        def resolver(host):
            return self.answers.pop(0) if self.answers else [PUBLIC]

        def connect(ip, port, timeout):
            # stands in for routing: the validated public IP is served by the local upstream
            self.connected.append(ip)
            return socket.create_connection(("127.0.0.1", self.up.port), timeout=timeout)

        ctx = ssl.create_default_context(cafile=self.paths["ca.pem"])
        # what create_default_context() sets from Python 3.13 on, so every version checks the test certs the same way
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        self.f = Fetcher(resolver=resolver, connect=connect, ssl_context=ctx, max_response=1000, log=quiet_log())

    def tearDown(self):
        self.up.close()
        self.tmp.__exit__()

    def test_ok_connects_validated_ip_with_sni(self):
        st, hdrs, body = self.f.fetch("GET", "fetch.test", "/a?b=1")
        self.assertEqual((st, body), (200, b"hello"))
        self.assertEqual(self.connected, [PUBLIC])
        self.assertEqual(self.up.sni, ["fetch.test"])
        self.assertEqual(self.up.seen[-1]["headers"]["host"], "fetch.test")
        self.assertNotIn("x-tbx-token", self.up.seen[-1]["headers"])

    def test_rebinding_public_then_private(self):
        """First lookup public (allowed), second lookup private: refused, and no connection is made."""
        self.answers = [[PUBLIC], ["10.0.0.5"]]
        self.assertEqual(self.f.fetch("GET", "fetch.test", "/")[0], 200)
        with self.assertRaises(Refuse) as cm:
            self.f.fetch("GET", "fetch.test", "/")
        self.assertEqual(cm.exception.status, 403)
        self.assertEqual(self.connected, [PUBLIC])

    def test_any_private_answer_refused(self):
        for addrs in ([PUBLIC, "192.168.100.20"], ["127.0.0.1"], ["169.254.169.254"], ["100.101.1.1"],
                      ["::ffff:10.0.0.1"], ["fe80::1"], ["::1"], ["0.0.0.0"]):
            self.answers = [addrs]
            with self.assertRaises(Refuse, msg=addrs):
                self.f.fetch("GET", "fetch.test", "/")
        self.assertEqual(self.connected, [])

    def test_resolver_called_once_per_request(self):
        calls = []
        self.f.resolver = lambda h: calls.append(h) or [PUBLIC]
        self.f.fetch("GET", "fetch.test", "/")
        self.assertEqual(calls, ["fetch.test"])

    def test_wrong_certificate_name_refused(self):
        """SNI/cert check is against the host name: a cert for fetch.test does not pass for other.test."""
        self.answers = [[PUBLIC]]
        with self.assertRaises(Refuse) as cm:
            self.f.fetch("GET", "other.test", "/")
        self.assertEqual(cm.exception.status, 502)

    def test_redirect_not_followed(self):
        st, hdrs, _ = self.f.fetch("GET", "fetch.test", "/redirect")
        self.assertEqual(st, 302)
        self.assertIn(("location", "https://evil.example/x"), hdrs)
        self.assertEqual(len(self.up.seen), 1)

    def test_size_cap_and_bad_input(self):
        with self.assertRaises(Refuse):
            self.f.fetch("GET", "fetch.test", "/big")
        for host, path, method in [("10.0.0.1", "/", "GET"), ("FETCH.test.", "/", "GET"), ("fetch.test", "//x", "GET"),
                                   ("fetch.test", "/a/../b", "GET"), ("fetch.test", "/", "POST"), ("", "/", "GET")]:
            with self.assertRaises(Refuse, msg=(host, path, method)):
                self.f.fetch(method, host, path)

    def test_falls_back_to_ipv4_when_ipv6_has_no_route(self):
        """a host with AAAA and A records on a box without an IPv6 route. IPv4 is tried
        first; an address that cannot connect moves on to the next validated one."""
        v6 = "2600:9000:20e2:2600:0:9a02:a940:93a1"
        self.answers = [[v6, PUBLIC]]
        self.assertEqual(self.f.fetch("GET", "fetch.test", "/")[0], 200)
        self.assertEqual(self.connected, [PUBLIC])
        tried = []

        def v4_down(ip, port, timeout):
            tried.append(ip)
            if ip == "93.184.216.35":
                raise OSError(101, "Network is unreachable")
            return socket.create_connection(("127.0.0.1", self.up.port), timeout=timeout)

        self.f.connect = v4_down
        self.answers = [[v6, "93.184.216.35"]]
        self.assertEqual(self.f.fetch("GET", "fetch.test", "/")[0], 200)
        self.assertEqual(tried, ["93.184.216.35", v6])

    def test_every_address_down_is_502_and_tries_are_capped(self):
        tried = []

        def down(ip, port, timeout):
            tried.append(ip)
            raise OSError(101, "Network is unreachable")

        self.f.connect = down
        self.answers = [[f"2600:9000::{i}" for i in range(1, 9)] + ["93.184.216.40"]]
        with self.assertRaises(Refuse) as cm:
            self.f.fetch("GET", "fetch.test", "/")
        self.assertEqual((cm.exception.status, cm.exception.msg), (502, "connect failed: OSError"))
        self.assertEqual(tried[0], "93.184.216.40")
        self.assertEqual(len(tried), 4)

    def test_mixed_answer_with_a_private_address_never_connects(self):
        self.answers = [["2600:9000::1", PUBLIC, "fd00::5"]]
        with self.assertRaises(Refuse) as cm:
            self.f.fetch("GET", "fetch.test", "/")
        self.assertEqual(cm.exception.status, 403)
        self.assertEqual(self.connected, [])

    def test_query_brackets_pass_controls_do_not(self):
        """news.example.com's search feed sends c[]=news* unencoded: it passes; CR, LF, space, quotes,
        angle brackets, backslash, '#' and other controls never do."""
        st, _, _ = self.f.fetch("GET", "fetch.test", "/search/?f=rss&t=article&c[]=news*&l=25&s=start_time&sd=desc")
        self.assertEqual(st, 200)
        self.assertEqual(self.up.seen[-1]["path"], "/search/?f=rss&t=article&c[]=news*&l=25&s=start_time&sd=desc")
        for bad in ("/a\r\nHost: x", "/a b", "/a\nb", '/a"b', "/a<b>", "/a\\b", "/a#b", "/a\tb", "/a\x00", "/a\x7f",
                    "/café"):
            with self.assertRaises(Refuse, msg=repr(bad)):
                self.f.fetch("GET", "fetch.test", bad)

    def test_url_in_query_passes_path_traversal_does_not(self):
        self.assertEqual(self.f.fetch("GET", "fetch.test", "/r?u=https://example.com/a")[0], 200)
        for bad in ("//x", "/a//b?u=1", "/a/../b", "/a/..", "/a/../b?u=https://x"):
            with self.assertRaises(Refuse, msg=bad):
                self.f.fetch("GET", "fetch.test", bad)

    def test_http_server(self):
        srv = serve(0, self.f)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            r = urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/a",
                                                              headers={"x-tbx-fetch-host": "fetch.test"}), timeout=10)
            self.assertEqual(r.read(), b"hello")
            self.answers = [["10.1.2.3"]]
            try:
                urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/a",
                                                              headers={"x-tbx-fetch-host": "fetch.test"}), timeout=10)
                self.fail("private answer passed")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 403)
                self.assertEqual(json.loads(e.read())["hop"], "fetch-shim")
        finally:
            srv.shutdown()
            srv.server_close()


class TestDefaults(unittest.TestCase):
    def test_tls_context_verifies_and_says_hello_like_urllib(self):
        from adapt.fetch_shim import default_tls_context
        ctx = default_tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertTrue(ctx.post_handshake_auth)

    def test_user_agent_has_no_fetch_in_it(self):
        from adapt import fetch_shim
        self.assertNotIn("fetch", fetch_shim.USER_AGENT.lower())
        self.assertNotRegex(fetch_shim.USER_AGENT, r"[\r\n]")


if __name__ == "__main__":
    unittest.main()
