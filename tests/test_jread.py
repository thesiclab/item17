"""tbx-jread: unit-filtered journal reads. Policy, request validation, the journalctl argv,
and serve() over a real Unix socketpair (real SO_PEERCRED) with a fake journalctl."""

import json
import os
import pwd
import socket
import threading
import unittest

from jread import jread
from tests.helpers import TmpDir

ME = pwd.getpwuid(os.getuid()).pw_name


def write_policy(d, readers, mode=0o644):
    p = os.path.join(d, "jread.json")
    with open(p, "w") as f:
        json.dump({"readers": readers}, f)
    os.chmod(p, mode)
    return p


def fake_journalctl(d, body="line one\nline two\n", big=0):
    p = os.path.join(d, "journalctl")
    with open(p, "w") as f:
        f.write("#!/bin/sh\n")
        f.write(f'printf "%s\\n" "$@" > "{d}/argv"\n')
        if big:
            f.write(f"head -c {big} /dev/zero\n")
        else:
            f.write(f"printf '{body}'\n")
    os.chmod(p, 0o755)
    return p


def run_serve(policy, journalctl, request: bytes, **kw):
    """serve() on one end of a real socketpair, then shut the server end down as main() does (EOF to the client)."""
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    rc = {}

    def server():
        try:
            rc["rc"] = jread.serve(b, policy, journalctl, require_root_policy=False, **kw)
        finally:
            try:
                b.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    t = threading.Thread(target=server)
    t.start()
    a.sendall(request)
    a.shutdown(socket.SHUT_WR)
    a.settimeout(30)
    data = b""
    while True:
        c = a.recv(65536)
        if not c:
            break
        data += c
    t.join(30)
    b.close()
    a.close()
    return rc["rc"], data


class TestRequest(unittest.TestCase):
    def test_valid(self):
        r = jread.parse_request(b'{"units":["egress-proxy.service"],"since":"-24h"}')
        self.assertEqual(r["output"], "cat")
        r = jread.parse_request(b'{"units":["a.service"],"since":"2030-01-02 05:00:00","until":"2030-01-02 06:00",'
                                b'"output":"json","lines":400}')
        self.assertEqual(r["lines"], 400)

    def test_refusals(self):
        bad = [
            b"not json", b"[]", b'{"units":["x.service"]}',                      # no since
            b'{"units":[],"since":"-1h"}', b'{"units":"x.service","since":"-1h"}',
            b'{"units":["tbx-job-*.service"],"since":"-1h"}',                    # glob in a request
            b'{"units":["x.service --merge"],"since":"-1h"}', b'{"units":["-x.service"],"since":"-1h"}',
            b'{"units":["x"],"since":"-1h"}',                                     # no unit suffix
            b'{"units":["x.service"],"since":"yesterday; rm"}', b'{"units":["x.service"],"since":"--all"}',
            b'{"units":["x.service"],"since":"-1h","output":"export"}',
            b'{"units":["x.service"],"since":"-1h","lines":0}', b'{"units":["x.service"],"since":"-1h","lines":true}',
            b'{"units":["x.service"],"since":"-1h","grep":"x"}',                  # unknown key
            b'{"units":["x.service"],"since":"-1h","pad":"' + b"a" * 5000 + b'"}',
            json.dumps({"units": [f"u{i}.service" for i in range(17)], "since": "-1h"}).encode(),
        ]
        for raw in bad:
            with self.assertRaises(jread.Refused, msg=raw[:60]):
                jread.parse_request(raw)

    def test_argv_has_no_shell_and_fixed_options(self):
        r = jread.parse_request(b'{"units":["egress-proxy.service","tbx-job-x.service"],"since":"-24h",'
                                b'"output":"json","lines":10}')
        a = jread.argv_for(r, "/usr/bin/journalctl")
        self.assertEqual(a[:4], ["/usr/bin/journalctl", "--no-pager", "--quiet", "--output=json"])
        self.assertIn("--unit=egress-proxy.service", a)
        self.assertIn("--unit=tbx-job-x.service", a)
        self.assertIn("--since=-24h", a)
        self.assertIn("--lines=10", a)
        self.assertTrue(any(x.startswith("--output-fields=MESSAGE,") for x in a))

    def test_allowed(self):
        pol = {"operator": ["egress-proxy.service", "tbx-job-*.service"]}
        self.assertTrue(jread.allowed("operator", ["egress-proxy.service", "tbx-job-scores.service"], pol))
        self.assertFalse(jread.allowed("operator", ["egress-proxy.service", "ssh.service"], pol))
        self.assertFalse(jread.allowed("nobody", ["egress-proxy.service"], pol))


class TestPolicy(unittest.TestCase):
    def test_writable_or_bad_policy_refused(self):
        with TmpDir() as d:
            p = write_policy(d, {"operator": ["x.service"]}, mode=0o666)
            os.chmod(p, 0o666)
            with self.assertRaisesRegex(jread.Refused, "writable"):
                jread.load_policy(p, require_root=False)
            os.chmod(p, 0o644)
            if os.getuid() != 0:
                with self.assertRaisesRegex(jread.Refused, "root-owned"):
                    jread.load_policy(p)
            write_policy(d, {"operator": ["x.service; y"]})
            with self.assertRaisesRegex(jread.Refused, "pattern"):
                jread.load_policy(p, require_root=False)
            os.remove(p)
            target = os.path.join(d, "elsewhere.json")      # a link to a file of the test's own, never a live one
            with open(target, "w") as f:
                f.write('{"readers": {}}')
            os.symlink(target, p)
            with self.assertRaises(OSError):
                jread.load_policy(p, require_root=False)


class TestServe(unittest.TestCase):
    def test_allowed_caller_gets_journal(self):
        with TmpDir() as d:
            pol = write_policy(d, {ME: ["egress-proxy.service"]})
            jc = fake_journalctl(d)
            rc, data = run_serve(pol, jc, b'{"units":["egress-proxy.service"],"since":"-24h"}\n')
            self.assertEqual(rc, 0)
            self.assertEqual(data, b"OK\nline one\nline two\n")
            with open(os.path.join(d, "argv")) as f:
                self.assertIn("--unit=egress-proxy.service", f.read().split("\n"))

    def test_caller_named_by_kernel_not_request(self):
        with TmpDir() as d:
            pol = write_policy(d, {"someone-else": ["egress-proxy.service"]})
            jc = fake_journalctl(d)
            rc, data = run_serve(pol, jc, b'{"units":["egress-proxy.service"],"since":"-24h"}\n')
            self.assertEqual(rc, 1)
            self.assertEqual(data, b"ERR units not allowed for this caller\n")
            self.assertFalse(os.path.exists(os.path.join(d, "argv")), "journalctl must not run")

    def test_unit_outside_policy_refused(self):
        with TmpDir() as d:
            pol = write_policy(d, {ME: ["egress-proxy.service"]})
            jc = fake_journalctl(d)
            rc, data = run_serve(pol, jc, b'{"units":["egress-proxy.service","ssh.service"],"since":"-1h"}\n')
            self.assertEqual((rc, data), (1, b"ERR units not allowed for this caller\n"))

    def test_output_capped(self):
        with TmpDir() as d:
            pol = write_policy(d, {ME: ["x.service"]})
            jc = fake_journalctl(d, big=300_000)
            rc, data = run_serve(pol, jc, b'{"units":["x.service"],"since":"-1h"}\n', max_bytes=100_000)
            self.assertEqual(rc, 0)
            self.assertEqual(len(data), 3 + 100_000)

    def test_ask_client_over_real_socket(self):
        with TmpDir() as d:
            pol = write_policy(d, {ME: ["x.service"]})
            jc = fake_journalctl(d)
            path = os.path.join(d, "s.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(path)
            srv.listen(1)

            def one():
                c, _ = srv.accept()
                jread.serve(c, pol, jc, require_root_policy=False)
                c.close()
            t = threading.Thread(target=one)
            t.start()
            ok, text = jread.ask(["x.service"], "-1h", sock_path=path, timeout=10)
            t.join()
            srv.close()
            self.assertTrue(ok)
            self.assertEqual(text, "line one\nline two\n")


class TestUnits(unittest.TestCase):
    def test_unit_text(self):
        from tests.helpers import rendered      # templates/ rendered for the test site
        s = rendered("jread/units/tbx-jread@.service")
        for line in ["User=tbx-jread", "SupplementaryGroups=systemd-journal", "PrivateNetwork=yes",
                     "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict", "ProtectHome=yes",
                     "StandardInput=socket", "RestrictAddressFamilies=AF_UNIX"]:
            self.assertIn(line + "\n", s)
        self.assertIn("Accept=yes\n", rendered("jread/units/tbx-jread.socket"))

    def test_every_framework_service_starts_a_script_install_core_installs(self):
        """install-core installs the framework tree at <FW_LIB> and nothing else: every Python script a rendered unit
        starts must be under it and present in the tree (the reader once pointed at a path no installer wrote)."""
        from common import config
        from install import render
        from tests.helpers import ROOT as REPO, rendered
        fw = config.site().fw_lib
        seen = 0
        for rel, text in render.render().items():
            for line in text.splitlines():
                parts = line.split()
                if not line.startswith("ExecStart=") or "-I" not in parts:
                    continue
                script = parts[parts.index("-I") + 1]
                self.assertTrue(script.startswith(fw + "/"), f"{rel}: {script} is outside {fw}")
                self.assertTrue(os.path.isfile(os.path.join(REPO, script[len(fw) + 1:])), f"{rel}: {script}")
                seen += 1
        self.assertIn(f"ExecStart={config.site().python} -I {fw}/jread/jread.py serve\n",
                      rendered("jread/units/tbx-jread@.service"))
        self.assertGreater(seen, 5)


if __name__ == "__main__":
    unittest.main()
