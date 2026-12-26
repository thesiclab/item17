import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cli import installer, notice, remote

ORIGIN = "https://approve.example.org"
CODE = ORIGIN + "/e/" + "a" * 22
FINGERPRINT = "abcd1234" + "0" * 56
APPROVE = "q20261220090000-a1b2c3d4"
DENY = "q20261220090000-a1b2c3d5"
SAS = "q20261220090000-a1b2c3d6"


class FakeHost:
    def __init__(self):
        self.keys = []
        self.requests = {APPROVE: "posted", DENY: "posted"}
        self.on = False
        self.used = False

    def ssh(self, argv, *, input, **_):
        assert argv[0] == "/usr/bin/ssh"
        assert "StrictHostKeyChecking=yes" in argv and "ForwardAgent=no" in argv
        assert argv[-2:] == ["operator@host", remote.SSH_ENTRY]
        try:
            output = remote.host_request(json.loads(input), ORIGIN, self.keys, self.exchange)
        except ValueError as exc:
            output = {"v": 1, "ok": False, "reason": str(exc)}
        return subprocess.CompletedProcess(argv, 0, json.dumps(output).encode(), b"")

    def exchange(self, op, body):
        if op == "reviews":
            data = {"reviews": [{"id": request, "who": "reports", "operation": "Read report", "tier": "touch"}
                                for request, state in self.requests.items() if state == "posted"]}
        elif op == "status":
            request = body["request"]
            data = {"request": request, "state": self.requests[request]}
        elif op == "sas/begin":
            self.requests[SAS] = "posted"
            data = {"request": SAS}
        elif op == "sas/off":
            self.on = False
            data = {}
        elif op == "sas/status":
            data = {"on": self.on, "until": 1800000000 if self.on else None}
        else:
            raise AssertionError(op)
        return {"v": 1, "ok": True, **data}

    def browser(self, url, **_):
        if url == CODE and not self.used:
            self.used = True
            self.keys.append(FINGERPRINT)  # equivalent to the operator completing the existing host ceremony
        elif url == ORIGIN + "/r/" + APPROVE:
            self.requests[APPROVE] = "ok"
        elif url == ORIGIN + "/r/" + DENY + "#deny":
            self.requests[DENY] = "refused"
        elif url == ORIGIN + "/r/" + SAS:
            self.requests[SAS] = "ok"
            self.on = True
        else:
            raise AssertionError("unknown browser destination")
        return True


class RemoteTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.host = FakeHost()
        for patcher in (patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home / "state"),
                                               "XDG_CONFIG_HOME": str(self.home / "config")}),
                        patch("cli.remote.subprocess.run", side_effect=self.host.ssh),
                        patch("cli.remote.webbrowser.open", side_effect=self.host.browser),
                        patch("cli.installer.host_status", side_effect=AssertionError("remote must not inspect local host")),
                        patch("cli.installer.sweep", side_effect=AssertionError("remote must not scan local files"))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), patch("os.geteuid", return_value=1000):
            rc = installer.main(args, home=self.home)
        return rc, stdout.getvalue(), stderr.getvalue()

    def pair(self, code=CODE):
        with patch("cli.installer.confirm", return_value=True), \
                patch("cli.installer.ask", side_effect=["operator@host", FINGERPRINT[:8]]), \
                patch("cli.remote._read_code", return_value=code):
            return self.invoke("install", "--client", "hermes", "--remote")

    def data(self, *args):
        rc, out, err = self.invoke(*args, "--json")
        self.assertEqual((rc, err), (0, ""))
        return json.loads(out)

    def test_pairing_requires_new_passkey_at_the_ssh_host_origin(self):
        self.assertEqual(self.pair(CODE.replace("approve.example.org", "other.example.org"))[0], 1)
        self.assertFalse(remote.pairing_path(self.home).exists())
        with patch("cli.remote.webbrowser.open", return_value=True):
            self.assertEqual(self.pair()[0], 1)
        self.assertFalse(installer.client_record(self.home, "hermes").exists())
        rc, out, err = self.pair()
        self.assertEqual((rc, err), (0, notice.TEXT))
        self.assertNotIn(CODE, out)
        self.assertNotIn(CODE, remote.pairing_path(self.home).read_text())
        self.assertEqual(json.loads(installer.client_record(self.home, "hermes").read_text()),
                         {"schema": 1, "client": "hermes", "remote": True})
        self.assertFalse(installer.warning_path(self.home).exists())
        self.assertEqual(self.invoke("install", "--client", "hermes", "--remote")[0], 0)
        self.host.keys.clear()
        self.assertIn("pairing_revoked", self.invoke("approvals", "list", "--json")[2])

    def test_approvals_use_distinct_passkey_pages_and_refresh_after_signing(self):
        self.assertEqual(self.pair()[0], 0)
        self.assertEqual([item["id"] for item in self.data("approvals", "list")["requests"]], [APPROVE, DENY])
        for verb, request, fragment, result in (("approve", APPROVE, "", "ok"), ("deny", DENY, "#deny", "refused")):
            handoff = self.data("approvals", verb, request)
            self.assertEqual(handoff, {"schema": 1, "request": request, "state": "awaiting_passkey",
                                       "url": ORIGIN + "/r/" + request + fragment})
            self.assertEqual(self.host.requests[request], "posted")
            self.assertEqual(self.invoke("approvals", verb, request)[0], 0)
            self.assertEqual(self.host.requests[request], result)
        self.assertEqual(self.data("approvals", "list")["requests"], [])
        self.assertEqual(self.invoke("approvals", "approve", APPROVE)[0], 1)

    def test_sas_on_requires_browser_signature_and_off_ends_the_lease(self):
        self.assertEqual(self.pair()[0], 0)
        off = {"schema": 1, "on": False, "until": None}
        self.assertEqual(self.data("sas", "status"), off)
        request = self.data("sas", "on")
        self.assertEqual(request["state"], "awaiting_passkey")
        self.assertEqual(self.data("sas", "status"), off)
        self.host.browser(request["url"])
        self.assertEqual(self.data("sas", "status"), {"schema": 1, "on": True, "until": 1800000000})
        self.assertEqual(self.data("sas", "off"), off)

    def test_local_approvals_and_sas_use_operator_socket_and_same_passkey_page(self):
        from types import SimpleNamespace
        path = "/run/item17-approve/approve.sock"
        site = SimpleNamespace(v=lambda section, key: ("approve.example.org" if key == "rp_id" else "web"))
        def gate(socket_path, op, body):
            self.assertEqual(socket_path, path)
            return self.host.exchange(op, body)
        with patch("cli.remote.operator_site", return_value=(site, {"APPROVE_SOCKET": path})), \
                patch("cli.remote._gate", side_effect=gate), \
                patch("cli.remote.transport", side_effect=AssertionError("local must not use SSH")):
            self.assertEqual(len(self.data("approvals", "list")["requests"]), 2)
            self.assertEqual(self.data("approvals", "approve", APPROVE)["url"], ORIGIN + "/r/" + APPROVE)
            self.assertEqual(self.data("approvals", "deny", DENY)["url"], ORIGIN + "/r/" + DENY + "#deny")
            self.assertEqual(self.invoke("approvals", "approve", APPROVE)[0], 0)
            self.assertEqual(self.invoke("approvals", "deny", DENY)[0], 0)
            self.assertEqual(self.data("approvals", "list")["requests"], [])
            self.host.browser(self.data("sas", "on")["url"])
            self.assertTrue(self.data("sas", "status")["on"])
            self.assertFalse(self.data("sas", "off")["on"])

    def test_host_refuses_other_operations_even_for_paired_ssh_client(self):
        doc = {"v": 1, "op": "finish", "body": {}, "origin": ORIGIN, "fingerprint": FINGERPRINT}
        with self.assertRaisesRegex(ValueError, "bad_operation"):
            remote.host_request(doc, ORIGIN, [FINGERPRINT], lambda *_: self.fail("must not relay"))
