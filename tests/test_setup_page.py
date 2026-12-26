"""The browser setup page answers only its own account's page and drives the same install steps as the terminal."""
import html
import http.client
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest
from argparse import Namespace
from unittest.mock import patch

from cli import installer, notice, setup_page


class PageServerTest(unittest.TestCase):
    def setUp(self):
        self.page = setup_page.Page(Path("/home/fixture"), "hermes")
        self.server = setup_page.serve(self.page)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"/s/{self.page.token}/"

    def request(self, method, path, *, host=None, headers=(), body=None):
        connection = http.client.HTTPConnection(*self.page.host.split(":"), timeout=5)
        self.addCleanup(connection.close)
        connection.putrequest(method, path, skip_host=True)
        connection.putheader("Host", host or self.page.host)
        data = json.dumps(body).encode() if body is not None else b""
        for name, value in (*headers, *((("Content-Length", str(len(data))),) if body is not None else ())):
            connection.putheader(name, value)
        connection.endheaders(data)
        response = connection.getresponse()
        return response.status, response.read()

    def answer(self, headers, body=None):
        return self.request("POST", self.base + "answer", headers=headers,
                            body=body or {"seq": self.page.seq, "choice": "yes"})[0]

    def test_own_page_reads_state_and_answers_the_current_question(self):
        status, body = self.request("GET", self.base)
        self.assertEqual(status, 200)
        self.assertIn(b"The SiC Lab", body)
        self.page.show("welcome")
        status, body = self.request("GET", self.base + "state")
        self.assertEqual((status, json.loads(body)["screen"]), (200, "welcome"))
        own = [("Origin", self.page.origin), ("Content-Type", "application/json")]
        self.assertEqual(self.answer(own, {"seq": self.page.seq - 1, "choice": "yes"}), 409)  # a stale screen
        self.assertEqual(self.answer(own), 200)
        self.assertEqual(self.page.answer, ("yes", {}))

    def test_beta_notice_is_on_the_page_before_the_first_question(self):
        before = self.request("GET", self.base)[1].decode().split("data-choice", 1)[0]
        text = " ".join(html.unescape(re.sub(r"<[^>]*>", " ", before)).split())
        self.assertIn(" ".join(notice.TEXT.split()), text)

    def test_other_websites_cannot_read_or_drive_the_page(self):
        self.page.show("plan")
        port = self.page.host.split(":")[1]
        for host in (f"localhost:{port}", f"attacker.example:{port}", "127.0.0.1"):
            self.assertEqual(self.request("GET", self.base + "state", host=host)[0], 403, host)
        self.assertEqual(self.request("GET", "/s/wrong-token/state")[0], 403)
        self.assertEqual(self.request("GET", "/state")[0], 403)
        for headers in ([("Origin", "http://attacker.example"), ("Content-Type", "application/json")],
                        [("Origin", "null"), ("Content-Type", "application/json")],
                        [("Content-Type", "application/json")],
                        [("Origin", self.page.origin), ("Content-Type", "text/plain")]):
            self.assertEqual(self.answer(headers), 403, headers)
        self.assertIsNone(self.page.answer)

    def test_another_local_account_is_refused_even_with_the_address(self):
        with patch("cli.setup_page.accepting_uid", return_value=os.getuid() + 1):
            self.assertEqual(self.request("GET", self.base + "state")[0], 403)
            self.assertEqual(self.answer([("Origin", self.page.origin), ("Content-Type", "application/json")]), 403)
        self.assertIsNone(self.page.answer)


class PageFlowTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "system"
        self.home = Path(temp.name) / "home"
        self.root.mkdir()
        self.home.mkdir()
        self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home / "state"),
                                                  "XDG_CONFIG_HOME": str(self.home / "config")}))
        self.enterContext(patch("cli.installer.supported"))
        self.enterContext(patch("cli.setup_page.computer_checks", return_value=([{"ok": True}], [])))
        self.enterContext(patch("cli.setup_page.phone_guess", return_value={"tailscale": False}))
        self.enterContext(patch("cli.setup_page.IDLE", 5))
        self.page = setup_page.Page(self.home, None)
        self.page.close = lambda: None
        self.seen = []

    def drive(self, answers):
        """Answer each screen the installer shows, in order, as the browser would."""
        def browser():
            for screen, choice in answers:
                while True:
                    with self.page.lock:
                        self.page.seen = 1e18
                        if self.page.answer is None and self.page.screen == screen and self.page.seq not in self.seen:
                            self.seen.append(self.page.seq)
                            break
                        self.page.lock.wait(0.05)
                self.page.reply(self.page.seq, choice, {})
        thread = threading.Thread(target=browser, daemon=True)
        thread.start()
        return thread

    def test_declining_the_plan_changes_nothing(self):
        self.drive([("welcome", "yes"), ("check", "yes"), ("plan", "no")])
        with patch("cli.install_host.install", side_effect=AssertionError("declined plan must not elevate")):
            self.assertEqual(installer.install(self.root, self.home, None, io=self.page), 3)
        self.assertEqual(self.page.screen, "stopped")

    def test_closed_password_window_offers_try_again_then_installs(self):
        calls = []

        def install(prefix, output):
            calls.append(prefix)
            return 126 if len(calls) == 1 else 0
        self.drive([("welcome", "yes"), ("check", "yes"), ("plan", "yes"), ("no-admin", "again"), ("tested", "yes"), ("phone", "no")])
        with patch("cli.install_host.install", side_effect=install), patch("cli.installer.sweep", return_value=[]):
            self.assertEqual(installer.install(self.root, self.home, None, io=self.page), 0)
        self.assertEqual(calls, ["trailcam", "trailcam"])
        self.assertEqual(self.page.screen, "done")
        self.assertTrue((self.home / "state/item17/setup-complete.json").is_file())

    def test_partial_install_is_undone_with_its_saved_undo_before_installing(self):
        (self.root / "etc/trailcam").mkdir(parents=True)
        stages = []

        def stage(action, args, *, profile, output):
            stages.append(action)
            (self.root / "etc/trailcam").rmdir()
            return 0
        self.drive([("half-done", "yes"), ("undone", "yes"), ("welcome", "no")])
        with patch("cli.install_host.stage", side_effect=stage):
            self.assertEqual(installer.install(self.root, self.home, None, io=self.page), 3)
        self.assertEqual(stages, ["rollback"])

    def test_page_is_the_desktop_default_and_terminal_stays_available(self):
        args = Namespace(page=False, terminal=False, remote=False)
        with patch.dict(os.environ, {"DISPLAY": ":0"}), patch("shutil.which", return_value="/usr/bin/xdg-open"):
            self.assertTrue(setup_page.wanted(args))
            self.assertFalse(setup_page.wanted(Namespace(page=False, terminal=True, remote=False)))
            self.assertFalse(setup_page.wanted(Namespace(page=False, terminal=False, remote=True)))
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(setup_page.wanted(args))
            self.assertTrue(setup_page.wanted(Namespace(page=True, terminal=False, remote=False)))


if __name__ == "__main__":
    unittest.main()
