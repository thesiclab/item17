"""The browser setup page answers only its own account's page and drives the same install steps as the terminal."""
import html
import http.client
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from unittest.mock import patch

from cli import install_host, installer, notice, setup_page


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
                        if self.page.answer is None and self.page.screen == screen and self.page.seq not in self.seen:
                            self.seen.append(self.page.seq)
                            self.page.seen = time.monotonic()  # a screen that never comes ends in Closed after IDLE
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

        def install(prefix, output, admin):
            calls.append(prefix)
            return 126 if len(calls) == 1 else 0
        self.drive([("welcome", "yes"), ("check", "yes"), ("plan", "yes"), ("no-admin", "again"), ("tested", "yes"), ("phone", "no")])
        with patch("cli.install_host.install", side_effect=install), patch("cli.installer.sweep", return_value=[]):
            self.assertEqual(installer.install(self.root, self.home, None, io=self.page), 0)
        self.assertEqual(calls, ["trailcam", "trailcam"])
        self.assertEqual(self.page.screen, "done")
        self.assertTrue((self.home / "state/item17/setup-complete.json").is_file())

    def client_page(self, env):
        """The steps as a program that shows them itself gets them, on a computer with pkexec."""
        with patch.dict(os.environ, env, clear=True), patch("os.path.exists", return_value=True):
            self.page = setup_page.Page(self.home, "trailcam", browser=False)
        self.page.close = lambda: None
        self.seen = []

    def test_client_without_a_desktop_hands_over_the_terminal_before_sudo(self):
        for env in ({}, {"DISPLAY": "localhost:10.0", "SSH_CONNECTION": "192.0.2.1 1 192.0.2.2 22"}):
            self.client_page(env)
            windows = []

            def step(prefix, output, admin):
                windows.append(admin())
                return 0
            self.drive([("password", "no")])
            self.assertEqual(self.page.elevate(step, "trailcam"), 3)
            self.assertEqual(windows, [])
            self.drive([("password", "yes"), ("tested", "yes")])
            self.assertEqual(self.page.elevate(step, "trailcam"), 0)
            command = install_host.root_command("install", [], "trailcam", page=True, window=windows[0])
            self.assertEqual(command[0], "/usr/bin/sudo")

    def test_client_keeps_the_terminal_until_the_download_is_done(self):
        self.client_page({})
        (self.root / "item17.tar").touch()
        events = []

        def root(command, **kwargs):
            events.append((command[0], len(self.seen)))
            raise OSError
        self.drive([("password", "yes")])
        with patch("cli.install_host.REPO", self.root / "framework"), \
                patch("cli.install_host.release", return_value={"version": "v1.2.3", "sha256": ""}), \
                patch("cli.install_host._download", side_effect=lambda *_: events.append(("download", len(self.seen)))), \
                patch("cli.install_host.subprocess.Popen", side_effect=root), self.assertRaises(OSError):
            self.page.elevate(install_host.install, "trailcam")
        self.assertEqual(events, [("download", 0), ("/usr/bin/sudo", 1)])

    def test_only_a_missing_password_window_moves_the_next_try_to_the_terminal(self):
        window = (install_host.PKEXEC, "--disable-internal-agent")
        for error, answers, expected in (
                ("Not authorized", [("no-admin", "again"), ("tested", "yes")], [window, window]),
                ("No authentication agent found.", [("no-admin", "again"), ("password", "yes"), ("tested", "yes")],
                 [window, ()])):
            self.client_page({"WAYLAND_DISPLAY": "wayland-0"})
            windows = []

            def step(prefix, output, admin):
                windows.append(admin())
                if len(windows) > 1:
                    return 0
                output("Error executing command as another user: " + error)
                return 127
            self.drive(answers)
            self.assertEqual(self.page.elevate(step, "trailcam"), 0)
            self.assertEqual(windows, expected, error)

    def test_no_browser_reaches_the_page_and_is_refused_with_remote(self):
        with patch.dict(os.environ, {}, clear=True), patch("cli.setup_page.run", return_value=0) as run:
            self.assertEqual(installer.main(["install", "--client", "trailcam", "--no-browser"],
                                            root=self.root, home=self.home), 0)
            self.assertIs(run.call_args.kwargs["browser"], False)
            run.reset_mock()
            with self.assertRaises(SystemExit) as refused:
                installer.main(["install", "--client", "hermes", "--remote", "--no-browser"], root=self.root, home=self.home)
            self.assertEqual(refused.exception.code, 2)
            run.assert_not_called()

    def test_no_browser_prints_the_address_and_opens_nothing(self):
        for browser in (True, False):
            with patch("cli.installer.install", return_value=0), patch("cli.setup_page.subprocess.Popen") as opened, \
                    patch("builtins.print") as printed:
                self.assertEqual(setup_page.run(self.root, self.home, "trailcam", browser=browser), 0)
            self.assertEqual(opened.called, browser)
            self.assertIn("http://127.0.0.1:", printed.call_args.args[0])

    def test_partial_install_is_undone_with_its_saved_undo_before_installing(self):
        (self.root / "etc/trailcam").mkdir(parents=True)
        stages = []

        def stage(action, args, *, profile, output, admin):
            stages.append(action)
            (self.root / "etc/trailcam").rmdir()
            return 0
        self.drive([("half-done", "yes"), ("undone", "yes"), ("welcome", "no")])
        with patch("cli.install_host.stage", side_effect=stage):
            self.assertEqual(installer.install(self.root, self.home, None, io=self.page), 3)
        self.assertEqual(stages, ["rollback"])

    def test_page_is_the_desktop_default_and_terminal_stays_available(self):
        args = Namespace(page=False, no_browser=False, terminal=False, remote=False)
        with patch.dict(os.environ, {"DISPLAY": ":0"}), patch("shutil.which", return_value="/usr/bin/xdg-open"):
            self.assertTrue(setup_page.wanted(args))
            self.assertFalse(setup_page.wanted(Namespace(page=False, no_browser=False, terminal=True, remote=False)))
            self.assertFalse(setup_page.wanted(Namespace(page=False, no_browser=False, terminal=False, remote=True)))
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(setup_page.wanted(args))
            self.assertTrue(setup_page.wanted(Namespace(page=True, no_browser=False, terminal=False, remote=False)))


if __name__ == "__main__":
    unittest.main()
