"""The session hook (hooks/session_gate.py). Offline: every state file is a temp-root fixture owned by the test uid,
os.getuid is patched, and the framework import resolves to this checkout. Running it as another uid and the
root-owned hook file need a root test (the installer's TEST)."""
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from common import approve_canon as canon
from common import tiers as tiersmod
from tests import TESTBOX_SITE
from tests.helpers import ROOT
from tests.test_tiers import seeded

_SPEC = importlib.util.spec_from_file_location("session_gate", os.path.join(ROOT, "hooks", "session_gate.py"))
sg = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(sg)

UID = os.getuid()
WIN_TEXT = ("{row} needs the approval window (closed). Ask the operator to open it (Ctrl+Alt+W or /window in "
            "Trailcam). Then make the call again.")
TOUCH_TEXT = "{row} is Touch. Ask the operator to approve it or to loosen the row (/approvals tiers)."


def wbytes(obj) -> bytes:
    return canon.canonical(obj)


def wfile(path, data: bytes, mode=0o644):
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def window_doc(now, opened=-60, life=3600, request="win-1"):
    record = canon.canonical({"kind": "window-open", "request": request})
    return {"v": 1, "opened": now + opened, "not_after": now + life, "proof": "webauthn",
            "request": request, "by": "touch:phone", "record_b64u": canon.b64u_encode(record),
            "credential_id": "cred-1"}


def event(tool, **ti):
    return {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": tool, "tool_input": ti}


class HookCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="sg-")
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.now = int(time.time())
        self.uid_file = os.path.join(self.tmp, "session-gate.json")
        self.tiers_file = os.path.join(self.tmp, "tiers.json")
        self.window_file = os.path.join(self.tmp, "window.json")
        self.lockup_file = os.path.join(self.tmp, "lockup.json")
        wfile(self.uid_file, wbytes({"v": 1, "agent_uid": UID}))
        wfile(self.tiers_file, tiersmod.dumps(seeded()[0]))
        self.journal = []
        for name, value in (("UID_FILE", self.uid_file), ("TIERS_FILE", self.tiers_file),
                            ("WINDOW_FILE", self.window_file), ("LOCKUP_FILE", self.lockup_file),
                            ("FW_ROOT", ROOT), ("OWNER_UID", UID), ("_canon", None), ("OPERATOR", "operator"),
                            ("LOG_TAG", "tbx-session-gate"), ("SAS_ROOT_COMMAND", "tbx-sas-root"),
                            ("SAS_ROOT_SOCKET", "/run/tbx-sas-elevate/command.sock")):
            self.enterContext(mock.patch.object(sg, name, value))
        self.enterContext(mock.patch.object(sg, "_journal",
                                            lambda row, tool, reason: self.journal.append((row, tool, reason))))

    def window_open(self, lockup_at=None):
        wfile(self.window_file, wbytes(window_doc(self.now)))
        if lockup_at is not None:
            wfile(self.lockup_file, wbytes({"v": 1, "at": self.now + lockup_at, "by": "terminal"}))

    def run_hook(self, ev, uid=UID):
        raw = ev if isinstance(ev, bytes) else json.dumps(ev).encode()
        fake_stdin = types.SimpleNamespace(buffer=io.BytesIO(raw))
        out = io.StringIO()
        with mock.patch("os.getuid", return_value=uid), mock.patch.object(sys, "stdin", fake_stdin), \
                mock.patch.object(sys, "stdout", out):
            rc = sg.main()
        return rc, out.getvalue()

    def reason_of(self, out):
        h = json.loads(out)["hookSpecificOutput"]
        self.assertEqual((h["hookEventName"], h["permissionDecision"]), ("PreToolUse", "deny"))
        return h["permissionDecisionReason"]


class TestSasDispatch(HookCase):
    def test_sas_mode_refuses_scheduled_tasks_only(self):
        with mock.patch.object(sg, "_is_sas_session", return_value=True):
            self.assertEqual(self.reason_of(self.run_hook(event("CronCreate"))[1]),
                             "Sas Mode: scheduled tasks are not allowed in this session.")

    def test_sas_mode_is_a_superset(self):
        # Anything that works with Sas Mode off works with it on: agents start, a headless run gates at its own row.
        self.window_open()
        for ev in (event("Agent", prompt="work"), event("Task"), event("Bash", command="claude -p 'work'"),
                   event("Bash", command="bash -lc 'echo start; exec /usr/bin/claude -p work' &"),
                   event("Bash", command="sleep 100", name="svc"), event("SendMessage", to="other-session")):
            with self.subTest(ev=ev):
                off = self.run_hook(ev)
                with mock.patch.object(sg, "_is_sas_session", return_value=True):
                    self.assertEqual(self.run_hook(ev), off)
        self.assertEqual(self.run_hook(event("Agent", prompt="work")), (0, ""))

    def test_rules_describe_what_the_hook_does(self):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["session_gate.py", "--rules"]), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stdin", None):
            self.assertEqual(sg.main(), 0)
        rules = json.loads(out.getvalue())
        self.assertEqual(rules["v"], 1)
        self.assertEqual(rules["sas"]["adds"], ["root commands: tbx-sas-root -- 'command', in the foreground"])
        self.assertIn("starting agents (Agent, Task)", rules["sas"]["allows"][0])
        self.assertEqual([b["what"] for b in rules["sas"]["blocks"]],
                         ["scheduled tasks (CronCreate)", "root commands in background Bash or a named service"])
        # each block is the one the hook denies with
        with mock.patch.object(sg, "_is_sas_session", return_value=True):
            self.assertIn("scheduled tasks", self.reason_of(self.run_hook(event("CronCreate"))[1]))
            _, out = self.run_hook(event("Bash", command="tbx-sas-root -- 'id -u' &"))
            self.assertIn("root commands in the foreground", self.reason_of(out))

    def test_visible_root_commands_are_foreground_only(self):
        with mock.patch.object(sg, "_is_sas_session", return_value=True):
            self.assertEqual(self.run_hook(event("Bash", command="tbx-sas-root -- 'id -u'")), (0, ""))
            for command, background in (("tbx-sas-root -- 'id -u'", True), ("tbx-sas-root -- 'id -u' &", False),
                                        ("/usr/local/bin/tbx-sas-root -- 'id -u' &", False),
                                        ("python3 -c 'go(\"/run/tbx-sas-elevate/command.sock\")'", True)):
                with self.subTest(command=command, background=background):
                    _, out = self.run_hook(event("Bash", command=command, run_in_background=background))
                    self.assertIn("run root commands in the foreground", self.reason_of(out))
            for command in ("echo tbx-sas-root &", "sleep 1 &"):
                self.assertEqual(self.run_hook(event("Bash", command=command)), (0, ""))

    def test_a_supervised_service_launch_is_background(self):
        # Trailcam's Bash starts a long-lived service when `name` is set: no `&`, no run_in_background
        with mock.patch.object(sg, "_is_sas_session", return_value=True):
            _, out = self.run_hook(event("Bash", command="tbx-sas-root -- 'id -u'", name="svc"))
            self.assertIn("run root commands in the foreground", self.reason_of(out))
            for name in ("", "  "):
                self.assertEqual(self.run_hook(event("Bash", command="tbx-sas-root -- 'id -u'", name=name)), (0, ""))
            self.assertEqual(self.run_hook(event("Bash", command="sleep 100", name="svc")), (0, ""))

    def test_sas_session_still_applies_ordinary_rows(self):
        with mock.patch.object(sg, "_is_sas_session", return_value=True):
            _, out = self.run_hook(event("SendMessage", to="other-session"))
            self.assertIn("cross-session-send", self.reason_of(out))


# every row of the table, window open / closed / closed by a lock up after the open
TABLE = [
    ("RemoteTrigger", {"action": "create"}, "cloud-schedule", "window"),
    ("RemoteTrigger", {"action": "run"}, "cloud-schedule", "window"),
    ("SendMessage", {"to": "api-worker"}, "cross-session-send", "window"),
    ("Bash", {"command": "claude -p do the round"}, "headless-claude", "window"),
    ("Bash", {"command": "claude mcp add x http://127.0.0.1:9/mcp"}, "claude-mcp-config", "window"),
    ("Edit", {"file_path": "~/.claude/settings.json"}, "edit-settings-hooks", "touch"),
    ("Agent", {"isolation": "remote"}, "unknown-agent-remote", "touch"),
    ("mcp__claude_ai_Mail__send", {}, "mcp-unknown-claude-ai-mail-send", "touch"),
]


class TestUidGate(HookCase):
    def test_another_uid_reads_only_the_uid_file(self):
        other = UID + 1 if UID != 4242 else 4243
        opened = []
        real_open = os.open

        def rec(path, flags, *a, **k):
            opened.append(path)
            return real_open(path, flags, *a, **k)

        with mock.patch("os.open", new=rec):
            rc, out = self.run_hook(event("Bash", command="claude -p x"), uid=other)
        self.assertEqual((rc, out), (0, ""))
        self.assertEqual(opened, [self.uid_file])
        self.assertEqual(self.journal, [])

    def test_broken_enrolment_still_gates_the_operator_account(self):
        os.unlink(self.uid_file)
        with mock.patch.object(sg, "_is_agent_by_name", return_value=True):
            self.assertIn("approval window", self.reason_of(self.run_hook(event("Bash", command="claude -p x"))[1]))
            wfile(self.uid_file, b"{")
            self.assertIn("approval window", self.reason_of(self.run_hook(event("Bash", command="claude -p x"))[1]))

    def test_stale_enrolled_uid_still_gates_the_operator_account(self):
        wfile(self.uid_file, wbytes({"v": 1, "agent_uid": UID + 7}))
        with mock.patch.object(sg, "_is_agent_by_name", return_value=True):
            self.assertIn("approval window", self.reason_of(self.run_hook(event("Bash", command="claude -p x"))[1]))

    def test_uid_file_missing_or_malformed(self):
        self.enterContext(mock.patch.object(sg, "_is_agent_by_name", return_value=False))   # a job, nobody
        os.unlink(self.uid_file)
        self.assertEqual(self.run_hook(event("Bash", command="claude -p x")), (0, ""))
        for bad in (b"", b"{", b'{"v":1}', b'{"v":1,"agent_uid":"1001"}', b'{"v":2,"agent_uid":1001}',
                    b'{"v":1,"agent_uid":1001,"x":1}'):
            wfile(self.uid_file, bad)
            self.assertEqual(self.run_hook(event("Bash", command="claude -p x")), (0, ""), bad)
        wfile(self.uid_file, wbytes({"v": 1, "agent_uid": UID}), mode=0o0640)
        self.assertEqual(self.run_hook(event("Bash", command="claude -p x")), (0, ""))

    def test_the_operator_is_named_by_the_site(self):
        import pwd
        with mock.patch.object(sg, "OPERATOR", pwd.getpwuid(UID).pw_name):
            self.assertTrue(sg._is_agent_by_name())
        self.assertFalse(sg._is_agent_by_name())


class TestTable(HookCase):
    def test_every_row_open_closed_locked(self):
        for tool, ti, row, tier in TABLE:
            with self.subTest(tool=tool, row=row):
                for setup in ("open", "closed", "locked"):
                    if setup == "open":
                        self.window_open(lockup_at=-120)      # a lock up before the open: still open
                    elif setup == "closed":
                        os.unlink(self.window_file)
                    else:
                        self.window_open(lockup_at=-30)       # lock up AFTER the open: closed
                    rc, out = self.run_hook(event(tool, **ti))
                    self.assertEqual(rc, 0)
                    if tier == "window" and setup == "open":
                        self.assertEqual(out, "")
                    elif tier == "window":
                        self.assertEqual(self.reason_of(out), WIN_TEXT.format(row=row))
                    else:
                        self.assertEqual(self.reason_of(out), TOUCH_TEXT.format(row=row), setup)

    def test_tier_list_missing_or_wrong_owner_every_row_is_touch(self):
        self.window_open()
        os.unlink(self.tiers_file)
        for tool, ti, row, _tier in TABLE[:5]:
            with self.subTest(row=row):
                self.assertEqual(self.reason_of(self.run_hook(event(tool, **ti))[1]), TOUCH_TEXT.format(row=row))
        wfile(self.tiers_file, tiersmod.dumps(seeded()[0]), mode=0o0664)
        self.assertIn(" is Touch. ", self.reason_of(self.run_hook(event("Bash", command="claude -p x"))[1]))

    def test_a_loosened_row_runs(self):
        doc, _e = tiersmod.change(seeded()[0], "headless-claude", "free", by="touch:phone",
                                  record_sha256="ab" * 32, now=1)
        wfile(self.tiers_file, tiersmod.dumps(doc))
        self.assertEqual(self.run_hook(event("Bash", command="claude -p x")), (0, ""))


class TestBash(HookCase):
    def test_headless_and_mcp_config(self):
        cases = [
            ('bash -c "claude -p summarize the day"', "headless-claude"),
            ("env X=1 claude --print hi", "headless-claude"),
            ("nice -n 5 timeout 10 claude -p x", "headless-claude"),
            ("env HOME=/tmp claude --print=hi", "headless-claude"),
            ("claude mcp add srv http://127.0.0.1:9/mcp", "claude-mcp-config"),
            ("claude mcp add-json srv '{}'", "claude-mcp-config"),
            ("claude mcp remove srv", "claude-mcp-config"),
            ("claude plugin install p", "claude-mcp-config"),
            ("echo hi | claude -p x", "headless-claude"),
            ("F=1 G=2 timeout 5s claude --print x", "headless-claude"),
        ]
        for cmd, row in cases:
            with self.subTest(cmd=cmd):
                self.assertIn(f"{row} needs the approval window (closed)",
                              self.reason_of(self.run_hook(event("Bash", command=cmd))[1]))
        for cmd in ("ls -la", "cat ~/.claude/settings.json", "claude mcp list", "claude --version",
                    "echo claude -p", "grep -c claude /etc/os-release"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.run_hook(event("Bash", command=cmd)), (0, ""), cmd)


class TestSettingsWrites(HookCase):
    def test_edit_settings_hooks(self):
        text = TOUCH_TEXT.format(row="edit-settings-hooks")
        home = os.path.expanduser("~")
        for tool, ti in [
            ("Edit", {"file_path": "~/.claude/settings.json"}),
            ("Edit", {"file_path": os.path.join(home, ".claude", "settings.local.json")}),
            ("Write", {"file_path": "~/.claude.json"}),
            ("MultiEdit", {"file_path": "/srv/app/CLAUDE.md"}),
            ("NotebookEdit", {"notebook_path": "~/.claude/hooks/x.ipynb"}),
            ("Bash", {"command": "echo x > ~/.claude/settings.json"}),
            ("Bash", {"command": "echo x >>~/.claude.json"}),
            ("Bash", {"command": "bash -c 'echo hi > ~/.claude.json'"}),
            ("Bash", {"command": "sed -i s/a/b/ ~/.claude.json"}),
            ("Bash", {"command": "tee -a ~/.claude/hooks/h.sh < /dev/null"}),
            ("Bash", {"command": "cp a ~/.claude/scripts/s.py"}),
            ("Bash", {"command": "mv a ~/.claude.json"}),
        ]:
            with self.subTest(tool=tool, ti=ti):
                self.assertEqual(self.reason_of(self.run_hook(event(tool, **ti))[1]), text)
        for tool, ti in [
            ("Edit", {"file_path": "~/src/app/settings.json"}),
            ("Write", {"file_path": "/tmp/CLAUDE.md.bak"}),
            ("Bash", {"command": "echo hi > /tmp/x"}),
            ("Bash", {"command": "cp ~/.claude.json /tmp/x"}),
            ("Bash", {"command": "sed -n 1p ~/.claude.json"}),
        ]:
            with self.subTest(neg=ti):
                self.assertEqual(self.run_hook(event(tool, **ti)), (0, ""))


class TestProtectedPaths(HookCase):
    """The same settings file gets the same decision however it is spelled: relative to the tool's cwd, through a
    symlink, or with $HOME pointing elsewhere."""

    def setUp(self):
        super().setUp()
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".claude", "hooks"))
        self.enterContext(mock.patch.object(sg, "_home", return_value=self.home))
        self.enterContext(mock.patch.dict(os.environ, {"HOME": os.path.join(self.tmp, "elsewhere")}))

    def denied(self, tool, cwd=None, **ti):
        ev = dict(event(tool, **ti), cwd=cwd or self.tmp)
        return self.reason_of(self.run_hook(ev)[1]) == TOUCH_TEXT.format(row="edit-settings-hooks")

    def test_relative_symlinked_and_home_independent(self):
        claude = os.path.join(self.home, ".claude")
        link = os.path.join(self.tmp, "innocent.json")
        os.symlink(os.path.join(claude, "settings.json"), link)
        hooks_link = os.path.join(self.tmp, "h")
        os.symlink(os.path.join(claude, "hooks"), hooks_link)
        self.assertTrue(self.denied("Edit", cwd=claude, file_path="settings.json"))
        self.assertTrue(self.denied("Write", cwd=self.home, file_path=".claude.json"))
        self.assertTrue(self.denied("Write", cwd=self.home, path="./.claude/settings.local.json"))
        self.assertTrue(self.denied("Edit", file_path=link))
        self.assertTrue(self.denied("Write", file_path=os.path.join(hooks_link, "x.sh")))
        self.assertTrue(self.denied("Edit", file_path="~/.claude/settings.json"))     # ~ is the account's home
        self.assertTrue(self.denied("Bash", cwd=claude, command="echo x > settings.json"))
        self.assertTrue(self.denied("Bash", command=f"cp a {link}"))
        for ti in ({"file_path": os.path.join(self.tmp, "elsewhere", ".claude.json")},
                   {"file_path": "settings.json"}):
            with self.subTest(ti=ti):
                self.assertEqual(self.run_hook(dict(event("Edit", **ti), cwd=self.tmp)), (0, ""))


class TestReasonsAndInput(HookCase):
    def test_journal_line_holds_no_arguments(self):
        self.run_hook(event("Bash", command="claude -p 'secret words here'"))
        (row, tool, reason), = self.journal
        self.assertEqual((row, tool, reason), ("headless-claude", "Bash", "window_closed"))
        self.assertNotIn("secret words here", str(self.journal))

    def test_one_mebibyte_input(self):
        pad = sg.INPUT_MAX - 220
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": "claude -p x", "description": "z" * pad}})
        self.assertLessEqual(len(raw), sg.INPUT_MAX)
        self.assertIn("headless-claude", self.reason_of(self.run_hook(raw.encode())[1]))
        over = {"tool_name": "Bash", "tool_input": {"command": "claude -p x", "description": "z" * (pad + 512)}}
        rc, out = self.run_hook(json.dumps(over).encode())
        self.assertEqual(rc, 0)
        self.assertIn("session-gate-input", self.reason_of(out))

    def test_a_trailcam_message_write_is_a_cross_session_send(self):
        # the payload Trailcam's Item 17 extension sends for a Write to agent://<id>: no file_path
        ev = {"cwd": self.tmp, "session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Write",
              "tool_input": {"path": "agent://Main", "content": "hello"}, "tool_use_id": "t1"}
        self.assertIn("cross-session-send needs the approval window", self.reason_of(self.run_hook(ev)[1]))
        self.window_open()
        self.assertEqual(self.run_hook(ev), (0, ""))

    def test_send_message_never_infers_membership_from_spelling(self):
        for to in ("main", "agent-abc123", "api-worker", None):
            with self.subTest(to=to):
                ev = event("SendMessage", message="hi", **({} if to is None else {"to": to}))
                self.assertIn("cross-session-send needs the approval window", self.reason_of(self.run_hook(ev)[1]))

    def test_agent_isolation_and_remote_trigger_reads(self):
        for ti in ({"isolation": "worktree"}, {"prompt": "x"}, {}):
            self.assertEqual(self.run_hook(event("Agent", **ti)), (0, ""))
        for action in ("list", "get", "list_runs", "get_run_log"):
            self.assertEqual(self.run_hook(event("RemoteTrigger", action=action)), (0, ""))
        for ti in ({"action": "create_webhook_trigger"}, {}):
            self.assertIn("cloud-schedule needs the approval window", self.reason_of(
                self.run_hook(event("RemoteTrigger", **ti))[1]))


class TestSite(unittest.TestCase):
    """The hook reads the site the framework's SITE file names, never ITEM17_SITE from the session."""

    def fw_root(self, site_text):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        if site_text is not None:
            with open(os.path.join(d, "SITE"), "w") as f:
                f.write(site_text)
        return d

    def configure(self, fw_root):
        names = ("UID_FILE", "TIERS_FILE", "WINDOW_FILE", "LOCKUP_FILE", "LOG_TAG", "OPERATOR", "SAS_ROOT_COMMAND",
                 "SAS_ROOT_SOCKET")
        with mock.patch.multiple(sg, FW_ROOT=fw_root, **{n: None for n in names}), \
                mock.patch.dict(os.environ, {"ITEM17_SITE": "/nonexistent/site.toml"}):
            if ROOT not in sys.path:
                sys.path.insert(0, ROOT)
            sg._configure()
            return {n: getattr(sg, n) for n in names}

    def test_names_follow_the_site_prefix_and_operator(self):
        got = self.configure(self.fw_root(TESTBOX_SITE + "\n"))
        self.assertEqual(got, {"UID_FILE": "/etc/tbx/approve/session-gate.json",
                               "TIERS_FILE": "/etc/tbx/approve/tiers.json",
                               "WINDOW_FILE": "/var/lib/tbx-approve/gate/window.json",
                               "LOCKUP_FILE": "/var/lib/tbx-approve/gate/lockup.json",
                               "LOG_TAG": "tbx-session-gate", "OPERATOR": "operator",
                               "SAS_ROOT_COMMAND": "tbx-sas-root",
                               "SAS_ROOT_SOCKET": "/run/tbx-sas-elevate/command.sock"})

    def test_no_site_file_refuses_every_call(self):
        with self.assertRaises(ValueError):
            self.configure(self.fw_root(None))
        out = io.StringIO()
        with mock.patch.multiple(sg, FW_ROOT=self.fw_root(None), UID_FILE=None), \
                mock.patch.object(sys, "stdout", out), mock.patch.object(sg, "_journal", lambda *a: None):
            self.assertEqual(sg.main(), 0)
        self.assertEqual(json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"], "deny")


class TestTiming(HookCase):
    def test_under_200ms(self):
        self.window_open(lockup_at=-30)
        ev = event("Bash", command="claude -p x")
        self.run_hook(ev)                                              # warm the imports once
        for _ in range(5):
            t0 = time.perf_counter()
            self.run_hook(ev)
            self.assertLess(time.perf_counter() - t0, 0.2)

    def test_cold_interpreter_and_module(self):
        driver = os.path.join(self.tmp, "drive.py")
        hook = os.path.join(ROOT, "hooks", "session_gate.py")
        with open(driver, "w") as f:
            f.write(
                "import importlib.util, io, json, os, sys, types\n"
                f"spec = importlib.util.spec_from_file_location('sg', {hook!r})\n"
                "m = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(m)\n"
                f"m.UID_FILE, m.TIERS_FILE = {self.uid_file!r}, {self.tiers_file!r}\n"
                f"m.WINDOW_FILE, m.LOCKUP_FILE = {self.window_file!r}, {self.lockup_file!r}\n"
                "m.OPERATOR, m.LOG_TAG = 'operator', 'tbx-session-gate'\n"
                "m.SAS_ROOT_COMMAND, m.SAS_ROOT_SOCKET = 'tbx-sas-root', '/run/tbx-sas-elevate/command.sock'\n"
                "m.OWNER_UID = os.getuid()\n"
                "m._journal = lambda *a: None\n"
                "sys.exit(m.main())\n")
        ev = json.dumps({"tool_name": "Bash", "tool_input": {"command": "claude -p x"}}).encode()
        self.window_open(lockup_at=-30)
        t0 = time.perf_counter()
        p = subprocess.run([sys.executable, "-I", "-S", driver], input=ev, capture_output=True, timeout=30,
                           cwd=self.tmp)
        cold = time.perf_counter() - t0
        self.assertLess(cold, 0.2, f"cold start took {cold:.3f}s")
        self.assertEqual(p.returncode, 0, p.stderr)
        h = json.loads(p.stdout.decode())["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "deny")
        self.assertIn("approval window", h["permissionDecisionReason"])


if __name__ == "__main__":
    unittest.main()
