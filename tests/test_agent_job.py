"""Agent manifest and runner coverage, with no upstream calls."""
import contextlib
import io
import os
from datetime import datetime, timezone
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from common import config, registry
from install import render
from manifest import generate, newjob, schema
from tools import agent_job

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/classes/agent-weekly/job.toml"


class AgentManifest(unittest.TestCase):
    def setUp(self):
        self.site = config.site()
        self.data = tomllib.loads(render.fill(EXAMPLE.read_text(), self.site, str(EXAMPLE)))

    def test_claude_manifest_and_units(self):
        self.data["agent"]["model"] = "claude-example:1"
        m = schema.parse(self.data)
        self.assertEqual(m.agent, dict(self.data["agent"]))
        self.assertEqual(m.claude_settings, f"{self.site.fw_lib}/install/claude/job-settings-agent.json")
        p = self.site.env_prefix
        expected = {f"Environment={p}_{line}" for line in (
            "AGENT_ENGINE=claude", "AGENT_BRIEF=/srv/jobs/agent-weekly/brief.md", "AGENT_TIME_LIMIT=1800",
            "AGENT_MODEL=claude-example:1", "AGENT_NOTIFY=1", "PUB_DIR=/srv/pub/agent-weekly",
            f"CLAUDE_SETTINGS={m.claude_settings}", f"CLAUDE_BIN={self.site.v('claude', 'bin')}")}
        for helper in (None, "test"):
            self.assertLessEqual(expected, set(generate.service(m, helper).splitlines()))
        self.assertIn("OnCalendar=Mon *-*-* 08:00:00", generate.timer(m))

    def test_bad_agent_fields(self):
        base = self.data["agent"].copy()
        cases = (
            ("extra", "", "unknown key.*extra"), ("engine", "other", "agent.engine.*claude.*codex"),
            ("brief", "relative.md", "brief.*absolute, normalized"),
            ("brief", "//usr/local/brief.md", "brief.*absolute, normalized"),
            ("brief", "/usr/local/../brief.md", "brief.*absolute, normalized"),
            ("brief", "/srv/jobs/agent-weekly-other/brief.md", "brief.*bind_read_only"),
            ("brief", "/home/operator/brief.md", "brief.*operator home"),
            ("time_limit_sec", 59, "time_limit_sec.*at least 60"),
            ("time_limit_sec", 2281, "time_limit_sec.*120 below"),
            ("time_limit_sec", True, "time_limit_sec.*expected int"),
            ("model", "bad model", "model.*1–64"), ("model", "x" * 65, "model.*1–64"),
            ("model", False, "model.*expected str"), ("notify", 1, "notify.*expected bool"),
        )
        for key, value, message in cases:
            with self.subTest(key=key, value=value), self.assertRaisesRegex(schema.ManifestError, message):
                schema.parse(dict(self.data, agent=dict(base, **{key: value})))
        for key in ("engine", "brief", "time_limit_sec"):
            with self.subTest(missing=key), self.assertRaisesRegex(schema.ManifestError, f"agent: missing {key}"):
                schema.parse(dict(self.data, agent={k: v for k, v in base.items() if k != key}))
        with self.assertRaisesRegex(schema.ManifestError, "agent: expected a table"):
            schema.parse(dict(self.data, agent="claude"))

    def test_path_and_time_boundaries(self):
        self.data["sandbox"]["bind_read_only"] = ["/home/operator/reports/"]
        for brief, limit in (("/home/operator/reports/brief.md", 60),
                             (f"{self.site.fw_lib}/brief.md", 2280)):
            with self.subTest(brief=brief):
                self.data["agent"].update(brief=brief, time_limit_sec=limit, model="")
                self.assertEqual(schema.parse(self.data).agent["time_limit_sec"], limit)

    def test_refused_combinations(self):
        routes = self.data["routes"]
        cases = (
            (dict(routes={"telegram": routes["telegram"]}), r"needs \[routes.anthropic\]"),
            (dict(routes={"anthropic": routes["anthropic"]}), r"notify.*\[routes.telegram\]"),
            (dict(io={}), r"io.publishes = true"),
            (dict(command=self.data["command"] + ["--test"]), r"command.*exactly"),
            (dict(service={"heartbeat_sec": 60}), r"service.*one-shot"),
            (dict(schedule={"queue_trigger": "drain"}), r"queue_trigger.*one-shot"),
            (dict(stop_post=["/usr/bin/true"]), r"stop_post.*one-shot"),
            (dict(after_run="drain"), r"after_run.*one-shot"),
            (dict(sandbox={"private_network": False, "ip_address_allow": ["localhost"]}), r"gateway only"),
            (dict(environment={f"{self.site.env_prefix}_AGENT_NOTIFY": "1"}), r"set by the agent job unit"),
        )
        for change, message in cases:
            with self.subTest(change=change), self.assertRaisesRegex(schema.ManifestError, message):
                schema.parse(dict(self.data, **change))

    def test_deterministic_agent_runs_its_own_command_without_credentials_or_gateway(self):
        command = ["/usr/bin/python3", "-I", "/usr/local/lib/example/report.py"]
        data = {"schema": 1, "class": "local-report", "uid": self.site.uid_min,
                "command": command, "helpers": {"test": command + ["--test"]},
                "schedule": {"on_calendar": ["daily"]}, "io": {"submits_to": ["reports"]},
                "agent": {"engine": "deterministic"}}
        m = schema.parse(data)
        for helper, expected in ((None, command), ("test", command + ["--test"])):
            unit = generate.service(m, helper)
            self.assertIn(f"ExecStart={' '.join(expected)}\n", unit)
            self.assertIn("PrivateNetwork=yes\n", unit)
            self.assertNotIn("LoadCredential", unit)
            self.assertNotIn("gate.service", unit)
        for changes in ({"routes": {"anthropic": {}}}, {"credentials": {"raw": ["claude-token"]}},
                        {"sandbox": {"private_network": False, "ip_address_allow": ["localhost"]}},
                        {"helpers": {}}):
            with self.subTest(changes=changes), self.assertRaises(schema.ManifestError):
                schema.parse(dict(data, **changes))

    def test_codex_requires_site_route_and_uses_site_binary(self):
        self.data["agent"].update(engine="codex", notify=False)
        anthropic = self.data["routes"].pop("anthropic")
        del self.data["credentials"]
        with self.assertRaisesRegex(schema.ManifestError, r"needs \[routes.openai\]"):
            schema.parse(self.data)
        self.data["routes"]["openai"] = {}
        with self.assertRaisesRegex(schema.ManifestError, "unknown route 'openai'"):
            schema.parse(self.data)
        route = registry.GatewayRoute("openai", ("/openai/",), lambda req, tctx: None, lambda d, w: d)
        with patch.object(registry, "gateway_routes", return_value={"openai": route}):
            self.data["routes"]["anthropic"] = anthropic
            with self.assertRaisesRegex(schema.ManifestError, r"remove \[routes.anthropic\]"):
                schema.parse(self.data)
            del self.data["routes"]["anthropic"]
            p = self.site.env_prefix
            unit = generate.service(schema.parse(self.data))
            self.assertIn(f"Environment={p}_AGENT_ENGINE=codex\n", unit)
            self.assertIn(f"Environment={p}_CODEX_BIN=/usr/local/lib/{self.site.prefix}-codex/current/codex\n", unit)
            for suffix in ("AGENT_MODEL", "AGENT_NOTIFY", "CLAUDE_BIN", "CLAUDE_SETTINGS"):
                self.assertNotIn(f"Environment={p}_{suffix}=", unit)
            site = config.loads(Path(self.site.source).read_text() + '\n[codex]\nbin = "/usr/local/bin/codex"\n')
            with config.using(site):
                self.assertIn(f"Environment={p}_CODEX_BIN=/usr/local/bin/codex\n",
                              generate.service(schema.parse(self.data)))

    def test_newjob_agent_skeleton(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            etc = Path(d) / "etc"
            etc.mkdir()
            occupied = self.site.uid_min + 10
            (etc / "passwd").write_text(f"job-existing:x:{occupied}:{occupied}::/:/usr/sbin/nologin\n")
            options = ["--jobs-dir", d, "--root", d]
            self.assertEqual(newjob.main(["agent-weekly", "--skeleton", "--kind", "agent", *options]), 2)
            p = Path(d) / "agent-weekly/job.toml"
            doc = tomllib.loads(p.read_text())
            doc["agent"]["brief"] = "/usr/local/lib/i17-example/brief.md"
            m = schema.parse(doc)
            self.assertEqual(m.uid, occupied + 1)
            self.assertEqual(m.helpers["test"], m.command + ["--test"])
            self.assertEqual(m.agent["time_limit_sec"], 1800)
            self.assertEqual(m.runtime_max_sec, 2400)
            self.assertIsNotNone(m.timer)
            self.assertNotIn("telegram", m.routes)
            with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as cm:
                newjob.main(["agent-weekly", "--kind", "agent", *options])
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("--kind requires --skeleton", err.getvalue())


class AgentRunner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pub = self.root / "pub"
        self.pub.mkdir()
        self.state = self.root / "state"
        self.state.mkdir()
        self.brief = self.root / "brief.md"
        self.brief.write_text("Read the example file.\n")
        self.settings = self.root / "settings.json"
        self.settings.write_text("{}")
        self.creds = self.root / "creds"
        self.creds.mkdir()
        (self.creds / "claude-token").write_text("fake-claude-token")
        self.binary = self.root / "engine"
        self.env = {agent_job.env_name(k): str(v) for k, v in
                    dict(AGENT_ENGINE="claude", AGENT_BRIEF=self.brief, AGENT_TIME_LIMIT=60,
                         AGENT_MODEL="example-model", AGENT_NOTIFY=1, PUB_DIR=self.pub, CLASS="agent-weekly",
                         CLAUDE_BIN=self.binary, CLAUDE_SETTINGS=self.settings, CODEX_BIN=self.binary,
                         GW="http://127.0.0.1:8088").items()}
        self.env.update(STATE_DIRECTORY=str(self.state), CREDENTIALS_DIRECTORY=str(self.creds),
                        OPENAI_API_KEY="do-not-inherit")
        self.messages = []
        self.dated = self.pub / "2026-01-05-0800.md"
        self.latest = self.pub / "latest.md"

    def engine(self, source):
        self.binary.write_text(f"#!{sys.executable}\nimport json, os, sys\nfrom pathlib import Path\n" + source)
        self.binary.chmod(0o700)

    def run_agent(self, *args, invoke=agent_job.run_process, send=None, elapsed=4):
        clock = iter((100.0, 100.0 + elapsed))
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            rc = agent_job.main(list(args), environ=self.env, invoke=invoke,
                                now=lambda: datetime(2026, 1, 5, 8, tzinfo=timezone.utc),
                                monotonic=lambda: next(clock), send=send or self.messages.append)
        self.assertEqual(list((self.state / "run").iterdir()), [])
        return rc, out.getvalue(), err.getvalue()

    def claude_reply(self, text, before=""):
        self.engine(before + f"print(json.dumps(dict(type='result', subtype='success', result={text!r})))\n")

    def test_claude_report_and_notification(self):
        gw_env = agent_job.env_name("GW")
        self.claude_reply("Findings summary", f"""
assert os.getcwd() == str(Path(os.environ['HOME']).parent / 'work')
assert Path('..').stat().st_mode & 0o777 == 0o700
assert os.environ['PATH'] == '/usr/bin:/bin'
assert 'OPENAI_API_KEY' not in os.environ
assert os.environ['CLAUDE_CODE_OAUTH_TOKEN'] == 'fake-claude-token'
assert os.environ['ANTHROPIC_BASE_URL'] == os.environ[{gw_env!r}] + '/anthropic'
assert sys.argv[1:] == ['-p', '--output-format', 'json', '--tools', 'Bash,Read,Edit,Write,Glob,Grep',
                       '--strict-mcp-config', '--setting-sources', 'project', '--settings', {str(self.settings)!r},
                       '--no-session-persistence', '--model', 'example-model']
prompt = sys.stdin.read()
assert prompt.startswith('Read the example file.') and './REPORT.md' in prompt and '${gw_env}' in prompt
Path('REPORT.md').write_text('The Markdown report.\\n')
""")
        old = self.pub / "old.md"
        old.write_text("old")
        self.latest.symlink_to(old)
        self.assertEqual(self.run_agent(), (0, "", ""))
        expected = "# agent-weekly | claude | 2026-01-05T08:00:00+00:00 | 4s | success\n\nThe Markdown report.\n"
        for p in (self.dated, self.latest):
            self.assertEqual(p.read_text(), expected)
            self.assertEqual(stat.S_IMODE(p.lstat().st_mode), 0o640)
        self.assertEqual(old.read_text(), "old")
        self.assertEqual(self.messages, ["Findings summary"])

    def test_codex_without_report_or_notify(self):
        self.env[agent_job.env_name("AGENT_ENGINE")] = "codex"
        self.env.pop(agent_job.env_name("AGENT_NOTIFY"))
        self.engine("""
assert os.environ['HOME'] == os.environ['CODEX_HOME']
assert os.environ['OPENAI_BASE_URL'] == 'http://127.0.0.1:8088/openai'
assert os.environ['OPENAI_API_KEY'] == 'gateway'
assert 'CLAUDE_CODE_OAUTH_TOKEN' not in os.environ
assert sys.argv[1:7] == ['exec', '--skip-git-repo-check', '--sandbox', 'danger-full-access', '--cd', os.getcwd()]
assert sys.argv[-3:] == ['-m', 'example-model', '-']
assert 'Write your report' in sys.stdin.read()
Path(sys.argv[sys.argv.index('--output-last-message') + 1]).write_text('Codex final text')
""")
        self.assertEqual(self.run_agent(), (0, "", ""))
        self.assertIn("Agent job success.\n\nCodex final text\n", self.latest.read_text())
        self.assertEqual(self.messages, [])

    def test_unusable_report_falls_back(self):
        for source in ("Path('REPORT.md').symlink_to('/etc/hosts')\n", "os.mkfifo('REPORT.md')\n",
                       "Path('REPORT.md').write_bytes(b'x' * (1024 * 1024 + 1))\n"):
            with self.subTest(source=source):
                self.claude_reply("Fallback text", source)
                self.assertEqual(self.run_agent(), (0, "", ""))
                self.assertIn("Agent job success.\n\nFallback text\n", self.latest.read_text())

    def test_engine_failures_do_not_log_model_output(self):
        for source in ("print('private output'); sys.exit(2)\n", "print('private output')\n",
                       "print(json.dumps(dict(type='result', subtype='error', result='private output')))\n",
                       "print(json.dumps(dict(type='result', subtype='success', is_error=True, result='private output')))\n",
                       "print('x' * (4 * 1024 * 1024 + 1))\n"):
            with self.subTest(source=source):
                self.engine("print('private stderr', file=sys.stderr)\n" + source)
                self.assertEqual(self.run_agent(), (1, "", "agent-job: failed\n"))
                self.assertTrue(self.latest.read_text().endswith("Agent job failed.\n"))
        self.assertEqual(self.messages, [f"agent-weekly: agent job failed after 0 min; report {self.dated}"] * 5)

    def test_timeout_kills_group_even_when_leader_exits_on_term(self):
        ready, term = self.state / "child-pid", self.state / "got-term"
        self.engine(f"""
import signal
signal.pthread_sigmask(signal.SIG_BLOCK, {{signal.SIGTERM}})
pid = os.fork()
if pid == 0:
    signal.signal(signal.SIGTERM, lambda *args: Path({str(term)!r}).touch())
    Path({str(ready)!r}).write_text(str(os.getpid()))
signal.pthread_sigmask(signal.SIG_UNBLOCK, {{signal.SIGTERM}})
while True:
    signal.pause()
""")

        def short_limit(argv, **kwargs):
            self.assertEqual(kwargs["limit"], 60)
            return agent_job.run_process(argv, **dict(kwargs, limit=1))

        with patch.object(agent_job, "TERM_GRACE", 0.1):
            self.assertEqual(self.run_agent(invoke=short_limit, elapsed=70), (1, "", "agent-job: timeout\n"))
        self.assertTrue(term.exists())
        try:
            fd = os.pidfd_open(int(ready.read_text()))
        except ProcessLookupError:
            pass
        else:
            try:
                self.assertEqual(select.select([fd], [], [], 1)[0], [fd], "engine descendant still running")
            finally:
                os.close(fd)
        self.assertTrue(self.latest.read_text().endswith("Agent job timeout.\n"))
        self.assertEqual(self.messages, [f"agent-weekly: agent job timeout after 1 min; report {self.dated}"])

    def test_notify_failure_keeps_report_and_returns_failure(self):
        self.claude_reply("x" * 3501)

        def refused(text):
            self.assertEqual(text, "x" * 3500)
            self.assertTrue(self.latest.exists())
            raise RuntimeError("private upstream error")

        self.assertEqual(self.run_agent(send=refused), (1, "", "agent-job: notification failed\nagent-job: failed\n"))
        self.assertIn("| success\n", self.latest.read_text())

    def test_test_probe_and_missing_binary(self):
        self.claude_reply("OK", """
assert sys.argv[sys.argv.index('--tools') + 1] == ''
assert sys.stdin.read() == 'Reply with the single word OK'
""")

        def test_invoke(argv, **kwargs):
            self.assertEqual(kwargs["limit"], 120)
            return agent_job.run_process(argv, **kwargs)

        self.assertEqual(self.run_agent("--test", invoke=test_invoke), (0, "agent-job test: ok\n", ""))
        self.binary.unlink()
        self.assertEqual(self.run_agent("--test", invoke=self.fail), (1, "agent-job test: failed\n", ""))
        self.assertEqual(list(self.pub.iterdir()), [])
        self.assertEqual(self.messages, [])

    def test_codex_probe_through_isolated_entry_point(self):
        self.env[agent_job.env_name("AGENT_ENGINE")] = "codex"
        self.engine("""
assert sys.stdin.read() == 'Reply with the single word OK'
assert 'shell_tool' in sys.argv and 'unified_exec' in sys.argv
assert 'web_search="disabled"' in sys.argv
Path(sys.argv[sys.argv.index('--output-last-message') + 1]).write_text('OK\\n')
""")
        run = subprocess.run([sys.executable, "-I", agent_job.__file__, "--test"], env=self.env,
                             capture_output=True, text=True, timeout=5)
        self.assertEqual((run.returncode, run.stdout, run.stderr), (0, "agent-job test: ok\n", ""))
        self.assertEqual(list(self.pub.iterdir()), [])
        self.assertEqual(list((self.state / "run").iterdir()), [])

    def test_invalid_brief_does_not_start_engine(self):
        for data in (b"a" * (64 * 1024 + 1), b"\xff"):
            with self.subTest(size=len(data)):
                self.brief.write_bytes(data)
                self.assertEqual(self.run_agent("--test", invoke=self.fail), (1, "agent-job test: failed\n", ""))
        self.assertFalse(self.latest.exists())
        self.assertEqual(self.messages, [])
