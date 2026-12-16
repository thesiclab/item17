"""The public examples: every examples/classes manifest parses against examples/site.toml (with the backup class
named in read_everything and the raw credentials listed, as the example comments say), and generates units."""

import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

from common import config
from install import client_stamp, render
from manifest import generate
from manifest.schema import load, parse
from tests.helpers import ROOT

CLASSES = os.path.join(ROOT, "examples", "classes")
# the documented fake set for examples (CONTRIBUTING.md): hosts under the example domains, host paths under the
# example layout. A path is checked when its first folder is one a real box's private paths live under.
FAKE_HOST = r"(^|\.)example\.(com|net|org)$"
HOST_PATH = re.compile(r"(?<![A-Za-z0-9_.:/~-])(/(?:home|Users|srv|usr|etc|var|opt|mnt|media|root|run|tmp|data)"
                       r"(?:/[A-Za-z0-9._@*<>+-]+)*)")
FAKE_PATH_PREFIXES = ("/home/operator", "/srv", "/usr/bin/",
                      "/usr/local/lib/i17-", "/usr/local/lib/lab-", "/etc/i17", "/etc/lab", "/etc/<prefix>",
                      "/usr/local/lib/<prefix>-site/",
                      "/var/lib", "/root", "/run/i17-",
                      # system paths the aws-ebs example names (docs/aws-ebs.md)
                      "/usr/sbin/nologin", "/usr/sbin/resize2fs", "/usr/local/bin/aws_signing_helper",
                      "/usr/local/sbin/ebs-ops-gate", "/etc/credstore.encrypted/i17-", "/etc/credstore.encrypted/lab-",
                      "/etc/credstore.encrypted/<prefix>-",
                      # the key sweep's scanner (VENDOR.md)
                      "/usr/local/bin/gitleaks",
                      # the vault providers' default executables (docs/vault.md)
                      "/usr/local/bin/pass-cli")
# whole system folders an example names as such (the key sweep's roots): only these exact paths, nothing under them
FAKE_PATH_EXACT = {"/home", "/tmp", "/var/tmp"}


def example_telegram_targets(text):
    """Enable the commented settings exactly as a reader of the example would."""
    lines = text.split("# [telegram.targets]", 1)[1].split("\n\n", 1)[0].splitlines()[1:]
    return "[telegram.targets]\n" + "\n".join(line.removeprefix("# ") for line in lines) + "\n"


class Examples(unittest.TestCase):
    def site(self):
        with open(os.path.join(ROOT, "examples", "site.toml"), encoding="utf-8") as f:
            text = f.read()
        text = text.replace('read_everything = []  ', 'read_everything = ["backup"]  ', 1)
        text = text.replace('raw = []  ', 'raw = ["restic", "claude-token", "vapid-key"]  ', 1)
        text += "\n" + example_telegram_targets(text)
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, True))
        p = os.path.join(d, "site.toml")
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        s = config.load(p)
        self.assertEqual(s.v("classes", "read_everything"), ["backup"])
        return s

    def test_example_classes_parse_and_generate(self):
        s = self.site()
        with config.using(s):
            ms = {}
            for path in sorted(Path(CLASSES).glob("*/job.toml")):
                manifest = parse(tomllib.loads(render.fill(path.read_text(), s, str(path))), source=str(path))
                ms[manifest.job_class] = manifest
            self.assertEqual(sorted(ms), ["agent-weekly", "approve-push", "backup", "claude-digest", "daily-score",
                                          "heal-agent", "key-sweep", "publish-report", "script-review", "status-bot",
                                          "wallet-subs"])
            for m in ms.values():
                files = generate.files_for(m)
                self.assertIn(f"/etc/systemd/system/{s.prefix}-job-{m.job_class}.service", files)
            self.assertIsNone(ms["status-bot"].timer)
            unit = f"/etc/systemd/system/{s.prefix}-job-status-bot.service"
            self.assertIn("Restart=always", generate.files_for(ms["status-bot"])[unit])

    def test_key_sweep_walkthrough_installs_the_rendered_job(self):
        s = self.site()
        guide = (Path(ROOT) / "docs/key-sweep.md").read_text()
        outputs = dict(re.findall(r"--file (examples/classes/key-sweep/\S+) > (\S+)", guide))
        manifest = re.search(r"^sudo tools/item17 install-class (\S+)", guide, re.M)[1]
        with tempfile.TemporaryDirectory() as directory, config.using(s):
            for source, output in outputs.items():
                path = Path(ROOT) / source
                (Path(directory) / output).write_text(render.fill(path.read_text(), s, source))
            self.assertEqual(load(os.path.join(directory, manifest)).job_class, "key-sweep")

    def test_class_examples_render_the_site_python(self):
        s = self.site()
        python = "/opt/lab/bin/python3"
        s.data["python"]["bin"] = python
        for name in ("claude-digest", "daily-score", "publish-report", "status-bot"):
            path = Path(CLASSES) / name / "job.toml"
            with self.subTest(name=name), config.using(s):
                m = parse(tomllib.loads(render.fill(path.read_text(), s, str(path))), source=str(path))
                self.assertEqual(m.command[0], python)
                if name in ("claude-digest", "daily-score"):
                    self.assertEqual(m.helpers["test"][0], python)

    def test_agent_walkthrough_runs_against_the_selected_site(self):
        guide = (Path(ROOT) / "docs/agent-jobs.md").read_text()
        command = re.search(r"`(sudo tools/item17 run agent-weekly [^`]+)`", guide)[1]
        site_file = "/etc/lab/site.toml"
        self.assertEqual(shlex.split(command.replace("$site_file", site_file)),
                         ["sudo", "tools/item17", "run", "agent-weekly", "--site", site_file])

    def test_key_sweep_install_documents_a_working_telegram_target(self):
        with open(os.path.join(ROOT, "docs", "key-sweep.md"), encoding="utf-8") as f:
            install = f.read().split("## Install\n", 1)[1].split("## ", 1)[0]
        before_command = install.split("sudo tools/item17 install-class", 1)[0]
        snippet = re.search(r"```toml\n(.*?)\n```", before_command, re.DOTALL)
        self.assertIsNotNone(snippet, "configure the target before running install-class")
        with open(os.path.join(ROOT, "examples", "site.toml"), encoding="utf-8") as f:
            site = config.loads(f.read() + "\n" + snippet[1])
        path = Path(CLASSES) / "key-sweep" / "job.toml"
        with config.using(site):
            text = render.fill(path.read_text(), site, str(path))
            grant = parse(tomllib.loads(text), source=str(path)).tctx()["telegram"]
            self.assertEqual(grant["chat_id"], "-1001234567890")

    def test_example_values_are_fake(self):
        """Named example destinations use the documented fake set; hosts and paths use the fake layout."""
        with open(os.path.join(ROOT, "examples", "site.toml"), encoding="utf-8") as f:
            targets = tomllib.loads(example_telegram_targets(f.read()))["telegram"]["targets"]
        for target in targets.values():
            self.assertEqual(target["chat_id"], "-1001234567890")
            self.assertIn(target["topic"], range(101, 110))
        tomls = []
        for dp, _dirs, files in os.walk(os.path.join(ROOT, "examples")):
            tomls += [os.path.join(dp, n) for n in files if n.endswith(".toml")]
        self.assertGreaterEqual(len(tomls), 8)
        for p in tomls:
            with open(p, "rb") as f:
                d = tomllib.load(f)
            routes = d.get("routes", {})
            tg = routes.get("telegram")
            if tg:
                self.assertIn(tg["target"], targets, p)
                self.assertNotIn("chat_id", tg, p)
                self.assertNotIn("topic", tg, p)
            for route in routes.values():
                for key in ("hosts", "link_hosts"):
                    for h in route.get(key, []) if isinstance(route, dict) else []:
                        self.assertRegex(h, FAKE_HOST, f"{p}: {key} {h}")
        for dp, _dirs, files in os.walk(os.path.join(ROOT, "examples")):
            for n in files:
                if n.endswith(".pyc"):
                    continue
                p = os.path.join(dp, n)
                with open(p, encoding="utf-8", errors="replace") as f:
                    text = f.read()
                for m in HOST_PATH.finditer(text):
                    self.assertTrue(m.group(1).startswith(FAKE_PATH_PREFIXES) or m.group(1) in FAKE_PATH_EXACT,
                                    f"{p}: {m.group(1)}")

    def test_fake_set_checks_catch_a_real_value(self):
        self.assertIsNotNone(HOST_PATH.search('command = ["/home/alice/bin/job"]'))
        self.assertFalse(HOST_PATH.search('x = "/home/alice/bin/job"').group(1).startswith(FAKE_PATH_PREFIXES))
        self.assertFalse(HOST_PATH.search('x = "/mnt/nas/backup"').group(1).startswith(FAKE_PATH_PREFIXES))
        self.assertNotRegex("api.example.invalid", FAKE_HOST)
        self.assertNotRegex("api.example.com.invalid", FAKE_HOST)

    def test_quickstart_class_matches_the_quickstart(self):
        s = self.site()
        src = os.path.join(ROOT, "examples", "quickstart", "hello.toml")
        r = subprocess.run([sys.executable, "install/render.py", "--site", s.source, "--file", src],
                           cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr)
        with config.using(s):
            m = parse(tomllib.loads(r.stdout), source=src)
            files = generate.files_for(m)
        self.assertEqual(m.job_class, "hello")
        self.assertEqual(sorted(m.routes), ["fetch"])
        self.assertNotIn("test", m.helpers)
        self.assertEqual(m.command[0], s.python)
        self.assertTrue(s.v("site", "job_uid_min") <= m.uid <= s.v("site", "job_uid_max"))
        unit = files[f"/etc/systemd/system/{s.prefix}-job-hello.service"]
        self.assertIn("/srv/jobs/hello", unit)
        self.assertNotIn("daily-score", unit)

    def test_render_refuses_an_unknown_placeholder_or_missing_input(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "example.conf"
            s = self.site()
            argv = [sys.executable, "install/render.py", "--site", s.source, "--file", str(src)]
            for text, reason in ((None, "No such file"), ("x=@UNKNOWN@\n", "unknown placeholder")):
                if text is not None:
                    src.write_text(text)
                r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 1)
                self.assertEqual(r.stdout, "")
                self.assertIn(reason, r.stderr)

    def test_example_code_paths_name_their_own_class(self):
        """A copied example keeps working only if every /srv/jobs/<x> path in it is its own class's folder."""
        tomls = [os.path.join(CLASSES, n, "job.toml") for n in os.listdir(CLASSES)]
        tomls.append(os.path.join(ROOT, "examples", "quickstart", "hello.toml"))
        for p in tomls:
            with open(p, "rb") as f:
                d = tomllib.load(f)
            for folder in re.findall(r"/srv/jobs/([a-z0-9-]+)", json.dumps(d)):
                self.assertEqual(folder, d["class"], p)

    def test_quickstart_script_posts_fetch_with_the_url_in_the_body(self):
        s = config.loads('schema = 1\n[site]\nname = "box"\nprefix = "lab"')
        seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                ok = self.path == "/fetch"
                body = b"<html>hello</html>" if ok else b'{"error": "fetch: POST /fetch only", "hop": "gate"}'
                self.send_response(200 if ok else 404)
                if ok:
                    self.send_header(f"X-{s.prefix.title()}-Hop", "upstream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class U(HTTPServer):
            address_family = socket.AF_UNIX

            def server_bind(self):
                self.socket.bind(self.server_address)

            def get_request(self):
                return self.socket.accept()[0], ("local", 0)

        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, True))
        sock = os.path.join(d, "bridge.sock")
        srv = U(sock, H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        client = client_stamp.build(d, s)
        src = Path(ROOT) / "examples/quickstart/hello.py"
        script = Path(d) / "hello.py"
        script.write_text(render.fill(src.read_text(), s, str(src)))
        env = {"PATH": "/usr/bin:/bin", "HOME": d, f"{s.env_prefix}_GW": f"unix:{sock}", "PYTHONPATH": client}
        r = subprocess.run([sys.executable, str(script)], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("example.com answered 200", r.stdout)
        self.assertEqual(seen[0][0], "/fetch")
        self.assertEqual(seen[0][1]["url"], "https://example.com/")


class BackupCompareRule(unittest.TestCase):
    """examples/site-package compare rule_backup against what the shipped runner's --dry-run really prints."""

    def dry_run_journal(self, uncovered=(), inv="t"):
        import contextlib
        import io
        from unittest import mock
        from backup import run as brun
        from common.log import Log

        class FakeRestic:
            def run(self, *args, timeout=0):
                if args[0] == "snapshots":
                    out = json.dumps([{"summary": {"total_files_processed": 100}}])
                else:
                    out = json.dumps({"message_type": "summary", "total_files_processed": 100,
                                      "total_bytes_processed": 4096})
                return subprocess.CompletedProcess(args, 0, out, "")

        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, True))
        cov = {"sources": ["/home/operator", "/srv/pub"], "uncovered": list(uncovered)}
        buf = io.StringIO()
        with mock.patch.object(brun, "prepare", lambda a, log: (d, cov, "/dev/null", FakeRestic())), \
                contextlib.redirect_stdout(buf), config.using(os.path.join(ROOT, "examples", "site.toml")):
            rc = brun.dry_run(None, Log("backup", io.StringIO()))
        lines = buf.getvalue().splitlines()
        return rc, "\n".join(json.dumps({"MESSAGE": ln, "_SYSTEMD_INVOCATION_ID": inv}) for ln in lines)

    def compare(self, test, old):
        from migrate import compare
        sys.path.insert(0, os.path.join(ROOT, "examples", "site-package"))
        self.addCleanup(sys.path.remove, os.path.join(ROOT, "examples", "site-package"))
        from item17_example import compare as ex
        with config.using(os.path.join(ROOT, "examples", "site.toml")):
            return compare.compare("backup", test, old, 0, rule_table=ex.RULES)

    def test_a_healthy_dry_run_passes(self):
        rc, test = self.dry_run_journal()
        self.assertEqual(rc, 0)
        ok, out = self.compare(test, "")
        self.assertTrue(ok, "\n".join(out))
        self.assertIn("info the old job's last run states no source count; not compared", "\n".join(out))

    def test_an_uncovered_path_fails(self):
        _rc, test = self.dry_run_journal(uncovered=["/srv/new"])
        ok, out = self.compare(test, "")
        self.assertFalse(ok)
        self.assertIn("FAIL every path has a backup decision", "\n".join(out))

    def test_the_old_jobs_source_count_is_compared_when_stated(self):
        _rc, test = self.dry_run_journal()
        old = json.dumps({"MESSAGE": "backup: sources=3", "_SYSTEMD_INVOCATION_ID": "o"})
        ok, out = self.compare(test, old)
        self.assertFalse(ok)
        self.assertIn("FAIL the same number of sources as the old job (3)", "\n".join(out))
        old = json.dumps({"MESSAGE": "backup: sources=2", "_SYSTEMD_INVOCATION_ID": "o"})
        ok, out = self.compare(test, old)
        self.assertTrue(ok, "\n".join(out))


if __name__ == "__main__":
    unittest.main()
