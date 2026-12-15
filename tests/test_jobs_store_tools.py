"""Operator job store CLIs against local Git objects and an unprivileged temporary store."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from adapt.jobs_install import Layout
from common import config, jobs_tree as jt


TOOLS = Path(__file__).resolve().parents[1] / "tools"
REQUEST = "j20260403120000-0123abcd"


@unittest.skipUnless(shutil.which("git"), "requires local Git")
class JobsStoreTools(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))     # fixtures as root writes them, whatever the login umask
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "operator"
        site = self.root / "site.toml"
        site.write_text(f'''schema = 1
[site]
name = "box"
prefix = "i17"
[operator]
home = "{self.home}"
[jobs_store]
enabled = true
private_parts = ["reports"]
''')
        self.env = {"ITEM17_SITE": str(site), "PATH": "/usr/bin:/bin", "HOME": str(self.home), "LC_ALL": "C",
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        with config.using(str(site)):
            self.layout = Layout(self.root)
        self.layout.queue.mkdir(parents=True)
        (self.layout.store / "releases").mkdir(parents=True)
        self.repo = self.home / "jobs"
        self.repo.mkdir(parents=True)
        self.git("init", "--template=", "--object-format=sha1", "--initial-branch=main")

    def git(self, *argv):
        return subprocess.check_output(["git", "-c", "user.name=Test Operator", "-c", "user.email=operator@example.com",
                                        *argv], cwd=self.repo, env=self.env, text=True, stderr=subprocess.PIPE,
                                       timeout=5).strip()

    def commit(self, files):
        for name, content in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.git("add", "--all")
        self.git("commit", "--quiet", "-m", "test revision")
        return self.git("rev-parse", "HEAD")

    def tool(self, name, *args, success=True):
        result = subprocess.run([sys.executable, "-I", str(TOOLS / name), "--root", str(self.root), *args],
                                env=self.env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode == 0, success, result.stderr or result.stdout)
        return result.stdout if success else result.stderr

    def seal_current(self, commit):
        self.tool("jobs-stage", commit)
        batch = self.layout.queue / f"{commit}.objs"
        jt.build_tree(jt.load_objects(batch), commit, None, self.layout.store / "releases" / commit, run_id="initial")
        batch.unlink()
        (self.layout.store / "current").symlink_to(f"releases/{commit}")

    def test_stage_publishes_only_committed_objects_with_ancestry(self):
        first = self.commit({"hello.py": b"print(1)\n"})
        self.seal_current(first)
        intermediate = self.commit({"hello.py": b"print(2)\n"})
        last = self.commit({"hello.py": b"print(3)\n", "lib/a.py": b"VALUE = 3\n"})
        (self.repo / "hello.py").write_bytes(b"unstaged bytes\n")
        (self.repo / "untracked.py").write_text("untracked bytes\n")

        summary = self.tool("jobs-stage")  # Site-configured operator home and local main.
        self.assertIn(f"staged job code {last[:7]} (installed {first[:7]})", summary)
        self.assertIn("1 added, 1 changed, 0 removed", summary)
        self.assertIn("watch: shared code; row jobs-install-watch", summary)
        batch = self.layout.queue / f"{last}.objs"
        self.assertEqual(batch.stat().st_nlink, 1)
        objects = jt.load_objects(batch)
        self.assertIn(intermediate, objects)
        self.assertIn(first, objects)
        release = self.root / "verified"
        jt.build_tree(objects, last, first, release, run_id="verify")
        self.assertEqual((release / "hello.py").read_bytes(), b"print(3)\n")
        self.assertFalse((release / "untracked.py").exists())
        before = batch.stat().st_ino
        self.assertIn("already in the queue", self.tool("jobs-stage", last, success=False))
        self.assertEqual(batch.stat().st_ino, before)
        self.assertEqual(list(self.layout.queue.iterdir()), [batch])

    def test_stage_refuses_unrelated_and_unsafe_commits_without_queue_files(self):
        first = self.commit({"run.py": b"print(1)\n"})
        self.seal_current(first)
        unrelated = self.git("commit-tree", f"{first}^{{tree}}", "-m", "unrelated")
        self.assertIn("not_descendant", self.tool("jobs-stage", unrelated, success=False))
        self.assertIn("a commit, not an option", self.tool("jobs-stage", "--", "-x", success=False))
        (self.repo / "shortcut").symlink_to("run.py")
        self.git("add", "shortcut")
        self.git("commit", "--quiet", "-m", "unsafe symlink")
        self.assertIn("refused, nothing staged", self.tool("jobs-stage", success=False))
        self.assertEqual(list(self.layout.queue.iterdir()), [])
        (self.repo / "shortcut").unlink()
        self.commit({"oversize": b"x" * (jt.MAX_BLOB + 1)})
        self.assertIn("too_big", self.tool("jobs-stage", success=False))
        self.assertEqual(list(self.layout.queue.iterdir()), [])

    def test_private_stage_takes_ancestry_base_from_status_and_no_private_store(self):
        first = self.commit({"run.py": b"print(1)\n"})
        last = self.commit({"run.py": b"print(2)\n"})
        (self.layout.queue / "status.json").write_text(json.dumps({
            "v": 1, "requests": [], "parts": {"reports": {"current": first}},
        }))
        self.assertFalse(self.layout.part_store("reports").exists())
        self.assertIn("not configured", self.tool("jobs-stage", "--private", "absent", success=False))
        summary = self.tool("jobs-stage", "--private", "reports", "--repo", str(self.repo / ".git"), last)
        self.assertIn(f"staged private part reports {last[:7]} (installed {first[:7]})", summary)
        self.assertNotIn("classes:", summary)
        batch = self.layout.queue / f"{last}.private-reports.objs"
        release = self.root / "private-verified"
        jt.build_tree(jt.load_objects(batch), last, first, release, run_id="private", private=True)
        self.assertEqual((release / "run.py").read_bytes(), b"print(2)\n")

    def test_status_shows_progress_mounts_and_door_answers(self):
        first = self.commit({"run.py": b"print(1)\n"})
        self.seal_current(first)
        last = self.commit({"run.py": b"print(2)\n"})
        status = {"v": 1, "parts": {"reports": {"current": "f" * 40}}, "requests": [
            {"id": REQUEST, "kind": "install", "from": first, "to": last, "state": "parked",
             "row": "jobs-install", "link": "https://example.com/approve", "classes": ["daily"]},
            {"id": "j20260402120000-0123abcd", "kind": "install", "from": first, "to": last, "state": "failed",
             "reason": "test_failed", "diag": [{"unit": "i17-job-daily-test.service", "result": "exit-code",
                                                "exit_status": 2, "invocation": "0123456789abcdef" * 2}]},
        ]}
        (self.layout.queue / "status.json").write_text(json.dumps(status))
        pid = self.layout.proc / "77"
        pid.mkdir(parents=True)
        (pid / "mountinfo").write_text(f"1 2 3:4 /usr/local/lib/i17-jobs/releases/{first} /run/code ro - ext4 x\n")
        (pid / "cgroup").write_text("0::/system.slice/i17-job-daily.service\n")
        output = self.tool("jobs-status")
        self.assertIn(f"current   {first}  (initial)", output)
        self.assertIn(f"main {last[:7]}: 1 commit(s) not installed", output)
        self.assertIn(f"private reports: current {'f' * 40}", output)
        self.assertIn(f"{REQUEST} install {last[:7]} parked row jobs-install https://example.com/approve classes daily",
                      output)
        self.assertIn("failed (test_failed)", output)
        self.assertIn("i17-job-daily-test.service result=exit-code exit=2", output)
        self.assertIn(f"mounted {first[:7]}: i17-job-daily.service", output)
        (pid / "cgroup").unlink()
        self.assertIn(f"mounted {first[:7]}: pid 77", self.tool("jobs-status"))

        unrelated = self.git("commit-tree", f"{first}^{{tree}}", "-m", "diverged")
        self.git("update-ref", "refs/heads/main", unrelated)
        self.assertIn(f"main {unrelated[:7]}: not a descendant of current", self.tool("jobs-status"))

    def test_rollback_and_retry_leave_empty_requests_and_refuse_duplicates(self):
        occupied = self.layout.queue / "rollback.request"
        occupied.symlink_to("missing")
        self.assertIn("already in the queue", self.tool("jobs-stage", "--rollback", success=False))
        self.assertEqual(os.readlink(occupied), "missing")
        occupied.unlink()
        self.tool("jobs-stage", "--rollback")
        self.assertIn("request ID", self.tool("jobs-stage", "--retry", "bad-id", success=False))
        self.tool("jobs-stage", "--retry", REQUEST)
        self.assertIn("already in the queue", self.tool("jobs-stage", "--retry", REQUEST, success=False))
        files = {path.name: path.read_bytes() for path in self.layout.queue.iterdir()}
        self.assertEqual(files, {"rollback.request": b"", f"{REQUEST}.retry": b""})
