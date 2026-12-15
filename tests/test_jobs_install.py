"""Offline installs through the real door client, with a local approval socket and fake systemd."""
import copy
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import socketserver
import tarfile
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from adapt import jobs_install as ji
from adapt.jobs_store_support import System
from common import approve_canon as canon, config, door, jobs_tree, paths
from install import render
from jobs import release_timer
from tests.test_jobs_release import ARCHIVE_NAME, COMMIT as RELEASE_COMMIT, FakeGate, PATTERN, REPOSITORY, _checksum, _tar


def objects(files, parent=None):
    """SHA-1 objects and exact batch framing. No Git is run by these fixtures or the installer."""
    data = {}

    def add(kind, body):
        oid = hashlib.sha1(kind + b" " + str(len(body)).encode() + b"\0" + body).hexdigest()
        data[oid] = kind, body
        return oid

    def tree(items):
        children = {}
        for name, body in items.items():
            first, sep, tail = name.partition("/")
            if sep:
                children.setdefault(first, {})[tail] = body
            else:
                children[first] = body
        entries = []
        for name, body in children.items():
            folder = isinstance(body, dict)
            mode, oid = (b"40000", tree(body)) if folder else (b"100644", add(b"blob", body))
            name = name.encode()
            entries.append((name + (b"/" if folder else b""), mode + b" " + name + b"\0" + bytes.fromhex(oid)))
        return add(b"tree", b"".join(entry for _, entry in sorted(entries)))

    root = tree(files)
    header = b"tree " + root.encode() + b"\n"
    if parent:
        header += b"parent " + parent[0].encode() + b"\n"
    commit = add(b"commit", header + b"\nA message the operator should never see\n")
    if parent:
        data[parent[0]] = parent[1][parent[0]]
    return commit, data


def batch(data):
    return b"".join(oid.encode() + b" " + kind + b" " + str(len(body)).encode() + b"\n" + body + b"\n"
                    for oid, (kind, body) in data.items())


class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        msg = canon.parse_canonical(self.rfile.readline().removesuffix(b"\n"))
        server = self.server
        server.calls.append(msg)
        op = msg["op"]
        answer = {"v": 1}
        if op == "park":
            if server.run_now:
                answer.update(verdict="run", tier="window")
            else:
                answer.update(verdict="park", tier="touch" if msg["actions"] == ["jobs-install-watch"] else "window",
                              request="q20260101000000-1234abcd", link="https://example.com/approve", reason="touch")
        elif op == "status":
            answer.update(state=server.state)
        elif op == "use":
            if server.deny_use:
                answer.update(ok=False, reason="grant_used")
            else:
                answer.update(ok=True)
        self.wfile.write(canon.canonical(answer) + b"\n")


class FakeSystem:
    def __init__(self, layout):
        self.layout = layout
        self.calls = []
        self.busy = False
        self.bad_bind = False
        self.failed_test = False
        self.fail_next_restart = False
        self.fail_restore = False
        self.active_test = False

    def show(self, unit):
        return {"ActiveState": "active" if (not unit.endswith("-test.service") or self.active_test) else "inactive"}

    def check_bindings(self, classes, layout):
        if self.bad_bind:
            raise ji.Refusal("unit_bindings_bad")

    def idle(self, units, timeout):
        self.calls.append(("idle", units))
        if self.busy:
            raise ji.Refusal("busy")

    def test(self, unit, timeout):
        before, candidate = ji.pointer(self.layout.store, "current"), ji.pointer(self.layout.store, "candidate")
        self.calls.append(("test", unit, before, candidate))
        if self.failed_test:
            return System.diag(unit, {"Result": "exit-code", "ExecMainStatus": "2", "InvocationID": "a" * 32})
        return None

    def restart(self, unit, expected):
        self.calls.append(("restart", unit, expected[self.layout.run]))
        if self.fail_next_restart or self.fail_restore:
            self.fail_next_restart = False
            return System.diag(unit, {}, "restart_failed")
        return None


class DoorTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))     # fixtures as root writes them, whatever the login umask
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(tmp)
        s = config.loads('''schema = 1
[site]
name = "host1"
prefix = "demo"
[jobs_store]
enabled = true
''')
        self.enterContext(config.using(s))
        self.p = ji.Layout(tmp)
        for path, mode in ((self.p.store, 0o755), (self.p.store / "releases", 0o755),
                           (self.p.store / "staging", 0o700), (self.p.state, 0o700), (self.p.queue, 0o1770),
                           (self.p.lock.parent, 0o755), (self.p.review_in, 0o755), (self.p.review_out, 0o755),
                           (self.p.manifests, 0o755), (self.p.proc, 0o755)):
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(mode)
        self.owner = os.geteuid()
        self.group = os.getegid()
        # The fixture needs group access and the sticky bit, but not setgid inheritance.
        # Some unprivileged runners prohibit setting S_ISGID even on an owned directory.
        check = ji.checked_dir

        def checked(path, owner, mode, group=None):
            return check(path, owner, 0o1770 if path == self.p.queue else mode, group)

        self.enterContext(patch.object(ji, "checked_dir", checked))
        self.original = {"reports/main.py": b"print(1)\n", "reports/probe.py": b"print('ok')\n"}
        self.base = objects(self.original)
        raw = self.root / "base.objs"
        raw.write_bytes(batch(self.base[1]))
        jobs_tree.build_tree(jobs_tree.load_objects(raw), self.base[0], None,
                             self.p.store / "releases" / self.base[0], run_id="base")
        for pointer in ("current", "candidate"):
            ji.set_pointer(self.p.store, pointer, self.base[0])
        self.manifest()
        self.sys = FakeSystem(self.p)
        self.alerts = []
        self.t = 1767225600
        self.installer = ji.Installer(self.p, system=self.sys, approve=lambda op, **kw: getattr(door, op)(**kw),
                                      send=self.alerts.append, owner=self.owner, queue_gid=self.group,
                                      reviewer=(self.owner, self.group), clock=lambda: self.t, wait=0)
        self.server = self.enterContext(socketserver.UnixStreamServer(str(self.root / "approve.sock"), Peer))
        self.server.calls, self.server.state, self.server.deny_use, self.server.run_now = [], "parked", False, False
        self.enterContext(patch.object(paths, "APPROVE_SOCKET", self.server.server_address))
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def manifest(self, *, root="reports"):
        (self.p.manifests / "reports.toml").write_text(f'''schema = 1
class = "reports"
uid = 20040
command = ["/usr/bin/python3", "-I", "{self.p.run}/{root}/main.py"]
[helpers]
test = ["/usr/bin/python3", "-I", "{self.p.run}/{root}/main.py", "--test"]
[service]
heartbeat_sec = 300
[token]
max_lifetime_seconds = 86400
[sandbox]
code_roots = ["{root}"]
''')

    def stage(self, files=None):
        self.t += 1
        if files is None:
            files = dict(self.original, **{"reports/main.py": b"print(2)"})
        commit, data = objects(files, self.base)
        file = self.p.queue / (commit + ".objs")
        file.write_bytes(batch(data))
        return commit

    def request(self, name):
        (self.p.queue / name).touch()

    def pass_(self):
        self.installer.run()
        return ji.read_status(self.p, owner=self.owner)

    @staticmethod
    def find(status, commit, kind="install"):
        return next(r for r in status["requests"] if r["to"] == commit and r["kind"] == kind)

    def park(self, files=None):
        commit = self.stage(files)
        staged = self.find(self.pass_(), commit)
        self.assertEqual(staged["state"], "parked")
        return commit, staged

    def approve(self, commit, kind="install"):
        self.server.state = "granted"
        return self.find(self.pass_(), commit, kind)

    def assert_pointers(self, current, candidate, previous=None):
        self.assertEqual(ji.pointers(self.p.store), {"current": current, "previous": previous, "candidate": candidate})

    def test_candidate_test_precedes_switch_bind_and_rollback(self):
        commit, staged = self.park()
        self.assertEqual(staged["row"], "jobs-install")
        park = self.server.calls[0]
        self.assertNotIn("message", " ".join(park["summary"]))
        self.assertIn("Review: skipped", park["summary"][2])
        self.assertEqual(self.sys.calls, [])
        record = self.installer.state["requests"][staged["id"]]
        self.assertEqual(park["args_sha256"], door.args_sha256("jobs-install", "install", {
            "from": self.base[0], "to": commit, "tree_sha256": record["tree_sha256"], "private": None}))
        self.assertEqual(self.approve(commit)["state"], "installed")
        self.assertEqual(self.server.calls[-1]["args_sha256"], park["args_sha256"])
        self.assertEqual(self.sys.calls[-2:], [("test", "demo-job-reports-test.service", self.base[0], commit),
                                               ("restart", "demo-job-reports.service", commit)])
        self.assert_pointers(commit, commit, self.base[0])
        self.request("rollback.request")
        self.assertEqual(self.find(self.pass_(), self.base[0], "rollback")["row"], "jobs-rollback")
        self.assertEqual(self.approve(self.base[0], "rollback")["state"], "installed")
        self.assert_pointers(self.base[0], self.base[0], commit)
        self.request("rollback.request")
        self.assertEqual(self.pass_()["refusals"]["rollback_refused"], 1)

    def test_open_window_install_uses_no_grant(self):
        self.server.run_now = True
        commit = self.stage()
        self.assertEqual(self.find(self.pass_(), commit)["state"], "installed")
        self.assertEqual([msg["op"] for msg in self.server.calls], ["park"])

    def test_release_handoff_uses_the_same_approval_and_candidate_tests(self):
        self.p.settings["repository"] = REPOSITORY
        self.p.spool.mkdir(parents=True, mode=0o700)
        gate = FakeGate()
        files = dict(self.original, **{"reports/main.py": b"print(2)\n"})
        archive = gzip.compress(_tar([(p, data, tarfile.REGTYPE, 0o644) for p, data in files.items()]))
        gate.assets[ARCHIVE_NAME] = archive
        gate.assets[ARCHIVE_NAME + ".sha256"] = _checksum(archive)
        for asset in gate.responses["/releases/latest"]["assets"]:
            asset["size"] = len(gate.assets[asset["name"]])
        release_timer.fetch(self.p.spool, REPOSITORY, PATTERN, gateway=gate)
        with patch.object(ji.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=self.owner)):
            self.installer.run(from_release=True)
        status = ji.read_status(self.p, owner=self.owner)
        self.assertEqual(self.find(status, RELEASE_COMMIT)["state"], "parked")
        self.assert_pointers(self.base[0], self.base[0])
        self.assertEqual(self.approve(RELEASE_COMMIT)["state"], "installed")
        self.assertIn(("test", "demo-job-reports-test.service", self.base[0], RELEASE_COMMIT), self.sys.calls)
        self.assert_pointers(RELEASE_COMMIT, RELEASE_COMMIT, self.base[0])

    def test_opaque_and_listed_class_require_touch(self):
        for files in (dict(self.original, **{"reports/main.py": b"a\x00b"}), None):
            if files is None:
                self.p.settings["watch_classes"] = ["reports"]
            self.server.run_now = True
            commit = self.stage(files)
            status = self.find(self.pass_(), commit)
            self.assertEqual((status["row"], status["state"], status["reason"]),
                             ("jobs-install-watch", "refused", "park_refused"))
            self.assert_pointers(self.base[0], self.base[0])

    def test_watched_rollback_needs_touch(self):
        self.p.settings["watch_classes"] = ["reports"]
        commit, _ = self.park()
        self.assertEqual(self.approve(commit)["state"], "installed")
        self.request("rollback.request")
        self.assertEqual(self.find(self.pass_(), self.base[0], "rollback")["row"], "jobs-install-watch")

    def test_missing_or_mismatched_review_does_not_park(self):
        self.p.settings["review"] = True
        commit = self.stage()
        self.assertEqual(self.find(self.pass_(), commit)["state"], "reviewing")
        path, = self.p.review_in.glob("*.json")
        review = json.loads(path.read_bytes())
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), path.stem)
        self.assertIn("\\ No newline at end of file", review["diff"])
        verdict = self.p.review_out / path.name
        verdict.write_text(json.dumps({"v": 1, "kind": "jobs-diff", "input": "e" * 64, "verdict": "ok"}))
        self.assertEqual(self.find(self.pass_(), commit)["state"], "reviewing")
        self.assertFalse(self.server.calls)
        self.t += ji.REVIEW_AGE
        self.assertEqual(self.find(self.pass_(), commit)["reason"], "reviews_missing")
        self.assertFalse(path.exists())

    def test_matching_verdict_parks_and_block_cannot_run_in_window(self):
        self.p.settings["review"] = True
        self.server.run_now = True
        commit = self.stage()
        self.pass_()
        path, = self.p.review_in.glob("*.json")
        (self.p.review_out / path.name).write_text(json.dumps({"v": 1, "kind": "jobs-diff", "input": path.stem,
                                                                "verdict": "fail"}))
        self.assertEqual(self.find(self.pass_(), commit)["reason"], "park_refused")
        self.assertIn("Review: BLOCK", self.server.calls[0]["summary"][2])
        self.assertEqual(self.server.calls[0]["actions"], ["jobs-install-watch"])

    def test_blocking_verdict_can_be_approved_by_touch(self):
        self.p.settings["review"] = True
        commit = self.stage()
        self.pass_()
        path, = self.p.review_in.glob("*.json")
        (self.p.review_out / path.name).write_text(json.dumps({"v": 1, "kind": "jobs-diff", "input": path.stem,
                                                               "verdict": "fail"}))
        parked = self.find(self.pass_(), commit)
        self.assertEqual((parked["state"], parked["row"]), ("parked", "jobs-install-watch"))
        self.assertEqual(self.approve(commit)["state"], "installed")

    def test_use_failure_is_never_retried(self):
        commit, _ = self.park()
        self.server.deny_use = True
        self.assertEqual(self.approve(commit)["reason"], "use_refused")
        self.pass_()
        self.assertEqual(sum(call["op"] == "use" for call in self.server.calls), 1)
        self.assertFalse(self.sys.calls)

    def test_grant_expiry_and_decline_never_run(self):
        for state, reason in (("expired", "grant_expired"), ("declined", "park_refused")):
            commit, _ = self.park()
            self.server.state = state
            self.assertEqual(self.find(self.pass_(), commit)["reason"], reason)
        self.assertFalse(self.sys.calls)

    def test_busy_lock_can_be_reparked_only_once(self):
        commit, staged = self.park()
        with self.p.lock.open("wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.approve(commit)["state"], "busy")
        id_ = staged["id"]
        self.request(id_ + ".retry")
        self.assertEqual(self.find(self.pass_(), commit)["state"], "parked")
        self.sys.busy = True
        self.assertEqual(self.approve(commit)["state"], "busy")
        self.request(id_ + ".retry")
        self.assertEqual(self.pass_()["refusals"]["retry_refused"], 1)
        self.assert_pointers(self.base[0], self.base[0])

    def test_unsafe_lock_refuses_after_spend(self):
        commit, _ = self.park()
        self.p.lock.symlink_to(self.root / "elsewhere")
        self.assertEqual(self.approve(commit)["reason"], "install_lock_unsafe")
        self.assert_pointers(self.base[0], self.base[0])

    def test_recheck_refuses_pointer_change_and_staged_tampering(self):
        commit, staged = self.park()
        stage = self.p.store / "staging" / staged["id"]
        (stage / "reports/main.py").write_text("changed")
        self.assertEqual(self.approve(commit)["reason"], "changed")
        commit, _ = self.park()
        ji.set_pointer(self.p.store, "current", None)
        self.assertEqual(self.approve(commit)["reason"], "moved")
        self.assertFalse(self.sys.calls)

    def test_classification_change_leaves_current_alone(self):
        commit, _ = self.park()
        self.p.settings["watch_classes"] = ["reports"]
        self.assertEqual(self.approve(commit)["reason"], "reclassified")
        self.assert_pointers(self.base[0], self.base[0])

    def test_missing_candidate_code_or_wrong_effective_bind_refuses_before_tests(self):
        commit, _ = self.park({"reports/probe.py": b"content"})
        self.assertEqual(self.approve(commit)["reason"], "code_roots_missing")
        commit, _ = self.park()
        self.sys.bad_bind = True
        self.assertEqual(self.approve(commit)["reason"], "unit_bindings_bad")
        self.assertFalse(self.sys.calls)

    def test_test_failure_restores_candidate_and_reports_no_journal(self):
        commit, _ = self.park()
        self.sys.failed_test = True
        result = self.approve(commit)
        self.assertEqual(result["reason"], "test_failed")
        self.assertEqual(result["diag"], [{"unit": "demo-job-reports-test.service", "result": "exit-code",
                                           "invocation": "a" * 32, "exit_status": 2}])
        self.assertEqual(self.alerts[-1]["counts"], {"jobs_install_failed": 1})
        self.assert_pointers(self.base[0], self.base[0])

    def test_running_failed_test_keeps_candidate_until_it_stops(self):
        commit, _ = self.park()
        self.sys.failed_test = self.sys.active_test = True
        self.assertEqual(self.approve(commit)["state"], "installing")
        self.assert_pointers(self.base[0], commit)
        self.sys.active_test = False
        self.assertEqual(self.find(self.pass_(), commit)["reason"], "test_failed")
        self.assert_pointers(self.base[0], self.base[0])

    def test_restart_failure_restores_exact_tuple_and_previous_invocation(self):
        commit, _ = self.park()
        self.sys.fail_next_restart = True
        self.assertEqual(self.approve(commit)["reason"], "restart_failed")
        self.assert_pointers(self.base[0], self.base[0])
        self.assertEqual([c[-1] for c in self.sys.calls if c[0] == "restart"], [commit, self.base[0]])

    def test_failed_restore_stays_recoverable(self):
        commit, _ = self.park()
        self.sys.fail_restore = True
        self.assertEqual(self.approve(commit)["state"], "installing")
        self.assert_pointers(self.base[0], self.base[0])
        self.sys.fail_restore = False
        self.assertEqual(self.find(self.pass_(), commit)["reason"], "restart_failed")

    def test_interrupted_switch_is_restored_without_another_spend(self):
        commit, _ = self.park()
        with patch.object(self.sys, "restart", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.approve(commit)
        self.assert_pointers(commit, commit, self.base[0])
        self.assertEqual(self.find(self.pass_(), commit)["reason"], "interrupted")
        self.assert_pointers(self.base[0], self.base[0])
        self.assertEqual(sum(call["op"] == "use" for call in self.server.calls), 1)

    def test_queue_refuses_bad_names_special_files_and_duplicates(self):
        self.request("bad.request")
        self.request("f" * 40 + ".objs")
        os.mkfifo(self.p.queue / ("e" * 40 + ".objs"))
        self.request("j20260101000000-deadbeef.retry")
        commit, _ = self.park()
        self.stage()
        counts = self.pass_()["refusals"]
        self.assertTrue({"bad_name", "file_unsafe", "objects_bad", "retry_refused", "already_parked"} <= counts.keys())
        self.assertEqual(self.find(self.pass_(), commit)["state"], "parked")

    def test_prune_keeps_mounted_release_even_without_cgroup(self):
        releases = self.p.store / "releases"
        for n in range(14):
            p = releases / f"{n:040x}"
            p.mkdir()
            os.utime(p, (n, n))
        pid = self.p.proc / "123"
        pid.mkdir()
        kept = f"{0:040x}"
        (pid / "mountinfo").write_text(f"32 23 0:1 /usr/local/lib/demo-jobs/releases/{kept} {self.p.run} ro - ext4 none ro\n")
        self.installer.load()
        self.installer.prune()
        self.assertTrue((releases / kept).is_dir())
        self.assertFalse((releases / f"{1:040x}").exists())
        self.assertTrue((releases / self.base[0]).is_dir())

    def test_restart_requires_every_expected_mount(self):
        pid = self.p.proc / "123"
        pid.mkdir()
        public = self.base[0]
        private = "e" * 40
        expected = {self.p.run: public, self.p.run + "/reports": private}
        first = f"32 23 0:1 /usr/local/lib/demo-jobs/releases/{public} {self.p.run} ro - ext4 none ro\n"
        second = f"33 32 0:1 /usr/local/lib/demo-jobs-private/reports/releases/{private}"
        mountinfo = pid / "mountinfo"
        mountinfo.write_text(first)
        self.assertFalse(System(proc=self.p.proc).mounted(pid.name, expected))
        mountinfo.write_text(first + second + f" {self.p.run}/reports ro - ext4 none ro\n")
        self.assertTrue(System(proc=self.p.proc).mounted(pid.name, expected))


class SystemTest(unittest.TestCase):
    def test_effective_test_bind_must_select_candidate_without_an_overlay(self):
        layout = ji.Layout()
        main, test = "i17-job-reports.service", "i17-job-reports-test.service"
        manifest = SimpleNamespace(units=[main, test], test_unit=test, private_code=None)
        system = System()

        def get_property(args, **_kwargs):
            source = test_source if "_2dtest_2e" in args[4] else layout.current
            data = [[source, layout.run, False, 16384]]
            if overlay and source == layout.candidate:
                data.append(["/srv/jobs/reports", layout.run + "/reports", False, 16384])
            return SimpleNamespace(stdout=json.dumps({"type": "a(ssbt)", "data": data}))

        with (patch.object(system, "show", return_value={"LoadState": "loaded"}),
              patch("adapt.jobs_store_support.subprocess.run", side_effect=get_property)):
            for test_source, overlay in ((layout.current, False), (layout.candidate, True)):
                with self.subTest(source=test_source, overlay=overlay), self.assertRaisesRegex(ji.Refusal, "unit_bindings_bad"):
                    system.check_bindings([manifest], layout)
            test_source, overlay = layout.candidate, False
            system.check_bindings([manifest], layout)


class EnablementTest(unittest.TestCase):
    def test_units_and_queue_are_opt_in(self):
        off = config.loads('schema = 1\n[site]\nname = "host1"')
        enabled = copy.deepcopy(off)
        enabled.data["jobs_store"]["enabled"] = True
        self.assertFalse(any(p.startswith("jobs-store/") for p in render.render(off)))
        payload = {render.installed_path(p, enabled): contents for p, contents in render.render(enabled).items()
                   if p.startswith("jobs-store/")}
        self.assertIn("/etc/systemd/system/i17-jobs-install.path", payload)
        self.assertIn("d /srv/queue/i17-jobs-install 3770 root q-i17-jobs-install -",
                      payload["/etc/tmpfiles.d/i17-jobs-install.conf"])
        self.assertIn("m " + enabled.operator + " q-i17-jobs-install", payload["/etc/sysusers.d/i17-jobs-install.conf"])

    def test_config_refuses_unsafe_repository_class_or_tag_pattern(self):
        base = 'schema = 1\n[site]\nname = "host1"\n[jobs_store]\n'
        for bad in ('repository = "example-org/../jobs"', 'private_parts = ["x.y"]',
                    'watch_classes = ["reports", "reports"]', 'release_tag_re = "["'):
            with self.subTest(bad=bad), self.assertRaises(config.SiteError):
                config.loads(base + bad)
