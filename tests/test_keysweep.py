"""The key sweep (keysweep/): config validation, what the scan reports (never a value), the report and its Telegram
line, the scan units. The end-to-end scan runs the real gitleaks when it is installed."""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from unittest import mock

from common import config
from install import render
from keysweep import report, scan, units
from tests.helpers import ROOT, root_owned_fixture

ME = __import__("pwd").getpwuid(os.getuid())
SCAN_USER = ME.pw_name if ME.pw_uid else "nobody"
GITLEAKS = shutil.which("gitleaks")


def read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def config(self, text: str, user: str = ME.pw_name) -> str:
        p = os.path.join(self.d, "key-sweep.toml")
        with open(p, "w", encoding="utf-8") as f:
            f.write(f'user = "{user}"\n' + text)
        return p


class Config(Base):
    def test_example_config_loads(self):
        with open(os.path.join(ROOT, "examples", "classes", "key-sweep", "key-sweep.toml"), encoding="utf-8") as f:
            s = config.loads(f'schema = 1\n[site]\nname = "box"\n[operator]\nuser = "{ME.pw_name}"')
            text = render.fill(f.read(), s, f.name)
        p = os.path.join(self.d, "example.toml")
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        c = scan.load_config(p)
        self.assertEqual(c["allow"][0]["path"], os.path.join(ME.pw_dir, ".kube/config"))
        self.assertEqual(c["schedule"], ["Sun *-*-* 08:00:00"])

    def test_scan_and_unit_renderer_use_the_same_config(self):
        p = self.config('paths = ["/srv/example-data"]\n', user=SCAN_USER)
        sf = os.path.join(self.d, "site.toml")
        with open(sf, "w", encoding="utf-8") as f:
            f.write(f'schema = 1\n[site]\nname = "box"\nprefix = "lab"\n'
                    f'[paths]\nkey_sweep_config = "{p}"\n[python]\nbin = "/opt/example/bin/python3"\n')
        with mock.patch.object(scan, "run", return_value=0) as run:
            self.assertEqual(scan.main(["--site", sf, "--test"]), 0)
        self.assertEqual(run.call_args.args[0]["paths"], ["/srv/example-data"])
        with redirect_stdout(io.StringIO()), root_owned_fixture(self.d):
            self.assertEqual(units.main(["--site", sf, "--out", self.d]), 0)
        unit = read(os.path.join(self.d, "lab-key-sweep-scan.service"))
        self.assertIn(f"ExecStart=/opt/example/bin/python3 -I /usr/local/lib/lab-fw/keysweep/scan.py --config {p}\n", unit)

    def test_refusals(self):
        bad = {
            "unknown key": 'colour = "red"\n',
            "short reason": '[[exclude]]\npath = "/srv/x"\nreason = "because"\n',
            "allow without path or fingerprint": '[[allow]]\nrule = "jwt"\nreason = "a reason that is long enough"\n',
            "empty schedule": "schedule = []\n",
            "exclude not a list": 'exclude = "x"\n',
            "relative path": '[[exclude]]\npath = "srv/x"\nreason = "a reason that is long enough"\n',
            "unknown allow key": '[[allow]]\npath = "/x"\ncolour = "r"\nreason = "a reason that is long enough"\n',
        }
        for name, text in bad.items():
            with self.subTest(name), self.assertRaises(scan.ConfigError):
                scan.load_config(self.config(text))

    def test_roots_add_the_home_and_drop_nested_and_excluded(self):
        c = scan.load_config(self.config(
            'roots = ["/srv", "/srv/sub", "/var/tmp"]\npaths = ["/opt/x"]\n'
            '[[exclude]]\npath = "/var/tmp"\nreason = "a reason that is long enough"\n'))
        self.assertEqual(sorted(scan.scan_roots(c)), sorted(["/srv", "/opt/x", ME.pw_dir]))


class Findings(unittest.TestCase):
    SECRET = "zq81-not-a-real-secret-value-0000"

    def test_records_carry_a_fingerprint_never_the_value(self):
        rep = [{"File": "a/.env", "StartLine": 3, "RuleID": "generic-api-key", "Secret": self.SECRET,
                "Match": f"KEY={self.SECRET}", "Line": f"KEY={self.SECRET}", "Commit": "0123456789abcdef0123"}]
        (f,) = scan.records(rep, "git", "/srv/repo", [])
        self.assertNotIn(self.SECRET, json.dumps(f))
        self.assertEqual(f["fp"], scan.fingerprint(self.SECRET))
        self.assertTrue(f["fp"].startswith("zq81…") and len(f["fp"]) == 4 + 1 + 12)
        self.assertEqual((f["path"], f["line"], f["commit"]), ("/srv/repo/a/.env", 3, rep[0]["Commit"][:12]))

    def test_short_values_show_no_characters_and_a_value_in_its_path_is_masked(self):
        self.assertTrue(scan.fingerprint("hunter2").startswith("…"))
        rep = [{"File": f"keys/{self.SECRET}.txt", "StartLine": 1, "RuleID": "generic-api-key", "Secret": self.SECRET}]
        (f,) = scan.records(rep, "dir", "", [])
        self.assertEqual(f["path"], "keys/[value].txt")

    def test_history_findings_under_an_exclude_are_dropped(self):
        rep = [{"File": "skip/a.pem", "StartLine": 1, "RuleID": "private-key", "Secret": self.SECRET, "Commit": "c"},
               {"File": "keep/a.pem", "StartLine": 1, "RuleID": "private-key", "Secret": self.SECRET, "Commit": "c"}]
        out = list(scan.records(rep, "git", "/srv/repo", [], [{"path": "/srv/repo/skip", "reason": "x"}]))
        self.assertEqual([f["path"] for f in out], ["/srv/repo/keep/a.pem"])

    def test_allow_needs_every_key_it_names(self):
        f = {"path": "/home/op/.kube/config", "rule": "kubernetes-secret-yaml", "fp": "abcd…0"}
        self.assertEqual(scan.allowed(f, [{"path": "/home/op/.kube", "reason": "r"}]), "r")
        self.assertEqual(scan.allowed(f, [{"path": "/home/*/config", "reason": "g"}]), "g")
        self.assertIsNone(scan.allowed(f, [{"path": "/home/op/.kube", "rule": "jwt", "reason": "r"}]))
        self.assertIsNone(scan.allowed(f, [{"path": "/home/op/.ku", "reason": "r"}]))
        self.assertEqual(scan.allowed(f, [{"fingerprint": "abcd…0", "reason": "fp"}]), "fp")

    def test_gitleaks_config_is_toml_with_anchored_excludes(self):
        odd = "/srv/it's ''' \\ odd"
        c = tomllib.loads(scan.gitleaks_config([{"path": "/srv/pub", "reason": "x"}, {"path": odd, "reason": "x"}]))
        self.assertTrue(c["extend"]["useDefault"])
        paths = c["allowlists"][0]["paths"]
        self.assertIn(r"^/srv/pub(/|$)", paths)
        self.assertRegex(odd + "/f", paths[1])
        self.assertNotRegex("/r/.git/config", paths[-1])     # .git/config is a file like any other


@unittest.skipUnless(GITLEAKS, "gitleaks is not installed")
class RealScan(Base):
    """The real gitleaks over a temp tree: a key in a file, a key only in a repository's history, an excluded folder,
    an allowed finding. The position checks are the unit's (as the user, read-only, no network): skipped here."""

    def key(self, seed: str) -> str:
        return scan.test_key(seed)[0].decode()

    def test_scan_finds_files_and_history_and_never_writes_a_value(self):
        root = os.path.join(self.d, "root")
        os.makedirs(os.path.join(root, "skip"))
        os.makedirs(os.path.join(root, "ok"))
        k1, k2, k3, k4 = (self.key(s) for s in "BCDE")
        for p, k in (("loose.pem", k1), ("skip/hidden.pem", k2), ("ok/allowed.pem", k4)):
            with open(os.path.join(root, p), "w") as f:
                f.write(k)
        repo = os.path.join(root, "repo")
        git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", repo], check=True)
        with open(os.path.join(repo, "old.pem"), "w") as f:
            f.write(k3)
        subprocess.run(git + ["add", "."], check=True)
        subprocess.run(git + ["commit", "-qm", "add"], check=True)
        subprocess.run(git + ["rm", "-q", "old.pem"], check=True)
        subprocess.run(git + ["commit", "-qm", "rm"], check=True)
        c = scan.load_config(self.config(
            f'roots = ["{root}"]\n'
            f'[[exclude]]\npath = "{root}/skip"\nreason = "a reason that is long enough"\n'
            f'[[allow]]\npath = "{root}/ok"\nreason = "by design in this test, long enough"\n'))
        c["home"] = root
        c["gitleaks"] = GITLEAKS
        out = io.StringIO()
        with mock.patch.object(scan, "checks", lambda _c: []):
            self.assertEqual(scan.run(c, False, out), 0)
        text = out.getvalue()
        for k in (k1, k2, k3, k4):
            self.assertNotIn(k.splitlines()[1], text)
        lines = [json.loads(x) for x in text.splitlines()]
        found = {(f["source"], f["path"]): f for f in lines if f["kind"] == "finding"}
        self.assertIn(("dir", f"{root}/loose.pem"), found)
        self.assertIn(("git", f"{repo}/old.pem"), found)
        self.assertNotIn(("dir", f"{root}/skip/hidden.pem"), found)
        self.assertEqual(found[("dir", f"{root}/ok/allowed.pem")]["allowed"], "by design in this test, long enough")
        self.assertEqual(found[("dir", f"{root}/loose.pem")]["fp"], scan.fingerprint(k1.strip()))
        done = lines[-1]
        self.assertEqual((done["kind"], done["repos"], done["errors"]), ("done", 1, 0))

    def test_self_test_scans_the_generated_key(self):
        c = scan.load_config(self.config(""))
        c["gitleaks"] = GITLEAKS
        out = io.StringIO()
        with mock.patch.object(scan, "checks", lambda _c: [{"check": "identity", "ok": True, "detail": ""}]):
            self.assertEqual(scan.run(c, True, out), 0)
        lines = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertTrue(lines[-1]["test"])
        self.assertTrue(all(x["ok"] for x in lines if x["kind"] == "check"))

    def test_a_failed_position_check_scans_nothing(self):
        c = scan.load_config(self.config(f'roots = ["{self.d}"]\n'))
        out = io.StringIO()
        with mock.patch.object(scan, "checks", lambda _c: [{"check": "no-network", "ok": False, "detail": "eth0"}]):
            self.assertEqual(scan.run(c, False, out), 1)
        self.assertNotIn('"kind": "done"', out.getvalue())


class Report(Base):
    def scan_file(self, lines: list[dict], name="findings.jsonl") -> str:
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(x) + "\n" for x in lines)
        return p

    def client(self) -> str:
        """A stand-in item17_client whose gw records what would go to Telegram."""
        c = os.path.join(self.d, "client")
        os.makedirs(os.path.join(c, "item17_client"))
        open(os.path.join(c, "item17_client", "__init__.py"), "w").close()
        self.sent = os.path.join(self.d, "sent.txt")
        with open(os.path.join(c, "item17_client", "gw.py"), "w") as f:
            f.write(f"def active():\n    return True\n\ndef telegram_send(text):\n"
                    f"    with open({self.sent!r}, 'a') as f:\n        f.write(text + '\\n')\n")
        return c

    def run_report(self, findings: str, *extra) -> int:
        out = os.path.join(self.d, "pub")
        os.makedirs(out, exist_ok=True)
        with mock.patch("sys.path", list(sys.path)), mock.patch.dict("sys.modules"), \
                redirect_stdout(io.StringIO()):
            for k in [k for k in sys.modules if k.split(".")[0] == "item17_client"]:
                del sys.modules[k]    # the real client, when another test imported it first
            return report.main(["--findings", findings, "--out", out, "--client", self.client(), "--host", "box",
                                "--scan-unit", "x-key-sweep-scan.service", *extra])

    def done(self, **kw):
        return {"kind": "done", "test": False, "started": scan.now(), "finished": scan.now(), "user": "op",
                "gitleaks": "8.30.1", "roots": ["/home"], "repos": 2, **kw}

    def test_report_groups_by_secret_and_telegram_has_counts_and_path(self):
        f = lambda p, line, fp, **kw: {"kind": "finding", "source": "dir", "path": p, "line": line,
                                         "rule": "github-pat", "fp": fp, **kw}
        lines = [f("/home/op/a/.env", 1, "ghp_…111"), f("/home/op/b/.env", 9, "ghp_…111"),
                 f("/home/op/c", 2, "ghp_…222"), f("/home/op/.kube/config", 1, "abcd…333", allowed="scoped by design"),
                 {"kind": "error", "source": "git", "path": "/srv/r", "why": "gitleaks exit 2"}, self.done()]
        self.assertEqual(self.run_report(self.scan_file(lines)), 0)
        pub = os.path.join(self.d, "pub")
        md = read(os.path.join(pub, "latest.md"))
        self.assertIn("**3 findings, 2 distinct secrets**", md)
        self.assertIn("### github-pat `ghp_…111`, 2 places", md)
        self.assertIn("- `/home/op/b/.env:9` (dir)", md)
        self.assertIn(report.ACTION, md)
        self.assertIn("scoped by design", md)
        self.assertIn("/srv/r", md)
        self.assertEqual(json.loads(read(os.path.join(pub, "latest.json")))["distinct"], 2)
        date = scan.now()[:10]
        self.assertTrue(os.path.exists(os.path.join(pub, f"report-{date}.md")))
        sent = read(self.sent)
        self.assertIn("3 findings, 2 distinct secrets", sent)
        self.assertIn(os.path.join(pub, f"report-{date}.md"), sent)
        self.assertNotIn("ghp_…", sent)

    def test_unfinished_or_stale_scan_reports_the_failure(self):
        old = self.done(finished="2000-01-01T00:00:00+00:00")
        for name, lines in (("no done line", [{"kind": "finding", "source": "dir", "path": "/x", "line": 1,
                                               "rule": "jwt", "fp": "eyJh…1"}]), ("stale", [old])):
            with self.subTest(name):
                self.assertEqual(self.run_report(self.scan_file(lines)), 1)
                self.assertIn("did not finish", read(self.sent))
                self.assertIn("x-key-sweep-scan.service", read(self.sent))
                self.assertFalse(os.path.exists(os.path.join(self.d, "pub", "latest.md")))
                os.unlink(self.sent)
                shutil.rmtree(os.path.join(self.d, "client"))

    def test_test_mode_needs_every_check(self):
        ok = [{"kind": "check", "check": "identity", "ok": True, "detail": ""}, self.done(test=True)]
        self.assertEqual(self.run_report(self.scan_file(ok, "test.jsonl"), "--test"), 0)
        shutil.rmtree(os.path.join(self.d, "client"))
        bad = [{"kind": "check", "check": "no-network", "ok": False, "detail": ""}, self.done(test=True)]
        self.assertEqual(self.run_report(self.scan_file(bad, "test.jsonl"), "--test"), 1)
        shutil.rmtree(os.path.join(self.d, "client"))
        after = ok + [{"kind": "check", "check": "late", "ok": True, "detail": ""}]   # a line after done
        self.assertEqual(self.run_report(self.scan_file(after, "test.jsonl"), "--test"), 1)
        self.assertFalse(os.path.exists(os.path.join(self.d, "pub", "latest.md")))
        shutil.rmtree(os.path.join(self.d, "client"))
        self.assertEqual(self.run_report(os.path.join(self.d, "absent.jsonl"), "--test"), 0)
        self.assertIn("self test has not run yet", read(self.sent))

    def test_prune_keeps_the_newest(self):
        pub = os.path.join(self.d, "pub")
        os.makedirs(pub)
        for d in ("2026-01-04", "2026-01-11", "2026-01-18"):
            open(os.path.join(pub, f"report-{d}.md"), "w").close()
        report.prune(pub, 2)
        self.assertEqual(sorted(os.listdir(pub)), ["report-2026-01-11.md", "report-2026-01-18.md"])


class Units(Base):
    def test_render_refuses_config_below_writable_directory(self):
        path = self.config("", user=SCAN_USER)
        os.chmod(self.d, 0o775)
        with root_owned_fixture(self.d), self.assertRaisesRegex(scan.ConfigError, "root-owned.*not.*writable"):
            units.render(path, "lab", "/usr/local/lib/lab-fw")

    def test_render_refuses_root_scan_user(self):
        path = self.config("", user="root")
        with mock.patch.object(units.pwd, "getpwnam", return_value=mock.Mock(pw_uid=0, pw_dir="/root")), \
                root_owned_fixture(self.d), self.assertRaisesRegex(scan.ConfigError, "non-root"):
            units.render(path, "lab", "/usr/local/lib/lab-fw")

    def test_scan_runs_as_the_user_read_only_offline_and_starts_the_report(self):
        path = self.config('schedule = ["Sun *-*-* 08:00:00 America/Denver"]\n', user=SCAN_USER)
        with root_owned_fixture(self.d):
            files = units.render(path, "lab", "/usr/local/lib/lab-fw")
        svc = files["lab-key-sweep-scan.service"]
        for line in (f"User={SCAN_USER}", "PrivateNetwork=yes", "ProtectSystem=strict", "ProtectHome=read-only",
                     "NoNewPrivileges=yes", "CapabilityBoundingSet=", "OnSuccess=lab-job-key-sweep.service",
                     "OnFailure=lab-job-key-sweep.service",
                     "StandardOutput=truncate:/var/lib/key-sweep/scan/findings.jsonl",
                     "ExecStart=/usr/bin/python3 -I /usr/local/lib/lab-fw/keysweep/scan.py --config "):
            self.assertIn(line, svc)
        self.assertNotIn("SupplementaryGroups", svc)   # User= alone: exactly the group database's groups
        self.assertNotIn("PrivateTmp", svc)            # /tmp is swept as the user sees it
        t = files["lab-key-sweep-scan-test.service"]
        self.assertIn("--test", t)
        self.assertIn("StandardOutput=truncate:/var/lib/key-sweep/scan/test.jsonl", t)
        self.assertNotIn("OnSuccess", t)
        self.assertIn("OnCalendar=Sun *-*-* 08:00:00 America/Denver", files["lab-key-sweep-scan.timer"])


if __name__ == "__main__":
    unittest.main()
