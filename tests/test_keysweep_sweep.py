"""The secret sweep with the user (keysweep/sweep.py, keysweep/fileops.py): a fixture home with planted fake keys of
several kinds, walked with scripted answers through every action (door, delete, redact, allowlist, skip). Nothing
the sweep prints holds a value. The scan and the file steps run the real gitleaks when it is installed."""

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from keysweep import fileops, scan, sweep

ME = __import__("pwd").getpwuid(os.getuid())
GITLEAKS = shutil.which("gitleaks")


def h(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


# Fake keys, made at run time so no key shape sits in this file.
GH = "ghp" + "_" + (h("gh") + h("gh2"))[:36]
GH_CACHE = "ghp" + "_" + (h("cache") + h("cache2"))[:36]
AWS = "AKIA" + base64.b32encode(hashlib.sha256(b"aws").digest()).decode()[:16]
GEN_BACKUP = h("backup")[:32]
GEN_HISTORY = h("history")[:32]
GEN_FILES = h("files")[:32]
PEM = scan.test_key("fixture")[0].decode()
VALUES = [GH, GH_CACHE, AWS, GEN_BACKUP, GEN_HISTORY, GEN_FILES, PEM.splitlines()[1]]


class Doors:
    """The door pipeline (cli/door.py), faked: records what it would seal."""

    def __init__(self, ok=True):
        self.ok, self.added = ok, []

    def check_add(self, d):
        pass

    def plan(self, d):
        return [f"Door {d.name}: https://{d.host}, test {d.test['path']}"]

    def add(self, d, value):
        self.added.append((d.name, d.host, value))
        return 0 if self.ok else 1


class Host:
    """The scan and the file steps in this process, as this user, over the fixture home (the live host runs them as
    the operator through systemd-run and a uid switch)."""

    def __init__(self, cfg, home, doors):
        self.cfg, self.home, self.doors = cfg, home, doors

    def c(self):
        c = scan.load_config(self.cfg)
        real = c["home"]

        def move(p):
            return self.home + p[len(real):] if scan.under(p, real) else p
        c["exclude"] = [{**e, "path": move(e["path"])} for e in c["exclude"]]
        c["allow"] = [{**a, "path": move(a["path"])} if "path" in a else a for a in c["allow"]]
        c.update(home=self.home, roots=[], paths=[])
        return c

    def scan(self):
        out = io.StringIO()
        with mock.patch.object(scan, "checks", lambda _c: []):
            scan.run(self.c(), False, out)
        return [json.loads(x) for x in out.getvalue().splitlines()]

    def as_user(self, args):
        action, path, *fps = args
        c = self.c()
        try:
            if action == "extract":
                values = fileops.secrets(c, path, set(fps))
                return (0, values[0].encode()) if values else (1, b"")
            res = fileops.redact(c, path, set(fps)) if action == "redact" else fileops.delete(path)
        except (fileops.Refused, OSError) as e:
            res = {"ok": False, "why": str(e)}
        return (0 if res["ok"] else 1), json.dumps(res).encode()

    def pipeline(self, out):
        return self.doors


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


@unittest.skipUnless(GITLEAKS, "gitleaks is not installed")
class Walk(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.home = os.path.join(self.d, "home")
        self.etc = os.path.join(self.d, "etc")
        os.makedirs(self.etc)
        self.cfg = os.path.join(self.etc, "key-sweep.toml")
        write(self.cfg, f'gitleaks = "{GITLEAKS}"\n' + sweep.default_config(ME.pw_name))
        hm = self.home
        self.login = f"{hm}/.config/tool/hosts.yml"
        self.transcript = f"{hm}/.agent/sessions/one.jsonl"
        self.backup = f"{hm}/backup-2026/app.env"
        self.loose = f"{hm}/code/app/local.conf"
        write(self.login, f"user: me\ntoken: {GH}\n")
        write(self.transcript, json.dumps({"out": f"aws_access_key_id={AWS}"}) + "\n")
        write(self.backup, f"API_KEY={GEN_BACKUP}\n")
        write(self.loose, f"API_KEY={GEN_FILES}\n")
        write(f"{hm}/code/lib/tests/fixtures/key.pem", PEM)
        write(f"{hm}/.cache/tool/token", f"token: {GH_CACHE}\n")
        repo = f"{hm}/code/app"
        git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", repo], check=True)
        write(f"{repo}/.env", f"API_KEY={GEN_HISTORY}\n")
        subprocess.run(git + ["add", ".env"], check=True)
        subprocess.run(git + ["commit", "-qm", "add"], check=True)
        subprocess.run(git + ["rm", "-q", ".env"], check=True)
        subprocess.run(git + ["commit", "-qm", "rm"], check=True)

    def run_sweep(self, answers, doors=None):
        self.doors = doors or Doors()
        s = types.SimpleNamespace(operator=ME.pw_name, etc=self.etc)
        out = io.StringIO()
        sw = sweep.Sweep(s, self.cfg, Host(self.cfg, self.home, self.doors), io.StringIO(answers), out,
                         home=self.home)
        self.assertEqual(sw.run(), 0)
        text = out.getvalue()
        for v in VALUES:
            self.assertNotIn(v, text)
        return text

    def test_every_action_and_nothing_shown(self):
        reason = "sample key for the local test service, never used"
        text = self.run_sweep("\ny\n"         # backups: delete (recommended), yes
                              "\n"            # transcripts: redact (recommended)
                              "\n\n\n\n\ny\n"  # logins: door (recommended), the hints, go ahead
                              "s\n"           # history: skip
                              f"a\n{reason}\n")  # other files: allowlist with a reason
        for title in ("Old copies and backups", "Session transcripts and logs", "Tool logins and keys in your home",
                      "Git history", "Other files"):
            self.assertIn(title, text)
        self.assertNotIn("Served", text)
        self.assertNotIn(".cache", text)          # excluded by default
        self.assertNotIn("fixtures/key.pem", text)  # allowed by default
        # door: the exact key was sealed, then redacted where it was
        self.assertEqual(self.doors.added, [("github", "api.github.com:443", GH.encode())])
        self.assertNotIn(GH, read(self.login))
        self.assertIn("token: REDACTED", read(self.login))
        # redact: in place, backup shredded
        self.assertNotIn(AWS, read(self.transcript))
        self.assertEqual(os.listdir(os.path.join(self.home, fileops.BACKUP_DIR)), [])
        # delete
        self.assertFalse(os.path.exists(self.backup))
        # allowlist: in the config, with the reason, still a valid config
        c = scan.load_config(self.cfg)
        mine = [a for a in c["allow"] if a.get("path") == self.loose]
        self.assertEqual(len(mine), 1)
        self.assertEqual((mine[0]["rule"], mine[0]["reason"]), ("generic-api-key", reason))
        self.assertIn(GEN_FILES, read(self.loose))
        # skip: left, and said so
        self.assertIn("Left: 1 key(s) in 1 place(s):", text)
        rec = json.loads(read(os.path.join(self.etc, "key-sweep.swept")))
        self.assertEqual((rec["handled"], rec["left"]), (4, 1))

        # Run again: only the skipped history is asked; everything handled is gone or allowed.
        again = self.run_sweep("s\n")
        self.assertIn("Group 1 of 1: Git history", again)
        self.assertNotIn("Other files", again)

    def test_end_of_input_stops_and_leaves_the_rest(self):
        text = self.run_sweep("")
        self.assertIn("Stopped. The rest is left for the next sweep.", text)
        self.assertIn("Left: 5 key(s) in 5 place(s):", text)
        self.assertTrue(os.path.exists(self.backup))
        self.assertEqual(json.loads(read(os.path.join(self.etc, "key-sweep.swept")))["handled"], 0)

    def test_a_door_that_fails_leaves_the_key_in_place(self):
        text = self.run_sweep("s\ns\n\n\n\n\n\ny\ns\ns\n", doors=Doors(ok=False))
        self.assertIn("The door was not made; the key is left where it is.", text)
        self.assertIn(GH, read(self.login))

    def test_redact_refuses_a_symlink(self):
        link = os.path.join(self.home, "link.yml")
        os.symlink(self.login, link)
        c = Host(self.cfg, self.home, None).c()
        with self.assertRaises(fileops.Refused):
            fileops.redact(c, link, {scan.fingerprint(GH)})
        self.assertIn(GH, read(self.login))


class Groups(unittest.TestCase):
    HOME = "/home/u"

    def test_classify(self):
        cases = {
            ("dir", "/srv/pub/site/config.json"): "served",
            ("dir", "/tmp/x/.env"): "served",
            ("dir", "/home/u/.ssh/config.bak-1"): "backups",
            ("dir", "/home/u/archive/old-dirs/.env"): "backups",
            ("dir", "/home/u/.claude/projects/p/s.jsonl"): "transcripts",
            ("dir", "/home/u/.bash_history"): "transcripts",
            ("dir", "/home/u/.config/gh/hosts.yml"): "logins",
            ("dir", "/home/u/.npmrc"): "logins",
            ("git", "/home/u/code/app/.env"): "history",
            ("dir", "/home/u/code/app/.env"): "files",
        }
        for (source, path), want in cases.items():
            with self.subTest(path):
                self.assertEqual(sweep.classify({"source": source, "path": path}, self.HOME), want)

    def test_ssh_keys_are_allowlisted_not_doored(self):
        self.assertEqual(sweep.recommend("logins", [{"rule": "private-key"}], "door"), "allow")
        self.assertEqual(sweep.recommend("logins", [{"rule": "private-key"}, {"rule": "github-pat"}], "door"), "door")

    def test_first_sweep_writes_a_valid_config(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        s = types.SimpleNamespace(operator=ME.pw_name, etc=d)
        sw = sweep.Sweep(s, os.path.join(d, "key-sweep.toml"), None, io.StringIO(), io.StringIO())
        c = sw.config()
        self.assertEqual(c["user"], ME.pw_name)
        self.assertIn(os.path.join(ME.pw_dir, ".cache"), [e["path"] for e in c["exclude"]])
        self.assertTrue(scan.allowed({"path": "/home/u/code/x/tests/fixtures/k.pem", "rule": "private-key",
                                      "fp": "x"}, c["allow"]))

    def test_gitleaks_download_is_checked(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with self.assertRaisesRegex(ValueError, "does not match VENDOR.md"):
            sweep.fetch_gitleaks(lambda url, timeout: Resp(b"not the release"))

    def test_later_installs_nothing_and_says_how(self):
        out = io.StringIO()
        s = types.SimpleNamespace(operator=ME.pw_name, etc="/nonexistent")
        self.assertEqual(sweep.offer(s, "/x", inp=io.StringIO("later\n"), out=out, command="trailcam item17 sweep"), 0)
        self.assertIn("Run it any time with: trailcam item17 sweep", out.getvalue())

    def test_vendor_pins_match(self):
        from tests.helpers import ROOT
        with open(os.path.join(ROOT, "VENDOR.md"), encoding="utf-8") as f:
            vendor = f.read()
        for pin in (sweep.GITLEAKS_URL, sweep.GITLEAKS_TAR_SHA256, sweep.GITLEAKS_SHA256):
            self.assertIn(pin, vendor)


if __name__ == "__main__":
    unittest.main()
