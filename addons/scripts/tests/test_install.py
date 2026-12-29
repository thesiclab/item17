"""install.sh in a scratch folder: every real path lies in a temp folder, and stand-ins replace the commands that
change a system. The door's stand-in answers for the runner."""

import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ADDON = Path(__file__).resolve().parents[1]
CORE = ADDON.parents[1]
REAL = re.compile(r"/usr/local/lib\b|/etc/|/var/lib/|/dev/tty|/usr/bin/python3")
TOOLS = ("cat", "chmod", "cmp", "cp", "dirname", "grep", "install", "mktemp", "mv", "rm", "sed")


class Installer(unittest.TestCase):
    def scratch(self, name, ended="done"):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        bin_, fw, src = root / "bin", root / f"usr/local/lib/{name}-fw", root / "release/addons/scripts"
        for d in (bin_, fw / "tools", root / f"etc/{name}/doors", root / f"etc/{name}/jobs",
                  root / "etc/systemd/system", root / f"var/lib/{name}-scripts/r1", root / "dev"):
            d.mkdir(parents=True)
        skip = shutil.ignore_patterns("__pycache__", "tests")
        shutil.copytree(ADDON, src, ignore=skip)
        for core in (fw, src.parents[1]):
            for package in ("adapt", "cli", "common", "manifest"):
                shutil.copytree(CORE / package, core / package, ignore=skip)
        (root / f"var/lib/{name}-scripts/r1/run.json").write_text('{"script": {"state": "done"}}')
        (root / "dev/tty").write_text("y\n")
        (root / "active").write_text("inactive\n")

        for tool in TOOLS:
            (bin_ / tool).symlink_to(shutil.which(tool))
        log = f'echo "${{0##*/}} $*" >>"{root}/log"\n'
        etc = f"{root}/etc/{name}"
        runs = json.dumps({"runs": [{"run": "r1", "script": {
            "state": ended, "output": "Item 17 ran this approved script."}}]})
        stand_ins = {
            bin_ / "stat": "echo 0:0:755\n", bin_ / "find": "", bin_ / "chown": "",
            bin_ / "runuser": 'shift 3\nexec "$@"\n',
            bin_ / "systemctl": f'case "$1" in show) cat "{root}/active" ;; is-active) ;; *) {log} ;; esac\n',
            fw / "tools/item17-door":
                f"case \"$3\" in /submit) echo '{{\"run\": \"r1\"}}' ;; *) echo '{runs}' ;; esac\n",
            fw / "tools/item17-native": f'''[[ $ITEM17_CONFIRMED == 1 ]] || exit 1
{log}case "$1 $2" in
    "door add") cp "$3" "{etc}/doors/scripts.json" ;;
    "klass add") cp "$3" "{etc}/jobs/script-review.toml" ;;
    "door remove") rm "{etc}/doors/$3.json" ;;
    "klass remove") rm "{etc}/jobs/$3.toml" ;;
esac
'''}
        for path, body in stand_ins.items():
            path.write_text("#!/bin/bash\n" + body)
            path.chmod(0o755)

        script = src / "install.sh"
        text = script.read_text().replace("#!/usr/bin/env bash\n", "")
        for old, new in (("PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={bin_}"), ("[[ $EUID == 0 ]]", "true"),
                         ("-o root -g root ", "")):
            self.assertIn(old, text)
            text = text.replace(old, new)
        text = REAL.sub(lambda m: sys.executable if m[0].endswith("python3") else f"{root}{m[0]}", text)
        left = text.replace(str(root), "ROOT").replace(sys.executable, "PYTHON").replace("/dev/null", "NULL")
        self.assertNotRegex(left, r"(?<![\w}*])/(usr|etc|var|root|run|dev|bin|sbin)\b")
        script.write_text(text)
        return root, script

    def run_script(self, script, *args):
        p = subprocess.run(["/bin/bash", str(script), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=30, cwd="/")
        return p.returncode, p.stdout

    def installed(self, root, name):
        """Everything the installer adds and the uninstall must take away."""
        return sorted(str(p.relative_to(root)) for p in (
            root / f"usr/local/lib/{name}-scripts", root / f"etc/{name}/doors/scripts.json",
            root / f"etc/{name}/jobs/script-review.toml", *(root / "etc/systemd/system").iterdir()) if p.exists())

    def test_installs_and_uninstalls_under_the_name_of_the_item17_install(self):
        for name, option in (("trailcam", []), ("example", ["--prefix", "example"])):
            with self.subTest(name):
                root, script = self.scratch(name)
                units, addon = root / "etc/systemd/system", root / f"usr/local/lib/{name}-scripts"
                rc, out = self.run_script(script, "install", "--operator", "someone", *option)
                self.assertEqual(rc, 0, out)
                service = (units / f"{name}-scripts.service").read_text()
                self.assertIn(f" /usr/local/lib/{name}-scripts/scripts/runner.py\n", service)
                self.assertIn("\nUnsetEnvironment=SYSTEMD_LOG_LEVEL SYSTEMD_LOG_TARGET\n", service)
                self.assertIn(f"\nSocketGroup={name}-agw\n", (units / f"{name}-scripts.socket").read_text())
                door = json.loads((root / f"etc/{name}/doors/scripts.json").read_text())
                self.assertEqual(door["upstream"], f"unix:/run/{name}-scripts/runner.sock")
                job = tomllib.loads((root / f"etc/{name}/jobs/script-review.toml").read_text())
                for command in (job["command"], job["helpers"]["test"][:-1]):
                    self.assertEqual(command[-1], f"/usr/local/lib/{name}-scripts/jobs/script_review/review.py")

                (root / "active").write_text("active\n")
                rc, out = self.run_script(addon / "install.sh", "uninstall", "--operator", "someone", *option)
                self.assertEqual((rc, len(self.installed(root, name))), (1, 5), out)
                self.assertIn("a script is running", out)

                (root / "active").write_text("inactive\n")
                rc, out = self.run_script(addon / "install.sh", "uninstall", "--operator", "someone", *option)
                self.assertEqual((rc, self.installed(root, name)), (0, []), out)
                self.assertTrue((root / f"var/lib/{name}-scripts/r1/run.json").exists())

    def test_a_failed_test_removes_everything_but_the_records(self):
        root, script = self.scratch("example", ended="refused")
        rc, out = self.run_script(script, "install", "--operator", "someone", "--prefix", "example")
        self.assertEqual((rc, self.installed(root, "example")), (1, []), out)
        self.assertIn("klass remove script-review", (root / "log").read_text())
        self.assertTrue((root / "var/lib/example-scripts/r1/run.json").exists())

    def test_nothing_changes_without_a_yes_or_with_an_older_item17(self):
        for path, text, status in (("dev/tty", "n\n", 0), ("usr/local/lib/example-fw/adapt/approve_gate.py", "", 1)):
            with self.subTest(path):
                root, script = self.scratch("example")
                (root / path).write_text(text)
                rc, out = self.run_script(script, "install", "--operator", "someone", "--prefix", "example")
                self.assertEqual((rc, self.installed(root, "example")), (status, []), out)
                self.assertFalse((root / "log").exists())


if __name__ == "__main__":
    unittest.main()
