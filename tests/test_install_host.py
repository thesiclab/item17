"""The root step runs only for an Item 17 install that belongs to the caller."""
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import unittest

from cli import install_host, layout

CALLER = pwd.getpwnam("nobody")
AS_ROOT = "import os\nos.geteuid = lambda: 0\n"
# The fixture cannot give files to root, so report them as root's.
ROOT_OWNED = """
from pathlib import Path as _Path
from types import SimpleNamespace as _Stat
_lstat = _Path.lstat
_Path.lstat = lambda p: _Stat(st_uid=0, st_mode=_lstat(p).st_mode & ~0o022)
"""


class RootStepTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base.chmod(0o755)
        self.lib, self.etc = self.base / "lib", self.base / "etc"
        self.lib.mkdir()
        self.etc.mkdir()

    def install(self, name, owner=CALLER.pw_name):
        tool = self.lib / f"{name}-fw/tools/item17-native"
        tool.parent.mkdir(parents=True)
        tool.write_text('#!/bin/sh\necho "ran $*"\n')
        tool.chmod(0o755)
        (self.etc / name).mkdir()
        if owner:
            (self.etc / name / "native-owner").write_text(owner + "\n")

    def step(self, action, name, *args, root_owned=True):
        stage = install_host.STAGE
        for old, new in ((repr(layout.LIB_ROOT), repr(str(self.lib))), ("Path('/etc')", f"Path({str(self.etc)!r})")):
            self.assertEqual(stage.count(old), 1)
            stage = stage.replace(old, new)
        program = AS_ROOT + (ROOT_OWNED if root_owned else "") + stage
        done = subprocess.run([sys.executable, "-ISB", "-c", program, action, str(CALLER.pw_uid), name, "pipe", *args],
                              env={"PATH": os.environ["PATH"], "SUDO_UID": str(CALLER.pw_uid)},
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        return done.returncode, done.stdout + done.stderr

    def test_an_install_runs_under_its_own_or_a_built_in_name(self):
        for name in ("example", *layout.NATIVE_PROFILES):
            with self.subTest(name=name):
                self.install(name)
                rc, out = self.step("door-list", name)
                self.assertEqual((rc, out), (0, f"ran door list --operator nobody --prefix {name}\n"))

    def test_anything_that_is_not_the_callers_install_is_refused(self):
        self.install("unowned", owner=None)
        self.install("other", owner="root")
        (self.lib / "partial-native-install").mkdir()
        for action, name in (("door-list", "missing"), ("door-list", "unowned"), ("door-list", "other"),
                             ("rollback", "missing"), ("rollback", "partial")):
            with self.subTest(action=action, name=name):
                rc, out = self.step(action, name)
                self.assertEqual((rc, out), (1, "Item 17 host operation failed; no credential value was displayed.\n"))

    def test_an_install_that_root_does_not_own_is_refused(self):
        self.install("example")
        rc, out = self.step("door-list", "example", root_owned=False)
        self.assertEqual(rc, 1)
        self.assertNotIn("ran", out)

    def test_a_bad_name_and_a_new_install_under_an_own_name_are_refused(self):
        self.install("example")
        for action, name in (("door-list", "../lib/example"), ("door-list", "Example"), ("door-list", "example\n"),
                             ("door-list", ""), ("rollback", "a/b"), ("door-list", "job"), ("install", "example")):
            with self.subTest(action=action, name=name):
                self.assertEqual(self.step(action, name, "v9.8.7", "0" * 64, "0" * 64, "0" * 32),
                                 (1, "This is not the name of an Item 17 install.\n"))


if __name__ == "__main__":
    unittest.main()
