"""The session write check (install/item16_check.py) on a temp tree: links are followed to what the session loads."""

import os
import unittest

from install import item16_check
from tests.helpers import TmpDir


def run(paths, self_only=()):
    found, _seen, _missing = item16_check.check(tuple(paths), job_uids=set(), job_gids=set(),
                                                operator_uid=os.getuid(), self_only=tuple(self_only),
                                                acl=lambda p, n: [])
    return found


def make(path, mode, text="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


class SessionWriteLinks(unittest.TestCase):
    def test_link_in_a_protected_folder_is_checked_at_its_target(self):
        """A link in a protected folder to a writable file outside it: the session runs the target."""
        with TmpDir() as d:
            hooks = os.path.join(d, "claude", "hooks")
            os.makedirs(hooks)
            target = os.path.join(d, "elsewhere", "hook.sh")
            make(target, 0o666)
            os.symlink(target, os.path.join(hooks, "hook.sh"))
            found = run([hooks])
            self.assertIn(f"session-write {target} (through {hooks}/hook.sh): writable by others", found)

    def test_protected_root_that_is_a_link_is_walked_through(self):
        """A dotfiles-style protected folder that is itself a link to a writable folder."""
        with TmpDir() as d:
            real = os.path.join(d, "dotfiles", "bin")
            os.makedirs(real)
            os.chmod(real, 0o777)
            make(os.path.join(real, "tool"), 0o666)
            link = os.path.join(d, "bin")
            os.symlink(real, link)
            found = run([link])
            self.assertIn(f"session-write {real} (through {link}): writable by others", found)
            self.assertIn(f"session-write {real}/tool (through {link}): writable by others", found)

    def test_writable_folder_on_the_way_to_the_target(self):
        """A writable folder on the way to a link's target lets a job replace the target; a sticky one does not."""
        with TmpDir() as d:
            hooks = os.path.join(d, "hooks")
            os.makedirs(hooks)
            open_dir = os.path.join(d, "open")
            target = os.path.join(open_dir, "hook.sh")
            make(target, 0o644)
            os.chmod(open_dir, 0o777)
            os.symlink(target, os.path.join(hooks, "hook.sh"))
            self.assertIn(f"session-write {open_dir} (through {hooks}/hook.sh): writable by others", run([hooks]))
            os.chmod(open_dir, 0o1777)
            self.assertEqual(run([hooks]), [])

    def test_link_loops_end_and_clean_trees_pass(self):
        with TmpDir() as d:
            top = os.path.join(d, "top")
            os.makedirs(os.path.join(top, "sub"))
            make(os.path.join(top, "sub", "f"), 0o644)
            os.symlink(top, os.path.join(top, "sub", "loop"))
            os.symlink(os.path.join(d, "missing"), os.path.join(top, "dangling"))
            self.assertEqual(run([top]), [])


if __name__ == "__main__":
    unittest.main()
