"""The Docker exception applies only to the audited system unit, not its slice or user-unit lookalikes."""
from pathlib import Path
from types import SimpleNamespace
import os
import unittest
from unittest import mock

from common import config, paths
from install import nightly_check, operator_docker as docker, operator_units, render
from install.egress import operator_egress
from tests.helpers import TmpDir
from tests.test_operator_docker import EGRESS, PASSWD, SITE, UID, root_lstat, write_at


class DockerProcesses(unittest.TestCase):
    def setUp(self):
        self.site = config.loads(SITE + EGRESS)
        ctx = config.using(self.site)
        ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)
        self.op = operator_units.Operator(uid=UID)
        self.n = paths.table(self.site)
        self.tree = f'/{self.n["DOCKER_SLICE"]}/{self.n["DOCKER_UNIT"]}'

    def test_only_the_named_delegated_subtree(self):
        for path in (self.tree, self.tree + "/container", self.tree + "/worker/a/b"):
            self.assertTrue(operator_units.cgroup_allowed(path, self.op, docker_cgroup=self.tree), path)
            self.assertFalse(operator_units.cgroup_allowed(path, self.op), path)
        for path in (self.tree.rsplit("/", 1)[0], self.tree + "-copy", f'/{self.n["DOCKER_SLICE"]}/other.service',
                     f'/system.slice/{self.n["DOCKER_UNIT"]}', f'/{self.op.manager}/app.slice/{self.n["DOCKER_UNIT"]}'):
            self.assertFalse(operator_units.cgroup_allowed(path, self.op, docker_cgroup=self.tree), path)

    def test_audit_and_subuid_refusals_reach_standalone_and_nightly_checks(self):
        with TmpDir() as root:
            write_at(root, "/etc/passwd", PASSWD)
            write_at(root, "/etc/subuid", "operator:165536:65536\nother:200000:65536\n")
            write_at(root, "/proc/10/cgroup", f"0::{self.tree}/child\n")
            write_at(root, "/proc/11/cgroup", f"0::/{self.op.manager}/app.slice/outside.service\n")
            write_at(root, "/proc/12/cgroup", f"0::/{self.op.manager}/tmux-spawn-20.scope\n")
            rendered = render.render(self.site)
            for key in ("DOCKER_UNIT_FILE", "DOCKER_SLICE_FILE"):
                write_at(root, self.n[key], rendered[f"docker/{Path(self.n[key]).name}"])
            real_stat, real_audit = os.stat, docker.docker_files_findings

            def pid_uid(path, *args, **kwargs):
                if Path(path).parent == Path(root, "proc"):
                    return SimpleNamespace(st_uid=165537)
                return real_stat(path, *args, **kwargs)

            def audit(path, *, s):
                return real_audit(path, root_lstat, s=s)

            with mock.patch.object(os, "stat", side_effect=pid_uid), mock.patch.object(docker, "docker_files_findings", audit):
                valid = operator_units.check(root, op=self.op)
                self.assertEqual(valid["processes"], 3)
                self.assertTrue(any("overlaps another user's subuid range" in s for s in valid["mismatch"]))
                self.assertIn("operator subordinate-uid process(es) outside the session: 1 in outside.service",
                              valid["mismatch"])
                self.assertFalse(any("in child" in s for s in valid["mismatch"]))
                write_at(root, self.n["DOCKER_UNIT_FILE"], "[Service]\nUser=root\n")
                invalid = operator_units.check(root, op=self.op)
                self.assertIn("operator subordinate-uid process(es) outside the session: 1 in child", invalid["mismatch"])
                self.assertTrue(any("ExecStartPre" in s for s in invalid["mismatch"]))
                nightly = nightly_check.operator_findings(str(Path(root, "proc")), str(Path(root, "sys/fs/cgroup")),
                                                          str(Path(root, "absent.service")), op=self.op, root=root)
                self.assertEqual(nightly, invalid["mismatch"])

    def test_docker_name_is_not_user_plumbing_and_log_counts_extend_egress_prefix(self):
        with TmpDir() as root:
            write_at(root, self.op.user_dir + "/" + self.n["DOCKER_UNIT"], "[Service]\n")
            bad, hidden = operator_units.user_dir_findings(root, self.op)
            self.assertEqual(hidden, [])
            self.assertIn(self.n["DOCKER_UNIT"], bad[0])
        lock = operator_egress.Egress(uid=UID, s=self.site)
        output = f"unrelated\n{lock.log_prefix}docker: IN= OUT=lo\n"
        self.assertEqual(nightly_check.egress_refusals(run=lambda _: SimpleNamespace(returncode=0, stdout=output)), 1)
