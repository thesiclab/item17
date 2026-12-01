"""Issue #17: a generated job unit must START, not only render. systemd 255 drops a
non-root unit's capability bounding set with capset(2): before loading the syscall filter when the filter would kill
capset, after it otherwise. The per-entry errno of `~@privileged:EPERM` (@privileged holds capset) made it the late
drop, which the filter then refused:
"Failed to drop bset capabilities: Operation not permitted", status=218/CAPABILITIES, before the job runs.

The model test runs everywhere. The live test real-starts a transient unit with the generated [Service] lines (the
quickstart class and the read_everything example) under DynamicUser (a uid of its own: RemoveIPC=
touches nothing else); it runs as root, or with ITEM17_LIVE_SYSTEMD=1 through `sudo -n` (it starts /bin/true and
nothing else)."""
import os
import shutil
import subprocess
import tomllib
import unittest

from manifest import generate as g
from manifest.schema import parse
from tests.helpers import ROOT

QUICKSTART = os.path.join(ROOT, "examples", "quickstart", "hello.toml")
BACKUP = os.path.join(ROOT, "examples", "classes", "backup", "job.toml")
# the groups of systemd 255 that hold capset (systemd-analyze syscall-filter); a plain name stands for itself
HOLDS_CAPSET = {"capset", "@privileged", "@system-service"}


def manifest(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    # the examples name the default prefix; the tests' site has its own framework folder
    return parse(tomllib.loads(text.replace("/usr/local/lib/i17-fw/", g._fw().rstrip("/") + "/")))


def capset_after_filters(lines: list[str]) -> str:
    """What the filter systemd 255 builds from these SystemCallFilter= lines, in order, does with capset: "errno"
    (the bounding-set drop runs after the filter and is refused, 218), "kill" (the drop runs before the filter, and
    a job's own capset is killed) or "allow" (the drop works, and the job may call capset)."""
    state, allow_list = None, None
    for line in lines:
        if not line.startswith("SystemCallFilter="):
            continue
        v = line.split("=", 1)[1]
        deny = v.startswith("~")
        if allow_list is None:
            allow_list = not deny
            state = "kill" if allow_list else "allow"
        for item in v.lstrip("~").split():
            name, _, err = item.partition(":")
            if name not in HOLDS_CAPSET:
                continue
            if not deny:
                state = "allow"
            elif err:
                state = "errno"
            else:
                state = "kill" if allow_list else "removed"
    return {"removed": "kill"}.get(state, state) if state else "allow"


class CapsetModel(unittest.TestCase):
    def test_model_matches_measured_255(self):
        # the answers measured with systemd-run on 255.4 (a non-root user, CapabilityBoundingSet=): start, and
        # what a capset call from the job gets
        base = ["SystemCallFilter=@system-service"]
        self.assertEqual(capset_after_filters(base + ["SystemCallFilter=~@privileged:EPERM"]), "errno")   # 218
        self.assertEqual(capset_after_filters(base + ["SystemCallFilter=~@privileged"]), "kill")          # 0, SIGSYS
        self.assertEqual(capset_after_filters(base + ["SystemCallFilter=~@resources:EPERM"]), "allow")    # 0
        self.assertEqual(capset_after_filters(base + ["SystemCallFilter=~@privileged:EPERM",
                                                      "SystemCallFilter=capset"]), "allow")               # 0, allowed
        self.assertEqual(capset_after_filters(base + ["SystemCallFilter=~@privileged:EPERM",
                                                      "SystemCallFilter=~capset"]), "kill")               # 0, SIGSYS

    def test_generated_units_start_and_deny_capset(self):
        for path in (QUICKSTART, BACKUP):
            m = manifest(path)
            for helper in [None, *m.helpers]:
                with self.subTest(cls=m.job_class, helper=helper):
                    lines = g.service(m, helper).splitlines()
                    self.assertTrue(any(x.startswith("User=") for x in lines))
                    self.assertTrue(any(x.startswith("CapabilityBoundingSet=") for x in lines))
                    # starts (no errno entry), and the job itself still cannot call capset
                    self.assertEqual(capset_after_filters(lines), "kill")
                    self.assertEqual(capset_after_filters(g.unit_properties(m)), "kill")

    def test_privileged_still_answers_eperm(self):
        lines = g.service(manifest(QUICKSTART)).splitlines()
        self.assertIn("SystemCallFilter=~@privileged:EPERM @resources:EPERM", lines)


def _live_runner():
    if not shutil.which("systemd-run") or not os.path.isdir("/run/systemd/system"):
        return None
    if os.geteuid() == 0:
        return []
    if os.environ.get("ITEM17_LIVE_SYSTEMD") == "1" and shutil.which("sudo"):
        return ["sudo", "-n"]
    return None


RUNNER = _live_runner()
# lines that name this box's users, folders, sockets or credentials; the rest is passed as written
SKIP = ("User=", "Group=", "SupplementaryGroups=", "StateDirectory", "WorkingDirectory=", "Environment=",
        "LoadCredential", "BindReadOnlyPaths=", "BindPaths=", "ReadWritePaths=", "InaccessiblePaths=")


@unittest.skipUnless(RUNNER is not None, "live: run as root, or ITEM17_LIVE_SYSTEMD=1 with passwordless sudo")
class LiveStart(unittest.TestCase):
    def start(self, m):
        props = [p for p in g.unit_properties(m) if not p.startswith(SKIP)]
        argv = RUNNER + ["systemd-run", "--wait", "--quiet", "--collect", "-p", "DynamicUser=yes"]
        for p in props:
            argv += ["-p", p]
        return subprocess.run(argv + ["/bin/true"], capture_output=True, text=True, timeout=60)

    def test_quickstart_class_starts(self):
        r = self.start(manifest(QUICKSTART))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_read_everything_class_starts(self):
        r = self.start(manifest(BACKUP))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
