"""Issue #17: a generated job unit must START, not only render. systemd 255 drops a
non-root unit's capability bounding set with capset(2): before loading the syscall filter when the filter would kill
capset, after it otherwise. The per-entry errno of `~@privileged:EPERM` (@privileged holds capset) made it the late
drop, which the filter then refused:
"Failed to drop bset capabilities: Operation not permitted", status=218/CAPABILITIES, before the job runs.

The model test uses only synthetic manifests and does not touch the host manager."""
import unittest

from manifest import generate as g
from manifest.schema import parse
# the groups of systemd 255 that hold capset (systemd-analyze syscall-filter); a plain name stands for itself
HOLDS_CAPSET = {"capset", "@privileged", "@system-service"}


def manifest():
    return parse({"schema": 1, "class": "example-job", "uid": 20042, "command": ["/bin/true"],
                  "helpers": {"test": ["/bin/true"]}})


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
        m = manifest()
        for helper in [None, *m.helpers]:
            with self.subTest(helper=helper):
                lines = g.service(m, helper).splitlines()
                self.assertIn("User=job-example-job", lines)
                self.assertIn("CapabilityBoundingSet=", lines)
                self.assertEqual(capset_after_filters(lines), "kill")
                self.assertEqual(capset_after_filters(g.unit_properties(m)), "kill")
