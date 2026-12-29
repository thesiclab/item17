"""The generic class sandbox stays usable without acquiring broader host access."""
import unittest

from cli import preflight
from manifest import generate, schema
from unittest.mock import patch


def job(**extra):
    return {"schema": 1, "class": "report-reader", "uid": 20011,
            "command": ["/usr/bin/python3", "-I", "/srv/jobs/report.py"],
            "helpers": {"test": ["/usr/bin/python3", "-I", "/srv/jobs/report.py", "--test"]}, **extra}


class Sandboxing(unittest.TestCase):
    def test_writable_state_and_queues_are_noexec(self):
        m = schema.parse(job(io={"consumes_queue": True, "publishes": True, "submits_to": ["report-review"]}))
        expected = (m.state_dir, "/srv/pub/report-reader", "/srv/queue/report-reader", "/srv/queue/report-review")
        unit = generate.service(m)
        line = next(line for line in unit.splitlines() if line.startswith("NoExecPaths="))
        covered = [part.lstrip("-") for part in line.removeprefix("NoExecPaths=").split()]
        for path in expected:
            self.assertTrue(any(path == root or path.startswith(root.rstrip("/") + "/") for root in covered), path)
        self.assertIn("TemporaryFileSystem=/run:ro", unit)
        self.assertNotIn("/run/systemd/resolve", unit)

    def test_only_the_service_requires_its_ingress_directory(self):
        data = job(service={"heartbeat_sec": 60, "ingress": {"web": "127.0.0.1:8090"}})
        data["helpers"]["verify"] = [*data["command"], "--verify"]
        m = schema.parse(data)
        files = generate.files_for(m)
        directory = "/run/tbx-job-report-reader"
        for name in m.units:
            with self.subTest(unit=name):
                lines = files[f"/etc/systemd/system/{name}"].splitlines()
                self.assertIn("TemporaryFileSystem=/run:ro", lines)
                self.assertIn("PrivateNetwork=yes", lines)
                noexec = next(line for line in lines if line.startswith("NoExecPaths="))
                self.assertIn("-" + directory, noexec.removeprefix("NoExecPaths=").split())
                binds = [line for line in lines if line.startswith("BindPaths=")]
                if name == m.unit:
                    self.assertIn("RuntimeDirectory=tbx-job-report-reader", lines)
                    self.assertEqual(binds, ["BindPaths=" + directory])
                else:
                    self.assertNotIn("RuntimeDirectory=tbx-job-report-reader", lines)
                    self.assertEqual(binds, ["BindPaths=-" + directory])

    def test_host_network_class_keeps_only_reviewed_addresses(self):
        m = schema.parse(job(sandbox={"private_network": False, "ip_address_allow": ["192.0.2.18/32"]}))
        unit = generate.service(m)
        self.assertNotIn("PrivateNetwork=yes", unit)
        self.assertIn("IPAddressDeny=any", unit)
        self.assertIn("IPAddressAllow=192.0.2.18/32\n", unit)

    def test_test_helper_cannot_change_the_entrypoint(self):
        data = job(helpers={"test": ["/usr/bin/python3", "-I", "/srv/jobs/other.py", "--test"]})
        with self.assertRaisesRegex(schema.ManifestError, "entry point"):
            schema.parse(data)
        data = job(command=["/var/lib/report-reader/state/../state/task"])
        with self.assertRaisesRegex(schema.ManifestError, "non-executable"):
            schema.parse(data)

    def test_custom_core_dump_pipe_is_not_covered_by_limitcore(self):
        host = preflight.Host()
        for pattern, allowed in (("core", True), ("|/bin/false", True),
                                 ("|/usr/bin/custom-collector", False),
                                 ("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h", True)):
            with self.subTest(pattern=pattern), patch.object(host, "read", return_value=pattern):
                self.assertEqual(preflight.core_pattern_check(host)[0], allowed)
