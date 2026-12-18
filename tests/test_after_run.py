"""after_run: a helper systemd starts after every run of the main unit (OnSuccess= and OnFailure=), in its own unit
with its own token."""
import unittest

from manifest import generate
from manifest.schema import ManifestError, parse


def digest(**extra):
    return {"schema": 1, "class": "report-digest", "uid": 20010, "command": ["/bin/true"],
            "helpers": {"recover": ["/bin/true"], "test": ["/bin/true"]}, **extra}


class AfterRun(unittest.TestCase):
    def test_units(self):
        m = parse(digest(after_run="recover"))
        self.assertEqual(m.after_run_unit, "tbx-job-report-digest-recover.service")
        main = generate.service(m)
        self.assertIn("OnFailure=tbx-job-report-digest-recover.service\n", main)
        self.assertIn("OnSuccess=tbx-job-report-digest-recover.service\n", main)
        helper = generate.service(m, "recover")
        self.assertNotIn("OnSuccess=", helper)
        self.assertNotIn("OnFailure=", helper)
        self.assertNotIn("OnSuccess=", generate.service(parse(digest())))

    def test_refusals(self):
        for bad in (dict(after_run="nope"), dict(after_run="test"),
                    dict(after_run="recover", stop_post=["/usr/bin/true"])):
            with self.assertRaises(ManifestError):
                parse(digest(**bad))


if __name__ == "__main__":
    unittest.main()
