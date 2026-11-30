"""after_run: a helper systemd starts after every run of the main unit (OnSuccess= and OnFailure=), in its own unit
with its own token."""
import os
import tomllib
import unittest

from manifest import generate
from manifest.schema import ManifestError, parse
from tests.helpers import EXAMPLES


def digest(**extra):
    with open(os.path.join(EXAMPLES, "digest", "job.toml"), "rb") as f:
        data = tomllib.load(f)
    data.update(extra)
    return data


class AfterRun(unittest.TestCase):
    def test_units(self):
        m = parse(digest(after_run="recover"))
        self.assertEqual(m.after_run_unit, "tbx-job-digest-recover.service")
        main = generate.service(m)
        self.assertIn("OnFailure=tbx-notify-fail@%n.service tbx-job-digest-recover.service\n", main)
        self.assertIn("OnSuccess=tbx-job-digest-recover.service\n", main)
        helper = generate.service(m, "recover")
        self.assertNotIn("OnSuccess=", helper)
        self.assertIn("OnFailure=tbx-notify-fail@%n.service\n", helper)
        self.assertNotIn("OnSuccess=", generate.service(parse(digest())))

    def test_refusals(self):
        for bad in (dict(after_run="nope"), dict(after_run="test"),
                    dict(after_run="recover", stop_post=["/usr/bin/true"])):
            with self.assertRaises(ManifestError):
                parse(digest(**bad))


if __name__ == "__main__":
    unittest.main()
