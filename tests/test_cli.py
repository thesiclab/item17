import unittest

from cli.native import parser


class NativeCLI(unittest.TestCase):
    def test_trailcam_install_and_generic_enrollment_argv(self):
        parse = parser().parse_args
        install = parse(["install", "--operator", "operator", "--gateway", "/run/verified-gateway"])
        self.assertEqual((install.action, install.operator, str(install.gateway)),
                         ("install", "operator", "/run/verified-gateway"))
        for kind in ("door", "klass"):
            entry = parse([kind, "add", "/run/staged-input", "--operator", "operator"])
            self.assertEqual((entry.action, entry.operation, str(entry.file)), (kind, "add", "/run/staged-input"))
            removal = parse([kind, "remove", "example", "--operator", "operator"])
            self.assertEqual((removal.action, removal.operation, removal.name), (kind, "remove", "example"))
