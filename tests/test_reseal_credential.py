"""The re-seal hook accepts the login file the Proton Drive CLI writes, and nothing else."""
import json
import unittest

from install import reseal_credential as reseal


def login(**fields):
    session = {"uid": "u", "accessToken": "a", "refreshToken": "r"}
    return json.dumps({"userKeyPassword": "made-up", "session": session, **fields}).encode()


class LoginFile(unittest.TestCase):
    def test_accepts_the_optional_fields_of_the_cli(self):
        for fields in ({}, {"cachePassword": "c"}, {"telemetryEnabled": False},
                       {"cachePassword": "c", "telemetryEnabled": True}):
            with self.subTest(fields=fields):
                reseal._validate_session(login(**fields))

    def test_refuses_other_types_and_unknown_fields(self):
        for fields in ({"telemetryEnabled": "true"}, {"telemetryEnabled": 1}, {"telemetryEnabled": None},
                       {"cachePassword": False}, {"cachePassword": ""}, {"userKeyPassword": True}, {"extra": True}):
            with self.subTest(fields=fields), self.assertRaises(reseal.Refused):
                reseal._validate_session(login(**fields))


if __name__ == "__main__":
    unittest.main()
