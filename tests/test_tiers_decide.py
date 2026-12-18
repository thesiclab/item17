"""The pure door decision (common/tiers_decide.py) over a configured policy."""

import unittest

from common import approve_canon as canon
from common import tiers_decide as td
from tests.test_approve_verify import NOW, make_record


class GateDecision(unittest.TestCase):
    def setUp(self):
        record = make_record("window-open")
        self.window = {"v": 1, "opened": NOW - 60, "not_after": NOW + 28740, "by": "touch:phone",
                       "proof": "webauthn", "request": record["request"], "credential_id": "A" * 22,
                       "record_b64u": canon.b64u_encode(canon.canonical(record))}

    def test_decisions(self):
        for tier, window, verdict in (("free", None, "allow"), ("window", None, "needs_window"),
                                      ("window", self.window, "allow"), ("touch", self.window, "needs_touch")):
            self.assertEqual(td.decide(tier, window, NOW), verdict)

    def test_window(self):
        for over in ({"not_after": NOW}, {"opened": NOW + 1}, {"not_after": NOW - 60 + 13 * 3600}, {"extra": 0},
                     {"proof": "master"}, {"proof": "desk", "credential_id": None}, {"proof": "page"},
                     {"opened": True}, {"request": "other"}, {"record_b64u": "e30"}, {"record_b64u": "%"}):
            with self.subTest(over=over):
                self.assertEqual(td.decide("window", dict(self.window, **over), NOW), "needs_window")
        for over in ({"proof": "desk"}, {"proof": "master", "credential_id": None},
                     {"opened": NOW, "not_after": NOW + 12 * 3600}):
            self.assertTrue(td.window_is_open(dict(self.window, **over), NOW))

    def test_grants(self):
        g = {"v": 1, "request": "q20300102120000-11111111", "action": "github-push", "args_sha256": "ab" * 32,
             "door": "github", "granted": NOW - 10, "not_after": NOW + 7190, "used": None, "by": "touch:phone",
             "proof": "webauthn"}

        def matches(grant, now=NOW):
            return td.grant_matches(grant, g["request"], g["action"], g["args_sha256"], now)

        self.assertTrue(matches(g))
        for over in ({"request": "other"}, {"action": "other"}, {"args_sha256": "cd" * 32}, {"used": NOW - 1},
                     {"granted": NOW + 1}, {"not_after": NOW + 7191}, {"extra": 1}, {"args_sha256": "é" * 64}):
            with self.subTest(over=over):
                self.assertFalse(matches(dict(g, **over)))
        self.assertFalse(matches(g, NOW + 7190))
        self.assertFalse(matches(None))


if __name__ == "__main__":
    unittest.main()
