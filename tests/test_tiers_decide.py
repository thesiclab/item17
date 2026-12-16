"""The pure door decision (common/tiers_decide.py) over a configured policy."""

import unittest

from common import approve_canon as canon
from common import tiers_decide as td
from tests.test_approve_verify import NOW, make_record
from tests.test_tiers import seeded


class GateDecision(unittest.TestCase):
    def setUp(self):
        self.tiers = seeded()[0]
        record = make_record("window-open")
        self.window = {"v": 1, "opened": NOW - 60, "not_after": NOW + 28740, "by": "touch:phone",
                       "proof": "webauthn", "request": record["request"], "credential_id": "A" * 22,
                       "record_b64u": canon.b64u_encode(canon.canonical(record))}

    def test_decisions(self):
        for ids, w, verdict, tier, reason in (
            (["github-read"], None, "run", "free", "free"),
            (["headless-claude"], None, "park", "window", "window_closed"),
            (["headless-claude"], self.window, "run", "window", "window_open"),
            (["github-push"], self.window, "park", "touch", "touch"),
            (["github-read", "github-pr-merge"], self.window, "park", "touch", "fixed_row"),
            (["no-such-row"], self.window, "park", "touch", "not_in_catalog"),
            (["github-read", "no-such-row"], None, "park", "touch", "not_in_catalog"),
            (["no-such-row", "github-push"], None, "park", "touch", "touch"),
            (["route-read"], None, "run", "free", "free"),
            (["sas-on"], self.window, "park", "touch", "fixed_row"),
        ):
            with self.subTest(ids=ids, reason=reason):
                self.assertEqual(td.decide(ids, self.tiers, w, NOW), td.Decision(verdict, tier, tuple(ids), reason))

    def test_gate_row_needs_the_window_even_when_free(self):
        self.assertEqual(td.decide_gate_row("github-read", self.tiers, None, NOW).reason, "window_closed")
        self.assertEqual(td.decide_gate_row("github-read", self.tiers, self.window, NOW).verdict, "run")
        self.assertEqual(td.decide_gate_row("github-pr-merge", self.tiers, self.window, NOW).reason, "fixed_row")
        self.assertIsNone(td.decide_gate_row("no-such-row", self.tiers, self.window, NOW))

    def test_window(self):
        for over in ({"not_after": NOW}, {"opened": NOW + 1}, {"not_after": NOW - 60 + 13 * 3600}, {"extra": 0},
                     {"proof": "master"}, {"proof": "desk", "credential_id": None}, {"proof": "page"},
                     {"opened": True}, {"request": "other"}, {"record_b64u": "e30"}, {"record_b64u": "%"}):
            with self.subTest(over=over):
                self.assertEqual(td.decide(["headless-claude"], self.tiers, dict(self.window, **over), NOW).reason,
                                 "window_closed")
        for over in ({"proof": "desk"}, {"proof": "master", "credential_id": None},
                     {"opened": NOW, "not_after": NOW + 12 * 3600}):
            self.assertTrue(td.window_is_open(dict(self.window, **over), NOW))

    def test_invalid_inputs(self):
        for ids in ([], ["Bad Id"], ["a"] * 9, ("a",), [1], ["a" * 65]):
            with self.assertRaises(ValueError):
                td.decide(ids, self.tiers, None, NOW)
        for doc, now in ((None, NOW), ({"v": True, "rows": []}, NOW), ({"v": 1}, NOW), (self.tiers, False)):
            with self.assertRaises(ValueError):
                td.decide(["github-read"], doc, None, now)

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
