"""The tier list, framework seed and site answers (common/tiers.py)."""

import json
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from common import approve_canon as canon
from common import config, tiers
from tests.helpers import ROOT

CATALOG = os.path.join(ROOT, "templates", "approve", "tiers-catalog.json")
ANSWERS = os.path.join(ROOT, "templates", "approve", "tiers-answers.json")
SEED = os.path.join(ROOT, "tools", "tiers-seed")
SITE = os.path.join(ROOT, "tests", "fixtures", "tiers-site.toml")
MINIMAL_SITE = 'schema = 1\n[site]\nname = "host1"\n'


def seeded():
    with open(CATALOG) as f:
        cat = json.load(f)
    with open(ANSWERS) as f:
        ans = json.load(f)
    ans = tiers.with_site_answers(ans, config.load(SITE).v("tiers", "answers"))
    return tiers.seed(cat, ans), cat, ans


class TestTierSeed(unittest.TestCase):
    def test_door_rows_and_fixed_rows(self):
        doc, cat, _ans = seeded()
        for rid, tier in (("github-read", "free"), ("route-read", "free"), ("github-issue", "touch"),
                          ("github-comment", "touch"), ("github-pr", "touch"), ("github-push", "touch"),
                          ("github-write", "window"),
                          ("route-write", "touch"), ("key-lend", "touch"), ("remote-systemctl", "touch"),
                          ("remote-docker", "touch"), ("remote-compose", "touch"), ("remote-reboot", "touch"),
                          ("k8s-delete-pod", "touch"), ("k8s-scale", "touch"), ("k8s-apply-edit", "touch"),
                          ("jobs-install", "window"), ("jobs-rollback", "window")):
            r = tiers.row(doc, rid)
            self.assertEqual((r["tier"], r["fixed"], r["set_by"]), (tier, False, "answers"), rid)
        for rid, tier in (("root-script-run", "touch"), ("root-script-undo", "window"), ("root-script-keep", "free")):
            self.assertEqual(tiers.row(doc, rid)["tier"], tier)
        fixed = {r["id"] for r in doc["rows"] if r["fixed"]}
        self.assertEqual(fixed, {"github-pr-merge", "sas-on", "upgrade-gate-approve", "jobs-install-watch",
                                 "root-requester-disk"})
        self.assertTrue(all(tiers.row(doc, i)["tier"] == "touch" for i in fixed))

    def test_seed_refusals(self):
        _d, cat, ans = seeded()
        for bad in (dict(ans, fixed=["no-such-row"]), dict(ans, set=[{"id": "nope", "tier": "free"}]),
                    dict(ans, split=[{"from": "nope", "into": []}]), dict(ans, v=2),
                    dict(ans, add=[dict(cat[0], id=cat[0]["id"])]), dict(ans, add=[2]),
                    dict(ans, fixed=ans["fixed"] + ["github-read"]), dict(ans, fixed=[{}]),
                    dict(ans, split=[{"from": "route-write", "into": [2]}]),
                    dict(ans, split=[{"from": "sas-on", "into": []}]),
                    dict(ans, split=[{"from": "route-write", "into": False}]),
                    dict(ans, set=[{"id": "sas-on", "tier": "free"}])):
            with self.assertRaises(tiers.TierError):
                tiers.seed(cat, bad)

    def test_flipping_an_answer_is_one_edit(self):
        _d, cat, ans = seeded()
        doc = tiers.seed(cat, dict(ans, set=[{"id": "route-write", "tier": "window"}]))
        r = tiers.row(doc, "route-write")
        self.assertEqual((r["tier"], r["set_by"]), ("window", "answers"))
        split = tiers.seed(cat, dict(ans, split=[{"from": "route-write", "into": [
            dict(next(r for r in cat if r["id"] == "route-write"), id="route-write-example", tier="window")]}]))
        self.assertIsNone(tiers.row(split, "route-write"))
        self.assertEqual(tiers.row(split, "route-write-example")["tier"], "window")

    def test_canonical_round_trip(self):
        doc, _c, _a = seeded()
        b = tiers.dumps(doc)
        self.assertEqual(tiers.parse(b), doc)
        with self.assertRaises(tiers.TierError):
            tiers.parse(json.dumps(doc, indent=1).encode())        # not canonical

    def test_cli(self):
        expected, _, _ = seeded()
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "tiers.json")
            subprocess.run([sys.executable, SEED, "--catalog", CATALOG, "--answers", ANSWERS, "--site", SITE,
                            "--out", out],
                           capture_output=True, text=True, check=True)
            self.assertEqual(tiers.read(out, os.geteuid()), expected)
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o644)
            p = subprocess.run([sys.executable, SEED, "--catalog", CATALOG, "--answers", ANSWERS, "--site", SITE,
                                "--out", out],
                               capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)                     # never overwrites
            p = subprocess.run([sys.executable, SEED, "--check", out], capture_output=True, text=True, check=True)
            self.assertTrue(p.stdout.startswith(f"ok {len(expected['rows'])} rows"))

    def test_site_defaults_and_refused_overrides(self):
        s = config.loads(MINIMAL_SITE)
        self.assertEqual(s.v("tiers", "answers"), {})
        self.assertEqual((s.v("approve", "listen"), s.v("approve", "operator_devices")), ("", {}))
        with tempfile.TemporaryDirectory(dir=ROOT) as d:
            site, out = (os.path.join(d, f) for f in ("site.toml", "tiers.json"))
            cmd = [sys.executable, SEED, "--catalog", CATALOG, "--answers", ANSWERS, "--site", site, "--out", out]
            for value in ("[]", '{ version = [] }', '{ add = false }', '{ set = [{ id = "sas-on", tier = "window" }] }'):
                with self.subTest(value=value):
                    with open(site, "w") as f:
                        f.write(MINIMAL_SITE + f"\n[tiers]\nanswers = {value}\n")
                    p = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertEqual(p.returncode, 1, p.stderr)
                    self.assertFalse(os.path.exists(out))
            with open(site, "w") as f:
                f.write(MINIMAL_SITE)
            subprocess.run(cmd, capture_output=True, text=True, check=True)
            doc = tiers.read(out, os.geteuid())
            for rid, tier, fixed in (("github-read", "free", False), ("github-write", "window", False),
                                     ("github-pr-merge", "touch", True)):
                row = tiers.row(doc, rid)
                self.assertEqual((row["tier"], row["fixed"]), (tier, fixed), rid)
            self.assertIsNone(tiers.row(doc, "example-publish"))
            self.assertTrue(tiers.row(doc, "sas-on")["fixed"])

    def test_cli_reports_invalid_base_answers_with_site_additions(self):
        with open(ANSWERS) as f:
            base = json.load(f)
        missing_add = dict(base)
        del missing_add['add']
        with tempfile.TemporaryDirectory(dir=ROOT) as d:
            answers, out = (os.path.join(d, f) for f in ('answers.json', 'tiers.json'))
            for bad in (missing_add, dict(base, add=False), []):
                with self.subTest(answers=bad):
                    with open(answers, 'w') as f:
                        json.dump(bad, f)
                    p = subprocess.run([sys.executable, SEED, '--catalog', CATALOG, '--answers', answers,
                                        '--site', SITE, '--out', out], capture_output=True, text=True)
                    self.assertEqual(p.returncode, 1, p.stderr)
                    self.assertIn('catalog or answers', p.stderr)
                    self.assertNotIn('Traceback', p.stderr)
                    self.assertFalse(os.path.exists(out))

    def test_cli_rejects_untrusted_site_paths(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as d:
            parent = os.path.join(d, 'policy')
            os.mkdir(parent, 0o700)
            site = os.path.join(parent, 'site.toml')
            with open(site, 'w') as f:
                f.write(MINIMAL_SITE)
            file_link = os.path.join(d, 'link.toml')
            dir_link = os.path.join(d, 'link-dir')
            os.symlink(site, file_link)
            os.symlink(parent, dir_link)
            fifo = os.path.join(d, 'fifo.toml')
            os.mkfifo(fifo)
            out = os.path.join(d, 'tiers.json')
            for path, file_mode, dir_mode in ((site, 0o664, 0o700), (site, 0o646, 0o700),
                                              (site, 0o644, 0o770), (site, 0o644, 0o707),
                                              (file_link, 0o644, 0o700),
                                              (os.path.join(dir_link, 'site.toml'), 0o644, 0o700),
                                              (fifo, 0o644, 0o700)):
                with self.subTest(path=path, file_mode=oct(file_mode), dir_mode=oct(dir_mode)):
                    os.chmod(site, file_mode)
                    os.chmod(parent, dir_mode)
                    p = subprocess.run([sys.executable, SEED, '--catalog', CATALOG, '--answers', ANSWERS,
                                        '--site', path, '--out', out], capture_output=True, text=True, timeout=5)
                    # Each case starts without an output, even if a previous case erroneously wrote one.
                    wrote = os.path.exists(out)
                    if wrote:
                        os.unlink(out)
                    self.assertEqual(p.returncode, 1, p.stderr)
                    self.assertIn('untrusted site', p.stderr)
                    self.assertFalse(wrote)

    def test_trusted_site_rejects_foreign_file_and_directory_owners(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as d:
            site = os.path.join(d, 'site.toml')
            with open(site, 'w') as f:
                f.write(MINIMAL_SITE)
            fstat = os.fstat
            for path in (site, d):
                with self.subTest(path=path):
                    target = os.stat(path)

                    def foreign_owner(fd):
                        st = fstat(fd)
                        if (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino):
                            return SimpleNamespace(st_uid=os.geteuid() + 1, st_mode=st.st_mode)
                        return st

                    with patch.object(config.os, 'fstat', side_effect=foreign_owner):
                        with self.assertRaisesRegex(config.SiteError, 'untrusted site'):
                            config.load_trusted(site)

    def test_seed_never_writes_a_list_the_readers_refuse(self):
        # every row valid on its own, the whole file over FILE_MAX: tiers-seed refuses and writes nothing
        _d, cat, _a = seeded()
        big = cat + [dict(cat[0], id=f"bulk-{i:04d}", what="x" * tiers.TEXT_MAX) for i in range(1900)]
        with tempfile.TemporaryDirectory() as d:
            catp, out = os.path.join(d, "cat.json"), os.path.join(d, "tiers.json")
            with open(catp, "w") as f:
                json.dump(big, f)
            p = subprocess.run([sys.executable, SEED, "--catalog", catp, "--answers", ANSWERS, "--out", out],
                               capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertFalse(os.path.exists(out))


class TestChange(unittest.TestCase):
    def setUp(self):
        self.doc, _c, _a = seeded()

    def test_loosen_needs_a_record_and_is_logged(self):
        new, e = tiers.change(self.doc, "headless-claude", "free", by="touch:key-a", record_sha256="ab" * 32,
                              now=100, expect_from="window")
        r = tiers.row(new, "headless-claude")
        self.assertEqual((r["tier"], r["set_by"]), ("free", "touch:key-a"))
        self.assertEqual(r["history"][-1], {"at": 100, "from": "window", "to": "free", "by": "touch:key-a",
                                            "record_sha256": "ab" * 32})
        self.assertEqual(tiers.row(self.doc, "headless-claude")["tier"], "window")      # pure
        with self.assertRaises(tiers.TierError) as cm:
            tiers.change(self.doc, "headless-claude", "free", by="touch:x", record_sha256=None, now=1)
        self.assertEqual(cm.exception.reason, "not_loosening")
        with self.assertRaises(tiers.TierError):
            tiers.change(self.doc, "headless-claude", "free", by="tighten:chat", record_sha256="ab" * 32, now=1)

    def test_tighten_is_free_and_carries_no_record(self):
        new, e = tiers.change(self.doc, "headless-claude", "touch", by="tighten:chat", record_sha256=None, now=5)
        self.assertEqual(tiers.row(new, "headless-claude")["tier"], "touch")
        self.assertIsNone(e["record_sha256"])
        with self.assertRaises(tiers.TierError):
            tiers.change(self.doc, "headless-claude", "touch", by="touch:x", record_sha256="ab" * 32, now=5)

    def test_fixed_rows_never_loosen(self):
        for rid in ("github-pr-merge", "sas-on", "jobs-install-watch"):
            for to in ("window", "free"):
                with self.assertRaises(tiers.TierError) as cm:
                    tiers.change(self.doc, rid, to, by="master", record_sha256="ab" * 32, now=1)
                self.assertEqual(cm.exception.reason, "fixed_row")

    def test_moved_unknown_and_no_change(self):
        for args, reason in ((("headless-claude", "free"), "tier_moved"), (("no-such", "free"), "unknown_row"),
                             (("headless-claude", "window"), "no_change")):
            with self.assertRaises(tiers.TierError) as cm:
                tiers.change(self.doc, *args, by="touch:x", record_sha256="ab" * 32, now=1,
                             expect_from="touch" if reason == "tier_moved" else None)
            self.assertEqual(cm.exception.reason, reason)

    def test_history_is_capped(self):
        doc = self.doc
        for i in range(60):
            doc, _e = tiers.change(doc, "headless-claude", "touch" if i % 2 == 0 else "window",
                                   by="tighten:chat" if i % 2 == 0 else "touch:k", now=i,
                                   record_sha256=None if i % 2 == 0 else "ab" * 32)
        self.assertEqual(len(tiers.row(doc, "headless-claude")["history"]), tiers.HISTORY_MAX)

    def test_every_row_at_full_history_still_fits_the_reader(self):
        """A valid change never publishes a list its reader refuses."""
        doc = self.doc
        for r in doc["rows"]:
            e = {"at": 1, "from": "touch", "to": "touch", "by": "tighten:chat", "record_sha256": None}
            r["history"] = [e] * tiers.HISTORY_MAX
        self.assertLess(len(tiers.dumps(doc)), tiers.FILE_MAX)

    def test_read_checks_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "tiers.json")
            with open(p, "wb") as f:
                f.write(tiers.dumps(self.doc))
            os.chmod(p, 0o644)
            self.assertEqual(tiers.read(p, os.getuid()), self.doc)
            os.chmod(p, 0o666)
            with self.assertRaises(tiers.TierError):
                tiers.read(p, os.getuid())
            os.chmod(p, 0o644)
            with self.assertRaises(tiers.TierError):
                tiers.read(p, os.getuid() + 1)
            os.symlink(p, p + ".l")
            with self.assertRaises(tiers.TierError):
                tiers.read(p + ".l", os.getuid())

    def test_check_refusals(self):
        r0 = self.doc["rows"][0]
        for bad in ({"v": 2, "rows": []}, {"v": 1, "rows": [dict(r0, tier="sometimes")]},
                    {"v": 1, "rows": [dict(r0, fixed=True, tier="free")]},
                    {"v": 1, "rows": [r0, r0]}, {"v": 1, "rows": [dict(r0, set_by="mallory")]},
                    {"v": 1, "rows": [dict(r0, extra=1)]}):
            with self.assertRaises(tiers.TierError):
                tiers.check(bad)
        self.assertEqual(canon.canonical(tiers.check(self.doc)), tiers.dumps(self.doc))


class TestAddRows(unittest.TestCase):
    """add_rows: how a later door adds its rows to an installed list without touching the rows already placed."""

    def setUp(self):
        self.doc = {"v": 1, "rows": []}
        with open(CATALOG) as f:
            c = json.load(f)[0]
        self.row = {"id": "door-example-read", "area": c["area"], "action": c["action"], "what": c["what"],
                    "tier": "free", "fixed": False, "set_by": "answers", "count_14d": None, "history": []}

    def test_add_is_sorted_and_independent_of_inputs(self):
        first = tiers.add_rows(self.doc, [self.row], now=100)
        second = tiers.add_rows(first, [dict(self.row, id="a")], now=101)
        self.assertEqual([r["id"] for r in second["rows"]], ["a", "door-example-read"])
        second["rows"][1]["history"].append("changed")
        self.assertEqual(self.doc["rows"], [])
        self.assertEqual(first["rows"], [self.row])
        self.assertEqual(self.row["history"], [])

    def test_duplicate_fixed_and_malformed_rows_fail_atomically(self):
        for rows, reason in (([self.row, self.row], "no_change"), ([dict(self.row, fixed=True)], "fixed_row"),
                             ([dict(self.row, fixed=0)], "bad_shape"), ([dict(self.row, tier="admin")], "bad_shape"),
                             ([dict(self.row, history=[{}])], "bad_shape"), ([{"id": "partial"}], "bad_shape")):
            with self.subTest(rows=rows), self.assertRaises(tiers.TierError) as error:
                tiers.add_rows(self.doc, rows, now=100)
            self.assertEqual(error.exception.reason, reason)
        existing = tiers.add_rows(self.doc, [self.row], now=100)
        with self.assertRaises(tiers.TierError) as error:
            tiers.add_rows(existing, [dict(self.row, tier="touch")], now=100)
        self.assertEqual(error.exception.reason, "no_change")
        self.assertEqual(existing["rows"], [self.row])


if __name__ == "__main__":
    unittest.main()
