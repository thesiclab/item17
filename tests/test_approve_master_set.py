"""Subprocess simulation of tools/approve-master-set (the 24-word recovery phrase) in a private temporary root."""

import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
import time
import unittest

from common import approve_canon as canon, paths
from tests import TESTBOX_SITE
from tests.helpers import ROOT


class MasterSetTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.exe = str(Path(ROOT) / "tools/approve-master-set")
        self.env = {"ROOT": temp.name, "SIMULATE": "1", "ITEM17_SITE": TESTBOX_SITE}
        self.master = self.root / (paths.APPROVE_ETC.lstrip("/") + "/master.json")
        self.master.parent.mkdir(parents=True)
        (self.root / (paths.APPROVE_STATE.lstrip("/") + "/exec")).mkdir(mode=0o700, parents=True)
        stub = self.root / "bin/logger"
        stub.parent.mkdir()
        stub.write_text('#!/bin/sh\necho "$@" >> "${0%/*}/alerts"\n')
        stub.chmod(0o755)

    def ceremony(self, wrong=()):
        """Run the tool on pipes: read the 24 printed words, press Enter, answer the four "Word N:" prompts
        (mistyping the answers at the indexes in `wrong`). Never a fixed phrase hook."""
        with subprocess.Popen([self.exe], env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, bufsize=0) as p:
            buf = bytearray()

            def until(pattern, start):
                deadline = time.monotonic() + 20
                while True:
                    m = re.compile(pattern).search(bytes(buf), start)
                    if m:
                        return m
                    left = deadline - time.monotonic()
                    ready, _, _ = select.select([p.stdout], [], [], max(left, 0))
                    chunk = os.read(p.stdout.fileno(), 65536) if ready else b""
                    if not chunk:
                        self.fail("master tool stopped early: " + buf.decode(errors="replace"))
                    buf.extend(chunk)

            p.stdin.write(b"y\n")
            go = until(rb"Go ahead\? \[y/N\] ", 0)
            paper = until(rb"Press Enter when written\.", go.end())
            listed = re.findall(rb"(\d+)\. ([a-z-]+)", bytes(buf[go.end():paper.start()]))
            self.assertEqual([int(n) for n, _ in listed], list(range(1, 25)))
            words = [w.decode() for _, w in listed]
            self.assertEqual(bytes(buf[go.end():paper.start()]).count(b"\n"), 4)  # six to a line
            after = len(buf)
            p.stdin.write(b"\n")
            asked, pos = [], after
            for i in range(4):
                m = until(rb"Word (\d+): ", pos)
                pos = m.end()
                n = int(m[1])
                asked.append(n)
                p.stdin.write(("wrong" if i in wrong else words[n - 1].upper()).encode() + b"\n")
            rest, _ = p.communicate(timeout=20)
        out = (bytes(buf[after:]) + rest).decode()
        self.assertEqual(asked, sorted(set(asked)))
        self.assertTrue(all(1 <= n <= 24 for n in asked))
        phrase = " ".join(words)
        self.assertNotIn(phrase, out)
        self.assertEqual(out.count("\033[2J\033[H"), 2)  # cleared after the paper copy and after the check
        return p.returncode, out, phrase, asked

    def test_create_and_replace(self):
        rc, out, phrase, _ = self.ceremony()
        self.assertEqual(rc, 0, out)
        self.assertIn("TEST passed", out)
        old = self.master.read_bytes()
        self.assertNotIn(phrase.encode(), old)
        first = canon.parse_canonical(old)
        self.assertIsNone(first["spent_at"])
        rc, out, _, _ = self.ceremony()
        self.assertEqual(rc, 0, out)
        undo, = self.master.parent.glob("master.json.before-*")
        self.assertEqual(undo.read_bytes(), old)
        self.assertEqual(undo.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.master.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(canon.parse_canonical(self.master.read_bytes())["salt_b64u"], first["salt_b64u"])
        self.assertEqual((self.root / "bin/alerts").read_text().splitlines(),
                         [f"-t {paths.PREFIX}-approve alert master_set"] * 2)

    def test_refusals_leave_no_hash_or_backup(self):
        rc, out, _, asked = self.ceremony(wrong=(0,))
        self.assertNotEqual(rc, 0)
        self.assertIn(f"word mismatch at word {asked[0]};", out)
        site = {"ITEM17_SITE": TESTBOX_SITE}
        for env, reply in ((self.env, "n\n"), ({"ROOT": str(self.root), **site}, "y\n"),
                           ({"SIMULATE": "1", **site}, "y\n")):
            r = subprocess.run([self.exe], env=env, input=reply, text=True, capture_output=True, timeout=5)
            self.assertNotEqual(r.returncode, 0)
        self.assertEqual(list(self.master.parent.iterdir()), [])
        self.assertFalse((self.root / "bin/alerts").exists())

    def test_mismatch_names_the_word_numbers(self):
        rc, out, _, asked = self.ceremony(wrong=(1, 3))
        self.assertNotEqual(rc, 0)
        self.assertIn(f"word mismatch at word {asked[1]}, {asked[3]}; nothing written", out)
        self.assertEqual(list(self.master.parent.iterdir()), [])
        self.assertFalse((self.root / "bin/alerts").exists())
