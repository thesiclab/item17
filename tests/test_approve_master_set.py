"""Subprocess simulation of tools/approve-master-set (the 24-word recovery phrase) in a private temporary root."""

import os
import pty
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

    def ceremony(self, wrong=(), tty=False):
        """Run the tool on pipes (or on a terminal, tty=True): read the 24 printed words, press Enter, answer the
        four "Word N:" prompts (mistyping the answers at the indexes in `wrong`). Never a fixed phrase hook."""
        if tty:
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            io = dict(stdin=slave, stdout=slave, stderr=slave)
        else:
            io = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        p = subprocess.Popen([self.exe], env=self.env, bufsize=0, **io)
        self.addCleanup(p.wait, 20)
        self.addCleanup(lambda: p.poll() is None and p.kill())   # a failed check never leaves it waiting
        for f in (p.stdin, p.stdout):
            if f is not None:
                self.addCleanup(f.close)
        if tty:
            os.close(slave)
            rfd = wfd = master
        else:
            rfd, wfd = p.stdout.fileno(), p.stdin.fileno()
        buf = bytearray()

        def write(b):
            os.write(wfd, b)

        def read_all():
            while True:
                try:
                    c = os.read(rfd, 65536)
                except OSError:      # the terminal closes with the process
                    return
                if not c:
                    return
                buf.extend(c)

        def until(pattern, start):
            deadline = time.monotonic() + 20
            while True:
                m = re.compile(pattern).search(bytes(buf), start)
                if m:
                    return m
                left = deadline - time.monotonic()
                ready, _, _ = select.select([rfd], [], [], max(left, 0))
                try:
                    chunk = os.read(rfd, 65536) if ready else b""
                except OSError:
                    chunk = b""
                if not chunk:
                    self.fail("master tool stopped early: " + buf.decode(errors="replace"))
                buf.extend(chunk)

        write(b"y\n")
        go = until(rb"Go ahead\? \[y/N\] ", 0)
        paper = until(rb"Press Enter when written\.", go.end())
        self.assertIn(b"\033[?1049h", bytes(buf[go.end():paper.start()]))   # the words on the alternate screen
        listed = re.findall(rb"(\d+)\. ([a-z-]+)", bytes(buf[go.end():paper.start()]))
        self.assertEqual([int(n) for n, _ in listed], list(range(1, 25)))
        words = [w.decode() for _, w in listed]
        self.assertEqual(bytes(buf[go.end():paper.start()]).count(b"\n"), 4)  # six to a line
        after = len(buf)
        write(b"\n")
        asked, pos = [], after
        for i in range(4):
            m = until(rb"Word (\d+): ", pos)
            pos = m.end()
            n = int(m[1])
            asked.append(n)
            write(("wrong" if i in wrong else words[n - 1].upper()).encode() + b"\n")
        p.wait(timeout=20)
        read_all()
        out = bytes(buf[after:]).decode()
        self.assertEqual(asked, sorted(set(asked)))
        self.assertTrue(all(1 <= n <= 24 for n in asked))
        phrase = " ".join(words)
        self.assertNotIn(phrase, out)
        self.assertEqual(out.count("\033[2J\033[H"), 1)  # cleared after the paper copy
        # the alternate screen is left once, after the check and before anything else is printed
        self.assertEqual(out.count("\033[?1049l"), 1)
        self.assertNotIn("Word", out.split("\033[?1049l", 1)[1])
        if tty:   # the typed check words are never echoed
            self.assertFalse(any(w.upper() in out for w in words), out)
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

    def test_on_a_terminal_the_check_is_not_echoed(self):
        rc, out, _, _ = self.ceremony(tty=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("TEST passed", out)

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
