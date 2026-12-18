"""tools/scrub_check.py: the shape pass catches what it says it catches, and an allow entry with a `*` term never
hides a deny-list hit. Probe values are built at run time, so this file itself stays clean for the CI scan."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path

import os
import re
import shlex
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))

import scrub_check as sc  # noqa: E402


def rules(line: str, deny=()) -> list[tuple[str, str]]:
    return list(sc.scan_line(line, list(deny)))


def j(*parts: str, sep: str = ".") -> str:
    return sep.join(parts)


class TestShapes(unittest.TestCase):
    def test_private_and_country_domains(self):
        for name in (j("nas", "local"), j("router", "home"), j("intranet", "corp"), j("foo", "ca"),
                     j("box", "lan"), j("db", "internal"), j("gw", "home", "arpa")):
            self.assertTrue(any(r == "shape:domain" for r, _t in rules(f"host = {name!r}")), name)

    def test_code_attributes_are_not_domains(self):
        for line in ("x = self" + ".home", "cls" + ".local = 1", "operator" + ".home must be absolute",
                     "os.path.join(a, b)", "README.md", "job.toml.in"):
            self.assertEqual([r for r, _t in rules(line) if r == "shape:domain"], [], line)

    def test_ipv6(self):
        bad = [j("fd7a", "115c", "a1e0", "", "1", sep=":"), j("fd00", "", "5", sep=":"),
               j("2600", "9000", "", "1", sep=":"), j("fd7a", "115c", "a1e0", "", "", sep=":") + "/48"]
        for a in bad:
            self.assertTrue(any(r.startswith("shape:ipv6") for r, _t in rules(f"addr {a} here")), a)
        ok = ["::1", j("fe80", "", "1", sep=":"), j("2001", "db8", "", "7", sep=":"), j("fc00", "", "", sep=":") + "/7",
              j("ff02", "", "1", sep=":"), "12:30:45", "x[::2]", j("64", "ff9b", "", "", sep=":") + "/96"]
        for a in ok:
            self.assertEqual([r for r, _t in rules(f"addr {a} here") if r.startswith("shape:ipv6")], [], a)

    def test_mac_forms(self):
        for mac in (j("a1b2", "c3d4", "e5f6"), "a1b2c3" + "d4e5f6", "A1B2C3" + "D4E5F6", j("a1", "b2", "c3", "d4", "e5", "f6", sep=":")):
            self.assertTrue(any(r == "shape:mac" for r, _t in rules(f"mac = {mac}")), mac)
        fake = j("00", "00", "5e", "00", "53", "01", sep=":")
        self.assertEqual([r for r, _t in rules(f"mac = {fake}") if r == "shape:mac"], [])
        self.assertEqual([r for r, _t in rules("n = 123456789012") if r == "shape:mac"], [])

    def test_session_links(self):
        link = "https://" + j("claude", "ai") + "/code/" + "session_" + "01AbCdEf"
        self.assertIn(("shape:session-link", link[len("https://"):]), rules("Claude-Session: " + link))
        self.assertEqual([r for r, _t in rules("see https://" + j("claude", "ai") + "/code") if r == "shape:session-link"], [])
        # a `*` allow entry never hides one
        self.assertFalse(sc.allowed([("t.txt", "*", "*")], "t.txt", 1, link[8:], "shape:session-link"))


class TestAllow(unittest.TestCase):
    def test_star_term_hides_shapes_but_never_a_deny_hit(self):
        with tempfile.TemporaryDirectory() as d:
            deny = os.path.join(d, "deny.txt")
            with open(deny, "w") as f:
                f.write("people\tword\tdenyprobe\n")
            allow = os.path.join(d, "allow.txt")
            with open(allow, "w") as f:
                f.write("t.txt\t*\t*\tshape samples\n")
            tree = os.path.join(d, "tree")
            os.makedirs(tree)
            with open(os.path.join(tree, "t.txt"), "w") as f:
                f.write("sample " + j("10", "9", "8", "7") + "\nhello denyprobe\n")
            hits = []
            for rel, full in sc.walk(tree):
                with open(full) as f:
                    sc.scan_text(rel, f.read(), sc.load_deny(deny), sc.load_allow([allow]), hits)
            self.assertEqual([(h[1], h[2]) for h in hits], [(2, "deny:people")])

    def test_exact_term_accepts_a_deny_hit(self):
        allow = [("t.txt", "*", "denyprobe")]
        self.assertTrue(sc.allowed(allow, "t.txt", 2, "denyprobe", "deny:people"))
        self.assertFalse(sc.allowed([("t.txt", "*", "*")], "t.txt", 2, "denyprobe", "deny:people"))



class TestBinaryAllow(unittest.TestCase):
    def test_only_exact_asset_and_digest_are_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            root.mkdir()
            asset = root / "font.woff2"
            data = b"font\0bytes"
            asset.write_bytes(data)
            digest = sha256(data).hexdigest()
            allow = Path(tmp) / "allow.txt"
            allow.write_text(f"font.woff2\t0\tsha256:{digest}\tfixture\n", encoding="utf-8")
            args = [str(root), "--allow", str(allow)]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(sc.main(args), 0)
                asset.write_bytes(data + b" changed")
                self.assertEqual(sc.main(args), 1)
                asset.write_bytes(data)
                allow.write_text(f"*.woff2\t0\tsha256:{digest}\tfixture\n", encoding="utf-8")
                self.assertEqual(sc.main(args), 1)


class TestDocumentedCommands(unittest.TestCase):
    """Issue #14: the README told the reader to run `tools/scrub-check` with no tree, which the tool refuses. Every
    scrub-check command shown in a Markdown file of the repository must be one the tool accepts: it scans, exiting 0
    (clean) or 1 (hits), and never stops on a usage or input error."""

    REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CMD = re.compile(r"`((?:\./)?tools/scrub-check(?:\s[^`]*)?)`|^[ \t]*((?:\./)?tools/scrub-check(?:[ \t][^\n]*)?)$", re.M)

    def commands(self):
        out = []
        for d, dirs, files in os.walk(self.REPO):
            dirs[:] = sorted(x for x in dirs if x not in sc.SKIP_DIRS and not x.startswith("."))
            for name in sorted(files):
                if not name.endswith(".md"):
                    continue
                path = os.path.join(d, name)
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                for m in self.CMD.finditer(text):
                    cmd = (m.group(1) or m.group(2)).split("#", 1)[0].strip()
                    out.append((os.path.relpath(path, self.REPO), shlex.split(cmd)[1:]))
        return out

    def test_pattern_finds_bare_and_dotted_and_not_lookalikes(self):
        found = [(m.group(1) or m.group(2)) for m in self.CMD.finditer(
            "run `tools/scrub-check` or `./tools/scrub-check .` but not `tools/scrub-checker .`\n"
            "    tools/scrub-check --text x\n")]
        self.assertEqual(found, ["tools/scrub-check", "./tools/scrub-check .", "tools/scrub-check --text x"])

    def test_documented_commands_parse(self):
        cmds = self.commands()
        self.assertTrue(any(rel == "README.md" for rel, _a in cmds), "the README shows no scrub-check command")
        for rel, args in cmds:
            with self.subTest(doc=rel, args=args):
                cwd = os.getcwd()
                os.chdir(self.REPO)
                code = None
                try:
                    with open(os.devnull, "w") as null:
                        old_out, old_err = sys.stdout, sys.stderr
                        sys.stdout = sys.stderr = null
                        try:
                            code = sc.main(list(args))
                        except SystemExit as e:
                            code = e.code
                        finally:
                            sys.stdout, sys.stderr = old_out, old_err
                finally:
                    os.chdir(cwd)
                self.assertIn(code, (0, 1), f"{rel}: `tools/scrub-check {' '.join(args)}` stops with {code!r}")

if __name__ == "__main__":
    unittest.main()
