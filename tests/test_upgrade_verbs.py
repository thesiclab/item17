"""The upgrade gate's verb table (common/upgrade_verbs.py, docs/upgrade.md). Pure: no files, no network, no ssh.
Every name, image and digest here is a placeholder."""

import ast
import os
import time
import unittest

from common import upgrade_verbs as uv
from tests.helpers import ROOT

RID = "r20300102190000-1a2b3c4d"
NOT_AFTER = 1893600000
IMAGE = "registry.example.com/team/wiki@sha256:" + "1a" * 32


def good_args():
    return {
        "apt-upgrade": ["jq", "1.7.1-3build1"],
        "compose-pull-up": ["webapps", "wiki", IMAGE],
        "helm-upgrade": ["metrics-agent", "v1.90.1", "ab" * 32],
        "kube-set-image": ["apps", "deployment/web-frontend", "web", IMAGE],
        "binary-swap": ["toolbox", "0.19.1", "cd" * 32],
    }


class TestTable(unittest.TestCase):
    def test_build_parse_round_trip(self):
        for verb, args in good_args().items():
            s = uv.build(verb, RID, args, NOT_AFTER)
            v, named = uv.parse(s)
            self.assertEqual(v, verb)
            self.assertEqual(named["run"], RID)
            self.assertEqual(named["not-after"], str(NOT_AFTER))
            self.assertEqual(list(named.values())[1:-1], args)
            undo = uv.FORWARD[verb]
            self.assertEqual(uv.parse(uv.build(undo, RID)), (undo, {"run": RID}))
        self.assertEqual(uv.build("status"), "status")
        self.assertEqual(uv.parse("status"), ("status", {}))

    def test_table_shape(self):
        self.assertEqual(set(uv.VERBS), {"status", "apt-upgrade", "apt-undo", "compose-pull-up", "compose-undo",
                                          "helm-upgrade", "helm-rollback", "kube-set-image", "kube-undo",
                                          "binary-swap", "binary-undo"})
        self.assertEqual(uv.ACTING, frozenset(uv.VERBS) - {"status"})
        self.assertEqual(uv.READ_ONLY, frozenset({"status"}))
        self.assertEqual(set(uv.FORWARD), set(uv.AUTO_UNDO))
        for verb in uv.FORWARD:
            names = uv.VERBS[verb]
            self.assertEqual((names[0], names[-1]), ("run", "not-after"), verb)
            self.assertEqual(uv.VERBS[uv.FORWARD[verb]], ("run",), verb)
            for n in names:
                self.assertIn(n, uv.ARG_RE)
        self.assertEqual({v: uv.timeout(v) for v in uv.FORWARD},
                         {"apt-upgrade": 900, "compose-pull-up": 600, "helm-upgrade": 900, "kube-set-image": 600,
                          "binary-swap": 300})
        self.assertEqual(uv.timeout("helm-rollback"), 900)
        self.assertEqual(uv.timeout("status"), uv.STATUS_TIMEOUT)
        with self.assertRaises(uv.VerbError):
            uv.timeout("reboot")
        self.assertFalse(uv.AUTO_UNDO["apt-upgrade"])
        self.assertTrue(all(uv.AUTO_UNDO[v] for v in uv.FORWARD if v != "apt-upgrade"))
        self.assertEqual(sorted(uv.EXIT), [0, 1, 2, 3, 4, 5, 126])
        self.assertEqual({o for o, _ in uv.EXIT.values()}, set(uv.OUTCOMES))

    def test_patterns_are_anchored_and_shell_free(self):
        for name, rx in uv.ARG_RE.items():
            self.assertTrue(rx.pattern.startswith("^") and rx.pattern.endswith("$"), name)
            for ch in " '\";|&$`()<>\\*?!{}[]#~\t\n":
                self.assertIsNone(rx.fullmatch("a" + ch + "1"), (name, ch))
                if not (name == "apt-version" and ch == "~"):   # Debian versions use ~ after the first digit
                    self.assertIsNone(rx.fullmatch("1" + ch + "1"), (name, ch))

    def test_apt_package_name(self):
        rx = uv.ARG_RE["pkg"]
        for good in ("jq", "g++", "libc6", "libstdc++6", "docker.io", "0ad", "x" * 100):
            self.assertTrue(rx.fullmatch(good), good)
        for bad in ("j", "0", "", "-jq", ".jq", "+jq", "Jq", "jQ", "jq_1", "jq*", "jq?", "jq^", "jq$", "jq[1]",
                    "jq:amd64", "jq/stable", "jq=1.0", "x" * 101):
            self.assertIsNone(rx.fullmatch(bad), bad)
        with self.assertRaises(uv.VerbError):
            uv.check_middle("apt-upgrade", ["j", "1.0"])

    def test_apt_version(self):
        rx = uv.ARG_RE["apt-version"]
        for good in ("1.0", "1.7.1-3build1", "1:2.3.4-1ubuntu0.1", "2.0~rc1-1", "0.19+dfsg-2~24.04.1",
                     "1.2-3-4", "10:1", "1:0", "1" * 80, "123456789:1.0"):
            self.assertTrue(rx.fullmatch(good), good)
        for bad in ("--allow-unauthenticated", "-1.0", "-oDir::Cache=x", "~1", "~", "", ":1.0", "1:", "1:~1",
                    "1:-1", "1:a1", "a1.0", "A1", "1.0-", "1--2", "1-", "1:2:3", "1.0:1", "1.0_1", "1.0/1",
                    "1234567890:1", "1" * 81, "1.0\n"):
            self.assertIsNone(rx.fullmatch(bad), bad)
        with self.assertRaises(uv.VerbError):
            uv.build("apt-upgrade", RID, ["jq", "--allow-unauthenticated"], NOT_AFTER)
        with self.assertRaises(uv.VerbError):
            uv.check_middle("apt-upgrade", ["jq", "~"])
        with self.assertRaises(uv.VerbError):
            uv.parse(f"apt-upgrade {RID} jq -1.0 {NOT_AFTER}")
        self.assertEqual(uv.build("apt-upgrade", RID, ["jq", "1:1.7.1-3build1"], NOT_AFTER),
                         f"apt-upgrade {RID} jq 1:1.7.1-3build1 {NOT_AFTER}")

    def test_metacharacters_refused_in_every_argument(self):
        bad = [";id", "a b", "$(id)", "`id`", "a|b", "a&b", "a\nb", "'x'", '"x"', "../x", "", "a>b", "*"]
        for verb, args in good_args().items():
            for i in range(len(args)):
                for b in bad:
                    a = list(args)
                    a[i] = args[i] + b if b not in ("", "*") else b
                    with self.assertRaises(uv.VerbError, msg=(verb, i, b)):
                        uv.build(verb, RID, a, NOT_AFTER)
                    with self.assertRaises(uv.VerbError, msg=(verb, i, b)):
                        uv.check_middle(verb, a)

    def test_parse_refusals(self):
        for s in ("", " status", "status ", "status  x", "status x", "reboot", "apt-undo", "apt-undo r1",
                  f"apt-undo {RID} extra", f"apt-undo\t{RID}", "compose-pull-up " + RID,
                  f"kube-set-image {RID} apps deployment/x c {IMAGE} 12345678901",
                  "status ", "x" * (uv.MAX_COMMAND + 1), None, b"status"):
            with self.assertRaises(uv.VerbError, msg=repr(s)[:60]):
                uv.parse(s)
        with self.assertRaises(uv.VerbError):
            uv.build("apt-upgrade", RID, ["jq", "1.0"], str(NOT_AFTER))   # not-after must be an int
        with self.assertRaises(uv.VerbError):
            uv.build("apt-upgrade", RID, ["jq", "1.0"], True)             # a bool is not Unix seconds
        with self.assertRaises(uv.VerbError):
            uv.build("reboot")

    def test_image_reference(self):
        rx = uv.ARG_RE["image"]
        d = "@sha256:" + "1a" * 32
        for good in ("registry.example.com/team/wiki", "registry.example.com:5000/team/wiki",
                     "localhost:5000/team/wiki", "registry.example.com/wiki", "team/wiki", "wiki",
                     "registry-1.example.com/a.b/c_d/e__f/g--h", "registry.example.com:443/x/y/z",
                     "registry.example.com/" + "a" * 234):
            self.assertTrue(rx.fullmatch(good + d), good)
        for bad in ("registry.example.com/team/../wiki", "registry.example.com/team/./wiki",
                    "registry.example.com/team//wiki", "registry.example.com/team/wiki/", "/team/wiki",
                    "registry.example.com/../wiki", "registry.example.com/.wiki", "registry.example.com/wiki.",
                    "registry.example.com/Team/wiki", "registry.example.com/team/Wiki", "Registry.example.com/wiki",
                    "registry.example.com/team/wiki:1.0", "registry.example.com:/wiki",
                    "registry.example.com:123456/wiki", "registry.example.com:50a/wiki", "-registry.example.com/w",
                    "registry.example.com/te___am", "registry.example.com/team/wiki_", "localhost:5000",
                    "registry.example.com/" + "a" * 235, ""):
            self.assertIsNone(rx.fullmatch(bad + d), bad)
        for bad in ("registry.example.com/team/wiki:latest", "registry.example.com/team/wiki@sha256:" + "1a" * 31,
                    "registry.example.com/team/wiki@sha256:" + "1A" * 32,
                    "registry.example.com/team/wiki@sha512:" + "1a" * 64, "registry.example.com/team/wiki" + d + d):
            self.assertIsNone(rx.fullmatch(bad), bad)
        self.assertEqual(uv.check_middle("compose-pull-up", ["webapps", "wiki", "localhost:5000/team/wiki" + d]),
                         {"project": "webapps", "service": "wiki", "image": "localhost:5000/team/wiki" + d})

    def test_image_pattern_does_not_backtrack(self):
        rx = uv.ARG_RE["image"]
        d = "@sha256:" + "1a" * 32
        adversarial = ["a" + "-" * 250 + "!" + d, "a" + "-a" * 125 + "-" + d, "a" + "_a" * 120 + "___" + d,
                       ("a." * 120) + "." + d, "a" * 100 + ":" + "1" * 150 + d, ("a/" * 126) + d,
                       "a" + "-" * 100000 + d, ("a." * 50000) + "A" + d, "a" * 200000]
        for s in adversarial:
            t0 = time.perf_counter()
            self.assertIsNone(rx.fullmatch(s), s[:40])
            self.assertLess(time.perf_counter() - t0, 0.25, s[:40])

    def test_build_refuses_unused_arguments(self):
        cases = [(("apt-undo", RID, ["jq"], NOT_AFTER), "apt-undo: takes no arguments, not-after"),   # Codex F6
                 (("apt-undo", RID, ["jq"]), "apt-undo: takes no arguments"),
                 (("kube-undo", RID, (), NOT_AFTER), "kube-undo: takes no not-after"),
                 (("helm-rollback", RID, [], 0), "helm-rollback: takes no not-after"),
                 (("status", RID), "status: takes no run-id"),
                 (("status", None, ["x"]), "status: takes no arguments"),
                 (("status", None, (), NOT_AFTER), "status: takes no not-after"),
                 (("status", RID, ["x"], NOT_AFTER), "status: takes no run-id, arguments, not-after")]
        for call, msg in cases:
            with self.assertRaises(uv.VerbError, msg=call) as cm:
                uv.build(*call)
            self.assertEqual(str(cm.exception), msg)
        with self.assertRaises(uv.VerbError):
            uv.build("apt-upgrade", RID, ["jq", "1.0", "extra"], NOT_AFTER)   # one word too many
        with self.assertRaises(uv.VerbError):
            uv.build("apt-upgrade", RID, "jq", NOT_AFTER)                     # a string is not a list
        self.assertEqual(uv.build("apt-undo", RID), f"apt-undo {RID}")
        self.assertEqual(uv.build("apt-undo", RID, []), f"apt-undo {RID}")
        self.assertEqual(uv.build("apt-upgrade", RID, ("jq", "1.0"), NOT_AFTER),
                         f"apt-upgrade {RID} jq 1.0 {NOT_AFTER}")

    def test_command_length_cap(self):
        long_image = "registry.example.com/" + "a" * 170 + "@sha256:" + "1a" * 32
        self.assertTrue(uv.ARG_RE["image"].fullmatch(long_image))
        s = uv.build("kube-set-image", RID, ["apps", "deployment/" + "d" * 252, "web", long_image], NOT_AFTER)
        self.assertLessEqual(len(s), uv.MAX_COMMAND)
        self.assertEqual(uv.parse(s)[0], "kube-set-image")

    def test_check_middle_uses_the_build_budget(self):
        sha = "a" * 64
        with self.assertRaises(uv.VerbError):                               # Codex F5, its example
            uv.check_middle("helm-upgrade", ["metrics-agent", "1" * 1024 + ".0.0", sha])
        fits = "1" * 892 + ".0.0"                                            # 896: the command is exactly 1024
        self.assertEqual(uv.check_middle("helm-upgrade", ["metrics-agent", fits, sha]),
                         {"release": "metrics-agent", "chart-version": fits, "sha256": sha})
        s = uv.build("helm-upgrade", RID, ["metrics-agent", fits, sha], NOT_AFTER)
        self.assertEqual(len(s), 1024)
        too_long = "1" * 893 + ".0.0"                                        # 897: one over
        with self.assertRaises(uv.VerbError):
            uv.check_middle("helm-upgrade", ["metrics-agent", too_long, sha])
        with self.assertRaises(uv.VerbError):
            uv.build("helm-upgrade", RID, ["metrics-agent", too_long, sha], NOT_AFTER)
        with self.assertRaises(uv.VerbError):
            uv.check_middle("binary-swap", ["toolbox", "1." + "2" * 1000, sha])
        self.assertEqual(len(RID), uv.RUN_ID_LEN)
        self.assertEqual(len(str(NOT_AFTER)), uv.NOT_AFTER_LEN)
        self.assertEqual(len(uv.make_run_id(NOT_AFTER, "f" * 64)), uv.RUN_ID_LEN)

    def test_middle_args(self):
        self.assertEqual(uv.middle_args("compose-pull-up"), ("project", "service", "image"))
        for v in ("status", "apt-undo", "reboot", None):
            with self.assertRaises(uv.VerbError):
                uv.middle_args(v)
        with self.assertRaises(uv.VerbError):
            uv.check_middle("apt-upgrade", ["jq"])
        with self.assertRaises(uv.VerbError):
            uv.check_middle("apt-upgrade", ("jq", "1.0"))                 # a list, as JSON gives it
        self.assertEqual(uv.check_middle("apt-upgrade", ["jq", "1.0"]), {"pkg": "jq", "apt-version": "1.0"})

    def test_run_id(self):
        rid = uv.make_run_id(NOT_AFTER, "1a2b3c4d" + "0" * 56)
        self.assertRegex(rid, uv.RUN_ID_RE)
        self.assertTrue(rid.endswith("-1a2b3c4d"))
        for bad in ("xyz", "1A2B3C4D" + "0" * 56, "0" * 63, None):
            with self.assertRaises(uv.VerbError):
                uv.make_run_id(NOT_AFTER, bad)

    def test_dependency_free(self):
        with open(os.path.join(ROOT, "common", "upgrade_verbs.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                mods.add(n.module)
        self.assertEqual(mods, {"__future__", "re", "time"})


class TestDenyLists(unittest.TestCase):
    def test_builtin(self):
        for pkg in ("linux-image-generic", "openssh-server", "ssh", "sudo", "docker.io", "docker-ce-cli",
                    "containerd", "kubelet", "nvidia-driver-550", "auditd", "agentgateway", "i17-fw", "item17"):
            self.assertTrue(uv.denied("apt-upgrade", {"pkg": pkg}), pkg)
        for pkg in ("jq", "sshfs", "sudoku", "docker-compose-plugin", "linuxdoc-tools"):
            self.assertIsNone(uv.denied("apt-upgrade", {"pkg": pkg}), pkg)
        for ns in ("kube-system", "kube-public", "kube-node-lease", "calico-system", "tigera-operator"):
            self.assertTrue(uv.denied("kube-set-image", {"ns": ns}), ns)
        self.assertIsNone(uv.denied("kube-set-image", {"ns": "apps"}))
        self.assertTrue(uv.denied("binary-swap", {"name": "agentgateway"}))
        self.assertTrue(uv.denied("binary-swap", {"name": "i17-gate"}))
        self.assertIsNone(uv.denied("binary-swap", {"name": "toolbox"}))
        self.assertIsNone(uv.denied("compose-pull-up", {"project": "webapps", "service": "wiki", "image": IMAGE}))

    def test_builtin_runtimes_and_sudo_providers(self):
        self.assertEqual([rx.pattern for rx in uv.APT_DENY],
                         ["^linux-", "^kube", "^containerd", "^docker-ce", r"^docker\.io$", "^runc$", "^podman$",
                          "^cri-o$", "^nvidia-", "^openssh-", "^ssh$", "^sudo$", "^sudo-ldap$", "^sudo-rs$",
                          "^auditd$", "^agentgateway$", "^i17-", "^item17"])
        for pkg in ("runc", "podman", "cri-o", "sudo-ldap", "sudo-rs"):
            self.assertEqual(uv.denied("apt-upgrade", {"pkg": pkg}), f"package {pkg} is on a deny list")
        for pkg in ("runcx", "podman-compose", "cri-tools", "cri-o-extra", "sudo-ldapx", "sudoers-tool"):
            self.assertIsNone(uv.denied("apt-upgrade", {"pkg": pkg}), pkg)

    def test_extra_cannot_remove_or_weaken_builtin(self):
        builtin = ("linux-image-generic", "kubelet", "containerd", "docker-ce", "docker.io", "runc", "podman",
                   "cri-o", "nvidia-driver-550", "openssh-server", "ssh", "sudo", "sudo-ldap", "sudo-rs", "auditd",
                   "agentgateway", "i17-fw", "item17")
        extras = [uv.extra_deny({}), uv.extra_deny({"packages": [], "namespaces": [], "oversight": []}),
                  uv.extra_deny({"packages": ["sudo", "^runc$", "podman"], "oversight": ["cri-o"]}),
                  uv.extra_deny(prefix="acme"),
                  uv.ExtraDeny(packages=(), namespaces=(), oversight=())]
        for ex in extras:
            for pkg in builtin:
                self.assertEqual(uv.denied("apt-upgrade", {"pkg": pkg}, ex), f"package {pkg} is on a deny list")
            self.assertEqual(uv.denied("kube-set-image", {"ns": "kube-system"}, ex),
                             "namespace kube-system is on a deny list")
            self.assertEqual(uv.denied("binary-swap", {"name": "agentgateway"}, ex),
                             "binary agentgateway is on the oversight list")
        # no term syntax negates, widens to everything or escapes into a regular expression
        for term in ("!sudo", "-sudo", "~sudo", "^", "$", "^$", ".*", "sudo|x", "(sudo)", "[s]udo", "sudo*"):
            with self.assertRaises(uv.VerbError, msg=term):
                uv.extra_deny({"packages": [term]})
        self.assertIsInstance(uv.APT_DENY, tuple)
        self.assertIsInstance(uv.NS_DENY, tuple)
        self.assertIsInstance(uv.OVERSIGHT_DENY, tuple)

    def test_site_extra_only_adds(self):
        ex = uv.extra_deny({"packages": ["^postgresql", "nginx"], "namespaces": ["payments"],
                            "oversight": ["integrity-watch", "^monitor-"]})
        self.assertTrue(uv.denied("apt-upgrade", {"pkg": "postgresql-16"}, ex))
        self.assertTrue(uv.denied("apt-upgrade", {"pkg": "nginx"}, ex))
        self.assertIsNone(uv.denied("apt-upgrade", {"pkg": "nginx-extras"}, ex))        # a bare name is exact
        self.assertTrue(uv.denied("apt-upgrade", {"pkg": "integrity-watch"}, ex))      # oversight covers apt
        self.assertTrue(uv.denied("kube-set-image", {"ns": "payments"}, ex))
        self.assertIsNone(uv.denied("kube-set-image", {"ns": "payments-test"}, ex))
        self.assertTrue(uv.denied("binary-swap", {"name": "monitor-agent"}, ex))
        # the built-in entries stay with any extra list, including an empty one
        for e in (ex, uv.extra_deny({}), uv.extra_deny(None), None):
            self.assertTrue(uv.denied("apt-upgrade", {"pkg": "openssh-server"}, e))
            self.assertTrue(uv.denied("kube-set-image", {"ns": "kube-system"}, e))

    def test_site_prefix(self):
        self.assertIsNone(uv.denied("binary-swap", {"name": "acme-gate"}))
        ex = uv.extra_deny(prefix="acme")
        self.assertTrue(uv.denied("binary-swap", {"name": "acme-gate"}, ex))
        self.assertTrue(uv.denied("apt-upgrade", {"pkg": "acme-fw"}, ex))
        self.assertTrue(uv.denied("binary-swap", {"name": "i17-gate"}, ex))            # the default stays too
        self.assertEqual(uv.extra_deny(prefix="i17").oversight, ())
        for bad in ("", "Acme", "a-b", "x" * 17, 7):
            with self.assertRaises(uv.VerbError, msg=bad):
                uv.extra_deny(prefix=bad)

    def test_bad_extra_refused(self):
        for spec in ([], "x", {"packages": "nginx"}, {"pakages": []}, {"packages": [1]},
                     {"packages": ["a b"]}, {"packages": [".*"]}, {"packages": ["(x|y)"]}, {"packages": ["Nginx"]},
                     {"packages": ["^"]}, {"packages": ["x" * 70]}, {"packages": ["a"] * (uv.EXTRA_MAX + 1)}):
            with self.assertRaises(uv.VerbError, msg=repr(spec)[:60]):
                uv.extra_deny(spec)

    def test_dot_is_literal(self):
        ex = uv.extra_deny({"packages": ["^lib.ssl"]})
        self.assertTrue(uv.denied("apt-upgrade", {"pkg": "lib.ssl3"}, ex))
        self.assertIsNone(uv.denied("apt-upgrade", {"pkg": "libxssl3"}, ex))


class TestResult(unittest.TestCase):
    def test_result_parser(self):
        r = uv.parse_result(f"line one\nRESULT {RID} ok test=pass undo=none\n", 0, RID)
        self.assertEqual((r["outcome"], r["test"], r["undo"], r["meaning"]), ("ok", "pass", "none", "ok"))
        r = uv.parse_result("RESULT - refused test=skip undo=none", 126, RID)
        self.assertEqual(r["run"], "-")
        r = uv.parse_result(f"RESULT {RID} test-failed-stopped test=fail undo=manual\r\n", 5, RID)
        self.assertIn("no automatic undo", r["meaning"])
        self.assertEqual(uv.parse_result("status: 3 verbs\nRESULT - ok test=skip undo=none", 0, "-"),
                         {"run": "-", "outcome": "ok", "test": "skip", "undo": "none", "exit": 0, "meaning": "ok"})
        self.assertEqual(uv.parse_result(f"RESULT {RID} failed test=skip undo=none", 2, RID)["meaning"],
                         "failed while acting")
        for out, rc in ((f"RESULT {RID} ok test=pass undo=none\nmore", 0),              # not last
                        ("", 0), ("nothing", 0), (None, 0),
                        (f"RESULT {RID} ok test=pass undo=none", 2),                     # exit does not fit
                        (f"RESULT {RID} failed test=skip undo=none", 0),
                        (f"RESULT {RID} ok test=pass undo=none", 7),
                        ("RESULT r20300102190000-ffffffff ok test=pass undo=none", 0),   # another run
                        (f"RESULT {RID} ok test=pass undo=none\nRESULT {RID} ok test=pass undo=none", 0),
                        (f"RESULT {RID} ok test=maybe undo=none", 0)):
            with self.assertRaises(uv.VerbError, msg=out):
                uv.parse_result(out, rc, RID)

    def test_result_checks_are_required(self):
        ok = f"RESULT {RID} ok test=pass undo=none"
        with self.assertRaises(TypeError):                                   # Codex F7: no way to leave them out
            uv.parse_result(ok)
        with self.assertRaises(TypeError):
            uv.parse_result(ok, 0)
        for rc, rid in ((None, RID), (True, RID), ("0", RID), (0, None), (0, ""), (0, "r1"), (0, RID.upper())):
            with self.assertRaises(uv.VerbError, msg=(rc, rid)):
                uv.parse_result(ok, rc, rid)
        # the reviewer example: exit 2 with an ok line for another run is refused on both counts
        with self.assertRaises(uv.VerbError):
            uv.parse_result("RESULT r20300102190000-ffffffff ok test=pass undo=none", 2, RID)
        with self.assertRaises(uv.VerbError):
            uv.parse_result("RESULT r20300102190000-ffffffff ok test=pass undo=none", 0, RID)
        with self.assertRaises(uv.VerbError):
            uv.parse_result(ok, 2, RID)
        with self.assertRaises(uv.VerbError):                                # status sent no run-id
            uv.parse_result(ok, 0, "-")


if __name__ == "__main__":
    unittest.main()
