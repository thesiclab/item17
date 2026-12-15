"""item17 CLI: every root subcommand simulated under a temp root with PATH stubs, preflight
with a fake host, shellcheck on every generated script. Nothing here touches the running system."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import sys
import unittest
from unittest.mock import patch

from common import config
from tests import GENERIC_SITE, TESTBOX_SITE
from tests.helpers import ROOT as REPO, TmpDir

CLI = os.path.join(REPO, "cli", "main.py")
STUBBED = ["systemd-sysusers", "systemd-tmpfiles", "systemctl", "nft", "chown", "runuser", "setpriv", "ss", "userdel",
           "groupdel", "systemd-analyze", "passwd", "systemd-run", "crontab"]
DASH = "-" * 5   # PEM armour, built at run time (no key-shaped literal in the source)

HELLO = """schema = 1
class = "hello"
uid = {uid}
description = "example: fetch one page"
command = ["/usr/bin/python3", "-I", "/srv/jobs/hello/hello.py"]

[schedule]
on_calendar = ["*-*-* 06:00:00"]

[token]
ttl_seconds = 300

[sandbox]
runtime_max_sec = 120

[routes.fetch]
hosts = ["{host}"]

[quota]
requests_per_minute = 5
max_connections = 1
"""


def make_env(d, site=GENERIC_SITE):
    root = os.path.join(d, "root")
    stubs = os.path.join(d, "stubs")
    os.makedirs(root)
    os.makedirs(stubs)
    log = os.path.join(d, "stub.log")
    for name in STUBBED:
        p = os.path.join(stubs, name)
        with open(p, "w") as f:
            f.write(f'#!/bin/sh\necho "{name} $*" >> "{log}"\nexit 0\n')
        os.chmod(p, 0o755)
    # systemd-creds: "encrypt ... - OUT" writes a marker (never the value) to OUT; has-tpm2 says no
    with open(os.path.join(stubs, "systemd-creds"), "w") as f:
        f.write(f'#!/bin/bash\necho "systemd-creds $*" >> "{log}"\n'
                '[[ "$1" == has-tpm2 ]] && exit 1\n'
                'if [[ "$1" == encrypt ]]; then out="${!#}"; v="$(cat)"; printf "sealed:%s" "${#v}" >"$out"; fi\nexit 0\n')
    os.chmod(os.path.join(stubs, "systemd-creds"), 0o755)
    agw = os.path.join(d, "fake-agw")
    with open(agw, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(agw, 0o755)
    with open(agw, "rb") as f:
        agw_sum = hashlib.sha256(f.read()).hexdigest()
    env = {"PATH": f"{stubs}:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": d, "LANG": "C.UTF-8",
           "ITEM17_SITE": site, "AGW_SHA256_OVERRIDE": agw_sum, "SIM_NOW": "20261128T120000",
           "PYTHONPATH": os.path.join(REPO, "vendor"),
           # the host's answers, stated: the simulated stages pass or fail the same way on any machine, and the
           # framework's Python steps run under this interpreter (a CI matrix leg tests its own Python)
           "SIM_SYSTEMD_VERSION": "255", "SIM_KERNEL_RELEASE": "6.8.0-1-generic", "SIM_CGROUP2": "1",
           "SIM_PY": sys.executable}
    return root, log, env, agw


def cli(env, *args, input_=None):
    return subprocess.run([sys.executable, "-I", CLI, *args], env=env, capture_output=True, text=True, timeout=180,
                          input=input_)


def read(p):
    with open(p) as f:
        return f.read()


def shellcheck_bundle(tc, out):
    if not shutil.which("shellcheck"):
        return
    for dirpath, _dirs, files in os.walk(out):
        for n in files:
            if n in ("run.sh", "undo.sh.in"):
                p = os.path.join(dirpath, n)
                subprocess.run(["bash", "-n", p], check=True)
                r = subprocess.run(["shellcheck", "-s", "bash", p], capture_output=True, text=True)
                tc.assertEqual(r.returncode, 0, f"{p}\n{r.stdout}")


class VaultCommandForms(unittest.TestCase):
    def test_broker_stdin_and_named_exec_use_their_respective_clients(self):
        from cli import main

        named = ["get", "--exec", "TOKEN", "purpose", "item", "--", "/bin/true", "--reason"]
        with (patch.object(main, "_site"),
              patch("sasmode.exec_client.run", return_value=42) as broker,
              patch("adapt.vault_front.main", return_value=43) as front):
            self.assertEqual(main.main(["vault", "get", "--reason=purpose", "item", "--exec", "/bin/true"]), 42)
            self.assertEqual(main.main(["vault", *named]), 43)
        broker.assert_called_once_with("purpose", "item", "password", ["/bin/true"], vault=None)
        front.assert_called_once_with(named)


class Base(unittest.TestCase):
    site = GENERIC_SITE

    def setUp(self):
        self.d = TmpDir().__enter__()
        self.root, self.log, self.env, self.agw = make_env(self.d, self.site)
        self.out = os.path.join(self.d, "out")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def p(self, *a):
        return os.path.join(self.root, *[x.lstrip("/") for x in a])

    def sim(self, *args, env=None, input_=None, ok=True):
        r = cli(env or self.env, *args, "--out", self.out, "--simulate", "--root", self.root, input_=input_)
        if ok:
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def install_core(self, **extra):
        env = dict(self.env, **extra)
        return self.sim("install-core", "--agw-bin", self.agw, env=env)

    def calls(self):
        return read(self.log).splitlines() if os.path.exists(self.log) else []

    def assert_nothing_live(self):
        for c in self.calls():
            self.assertFalse(c.startswith(("systemd-sysusers", "systemctl", "nft ", "userdel", "groupdel",
                                           "systemd-tmpfiles")), c)

    def undo_ids(self):
        r = cli(self.env, "undo", "list", "--root", self.root)
        self.assertEqual(r.returncode, 0, r.stderr)
        return [ln.split()[0] for ln in r.stdout.splitlines() if ln.startswith("undo-")]

    def undo(self, ident):
        r = cli(self.env, "undo", "run", ident, "--root", self.root, "--simulate")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r


class UndoListApplied(unittest.TestCase):
    def test_applied_undos_are_marked(self):
        """The R9 run: undo list kept offering undos already run. A successful `undo run` leaves <id>.applied."""
        from cli import ops
        from cli.script import state_dir
        s = config.load(GENERIC_SITE)
        with TmpDir() as d:
            sd = os.path.join(d, state_dir(s).lstrip("/"))
            os.makedirs(sd)
            for n in ("undo-class-a-20261201T100000", "undo-class-b-20261201T110000"):
                with open(os.path.join(sd, n + ".sh"), "w") as f:
                    f.write(f"#!/bin/bash\n# item17-undo: {n}\n")
            with open(os.path.join(sd, "undo-class-a-20261201T100000.applied"), "w") as f:
                f.write("20261201T120000\n")
            rows = dict(ops.undo_list(s, d))
            self.assertEqual(rows["undo-class-a-20261201T100000"],
                             "undo-class-a-20261201T100000 [APPLIED 20261201T120000]")
            self.assertNotIn("APPLIED", rows["undo-class-b-20261201T110000"])
            self.assertEqual(len(rows), 2)   # the marker is not listed as an undo of its own


class Preflight(unittest.TestCase):
    def host(self, osrel, kernel="6.8.0-49-generic", sd="systemd 255 (255.4-1ubuntu8)", tpm2=None):
        """tpm2: None = no /dev/tpmrm0; else (rc, stdout) of `systemd-creds has-tpm2` with the device present."""
        from cli import preflight
        d = TmpDir().__enter__()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "etc"))
        if tpm2 is not None:
            os.makedirs(os.path.join(d, "dev"))
            open(os.path.join(d, "dev/tpmrm0"), "w").close()
        os.makedirs(os.path.join(d, "sys/fs/cgroup"))
        open(os.path.join(d, "sys/fs/cgroup/cgroup.controllers"), "w").close()
        with open(os.path.join(d, "etc/os-release"), "w") as f:
            f.write(osrel)
        with open(os.path.join(d, "etc/resolv.conf"), "w") as f:
            f.write("nameserver 127.0.0.53\n")

        def run(argv):
            if argv[:2] == ["uname", "-m"]:
                return 0, "x86_64\n"
            if argv[:2] == ["uname", "-r"]:
                return 0, kernel + "\n"
            if argv[:2] == ["systemctl", "--version"]:
                return 0, sd + "\n"
            if argv[0] == "systemd-detect-virt":
                return 1, "none\n"
            if argv[:2] == ["systemctl", "is-enabled"]:
                return 1, "disabled\n"
            if argv[:2] == ["systemd-creds", "has-tpm2"]:
                return tpm2 if tpm2 is not None else (1, "no\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n")
            if "-c" in argv:
                return 0, "3.12\n"
            return 1, ""
        return preflight.Host(root=d, runner=run, which_fn=lambda n: f"/usr/bin/{n}")

    def results(self, host):
        from cli import preflight
        from common import config
        return {what: st for st, what, _f in preflight.checks(host, config.load(GENERIC_SITE),
                                                               agw_bin="/nonexistent")}

    def test_tested_os_passes(self):
        r = self.results(self.host('ID=ubuntu\nVERSION_ID="24.04"\n'))
        self.assertEqual(r["tested OS (Ubuntu 24.04)"], "PASS")
        self.assertEqual(r["kernel >= 6.5 (SO_PEERPIDFD)"], "PASS")
        self.assertEqual(r["systemd >= 255"], "PASS")
        self.assertNotIn("FAIL", [v for k, v in r.items() if "agentgateway" not in k])

    def tpm_found(self, host):
        from cli import preflight
        from common import config
        for st, what, found in preflight.checks(host, config.load(GENERIC_SITE), agw_bin="/nonexistent"):
            if what.startswith("TPM2 for systemd-creds"):
                return st, found
        self.fail("no TPM2 line")

    def test_tpm2_missing_libraries_names_the_packages(self):
        """Issue #12: the stock Ubuntu 24.04 cloud image has /dev/tpmrm0 but no libtss2; systemd-creds reports
        -libraries. Preflight must not say "present": it warns and gives the exact apt line."""
        partial = (1, "partial\n+firmware\n+driver\n+system\n+subsystem\n-libraries\n")
        st, found = self.tpm_found(self.host('ID=ubuntu\nVERSION_ID="24.04"\n', tpm2=partial))
        self.assertEqual(st, "WARN")
        self.assertNotEqual(found, "present")
        self.assertIn("sudo apt install libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64 "
                      "libtss2-tcti-device0t64", found)
        self.assertIn("host key only", found)
        # another OS: the library names, not an apt line that may not exist there
        st, found = self.tpm_found(self.host('ID=fedora\nVERSION_ID="41"\n', tpm2=partial))
        self.assertEqual(st, "WARN")
        self.assertIn("tpm2-tss", found)
        self.assertNotIn("apt install", found)

    def test_tpm2_states(self):
        st, found = self.tpm_found(self.host('ID=ubuntu\nVERSION_ID="24.04"\n',
                                             tpm2=(0, "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n")))
        self.assertEqual((st, found), ("PASS", "present"))
        st, found = self.tpm_found(self.host('ID=ubuntu\nVERSION_ID="24.04"\n'))
        self.assertEqual(st, "WARN")
        self.assertTrue(found.startswith("absent:"), found)
        st, found = self.tpm_found(self.host('ID=ubuntu\nVERSION_ID="24.04"\n',
                                             tpm2=(1, "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n")))
        self.assertEqual(st, "WARN")
        self.assertIn("missing: firmware", found)
        self.assertNotIn("apt install", found)

    def test_tpm2_every_missing_part_is_named(self):
        """Review of #12: libraries missing beside another part names both; a firmware TPM with no driver (no
        /dev/tpmrm0) still gets the library hint; single-quoted os-release values are Ubuntu 24.04 too."""
        both = (1, "partial\n-firmware\n+driver\n+system\n+subsystem\n-libraries\n")
        st, found = self.tpm_found(self.host('ID=ubuntu\nVERSION_ID="24.04"\n', tpm2=both))
        self.assertEqual(st, "WARN")
        self.assertIn("missing: firmware, libraries", found)
        self.assertIn("sudo apt install libtss2-esys-3.0.2-0t64", found)
        self.assertIn("firmware is firmware or kernel setup", found)
        h = self.host("ID=ubuntu\nVERSION_ID='24.04'\n")      # no /dev/tpmrm0

        def run(argv, inner=h.runner):
            if argv[:2] == ["systemd-creds", "has-tpm2"]:
                return 1, "partial\n+firmware\n-driver\n+system\n+subsystem\n-libraries\n"
            return inner(argv)
        h.runner = run
        st, found = self.tpm_found(h)
        self.assertEqual(st, "WARN")
        self.assertIn("missing: driver, libraries", found)
        self.assertIn("sudo apt install libtss2-esys-3.0.2-0t64", found)

    def core_found(self, host):
        from cli import preflight
        from common import config
        for st, what, found in preflight.checks(host, config.load(GENERIC_SITE), agw_bin="/nonexistent"):
            if what.startswith("core_pattern keeps LimitCORE=0"):
                return st, found
        self.fail("no core_pattern line")

    def test_core_pattern(self):
        """Issue #18: the stock Ubuntu image pipes cores to apport; `check` reports it, so preflight FAILs first and
        says how to turn apport off. The same rule as the check: a file, |/bin/false, systemd-coredump with %c."""
        h = self.host('ID=ubuntu\nVERSION_ID="24.04"\n')
        st, found = self.core_found(h)
        self.assertEqual(st, "WARN")                    # a copied tree without /proc: said, not judged
        from cli import preflight
        for root in ("/", "/."):                       # this host, file unreadable: a FAIL
            live = preflight.Host(root=root, runner=h.runner, which_fn=h.which_fn)
            live.read = lambda path: None
            ok_, _what, _found, warn = preflight.core_pattern_check(live)
            self.assertEqual((ok_, warn), (False, False), root)
        os.makedirs(os.path.join(h.root, "proc/sys/kernel"))
        pat = os.path.join(h.root, "proc/sys/kernel/core_pattern")
        for value, want in [("|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E\n", "FAIL"),
                            ("|/usr/bin/some-collector %p\n", "FAIL"), ("core\n", "PASS"), ("|/bin/false\n", "PASS"),
                            ("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n", "PASS"),
                            ("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 9999999 %h\n", "FAIL"),
                            ("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 1073741824 %c\n", "FAIL")]:
            with self.subTest(value=value):
                with open(pat, "w") as f:
                    f.write(value)
                st, found = self.core_found(h)
                self.assertEqual(st, want, found)
                self.assertEqual("sudo systemctl disable --now apport.service" in found, "apport" in value)

    def test_quickstart_turns_off_apport(self):
        """Issue #18: the quickstart does what preflight asks for."""
        with open(os.path.join(REPO, "docs/quickstart.md")) as f:
            self.assertIn("sudo systemctl disable --now apport.service", f.read())

    def test_quickstart_installs_the_tpm2_libraries(self):
        """Issue #12: the quickstart's prerequisites install what preflight asks for."""
        from cli import preflight
        with open(os.path.join(REPO, "docs/quickstart.md")) as f:
            qs = f.read()
        for pkg in preflight.TPM2_LIBS_UBUNTU_2404:
            self.assertIn(pkg, qs)

    def test_untested_os_is_a_warning_not_a_failure(self):
        """the operator, (open question 12): an untested OS is a WARN."""
        r = self.results(self.host('ID=debian\nVERSION_ID="13"\n'))
        self.assertEqual(r["tested OS (Ubuntu 24.04)"], "WARN")
        r = self.results(self.host('ID=arch\n'))
        self.assertEqual(r["tested OS (Ubuntu 24.04)"], "WARN")

    def test_old_kernel_and_systemd_fail(self):
        r = self.results(self.host('ID=ubuntu\nVERSION_ID="22.04"\n', kernel="5.15.0", sd="systemd 249 (249.11)"))
        self.assertEqual(r["kernel >= 6.5 (SO_PEERPIDFD)"], "FAIL")
        self.assertEqual(r["systemd >= 255"], "FAIL")

    def test_uid_block_clash(self):
        h = self.host('ID=ubuntu\nVERSION_ID="24.04"\n')
        with open(os.path.join(h.root, "etc/passwd"), "w") as f:
            f.write("someone:x:30005:30005::/home/someone:/bin/sh\njob-ok:x:30010:30010::/:/usr/sbin/nologin\n")
        with open(os.path.join(h.root, "etc/subuid"), "w") as f:
            f.write("operator:30500:65536\n")
        from cli import preflight
        from common import config
        st, what, found = preflight._uid_block(h, config.load(GENERIC_SITE))
        self.assertFalse(st)
        self.assertIn("someone", found)
        self.assertIn("subuid", found)
        self.assertNotIn("job-ok", found)


class InstallCore(Base):
    def test_journal_sender_full_run_and_undo(self):
        r = self.install_core()
        out = r.stdout
        for phrase in ("1/5 checks", "2/5 plan", "3/5 undo script first", "4/5 apply", "5/5 verify",
                       "alert sender: journal", "Undo: sudo bash"):
            self.assertIn(phrase, out)
        # the journal sender: no credential line, alert.json without a chat
        alert = read(self.p("/etc/systemd/system/i17-alert.service"))
        self.assertNotIn("LoadCredentialEncrypted", alert)
        self.assertEqual(json.loads(read(self.p("/etc/i17/alert.json"))), {"sender": "journal", "host": "homebox"})
        # versioned framework: a relative link, SITE names the site config, no vendor/.git/SITE copied from the tree
        link = os.readlink(self.p("/usr/local/lib/i17-fw"))
        self.assertTrue(link.startswith("i17-fw.d/"), link)
        self.assertEqual(read(self.p("/usr/local/lib/i17-fw/SITE")).strip(), "/etc/i17/site.toml")
        self.assertTrue(os.path.isfile(self.p("/usr/local/lib/i17-fw/cli/main.py")))
        self.assertFalse(os.path.exists(self.p("/usr/local/lib/i17-fw/vendor")))
        self.assertEqual(read(self.p("/etc/i17/site.toml")), read(GENERIC_SITE))
        # rendered for this site (no site package: only the core's units)
        units = os.listdir(self.p("/etc/systemd/system"))
        self.assertIn("i17-mint.service", units)
        self.assertFalse(any(u.startswith("tbx") for u in units), units)
        # the record lists exactly what was written
        rec = read(self.p("/usr/local/lib/i17-fw-install/install-core.files")).split()
        self.assertIn("/etc/systemd/system/i17-mint.service", rec)
        self.assertIn("/usr/local/lib/i17-fw", rec)
        self.assertIn("/etc/i17/agentgateway/config.yaml", rec)
        self.assertIn("signed_off=", read(self.p("/etc/i17/stage1-signoff")))
        self.assertIn("probe=not-installed", read(self.p("/etc/i17/stage1-signoff")))
        self.assert_nothing_live()
        shellcheck_bundle(self, self.out)
        # the undo removes every recorded path; only the mint's keys and the layout stay for a hand check
        ids = self.undo_ids()
        self.assertEqual(len(ids), 1)
        self.undo(ids[0])
        left = []
        for dirpath, _d, files in os.walk(self.root):
            for n in files:
                rel = os.path.relpath(os.path.join(dirpath, n), self.root)
                # .sim-setgid-not-set: a simulation's note on a nosuid temp dir, not an installed path
                if not rel.startswith(("var/lib/i17-mint", "usr/local/lib/i17-fw-install", ".sim-setgid-not-set")):
                    left.append(rel)
        self.assertEqual(left, [])
        self.assertFalse(os.path.lexists(self.p("/usr/local/lib/i17-fw")))

    def test_undo_removes_the_groups_queue_and_folders_it_created(self):
        """Issue #19: the first install's undo also removes the operator's groups and queue folder it created (a
        group only once its folder is gone) and the folders it recorded, <etc> and /etc/sysusers.d included."""
        self.assertFalse(os.path.exists(self.p("/etc/i17")))
        sysusers_before = os.path.isdir(self.p("/etc/sysusers.d"))
        r = self.install_core()
        # tmpfiles is a stub here: make the operator's queue folder as the real one would, and note it
        rec = self.p("/usr/local/lib/i17-fw-install")
        run_rec = [os.path.join(rec, n) for n in os.listdir(rec) if n.startswith("install-core-") and n.endswith(".files")]
        self.assertEqual(len(run_rec), 1)
        text = read(run_rec[0])
        for line in ("group pub-operator", "group q-operator", "dir /etc/i17/", "dir /srv/queue/operator/"):
            self.assertIn(line + "\n", text)       # the queue folder: recorded before tmpfiles makes it
        os.makedirs(self.p("/srv/queue/operator"))   # tmpfiles is a stub here
        r = self.undo(self.undo_ids()[0])
        self.assertIn("groupdel the operator's groups it created (pub-operator q-operator)", r.stdout)
        for gone in ("/srv/queue/operator", "/srv/queue", "/srv/pub", "/etc/i17"):
            self.assertFalse(os.path.exists(self.p(gone)), gone)
        if not sysusers_before:
            self.assertFalse(os.path.exists(self.p("/etc/sysusers.d")))
        self.assertIn("SIM (not run): groupdel pub-operator", r.stdout)
        self.assertIn("SIM (not run): groupdel q-operator", r.stdout)
        for path in ("/etc/i17/", "/etc/sysusers.d/"):
            self.assertNotIn(f"skipped {path} (not a folder", r.stdout)

    def test_install_core_records_only_the_groups_it_creates(self):
        """#32: the apply can call group_exists (no "command not found"), so groups that existed are not recorded."""
        os.makedirs(self.p("/etc"), exist_ok=True)
        with open(self.p("/etc/group"), "a") as f:
            f.write("pub-operator:x:990:operator\nq-operator:x:991:operator\n")
        r = self.install_core()
        self.assertNotIn("command not found", r.stdout + r.stderr)
        rec = self.p("/usr/local/lib/i17-fw-install")
        run_rec = [os.path.join(rec, n) for n in os.listdir(rec) if n.startswith("install-core-") and n.endswith(".files")]
        text = read(run_rec[0])
        self.assertNotIn("group pub-operator\n", text)
        self.assertNotIn("group q-operator\n", text)

    def test_undo_stops_the_adapt_socket_before_its_service(self):
        """The VM test's undo printed systemd's "Disabling 'i17-adapt.service', but its triggering units are still
        active": the socket that starts the shim must stop first."""
        self.install_core()
        r = self.undo(self.undo_ids()[0])
        sims = [l.strip() for l in r.stdout.splitlines() if "SIM (not run): systemctl" in l]
        stop = sims.index("SIM (not run): systemctl stop i17-adapt.socket")
        disable = next(i for i, l in enumerate(sims) if l.startswith("SIM (not run): systemctl disable --now i17-nft"))
        self.assertLess(stop, disable)

    def test_undo_keeps_a_group_while_its_folder_stays(self):
        """Issue #19: a queue folder with files in it stays, and so does its group."""
        self.install_core()
        rec = self.p("/usr/local/lib/i17-fw-install")
        self.assertTrue(os.path.isdir(rec))
        os.makedirs(self.p("/srv/queue/operator"))
        with open(self.p("/srv/queue/operator/item.json"), "w") as f:
            f.write("{}\n")
        r = self.undo(self.undo_ids()[0])
        self.assertIn("left group q-operator (/srv/queue/operator is still there)", r.stdout)
        self.assertNotIn("groupdel q-operator\n", r.stdout.replace("groupdel the", ""))
        self.assertIn("SIM (not run): groupdel pub-operator", r.stdout)
        self.assertTrue(os.path.isfile(self.p("/srv/queue/operator/item.json")))

    def test_undo_keeps_a_group_with_another_member(self):
        """Review of #19: a recorded group another account joined may share files elsewhere: it stays."""
        self.install_core()
        os.makedirs(self.p("/etc"), exist_ok=True)
        with open(self.p("/etc/group"), "a") as f:
            f.write("pub-operator:x:990:operator,friend\nq-operator:x:991:\n")
        r = self.undo(self.undo_ids()[0])
        self.assertIn("left group pub-operator (members: operator,friend)", r.stdout)
        self.assertIn("SIM (not run): groupdel q-operator", r.stdout)

    def test_uninstall_plan_count_matches_what_it_removes(self):
        """The R9 run: the plan said "remove exactly the 51 paths" and the apply "removed 29": the plan counted the
        record's dir, user and group lines too. Both now count the same lines."""
        import re
        self.install_core()
        r = self.sim("uninstall", env=dict(self.env, SIM_NOW="20261128T140000"))
        planned = int(re.search(r"remove exactly the (\d+) files and version folders", r.stdout).group(1))
        removed = int(re.search(r"removed (\d+) recorded file\(s\) and version folder\(s\)", r.stdout).group(1))
        self.assertGreater(planned, 0)
        self.assertEqual(planned, removed)

    def test_uninstall_purge_keeps_the_operator_queue_and_its_group(self):
        """Review of #19: purge never empties the operator's queue (its requests are the operator's); the group
        stays with it. A plain uninstall removes the groups once their folders are gone."""
        self.install_core()
        os.makedirs(self.p("/srv/queue/operator"))
        with open(self.p("/srv/queue/operator/item.json"), "w") as f:
            f.write("{}\n")
        r = self.sim("uninstall", "--purge", env=dict(self.env, SIM_NOW="20261128T140000"))
        self.assertTrue(os.path.isfile(self.p("/srv/queue/operator/item.json")))
        self.assertIn("left group q-operator (/srv/queue/operator is still there)", r.stdout)
        self.assertIn("SIM (not run): groupdel pub-operator", r.stdout)

    def test_simulation_without_root_and_without_a_chown_stub(self):
        """--simulate as a normal user with the real chown: owners it cannot set are reported, not fatal."""
        os.remove(os.path.join(self.d, "stubs", "chown"))
        r = self.install_core()
        if os.geteuid() != 0:
            self.assertIn("SIM (not root, owner not set): chown", r.stdout)

    def test_damaged_record_never_reaches_other_paths(self):
        self.install_core()
        os.makedirs(self.p("/etc/keep"))
        with open(self.p("/etc/keep/passwd"), "w") as f:
            f.write("x\n")
        damage = ("new /etc/keep/passwd\nold /etc/keep/passwd\ndir /etc/keep/\ntree /\ntree /etc/\n"
                  "new /usr/local/lib/i17-fw/../../../etc/keep/passwd\nuser root\n")
        with open(self.p("/usr/local/lib/i17-fw-install/install-core-20261128T120000.files"), "a") as f:
            f.write(damage)
        r = self.undo(self.undo_ids()[0])
        for frag in ("skipped /etc/keep/passwd (outside", "skipped /etc/keep/ (not a folder", "skipped / (not a version",
                     "skipped /usr/local/lib/i17-fw/../../../etc/keep/passwd", "skipped account root"):
            self.assertIn(frag, r.stdout)
        self.assertNotIn("userdel root", r.stdout)
        self.assertTrue(os.path.isfile(self.p("/etc/keep/passwd")))
        # the same damage in the cumulative record reaches nothing either
        self.install_core(SIM_NOW="20261128T130000")
        with open(self.p("/usr/local/lib/i17-fw-install/install-core.files"), "a") as f:
            f.write("file /etc/keep/passwd\ndir /etc/keep/\ntree /\nuser root\n/etc/keep/passwd\n")
        r = self.sim("uninstall", "--purge", env=dict(self.env, SIM_NOW="20261128T140000"))
        self.assertIn("skipped /etc/keep/passwd (outside", r.stdout)
        self.assertNotIn("userdel root", r.stdout)
        self.assertTrue(os.path.isfile(self.p("/etc/keep/passwd")))

    def test_undo_of_a_rerun_reverses_only_that_run(self):
        """A re-run's undo puts back what the re-run replaced and removes what it created; the framework stays."""
        self.install_core()
        site = self.p("/etc/i17/site.toml")
        first = read(site)
        with open(site, "a") as f:
            f.write("# a hand edit after the first install\n")
        self.install_core(SIM_NOW="20261128T130000")
        self.assertEqual(read(site), first)
        self.undo("undo-install-core-20261128T130000")
        self.assertIn("# a hand edit after the first install", read(site), "the replaced file comes back")
        self.assertTrue(os.path.islink(self.p("/usr/local/lib/i17-fw")))
        self.assertTrue(os.path.isfile(self.p("/etc/systemd/system/i17-mint.service")))
        self.assertTrue(os.path.isfile(self.p("/usr/local/lib/i17-fw-install/install-core.files")))
        self.assertTrue(os.path.isfile(self.p("/etc/i17/stage1-signoff")))
        # the first run's undo still removes the framework
        self.undo("undo-install-core-20261128T120000")
        self.assertFalse(os.path.lexists(self.p("/usr/local/lib/i17-fw")))
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-mint.service")))

    def test_undo_of_the_first_install_refuses_while_classes_are_installed(self):
        self.install_core()
        with open(self.p("/etc/i17/jobs/hello.toml"), "w") as f:
            f.write(HELLO.format(uid=30010, host="example.com"))
        r = cli(self.env, "undo", "run", self.undo_ids()[0], "--root", self.root, "--simulate")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("classes still installed: hello", r.stderr)
        self.assertTrue(os.path.islink(self.p("/usr/local/lib/i17-fw")))

    def test_undo_covers_a_first_install_that_stopped_half_way(self):
        """The run record is written as the run goes, so the undo of a failed first install removes what it made."""
        os.makedirs(self.p("/etc/i17/agentgateway/config.yaml.new"))   # the gateway config cannot be written
        with open(self.p("/etc/i17/agentgateway/config.yaml.new/keep"), "w") as f:
            f.write("x\n")
        r = self.sim("install-core", "--agw-bin", self.agw, ok=False)
        self.assertIn("agentgateway config generation failed", r.stdout + r.stderr)
        self.assertTrue(os.path.islink(self.p("/usr/local/lib/i17-fw")))
        self.assertFalse(os.path.exists(self.p("/usr/local/lib/i17-fw-install/install-core.files")))
        r = self.undo(self.undo_ids()[0])
        self.assertFalse(os.path.lexists(self.p("/usr/local/lib/i17-fw")))
        self.assertFalse(os.path.exists(self.p("/usr/local/lib/i17-fw.d")))
        self.assertFalse(os.path.exists(self.p("/etc/sysusers.d/i17-core.conf")))
        self.assertFalse(os.path.exists(self.p("/usr/local/lib/i17-agw")))
        self.assertIn("SIM (not run): userdel i17-mint", r.stdout)
        self.assertTrue(os.path.isfile(self.p("/etc/i17/agentgateway/config.yaml.new/keep")), "what the run did not write stays")

    def test_teardown_leaves_unrecorded_files_in_the_gateway_folder(self):
        os.makedirs(self.p("/usr/local/lib/i17-agw/v1.6.0"))
        with open(self.p("/usr/local/lib/i17-agw/v1.6.0/agentgateway"), "w") as f:
            f.write("older pin\n")
        with open(self.p("/usr/local/lib/i17-agw/NOTES"), "w") as f:
            f.write("the operator's own file\n")
        self.install_core()
        self.sim("uninstall", env=dict(self.env, SIM_NOW="20261128T130000"))
        self.assertFalse(os.path.exists(self.p("/usr/local/lib/i17-agw/v1.7.0")))
        self.assertFalse(os.path.lexists(self.p("/usr/local/lib/i17-agw/current")))
        self.assertTrue(os.path.isfile(self.p("/usr/local/lib/i17-agw/v1.6.0/agentgateway")))
        self.assertTrue(os.path.isfile(self.p("/usr/local/lib/i17-agw/NOTES")))

    def test_accounts_that_existed_before_are_kept(self):
        """An existing system account is accepted as kept by the checks, so neither undo nor uninstall removes it."""
        with open(os.path.join(self.d, "stubs", "getent"), "w") as f:
            f.write('#!/bin/sh\nif [ "$1 $2" = "passwd i17-mint" ]; then echo "i17-mint:x:998:998::/:/usr/sbin/nologin"; '
                    'exit 0; fi\nexit 2\n')
        os.chmod(os.path.join(self.d, "stubs", "getent"), 0o755)
        r = self.install_core()
        self.assertIn("user i17-mint already exists as a system user (kept)", r.stdout)
        r = self.undo(self.undo_ids()[0])
        self.assertIn("SIM (not run): userdel i17-gate", r.stdout)
        self.assertNotIn("userdel i17-mint", r.stdout)
        self.assertNotIn("userdel job-gw-probe", r.stdout)
        self.install_core(SIM_NOW="20261128T130000")
        r = self.sim("uninstall", env=dict(self.env, SIM_NOW="20261128T140000"))
        self.assertIn("SIM (not run): userdel i17-gate", r.stdout)
        self.assertNotIn("userdel i17-mint", r.stdout)
        self.assertNotIn("userdel job-gw-probe", r.stdout)

    def test_purge_leaves_what_others_keep_under_srv(self):
        os.makedirs(self.p("/srv/pub/otherapp"))
        with open(self.p("/srv/pub/otherapp/data"), "w") as f:
            f.write("someone else's\n")
        os.makedirs(self.p("/srv/queue/otherapp"))
        self.install_core()
        r = self.sim("uninstall", "--purge", env=dict(self.env, SIM_NOW="20261128T130000"))
        self.assertIn("PURGE under /srv: /srv/pub/operator;", r.stdout)
        self.assertFalse(os.path.exists(self.p("/srv/pub/operator")))
        self.assertTrue(os.path.isfile(self.p("/srv/pub/otherapp/data")))
        self.assertTrue(os.path.isdir(self.p("/srv/queue/otherapp")))

    def test_purge_removes_srv_folders_it_made_once_empty(self):
        self.install_core()
        self.sim("uninstall", "--purge", env=dict(self.env, SIM_NOW="20261128T130000"))
        self.assertFalse(os.path.exists(self.p("/srv/pub")))
        self.assertFalse(os.path.exists(self.p("/srv/queue")))

    def test_rerun_keeps_key_and_version(self):
        self.install_core()
        keys = os.listdir(self.p("/var/lib/i17-mint/keys"))
        r = self.install_core(SIM_NOW="20261128T130000")
        self.assertIn("exists (same version); kept", r.stdout)
        self.assertEqual(os.listdir(self.p("/var/lib/i17-mint/keys")), keys)

    def test_flat_framework_folder_becomes_the_link(self):
        os.makedirs(self.p("/usr/local/lib/i17-fw/old"))
        r = self.install_core()
        self.assertIn("is a plain folder", r.stdout)
        self.assertTrue(os.path.islink(self.p("/usr/local/lib/i17-fw")))
        flats = [n for n in os.listdir(self.p("/usr/local/lib/i17-fw.d")) if n.startswith("flat-")]
        self.assertEqual(len(flats), 1)
        self.undo(self.undo_ids()[0])
        self.assertTrue(os.path.isdir(self.p("/usr/local/lib/i17-fw/old")), "the flat folder comes back")

    def test_negative_test_failure_refuses_signoff(self):
        r = self.sim("install-core", "--agw-bin", self.agw, env=dict(self.env, SIM_NEGTEST="fail"), ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SIGN-OFF REFUSED", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/i17/stage1-signoff")))

    def test_bad_agentgateway_checksum_changes_nothing(self):
        r = self.sim("install-core", "--agw-bin", self.agw, env=dict(self.env, AGW_SHA256_OVERRIDE="0" * 64), ok=False)
        self.assertIn("check(s) failed; nothing was changed", r.stderr)
        self.assertEqual(os.listdir(self.root), [])

    def test_uid_block_checked_again_at_apply_time(self):
        """preflight's uid block check, repeated by the root script itself: going straight to install-core, or a range
        added after preflight, must not install on an allocation the framework calls unsafe."""
        os.makedirs(self.p("/etc"), exist_ok=True)
        with open(self.p("/etc/passwd"), "w") as f:
            f.write("root:x:0:0::/root:/bin/sh\njob-ok:x:30010:30010::/:/usr/sbin/nologin\n")
        with open(self.p("/etc/subuid"), "w") as f:
            f.write("operator:30500:65536\n")
        r = self.sim("install-core", "--agw-bin", self.agw, ok=False)
        self.assertIn("FAIL job uid block 30000-30999 holds: subuid range of operator (30500-96035)", r.stdout)
        self.assertIn("check(s) failed; nothing was changed", r.stderr)
        self.assertFalse(os.path.exists(self.p("/usr/local/lib/i17-fw")))
        with open(self.p("/etc/subuid"), "w") as f:
            f.write("operator:100000:65536\n")
        with open(self.p("/etc/passwd"), "a") as f:
            f.write("someone:x:30005:30005::/home/someone:/bin/sh\n")
        r = self.sim("install-core", "--agw-bin", self.agw, ok=False)
        self.assertIn("holds: user someone (30005)", r.stdout)
        os.remove(self.p("/etc/subuid"))
        with open(self.p("/etc/passwd"), "w") as f:
            f.write("root:x:0:0::/root:/bin/sh\n")
        r = self.install_core()
        self.assertIn("ok   job uid block 30000-30999 free", r.stdout)

    def test_guards(self):
        r = cli(self.env, "install-core", "--out", self.out, "--simulate")
        self.assertIn("--simulate needs --root", r.stderr)
        r = cli(self.env, "install-core", "--out", self.out, "--root", self.root)
        self.assertIn("--root is only for --simulate", r.stderr)
        r = cli(self.env, "install-core", "--out", self.out, "--agw-bin", self.agw)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("run:    sudo bash", r.stdout)
        script = os.path.join(self.out, "install-core", "run.sh")
        rr = subprocess.run(["bash", script, "--yes"], env=self.env, capture_output=True, text=True)
        self.assertIn("--yes is only for SIMULATE=1", rr.stderr)
        rr = subprocess.run(["bash", script], env=dict(self.env, ROOT=self.root), capture_output=True, text=True)
        self.assertIn("ROOT is only for SIMULATE=1", rr.stderr)

    def test_builds_are_deterministic(self):
        a = os.path.join(self.d, "a")
        b = os.path.join(self.d, "b")
        for o in (a, b):
            self.assertEqual(cli(self.env, "install-core", "--out", o, "--agw-bin", self.agw).returncode, 0)
        for n in ("run.sh", "undo.sh.in", "SHA256SUMS"):
            self.assertEqual(read(os.path.join(a, "install-core", n)), read(os.path.join(b, "install-core", n)))


class InstallCoreTelegram(Base):
    site = TESTBOX_SITE

    def test_telegram_sender_needs_its_bot_and_installs_the_probe(self):
        r = self.sim("install-core", "--agw-bin", self.agw, ok=False)
        self.assertIn("alert bot credential sealed as tbx-alert-bot", r.stdout)
        self.assertIn("check(s) failed", r.stderr)
        os.makedirs(self.p("/etc/credstore.encrypted/tbx-agw"))
        open(self.p("/etc/credstore.encrypted/tbx-alert-bot"), "w").close()
        open(self.p("/etc/credstore.encrypted/tbx-agw/telegram-bot-token"), "w").close()
        self.install_core()
        self.assertIn("LoadCredentialEncrypted=bot:/etc/credstore.encrypted/tbx-alert-bot",
                      read(self.p("/etc/systemd/system/tbx-alert.service")))
        # job units bind these socket folders, so they must outlive a restart of the service behind them
        for svc in ("mint", "gate", "alert"):
            self.assertIn("\nRuntimeDirectoryPreserve=yes\n", read(self.p(f"/etc/systemd/system/tbx-{svc}.service")), svc)
        cfg = json.loads(read(self.p("/etc/tbx/alert.json")))
        self.assertEqual(set(cfg), {"chat_id", "topic", "host"})
        self.assertTrue(os.path.isfile(self.p("/etc/tbx/jobs/gw-probe.toml")))
        self.assertIn("probe_passed=", read(self.p("/etc/tbx/stage1-signoff")))
        self.assertIn("LoadCredentialEncrypted=telegram-bot-token:",
                      read(self.p("/etc/systemd/system/tbx-agw.service.d/10-credentials.conf")))
        shellcheck_bundle(self, self.out)


class Classes(Base):
    def manifest(self, name="hello", uid=30010, host="example.com"):
        d = os.path.join(self.d, "jobs")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, f"{name}.toml")
        with open(p, "w") as f:
            f.write(HELLO.format(uid=uid, host=host).replace('"hello"', f'"{name}"').replace("/hello/", f"/{name}/"))
        return p

    def test_install_update_remove_undo_uninstall(self):
        self.install_core()
        m = self.manifest()
        r = self.sim("install-class", m)
        self.assertIn("class hello (new)", r.stdout)
        unit = self.p("/etc/systemd/system/i17-job-hello.service")
        self.assertTrue(os.path.isfile(unit))
        self.assertEqual(read(self.p("/etc/i17/jobs/hello.toml")), read(m))
        self.assertIn("hello", read(self.p("/etc/i17/agentgateway/config.yaml")))
        self.assertIn("SIM (not run): systemctl enable --now i17-job-hello.timer", r.stdout)
        # an installed class: diff printed, old copies kept, undo puts them back
        m2 = self.manifest(host="example.org")
        r = self.sim("install-class", m2, env=dict(self.env, SIM_NOW="20261128T120500"))
        self.assertIn("class hello (update)", r.stdout)
        self.assertIn('+hosts = ["example.org"]', r.stdout)
        self.assertIn("example.org", read(self.p("/etc/i17/jobs/hello.toml")))
        self.undo("undo-class-hello-20261128T120500")
        self.assertIn("example.com", read(self.p("/etc/i17/jobs/hello.toml")))
        # remove-class: files gone, the gateway config regenerated without it; its undo brings it back
        self.manifest("other", uid=30011)
        self.sim("install-class", os.path.join(self.d, "jobs", "other.toml"), env=dict(self.env, SIM_NOW="20261128T121000"))
        r = self.sim("remove-class", "hello", env=dict(self.env, SIM_NOW="20261128T122000"))
        self.assertFalse(os.path.exists(unit))
        self.assertFalse(os.path.exists(self.p("/etc/i17/jobs/hello.toml")))
        cfg = read(self.p("/etc/i17/agentgateway/config.yaml"))
        self.assertNotIn("job/hello", cfg)
        self.assertIn("job/other", cfg)
        self.assertIn("SIM (not run): userdel job-hello", r.stdout)
        self.undo("undo-remove-hello-20261128T122000")
        self.assertTrue(os.path.isfile(unit))
        self.assertIn("job/hello", read(self.p("/etc/i17/agentgateway/config.yaml")))
        # uninstall refuses while classes are installed
        r = self.sim("uninstall", ok=False)
        self.assertIn("classes still installed: hello other", r.stdout)
        for c, ts in (("hello", "20261128T123000"), ("other", "20261128T124000")):
            self.sim("remove-class", c, env=dict(self.env, SIM_NOW=ts))
        r = self.sim("uninstall", "--purge", env=dict(self.env, SIM_NOW="20261128T125000"))
        self.assertIn("credential.secret", r.stdout)
        self.assertFalse(os.path.lexists(self.p("/usr/local/lib/i17-fw")))
        self.assertFalse(os.path.exists(self.p("/var/lib/i17-mint")))
        self.assertFalse(os.path.exists(self.p("/etc/i17")))
        self.assertEqual(os.listdir(self.p("/etc/systemd/system")), [])
        self.assert_nothing_live()
        shellcheck_bundle(self, self.out)

    def test_installed_telegram_destination_changes_only_with_class_apply(self):
        from manifest.schema import ManifestIndex

        self.install_core()
        self.sim("seal", "telegram-bot-token", "--for", "gateway", input_="fixture\n")
        site_path = os.path.join(self.d, "site.toml")
        self.env["ITEM17_SITE"] = site_path
        site_text = read(self.site)

        def set_target(chat=None, topic=0):
            text = site_text
            if chat is not None:
                text += f'\n[telegram.targets]\nreports = {{ chat_id = "{chat}", topic = {topic} }}\n'
            for p in (site_path, self.p("/etc/i17/site.toml")):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)

        def grant():
            with config.using(config.load(site_path)):
                index = ManifestIndex.from_dir(self.p("/etc/i17/jobs"))
                return index.for_unit("i17-job-hello.service").tctx()["telegram"]

        source = self.manifest()
        with open(source, "a", encoding="utf-8") as f:
            f.write('\n["routes"."telegram"]\n"target" = "reports"\ncontent = "text"\ntopics = [104]\n')
        set_target("-1001234567890", 103)
        self.sim("install-class", source, env=dict(self.env, SIM_NOW="20261128T120100"))
        original = grant()
        self.assertEqual((original["chat_id"], original["topic"], original["topics"], original["content"]),
                         ("-1001234567890", 103, [104], "text"))
        set_target("-1001234567890", 105)
        with self.subTest("Mint index reload before class apply"):
            self.assertEqual(grant(), original)

        self.sim("install-class", source, env=dict(self.env, SIM_NOW="20261128T120200"))
        self.assertEqual(grant(), dict(original, topic=105))
        self.undo("undo-class-hello-20261128T120200")
        with self.subTest("undo restores the previous grant"):
            self.assertEqual(grant(), original)

        set_target()
        with self.subTest("unrelated class operations after alias removal"):
            self.sim("install-class", self.manifest("other", uid=30011),
                     env=dict(self.env, SIM_NOW="20261128T120300"))
            self.assertEqual(grant(), original)

    def test_undo_of_a_new_class_removes_the_folders_it_made(self):
        """Issue #19: the undo of install-class (new) removes the folders its install made, when empty."""
        self.install_core()
        self.assertIn("dir /etc/i17/gate/", read(self.p("/usr/local/lib/i17-fw-install/install-core.files")))
        os.rmdir(self.p("/etc/i17/gate"))     # install-core makes it; here the class's install -D makes it again
        r = self.sim("install-class", self.manifest())
        self.assertTrue(os.path.isfile(self.p("/etc/i17/gate/hello.json")))
        state = self.p("/usr/local/lib/i17-fw-install")
        nd = next(os.path.join(state, n) for n in os.listdir(state) if n.endswith(".newdirs"))
        os.makedirs(self.p("/etc/unrelated"))
        with open(nd, "a") as f:            # a damaged record: a folder above none of the class's files
            f.write("/etc/unrelated\n")
        r = self.undo([i for i in self.undo_ids() if i.startswith("undo-class-hello-")][0])
        self.assertFalse(os.path.exists(self.p("/etc/i17/gate")))
        self.assertTrue(os.path.isdir(self.p("/etc/i17/jobs")))    # install-core's, not the class's
        self.assertIn("skipped /etc/unrelated (not above a file of hello)", r.stdout)
        self.assertTrue(os.path.isdir(self.p("/etc/unrelated")))
        self.assertFalse(os.path.exists(nd))                        # used once

    def test_undo_of_a_class_without_groups_names_no_groupdel(self):
        """#23: the undo of a new class that made no groups of its own says userdel only, never "groupdel ."."""
        self.install_core()
        self.sim("install-class", self.manifest())
        r = self.undo([i for i in self.undo_ids() if i.startswith("undo-class-hello-")][0])
        self.assertIn("restart the chain, userdel job-hello.\n", r.stdout)
        self.assertNotIn("groupdel", r.stdout)
        # a class that made its own group still names it
        m = self.manifest()
        with open(m, "a") as f:
            f.write("\n[io]\npublishes = true\n")
        self.sim("install-class", m, env=dict(self.env, SIM_NOW="20261128T121000"))
        r = self.undo("undo-class-hello-20261128T121000")
        self.assertIn("userdel job-hello, groupdel pub-hello.\n", r.stdout)

    def test_remove_class_then_uninstall_leaves_no_gate_folder(self):
        """Review of #19: the common teardown (remove-class, then uninstall) leaves no empty <etc>/gate."""
        self.install_core()
        self.sim("install-class", self.manifest())
        self.sim("remove-class", "hello", env=dict(self.env, SIM_NOW="20261128T123000"))
        self.sim("uninstall", env=dict(self.env, SIM_NOW="20261128T124000"))
        self.assertFalse(os.path.exists(self.p("/etc/i17/gate")))

    def test_a_site_edit_after_install_core_is_refused_in_the_checks(self):
        """#21: the checks read the manifests against the INSTALLED site.toml, which the apply uses. A raw credential
        added to ./site.toml after install-core is refused before any change, with the way out named."""
        self.install_core()
        edited = os.path.join(self.d, "site-edited.toml")
        with open(edited, "w") as f:
            f.write(read(GENERIC_SITE).replace('raw = ["restic", "claude-token"]',
                                               'raw = ["restic", "claude-token", "notify-token"]'))
        m = self.manifest()
        with open(m, "a") as f:
            f.write('\n[credentials]\nraw = ["notify-token"]\n')
        os.makedirs(self.p("/etc/credstore.encrypted/job-hello"))
        open(self.p("/etc/credstore.encrypted/job-hello/notify-token"), "w").close()
        env = dict(self.env, ITEM17_SITE=edited)
        r = self.sim("install-class", m, env=env, ok=False)
        self.assertIn("FAIL the installed site config /etc/i17/site.toml differs from " + edited, r.stdout)
        self.assertIn("run item17 install-core again with it", r.stdout)
        self.assertIn("nothing was changed", r.stderr + r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/i17/jobs/hello.toml")))
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))
        # install-core again with the edited site: the class installs
        self.sim("install-core", "--agw-bin", self.agw, env=dict(env, SIM_NOW="20261128T121000"))
        r = self.sim("install-class", m, env=dict(env, SIM_NOW="20261128T122000"))
        self.assertIn("ok   the installed site config /etc/i17/site.toml is the one this bundle was built with", r.stdout)
        self.assertTrue(os.path.isfile(self.p("/etc/i17/jobs/hello.toml")))

    def test_a_crlf_site_passes_the_installed_site_check(self):
        """#21 (review r2): install-core installs a CRLF site.toml with LF; the check compares what it installed."""
        crlf = os.path.join(self.d, "site-crlf.toml")
        with open(crlf, "wb") as f:
            f.write(read(GENERIC_SITE).replace("\n", "\r\n").encode("utf-8"))
        env = dict(self.env, ITEM17_SITE=crlf)
        self.sim("install-core", "--agw-bin", self.agw, env=env)
        r = self.sim("install-class", self.manifest(), env=env)
        self.assertIn("ok   the installed site config /etc/i17/site.toml is the one this bundle was built with", r.stdout)

    def test_migrate_refuses_a_site_edit_in_its_own_checks(self):
        """#21 (review): migrate refuses before its plan, y/N and undo, not inside its class step."""
        m, rec = Migrate.prepare(self)
        edited = os.path.join(self.d, "site-edited.toml")
        with open(edited, "w") as f:
            f.write(read(GENERIC_SITE) + "# edited after install-core\n")
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec,
                     env=dict(self.env, ITEM17_SITE=edited, SIM_HHMM="12:00"), ok=False)
        self.assertIn("FAIL the installed site config /etc/i17/site.toml differs from " + edited, r.stdout)
        self.assertNotIn("2/5 plan", r.stdout)
        self.assertFalse([n for n in os.listdir(self.p("/usr/local/lib/i17-fw-install")) if "migrate" in n])

    def test_refuses_without_core_signoff(self):
        m = self.manifest()
        r = self.sim("install-class", m, ok=False)
        self.assertIn("install-core is not signed off", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))

    def test_uid_clash_refused_at_build(self):
        self.install_core()
        self.sim("install-class", self.manifest())
        r = self.sim("install-class", self.manifest("twin", uid=30010), ok=False)
        self.assertIn("uid 30010 is already class hello's", r.stderr)

    def test_install_class_checks_the_uid_block(self):
        self.install_core()
        with open(self.p("/etc/subgid"), "w") as f:
            f.write("builder:30000:100\n")
        r = self.sim("install-class", self.manifest(), ok=False)
        self.assertIn("holds: subgid range of builder (30000-30099)", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))

    def test_unit_name_shared_by_two_classes_refused_at_build(self):
        """class daily's helper score-x and class daily-score's helper x both name i17-job-daily-score-x.service; the
        mint would refuse to start for every class, so install-class refuses before writing anything."""
        self.install_core()
        a = self.manifest("daily", uid=30010)
        with open(a, "a") as f:
            f.write('\n[helpers]\nscore-x = ["/usr/bin/python3", "-I", "/srv/jobs/daily/x.py"]\n')
        self.sim("install-class", a)
        b = self.manifest("daily-score", uid=30011)
        with open(b, "a") as f:
            f.write('\n[helpers]\nx = ["/usr/bin/python3", "-I", "/srv/jobs/daily-score/x.py"]\n')
        r = self.sim("install-class", b, ok=False, env=dict(self.env, SIM_NOW="20261128T121000"))
        self.assertIn("i17-job-daily-score-x.service is named by both class daily and class daily-score", r.stderr)
        self.assertFalse(os.path.exists(self.p("/etc/i17/jobs/daily-score.toml")))

    def write_manifest(self, name, text):
        d = os.path.join(self.d, "jobs")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, f"{name}.toml")
        with open(p, "w") as f:
            f.write(text)
        return p

    def build_only(self, manifest, out):
        """Build an install-class bundle against the sim root without running it (the CLI builds and runs at once
        under --simulate): run it later with SIMULATE=1."""
        from cli import klass
        from common import config
        from manifest import newjob
        old = os.environ["ITEM17_SITE"]
        os.environ["ITEM17_SITE"] = self.site
        try:
            return klass.build_install_class(config.site(), manifest, newjob.System(self.root)).write(out)
        finally:
            os.environ["ITEM17_SITE"] = old

    def test_test_run_before_anything_is_enabled(self):
        """The class runs once in TEST mode, and only an exit 0 enables its timer (README, quickstart, design notes)."""
        self.install_core()
        r = self.sim("install-class", self.manifest())
        out = r.stdout
        test_line = "SIM (not run): systemctl start --wait i17-job-hello.service"
        self.assertIn(test_line, out)
        self.assertLess(out.index(test_line), out.index("SIM (not run): systemctl enable --now i17-job-hello.timer"))
        # a failing TEST: the class is installed, nothing is enabled, the script fails and names the undo
        self.sim("remove-class", "hello", env=dict(self.env, SIM_NOW="20261128T120100"))
        r = self.sim("install-class", self.manifest("other", uid=30011),
                     env=dict(self.env, SIM_NOW="20261128T120200", SIM_TEST_RC="3"), ok=False)
        self.assertIn("FAIL the TEST run of i17-job-other.service exited 3", r.stdout)
        self.assertNotIn("enable --now i17-job-other.timer", r.stdout)
        self.assertTrue(os.path.isfile(self.p("/etc/systemd/system/i17-job-other.timer")))

    def test_long_running_service_and_its_sockets_are_enabled(self):
        """Every generated unit with an [Install] section goes live, not only timers: a [service] class's main unit
        (no TEST: it never exits) and its forwarder socket."""
        self.install_core()
        text = (HELLO.format(uid=30012, host="example.com").replace('"hello"', '"bot"').replace("/hello/", "/bot/")
                .replace('[schedule]\non_calendar = ["*-*-* 06:00:00"]\n',
                         "[service]\nrestart_sec = 30\nheartbeat_sec = 300\nstop_timeout_sec = 30\n"
                         "recycle_grace_sec = 30\n")
                .replace("[routes.fetch]", '[sandbox.forward.db]\nto = "db.example.com:5432"\nallow = ["192.0.2.10"]\n\n[routes.fetch]'))
        r = self.sim("install-class", self.write_manifest("bot", text))
        out = r.stdout
        self.assertIn("SIM (not run): systemctl enable --now i17-job-bot.service", out)
        self.assertIn("SIM (not run): systemctl enable --now i17-job-bot-fwd-db.socket", out)
        self.assertLess(out.index("enable --now i17-job-bot-fwd-db.socket"), out.index("enable --now i17-job-bot.service"))
        self.assertNotIn("start --wait", out)
        # removal disables them again
        r = self.sim("remove-class", "bot", env=dict(self.env, SIM_NOW="20261128T121000"))
        self.assertIn("SIM (not run): systemctl disable --now i17-job-bot.service", r.stdout)
        self.assertIn("SIM (not run): systemctl disable --now i17-job-bot-fwd-db.socket", r.stdout)

    def test_update_turns_off_what_the_manifest_drops(self):
        """An update disables the old timer when the class is set to enabled = false, removes the timer file when the
        schedule goes, and the undo brings both back."""
        self.install_core()
        m = self.manifest()
        self.sim("install-class", m)
        timer = self.p("/etc/systemd/system/i17-job-hello.timer")
        text = read(m).replace('command = [', 'enabled = false\ncommand = [')
        r = self.sim("install-class", self.write_manifest("hello", text), env=dict(self.env, SIM_NOW="20261128T120500"))
        self.assertIn("SIM (not run): systemctl disable --now i17-job-hello.timer", r.stdout)
        self.assertNotIn("enable --now", r.stdout)
        self.assertNotIn("start --wait", r.stdout)
        # the schedule removed: the timer file goes too, and the undo puts it back and enables it
        text = text.replace('[schedule]\non_calendar = ["*-*-* 06:00:00"]\n', "").replace("enabled = false\n", "")
        r = self.sim("install-class", self.write_manifest("hello", text), env=dict(self.env, SIM_NOW="20261128T121000"))
        self.assertFalse(os.path.exists(timer))
        self.assertIn("/etc/systemd/system/i17-job-hello.timer removed (no longer in the manifest)", r.stdout)
        r = self.undo("undo-class-hello-20261128T121000")
        self.assertTrue(os.path.isfile(timer))
        self.assertNotIn("enable --now i17-job-hello.timer", r.stdout)   # that version was enabled = false
        r = self.undo("undo-class-hello-20261128T120500")
        self.assertIn("SIM (not run): systemctl enable --now i17-job-hello.timer", r.stdout)

    def test_update_drops_group_memberships_the_manifest_no_longer_names(self):
        """systemd-sysusers only adds memberships: a grant removed from the manifest is removed from the user."""
        self.install_core()
        pubx = read(self.manifest("pubx", uid=30013)).replace("[routes.fetch]", "[io]\npublishes = true\n\n[routes.fetch]")
        self.sim("install-class", self.write_manifest("pubx", pubx), env=dict(self.env, SIM_NOW="20261128T120100"))
        reader = read(self.manifest()).replace("[routes.fetch]", '[io]\nreads_pub = ["pubx"]\n\n[routes.fetch]')
        self.sim("install-class", self.write_manifest("hello", reader), env=dict(self.env, SIM_NOW="20261128T120200"))
        # the user is a member as sysusers made it (the stubs do not write the sim root's group file)
        with open(self.p("/etc/group"), "a") as f:
            f.write("pub-pubx:x:30500:job-hello\njob-hello:x:30010:\nunrelated:x:30600:job-hello,someone\n")
        r = self.sim("install-class", self.manifest(), env=dict(self.env, SIM_NOW="20261128T120300"))
        self.assertIn("SIM (not run): gpasswd -d job-hello pub-pubx", r.stdout)
        self.assertIn("SIM (not run): gpasswd -d job-hello unrelated", r.stdout)
        self.assertNotIn("gpasswd -d job-hello job-hello", r.stdout)
        # the class that still reads it keeps it
        r = self.sim("install-class", self.write_manifest("hello", reader), env=dict(self.env, SIM_NOW="20261128T120400"))
        self.assertNotIn("gpasswd -d job-hello pub-pubx", r.stdout)

    def test_gateway_config_is_regenerated_at_apply_not_shipped(self):
        """Two bundles built before either runs: running the older one must not drop the class installed since."""
        self.install_core()
        out2 = os.path.join(self.d, "out2")
        dest = self.build_only(self.manifest("other", uid=30011), out2)
        self.assertFalse(os.path.exists(os.path.join(dest, "payload/etc/i17/agentgateway/config.yaml")))
        self.sim("install-class", self.manifest())
        r = subprocess.run(["bash", os.path.join(out2, "class-other", "run.sh"), "--yes"],
                           env=dict(self.env, SIMULATE="1", ROOT=self.root, SIM_NOW="20261128T120500"),
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ok   agentgateway config generated from the installed manifests", r.stdout)
        cfg = read(self.p("/etc/i17/agentgateway/config.yaml"))
        self.assertIn("job/hello", cfg)
        self.assertIn("job/other", cfg)

    def test_removed_uid_is_never_reused(self):
        """remove-class leaves the state owned by the uid: the uid is retired, so neither install-class nor the
        allocator hands it to another class. The same class may come back with it."""
        from manifest import newjob
        self.install_core()
        self.sim("install-class", self.manifest())
        r = self.sim("remove-class", "hello", env=dict(self.env, SIM_NOW="20261128T120500"))
        self.assertIn("ok   uid 30010 retired", r.stdout)
        self.assertEqual(read(self.p("/etc/i17/retired-uids")), "30010 hello 20261128T120500\n")
        r = self.sim("install-class", self.manifest("twin", uid=30010), env=dict(self.env, SIM_NOW="20261128T121000"),
                     ok=False)
        self.assertIn("uid 30010 was class hello's", r.stderr)
        sysv = newjob.System(self.root)
        old = os.environ.get("ITEM17_SITE")
        os.environ["ITEM17_SITE"] = GENERIC_SITE
        try:
            self.assertEqual(newjob.retired_uids(sysv), {30010: "hello"})
            self.assertNotEqual(newjob.next_free_uid(sysv, {}), 30010)
        finally:
            os.environ["ITEM17_SITE"] = old
        self.sim("install-class", self.manifest(), env=dict(self.env, SIM_NOW="20261128T121500"))
        # the remove's undo takes the tombstone back
        self.sim("remove-class", "hello", env=dict(self.env, SIM_NOW="20261128T122000"))
        self.undo("undo-remove-hello-20261128T122000")
        self.assertEqual(read(self.p("/etc/i17/retired-uids")), "30010 hello 20261128T120500\n")

    def test_unsealed_raw_credential_refused(self):
        """A class whose units load a raw credential that is not sealed would never start: refused at build, and the
        script re-checks it (existence only) before changing anything."""
        self.install_core()
        text = read(self.manifest()).replace("[quota]", '[credentials]\nraw = ["restic"]\n\n[quota]')
        m = self.write_manifest("hello", text)
        r = self.sim("install-class", m, ok=False)
        self.assertIn("class credential restic not sealed in /etc/credstore.encrypted/job-hello/", r.stderr)
        store = self.p("/etc/credstore.encrypted/job-hello")
        os.makedirs(store)
        open(os.path.join(store, "restic"), "w").close()
        out2 = os.path.join(self.d, "out2")
        self.build_only(m, out2)
        os.remove(os.path.join(store, "restic"))
        r = subprocess.run(["bash", os.path.join(out2, "class-hello", "run.sh"), "--yes"],
                           env=dict(self.env, SIMULATE="1", ROOT=self.root), capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAIL class credential restic not sealed", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))


class InitSite(unittest.TestCase):
    def test_next_step_names_preflight_and_install_core(self):
        """The R9 no-context run read "sudo install -m 0644 ./site.toml /etc/<prefix>/site.toml" as a step to do by
        hand; install-core installs the file, so the message names the quickstart's next commands instead."""
        with TmpDir() as d:
            r = subprocess.run([os.path.join(REPO, "tools", "item17"), "init-site", f"{d}/site.toml"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(f"tools/item17 preflight --site {d}/site.toml", r.stdout)
            self.assertIn(f"sudo tools/item17 install-core --site {d}/site.toml --run", r.stdout)
            self.assertNotIn("sudo install -m", r.stdout)


class FrameworkFiles(unittest.TestCase):
    """install-core copies the framework's own files, never a private file that happens to sit in the checkout: the
    copy is made readable to every job user."""

    def tree(self, d):
        for rel, text, mode in (("mint/server.py", "x\n", 0o644), ("README.md", "r\n", 0o644),
                                ("vendor/agw/bin", "b\n", 0o755), ("mint/__pycache__/s.pyc", "c", 0o644)):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, mode)

    def test_git_checkout_gives_tracked_files_only(self):
        from cli import core
        if not shutil.which("git"):
            self.skipTest("no git")
        with TmpDir() as d:
            self.tree(d)
            g = ["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.com"]
            subprocess.run(g + ["init", "-q"], check=True)
            subprocess.run(g + ["add", "mint/server.py", "README.md", "vendor/agw/bin"], check=True)
            with open(os.path.join(d, ".env"), "w") as f:
                f.write("TOKEN=not-for-jobs\n")
            with open(os.path.join(d, "mint", "private-hosts.txt"), "w") as f:
                f.write("private host list\n")
            self.assertEqual(core.fw_files(d), ["README.md", "mint/server.py"])
            # a folder inside some other checkout is not a checkout of its own
            sub = os.path.join(d, "release")
            os.makedirs(sub)
            self.tree(sub)
            self.assertEqual(core.fw_files(sub), ["README.md", "mint/server.py"])

    def test_a_checkout_git_cannot_read_is_refused_not_copied_whole(self):
        from cli import core
        with TmpDir() as d:
            self.tree(d)
            os.makedirs(os.path.join(d, ".git"))     # not a repository git can open
            with self.assertRaisesRegex(OSError, "cannot list the tracked files"):
                core.fw_files(d)

    def test_tree_without_git_leaves_private_files_out(self):
        from cli import core
        with TmpDir() as d:
            self.tree(d)
            p = os.path.join(d, ".env")
            with open(p, "w") as f:
                f.write("TOKEN=not-for-jobs\n")
            os.chmod(p, 0o600)
            self.assertEqual(core.fw_files(d), ["README.md", "mint/server.py"])

    def test_the_scripts_copy_the_list_not_the_folder(self):
        from cli import core
        with config.using(config.load(GENERIC_SITE)):
            s = config.site()
            for b in (core.build_install_core(s, REPO, os.path.join(REPO, "examples", "site.toml"), agw_bin="/bin/true"),
                      core.build_upgrade(s, REPO)):
                text = b.script()
                self.assertIn("tar --null --no-recursion -T -", text)
                self.assertNotIn("-cf - .)", text)
                files = dict(b.arrays)["FW_FILES"]
                self.assertIn("mint/server.py", files)
                self.assertFalse(any(f.startswith(("vendor/", ".git/")) for f in files))


class ClaudeNeverRunAsRoot(Base):
    """A candidate Claude binary is never executed by the root script: not in the checks (before the y/N, where an
    N would claim nothing changed) and not in the verify (root). The fake binary has no #! line, so bash would run it
    as a script, and it leaves a mark when it runs."""

    def fake_claude(self, name="2.1.7"):
        d = os.path.join(self.d, "share", "claude", "versions")
        os.makedirs(d, exist_ok=True)
        self.mark = os.path.join(self.d, "claude-ran")
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write(f'touch "{self.mark}"\necho "{name} (Claude Code)"\n')
        os.chmod(p, 0o755)
        return p

    def test_pin_claude_reads_the_version_from_the_name(self):
        self.sim("pin-claude", self.fake_claude())
        self.assertFalse(os.path.exists(self.mark), "the root script ran the candidate binary")
        self.assertTrue(os.path.isfile(self.p("/usr/local/lib/i17-claude/2.1.7/claude")))
        self.assertEqual(os.readlink(self.p("/usr/local/lib/i17-claude/current")), "2.1.7")
        shellcheck_bundle(self, self.out)

    def test_pin_claude_refuses_a_file_not_named_by_its_version(self):
        r = self.sim("pin-claude", self.fake_claude("claude"), ok=False)
        self.assertIn("not named by its version", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(self.mark))

    def test_install_core_does_not_run_the_claude_binary(self):
        r = self.sim("install-core", "--agw-bin", self.agw, "--claude-bin", self.fake_claude())
        self.assertFalse(os.path.exists(self.mark), "the root script ran the candidate binary")
        self.assertIn("claude for Claude classes: 2.1.7", r.stdout)
        self.assertTrue(os.path.isfile(self.p("/usr/local/lib/i17-claude/2.1.7/claude")))
        shellcheck_bundle(self, self.out)


class ClassScriptParts(unittest.TestCase):
    """The parts of the install-class script that only run on a real host (SIMULATE=0), driven with stub commands."""

    def bundle(self, d):
        from cli import klass
        from common import config
        from manifest import newjob
        root = os.path.join(d, "root")
        os.makedirs(os.path.join(root, "etc/tbx/jobs"))
        m = os.path.join(d, "hello.toml")
        with open(m, "w") as f:
            f.write(HELLO.format(uid=20050, host="example.com"))
        return klass.build_install_class(config.site(), m, newjob.System(root))

    def run_part(self, d, b, body, stubs):
        """Run `body` after the bundle's own prelude, variables and helpers (its undo-script frame), not simulated."""
        sd = os.path.join(d, "stubs")
        os.makedirs(sd, exist_ok=True)
        for name, text in stubs.items():
            with open(os.path.join(sd, name), "w") as f:
                f.write("#!/bin/sh\n" + text)
            os.chmod(os.path.join(sd, name), 0o755)
        from cli.klass import REGEN
        b.undo = REGEN + body
        p = os.path.join(d, "part.sh")
        with open(p, "w") as f:
            f.write(b.undo_script().replace("@TS@", "20261128T120000"))
        return subprocess.run(["bash", p], env={"PATH": f"{sd}:/usr/bin:/bin", "HOME": d}, capture_output=True,
                              text=True)

    def test_failed_negative_test_stops_the_script(self):
        with TmpDir() as d:
            b = self.bundle(d)
            negtest = os.path.join(d, "fw", "install", "agw-negtest.sh")
            os.makedirs(os.path.dirname(negtest))
            with open(negtest, "w") as f:
                f.write("#!/bin/sh\nexit 1\n")
            os.chmod(negtest, 0o755)
            r = self.run_part(d, b, f'FW_LINK={d}/fw\nrestart_chain\necho "AFTER THE CHAIN"\n',
                              {"systemctl": "exit 0\n"})
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("the negative test failed after the restart", r.stderr)
            self.assertNotIn("AFTER THE CHAIN", r.stdout)

    def test_verify_checks_each_chain_service(self):
        """`systemctl is-active a b c` passes when any one is active: the verify asks once per unit."""
        with TmpDir() as d:
            b = self.bundle(d)
            here = os.path.join(d, "here")
            os.makedirs(here)
            open(os.path.join(here, "SHA256SUMS"), "w").close()
            body = (f'HERE={here}\nVFAIL=0\n'
                    'v() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; '
                    'else info "FAIL $what"; VFAIL=$((VFAIL + 1)); fi; }\n'
                    'agw_current() { return 0; }\nuser_uid() { echo "$UID_WANT"; }\n'
                    + b.verify + 'echo "VFAIL=$VFAIL"\n')
            # only the mint is active; is-enabled says yes for everything
            r = self.run_part(d, b, body, {"systemctl": 'case "$*" in *is-active*tbx-mint.service*) exit 0;; '
                                                        '*is-active*) exit 3;; esac\nexit 0\n'})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("ok   tbx-mint.service active", r.stdout)
            self.assertIn("FAIL tbx-gate.service active", r.stdout)
            self.assertIn("FAIL tbx-agw.service active", r.stdout)
            self.assertIn("FAIL tbx-job-hello.timer active", r.stdout)


class SealPin(Base):
    def test_seal_gateway_rewrites_dropin_and_undo(self):
        self.install_core()
        r = self.sim("seal", "example-mcp", "--for", "gateway", input_="s3cret-value\n")
        self.assertIn("key mode: host", r.stdout)
        store = self.p("/etc/credstore.encrypted/i17-agw/example-mcp")
        self.assertTrue(read(store).startswith("sealed:"))
        self.assertNotIn("s3cret", r.stdout + r.stderr)
        for dirpath, _d, files in os.walk(self.d):
            if "/usr/local/lib/i17-fw.d" in dirpath:   # the framework copy holds this test's own source
                continue
            for n in files:
                try:
                    self.assertNotIn("s3cret", read(os.path.join(dirpath, n)), n)
                except UnicodeDecodeError:
                    pass
        dropin = read(self.p("/etc/systemd/system/i17-agw.service.d/10-credentials.conf"))
        self.assertIn("LoadCredentialEncrypted=example-mcp:/etc/credstore.encrypted/i17-agw/example-mcp", dropin)
        self.undo([i for i in self.undo_ids() if i.startswith("undo-seal-")][0])
        self.assertFalse(os.path.exists(store))
        self.assertNotIn("example-mcp", read(self.p("/etc/systemd/system/i17-agw.service.d/10-credentials.conf")))
        # issue #19: the folder this seal made goes with its undo once empty
        self.assertFalse(os.path.exists(self.p("/etc/credstore.encrypted/i17-agw")))
        shellcheck_bundle(self, self.out)

    def test_class_seal_and_undo_coordinate_with_the_class_store(self):
        store = self.p("/etc/credstore.encrypted/job-backup")
        seal = os.path.join(store, "restic")
        os.makedirs(store, mode=0o700)
        with open(seal, "w") as f:
            f.write("previous seal")
        stub = os.path.join(self.d, "stubs", "systemd-creds")
        script = read(stub)
        with open(stub, "w") as f:
            f.write(script.replace('if [[ "$1" == encrypt ]]; then',
                                   f'if [[ "$1" == encrypt ]]; then\n'
                                   f'    if flock -nx "{store}" true; then exit 8; fi\n'
                                   f'    [[ "${{!#}}" != "{seal}" ]] || exit 9\n'))
        self.sim("seal", "restic", "--for", "class:backup", input_="example\n")
        self.assertEqual(read(seal), "sealed:7")
        self.assertEqual(os.listdir(store), ["restic"])
        self.undo(next(i for i in self.undo_ids() if i.startswith("undo-seal-restic-")))
        self.assertEqual(read(seal), "previous seal")
        self.assertEqual(os.listdir(store), ["restic"])
        shellcheck_bundle(self, self.out)

    def test_seal_names_missing_tpm2_libraries(self):
        """Issue #12: a TPM without its libraries seals with the host key, and the seal says what to install."""
        self.install_core()
        os.makedirs(self.p("/etc"), exist_ok=True)
        with open(self.p("/etc/os-release"), "w") as f:
            f.write('ID=ubuntu\nVERSION_ID="24.04"\n')
        stub = os.path.join(self.d, "stubs", "systemd-creds")
        with open(stub) as f:
            body = f.read()
        with open(stub, "w") as f:
            f.write(body.replace('[[ "$1" == has-tpm2 ]] && exit 1\n',
                                 '[[ "$1" == has-tpm2 ]] && { printf "partial\\n+firmware\\n+driver\\n+system\\n'
                                 '+subsystem\\n-libraries\\n"; exit 1; }\n'))
        r = self.sim("seal", "example-mcp", "--for", "gateway", input_="v\n")
        self.assertIn("key mode: host", r.stdout)
        self.assertNotIn("key mode: host+tpm2", r.stdout)
        self.assertIn("WARN a TPM is present but its libraries are missing", r.stdout)
        self.assertIn("Answer no, then: sudo apt install libtss2-esys-3.0.2-0t64 libtss2-rc0t64", r.stdout)
        shellcheck_bundle(self, self.out)

    def test_seal_refusals(self):
        r = self.sim("seal", "bad name", "--for", "gateway", ok=False)
        self.assertIn("must be", r.stderr)
        r = self.sim("seal", "nope", "--for", "class:hello", ok=False)
        self.assertIn("not a raw credential", r.stderr)
        r = self.sim("seal", "x", "--for", "somewhere", ok=False)
        self.assertIn("--for must be", r.stderr)
        r = self.sim("seal", "restic", "--for", "class:backup", input_="", ok=False)
        self.assertIn("empty value", r.stderr)
        self.assertFalse(os.path.exists(self.p("/etc/credstore.encrypted/job-backup/restic")))

    def test_pin_and_refusals(self):
        src = os.path.join(self.d, "ca.pem")
        with open(src, "w") as f:
            f.write(DASH + "BEGIN CERTIFICATE" + DASH + "\nMIIB\n" + DASH + "END CERTIFICATE" + DASH + "\n")
        self.sim("pin", src, "--to", "/etc/i17/login/ca.pem")
        self.assertEqual(read(self.p("/etc/i17/login/ca.pem")), read(src))
        self.undo([i for i in self.undo_ids() if i.startswith("undo-pin-")][0])
        self.assertFalse(os.path.exists(self.p("/etc/i17/login/ca.pem")))
        r = self.sim("pin", src, "--to", "/etc/passwd", ok=False)
        self.assertIn("--to must be under", r.stderr)
        key = os.path.join(self.d, "k.pem")
        with open(key, "w") as f:
            f.write(DASH + "BEGIN PRIVATE KEY" + DASH + "\nx\n")
        r = self.sim("pin", key, "--to", "/etc/i17/k.pem", ok=False)
        self.assertIn("looks like a private key", r.stderr)
        shellcheck_bundle(self, self.out)


class EgressLock(Base):
    def setUp(self):
        super().setUp()
        os.makedirs(self.p("/etc"), exist_ok=True)
        with open(self.p("/etc/passwd"), "w") as f:
            f.write("operator:x:1500:1500::/home/operator:/bin/bash\n")
        os.makedirs(self.p("/usr/local/lib"))

    def test_nft_text(self):
        from cli import ops
        from common import config
        s = config.load(GENERIC_SITE)
        nft = ops.egress(s, 1500).render()
        self.assertIn("table inet i17_operator_egress", nft)
        self.assertIn("meta skuid != 1500 accept", nft)
        for sl in ("app.slice", "session.slice", "background.slice", "init.scope"):
            self.assertIn(f'"user.slice/user-1500.slice/user@1500.service/{sl}" goto refuse', nft)

    def test_refuses_from_a_refused_cgroup_and_applies_from_a_session(self):
        procs = ("100 bash /user.slice/user-1500.slice/session-3.scope\n"
                 "200 gpg-agent /user.slice/user-1500.slice/user@1500.service/app.slice/gpg-agent.service\n")
        env = dict(self.env, SIM_PROCS=procs,
                   SIM_SELF_CGROUP="/user.slice/user-1500.slice/user@1500.service/app.slice/run-u7.scope")
        r = self.sim("egress-lock", env=env, ok=False)
        self.assertIn("refused  200 gpg-agent", r.stdout)
        self.assertIn("allowed  100 bash", r.stdout)
        self.assertIn("which the lock refuses", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-operator-egress.service")))
        env["SIM_SELF_CGROUP"] = "/user.slice/user-1500.slice/user@1500.service/tmux-spawn-1.scope"
        r = self.sim("egress-lock", env=env)
        self.assertIn("SIM (not run): systemctl enable --now i17-operator-egress.service", r.stdout)
        # the slices are started before nft -c: nft resolves the cgroup paths when it parses the table (C44)
        start = ("SIM (not run): /usr/bin/setpriv --reuid=1500 --regid=1500 --init-groups --reset-env -- /usr/bin/env "
                 "XDG_RUNTIME_DIR=/run/user/1500")
        self.assertIn(start, r.stdout)
        self.assertIn("/usr/bin/systemctl --user start app.slice session.slice background.slice", r.stdout)
        self.assertLess(r.stdout.index(start), r.stdout.index("SIM (not run): nft -c -f -"))
        with open(os.path.join(self.out, "egress-lock", "run.sh")) as f:
            script = f.read()
        self.assertLess(script.index('check "the operator\'s slices started'), script.index('check "nft accepts the table'))
        self.assertTrue(os.path.isfile(self.p("/etc/systemd/system/i17-operator-egress-verify.timer")))
        self.undo(self.undo_ids()[0])
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-operator-egress-verify.timer")))
        shellcheck_bundle(self, self.out)


class SimulationRoot(unittest.TestCase):
    """A simulation root is judged by what it resolves to: a link to /, ROOT=<tmp>/.. that reaches /, or a root
    with a symlinked top-level folder is refused before the script writes anything."""

    def bundle(self, d):
        from cli.script import Bundle
        from common import config
        with config.using(GENERIC_SITE):
            b = Bundle("probe", "probe")
            b.undo_needed = False
            b.apply = 'mkdir -p "$ROOT/etc/i17-probe"; echo wrote "$ROOT/etc/i17-probe"'
            return b.write(os.path.join(d, "out"))

    def run_sim(self, dest, root):
        env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "SIMULATE": "1", "ROOT": root}
        return subprocess.run(["bash", os.path.join(dest, "run.sh"), "--yes"], env=env, capture_output=True,
                              text=True, timeout=60)

    def test_spelled_roots_that_resolve_to_the_live_root_are_refused(self):
        with TmpDir() as d:
            dest = self.bundle(d)
            os.symlink("/", os.path.join(d, "to-root"))
            ups = os.path.join(d, *[".."] * (d.count("/") + 1))   # <tmp>/../.. ... = /
            for root in (os.path.join(d, "to-root"), ups):
                r = self.run_sim(dest, root)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("not /", r.stderr)
                self.assertNotIn("wrote", r.stdout)

    def test_a_symlinked_top_level_entry_is_refused(self):
        with TmpDir() as d:
            dest = self.bundle(d)
            root, elsewhere = os.path.join(d, "root"), os.path.join(d, "elsewhere")
            os.makedirs(root)
            os.makedirs(elsewhere)
            os.symlink(elsewhere, os.path.join(root, "etc"))
            r = self.run_sim(dest, root)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("symlinked top-level entry", r.stderr)
            self.assertEqual(os.listdir(elsewhere), [])
            os.unlink(os.path.join(root, "etc"))
            r = self.run_sim(dest, root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(os.path.isdir(os.path.join(root, "etc", "i17-probe")))

    def test_deliver_refuses_a_root_that_resolves_to_slash(self):
        from cli.script import deliver
        with TmpDir() as d:
            dest = self.bundle(d)
            os.symlink("/", os.path.join(d, "to-root"))
            buf = io.StringIO()
            self.assertEqual(deliver(dest, simulate_root=os.path.join(d, "to-root"), stream=buf), 2)
            self.assertIn("needs --root", buf.getvalue())


class HostIndependentSimulation(Base):
    def test_stated_host_answers_decide_the_checks(self):
        for extra, line in (({"SIM_SYSTEMD_VERSION": "254"}, "FAIL systemd >= 255 (found 254)"),
                            ({"SIM_KERNEL_RELEASE": "6.1.0-9-amd64"}, "FAIL kernel >= 6.5 for SO_PEERPIDFD (found 6.1.0)"),
                            ({"SIM_CGROUP2": "0"}, "FAIL cgroup v2")):
            r = self.install_core(**extra)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn(line, r.stdout)
            self.assertFalse(os.path.exists(self.p("/etc/i17")), "nothing written after a failed check")

    def test_the_python_steps_run_under_sim_py(self):
        fake = os.path.join(self.d, "py-without-jwt")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\necho \"fake-py $*\" >> " + self.log + "\nexit 1\n")
        os.chmod(fake, 0o755)
        r = self.install_core(SIM_PY=fake)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"FAIL {fake} with tomllib, cryptography, jwt", r.stdout)
        self.assertTrue(any(c.startswith("fake-py -I -c import cryptography") for c in self.calls()))

    def install_core(self, **extra):
        env = dict(self.env, **extra)
        return cli(env, "install-core", "--agw-bin", self.agw, "--out", self.out, "--simulate", "--root", self.root)


class UndoList(Base):
    @unittest.skipIf(os.geteuid() == 0, "root reads a 0700 directory")
    def test_unreadable_state_dir_is_an_error_not_an_empty_list(self):
        d = self.p("/usr/local/lib/i17-fw-install")
        os.makedirs(d)
        open(os.path.join(d, "undo-core-20261128T120000.sh"), "w").close()
        os.chmod(d, 0)
        try:
            r = cli(self.env, "undo", "list", "--root", self.root)
        finally:
            os.chmod(d, 0o700)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("no undo scripts", r.stdout)
        self.assertIn("readable only by root: sudo item17 undo list --site", r.stderr)

    def test_quickstart_lists_undo_with_sudo_and_the_site(self):
        text = read(os.path.join(REPO, "docs", "quickstart.md"))
        self.assertIn("sudo tools/item17 undo list --site ./site.toml", text)
        self.assertNotIn("\ntools/item17 undo list\n", text)


class Migrate(Base):
    def prepare(self, kind="user-timer", test_helper=True, test_extra=""):
        self.install_core()
        m = Classes.manifest(self)
        if test_helper:
            with open(m) as f:
                text = f.read()
            text = text.replace("\n[schedule]", '\n[helpers]\ntest = ["/usr/bin/python3", "-I", '
                                '"/srv/jobs/hello/hello.py", "--test"]\n\n[schedule]', 1)
            with open(m, "w") as f:
                f.write(text)
        home = self.p("/home/operator")
        os.makedirs(os.path.join(home, ".config/systemd/user"))
        os.makedirs(os.path.join(home, "work/hello/state"))
        with open(os.path.join(home, "work/hello/state/seen.json"), "w") as f:
            f.write("{}\n")
        rec = os.path.join(self.d, "hello.toml")
        if kind == "user-timer":
            for u in ("hello.service", "hello.timer"):
                open(os.path.join(home, ".config/systemd/user", u), "w").close()
            old = '[old]\nkind = "user-timer"\nunits = ["hello.service", "hello.timer"]\n'
        elif kind == "system-unit":
            os.makedirs(self.p("/etc/systemd/system"), exist_ok=True)
            for u in ("hello.service", "hello.timer"):
                open(self.p("/etc/systemd/system", u), "w").close()
            old = '[old]\nkind = "system-unit"\nunits = ["hello.service", "hello.timer"]\n'
        else:
            os.makedirs(self.p("/var/spool/cron/crontabs"))
            with open(self.p("/var/spool/cron/crontabs/operator"), "w") as f:
                f.write("MAILTO=\"\"\n0 6 * * * /home/operator/jobs/hello/run\n")
            old = '[old]\nkind = "cron"\ncron = "0 6 * * * /home/operator/jobs/hello/run"\n'
        with open(rec, "w") as f:
            f.write('schema = 1\nclass = "hello"\n' + old +
                    '[[state]]\nfrom = "~/work/hello/state"\nto = "/var/lib/hello/state"\n'
                    '[windows]\nrefuse = ["05:55-06:10"]\n[test]\ncompare = ""\n' + test_extra)
        return m, rec

    def test_no_test_helper_is_refused_unless_the_record_opts_in(self):
        m, rec = self.prepare(test_helper=False)
        env = dict(self.env, SIM_HHMM="12:00")
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=env, ok=False)
        self.assertIn("has no helpers.test", r.stderr)
        self.assertIn("use_main_unit = true", r.stderr)
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))
        with open(rec, "a") as f:
            f.write("use_main_unit = true\n")
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=env)
        self.assertIn("NOTE: no helpers.test ([test] use_main_unit = true): the TEST is a PRODUCTION run", r.stdout)
        self.assertIn("c. TEST (i17-job-hello.service)", r.stdout)

    def test_the_test_helper_unit_is_the_test(self):
        m, rec = self.prepare()
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        self.assertIn("c. TEST (i17-job-hello-test.service)", r.stdout)
        self.assertNotIn("PRODUCTION run", r.stdout)

    def test_a_symlink_under_the_state_target_is_refused(self):
        m, rec = self.prepare()
        outside = os.path.join(self.d, "outside")
        os.makedirs(outside)
        os.makedirs(self.p("/var/lib/hello"))
        os.symlink(outside, self.p("/var/lib/hello/state"))
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"),
                     ok=False)
        self.assertIn("FAIL state target /var/lib/hello/state: no symlink", r.stdout)
        self.assertEqual(os.listdir(outside), [])
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))
        # the class's state folder itself a link
        os.unlink(self.p("/var/lib/hello/state"))
        os.rmdir(self.p("/var/lib/hello"))
        os.symlink(outside, self.p("/var/lib/hello"))
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"),
                     ok=False)
        self.assertIn("FAIL state target /var/lib/hello/state: no symlink", r.stdout)
        self.assertEqual(os.listdir(outside), [])

    def test_system_unit_cutover_stops_when_the_old_unit_does_not_go_off(self):
        from cli import migrate_cmd
        from common import config
        from manifest.newjob import System
        m, rec = self.prepare("system-unit")
        with config.using(GENERIC_SITE):
            b = migrate_cmd.build_migrate(config.site(), m, rec, System(self.root), self.out)
        cut = b.apply[b.apply.index('info "d. cutover"'):]
        prog = ('set -euo pipefail\ninfo() { echo "$*"; }\ndie() { echo "ERROR: $*"; exit 1; }\n'
                'root_cmd() { if [[ "$*" == *"disable --now hello.timer"* ]]; then return 1; fi; echo "RAN $*"; }\n'
                'KIND=system-unit UNDO=/x OPERATOR=operator\nOLD_UNITS=(hello.service hello.timer)\n'
                'OLD_TIMERS=(hello.timer) OLD_SERVICES=(hello.service)\nNEW_TIMERS=(i17-job-hello.timer)\n' + cut)
        r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("could not disable hello.timer", r.stdout)
        self.assertNotIn("enable --now i17-job-hello.timer", r.stdout)
        # the full simulation: the verify step names the old system units
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        self.assertIn("SIM (not run): hello.timer disabled and inactive?", r.stdout)
        shellcheck_bundle(self, self.out)

    def test_user_timer_migrate_then_undo(self):
        m, rec = self.prepare()
        env = dict(self.env, SIM_HHMM="12:00", SIM_OP_UID="1500")
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=env)
        out = r.stdout
        self.assertIn("a. class hello (timers off)", out)
        self.assertNotIn("| SIM (not run): systemctl enable --now i17-job-hello.timer", out.replace("    | ", "| "))
        self.assertIn("SIM (not run): systemctl --user -M operator@ disable --now hello.timer", out)
        self.assertLess(out.index("TEST exit code 0"), out.index("disable --now hello.timer"))
        self.assertLess(out.index("disable --now hello.timer"), out.index("systemctl enable --now i17-job-hello.timer"))
        self.assertEqual(read(self.p("/var/lib/hello/state/seen.json")), "{}\n")
        self.assertTrue(os.path.isfile(self.p("/etc/systemd/system/i17-job-hello.service")))
        self.undo("undo-migrate-hello-20261128T120000")
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))
        shellcheck_bundle(self, self.out)

    def test_the_close_knows_what_migrate_moved(self):
        """#22: without a site package the close learns the old units from migrate itself (<etc>/migrated/<class>.units):
        disabled they are removable, enabled again they block. The migrate undo forgets them."""
        from common import config
        from install import stage8
        m, rec = self.prepare()
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        self.assertEqual(read(self.p("/etc/i17/migrated/hello.units")), "user hello.service\nuser hello.timer\n")
        with config.using(config.load(GENERIC_SITE)):
            res = stage8.scan(self.root, enabled={"hello.service": "disabled", "hello.timer": "disabled"}, allow=[],
                              calls=os.path.join(self.d, "none.tsv"))
            self.assertEqual(res["blockers"], [])
            self.assertEqual(sorted(r["unit"] for r in res["removable"]), ["hello.service", "hello.timer"])
            res = stage8.scan(self.root, enabled={"hello.service": "disabled", "hello.timer": "enabled"}, allow=[],
                              calls=os.path.join(self.d, "none.tsv"))
            self.assertEqual([(b["kind"], b["unit"]) for b in res["blockers"]], [("two-copies", "hello.timer")])
        self.undo("undo-migrate-hello-20261128T120000")
        self.assertFalse(os.path.exists(self.p("/etc/i17/migrated/hello.units")))

    def test_the_close_knows_a_migrated_system_unit(self):
        from common import config
        from install import stage8
        m, rec = self.prepare("system-unit")
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        self.assertEqual(read(self.p("/etc/i17/migrated/hello.units")), "system hello.service\nsystem hello.timer\n")
        with config.using(config.load(GENERIC_SITE)):
            res = stage8.scan(self.root, enabled={}, allow=[], calls=os.path.join(self.d, "none.tsv"),
                              system_state=lambda u: ("disabled", "inactive"))
            self.assertEqual(sorted((r["scope"], r["unit"]) for r in res["removable"]),
                             [("system", "hello.service"), ("system", "hello.timer")])

    def test_a_bad_migrate_record_blocks_the_close(self):
        """#22 (review): a record the close cannot read is a blocker, never "no migration"."""
        from common import config
        from install import stage8
        m, rec = self.prepare()
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        with open(self.p("/etc/i17/migrated/hello.units"), "wb") as f:
            f.write(b"user hello.timer\n\xff\xfe\n")
        with config.using(config.load(GENERIC_SITE)):
            res = stage8.scan(self.root, enabled={"hello.service": "disabled", "hello.timer": "disabled"}, allow=[],
                              calls=os.path.join(self.d, "none.tsv"))
            self.assertEqual([b["kind"] for b in res["blockers"]], ["unknown"])
            self.assertIn("migrate record", res["blockers"][0]["why"])
            with open(self.p("/etc/i17/migrated/hello.units"), "w") as f:
                f.write("user system:hello.timer\n")      # a name that would read as a system unit
            res = stage8.scan(self.root, enabled={}, allow=[], calls=os.path.join(self.d, "none.tsv"))
            self.assertEqual([b["kind"] for b in res["blockers"]], ["unknown"])
            open(self.p("/etc/i17/migrated/hello.units"), "w").close()      # emptied: not "no migration"
            res = stage8.scan(self.root, enabled={}, allow=[], calls=os.path.join(self.d, "none.tsv"))
            self.assertEqual([b["kind"] for b in res["blockers"]], ["unknown"])

    def test_a_retried_migration_undo_keeps_the_earlier_record(self):
        """#22 (review): the undo of a second migration of the same class puts the first one's record back."""
        m, rec = self.prepare()
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        with open(self.p("/etc/i17/migrated/hello.units"), "w") as f:
            f.write("user earlier.timer\n")
        self.sim("migrate", "hello", "--manifest", m, "--record", rec,
                 env=dict(self.env, SIM_HHMM="12:00", SIM_NOW="20261128T130000"))
        self.assertEqual(read(self.p("/etc/i17/migrated/hello.units")), "user hello.service\nuser hello.timer\n")
        self.undo("undo-migrate-hello-20261128T130000")
        self.assertEqual(read(self.p("/etc/i17/migrated/hello.units")), "user earlier.timer\n")

    def test_a_failed_test_writes_no_record(self):
        m, rec = self.prepare()
        self.sim("migrate", "hello", "--manifest", m, "--record", rec,
                 env=dict(self.env, SIM_HHMM="12:00", SIM_TEST_RC="1"), ok=False)
        self.assertFalse(os.path.exists(self.p("/etc/i17/migrated/hello.units")))

    def test_a_cron_migration_records_no_units(self):
        m, rec = self.prepare("cron")
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        self.assertFalse(os.path.exists(self.p("/etc/i17/migrated/hello.units")))

    def test_failed_test_leaves_the_old_job_live(self):
        m, rec = self.prepare()
        env = dict(self.env, SIM_HHMM="12:00", SIM_TEST_RC="1")
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=env, ok=False)
        self.assertIn("No cutover", r.stdout)
        self.assertNotIn("disable --now hello.timer", r.stdout)

    def test_a_failed_class_install_prints_migrates_own_message(self):
        """#24: under pipefail the class script's failure must reach migrate's own message and undo, not end the run."""
        m, rec = self.prepare()
        os.makedirs(self.p("/etc"), exist_ok=True)
        with open(self.p("/etc/passwd"), "a") as f:     # the class's checks refuse: its user exists already
            f.write("job-hello:x:31999:31999::/nonexistent:/usr/sbin/nologin\n")
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"),
                     ok=False)
        self.assertIn("user job-hello exists", r.stdout)
        # the message itself names migrate's own undo (not the class's, which leaves the old timers alone)
        self.assertRegex(r.stdout + r.stderr, r"the class install failed; the old job is untouched \(undo: sudo bash "
                                              r"\S*/undo-migrate-hello-20261128T120000\.sh\)")
        self.assertNotIn("disable --now hello.timer", r.stdout)

    def test_refused_window(self):
        m, rec = self.prepare()
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="06:00"),
                     ok=False)
        self.assertIn("inside the refused window 05:55-06:10", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/systemd/system/i17-job-hello.service")))

    def test_cron_migrate_comments_the_line_and_undo_restores(self):
        m, rec = self.prepare("cron")
        r = self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        tab = read(self.p("/var/spool/cron/crontabs/operator"))
        self.assertIn("# moved to item17 class: 0 6 * * * /home/operator/jobs/hello/run", tab)
        self.assertIn("ok   the cron line is commented out", r.stdout)
        self.undo("undo-migrate-hello-20261128T120000")
        self.assertIn("\n0 6 * * * /home/operator/jobs/hello/run\n", read(self.p("/var/spool/cron/crontabs/operator")))
        self.assertNotIn("# moved to item17 class", read(self.p("/var/spool/cron/crontabs/operator")))

    def test_cron_undo_keeps_later_crontab_edits(self):
        m, rec = self.prepare("cron")
        tab = self.p("/var/spool/cron/crontabs/operator")
        with open(tab, "a") as f:
            f.write("0 6 * * * date +\\%F\n")
        with open(rec) as f:
            text = f.read()
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        with open(tab, "a") as f:
            f.write("30 2 * * * /home/operator/jobs/later/run\n")   # an edit made after the migration
        self.undo("undo-migrate-hello-20261128T120000")
        after = read(tab)
        self.assertIn("30 2 * * * /home/operator/jobs/later/run\n", after)
        self.assertIn("\n0 6 * * * /home/operator/jobs/hello/run\n", after)
        self.assertIn("0 6 * * * date +\\%F\n", after)
        self.assertNotIn("# moved to item17 class", after)
        self.assertEqual(text, read(rec))

    def test_cron_undo_refuses_when_the_commented_line_is_gone(self):
        m, rec = self.prepare("cron")
        tab = self.p("/var/spool/cron/crontabs/operator")
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        with open(tab, "w") as f:
            f.write("MAILTO=\"\"\n")
        r = cli(self.env, "undo", "run", "undo-migrate-hello-20261128T120000", "--root", self.root, "--simulate")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no longer holds the line", r.stdout + r.stderr)
        self.assertEqual(read(tab), "MAILTO=\"\"\n")
        self.assertTrue(os.path.isfile(self.p("/etc/systemd/system/i17-job-hello.service")), "nothing changed")

    def test_cron_line_with_a_backslash_is_commented(self):
        m, rec = self.prepare("cron")
        line = "0 6 * * * /home/operator/jobs/hello/run --day $(date +\\%F)"
        with open(self.p("/var/spool/cron/crontabs/operator"), "w") as f:
            f.write(line + "\n")
        with open(rec) as f:
            text = f.read().replace('cron = "0 6 * * * /home/operator/jobs/hello/run"',
                                    "cron = '" + line + "'")
        with open(rec, "w") as f:
            f.write(text)
        self.sim("migrate", "hello", "--manifest", m, "--record", rec, env=dict(self.env, SIM_HHMM="12:00"))
        self.assertEqual(read(self.p("/var/spool/cron/crontabs/operator")), "# moved to item17 class: " + line + "\n")
        self.undo("undo-migrate-hello-20261128T120000")
        self.assertEqual(read(self.p("/var/spool/cron/crontabs/operator")), line + "\n")

    def test_record_validation(self):
        from common import config
        from migrate import record
        s = config.load(GENERIC_SITE)
        with self.assertRaises(record.RecordError):
            record.parse({"schema": 1, "class": "x", "old": {"kind": "cron", "units": ["a.service"], "cron": "* *"}},
                         s=s)
        with self.assertRaises(record.RecordError):
            record.parse({"schema": 1, "class": "x", "old": {"kind": "user-timer", "units": ["a.timer"]},
                          "state": [{"from": "~/a", "to": "/etc/passwd"}]}, s=s)
        r = record.parse({"schema": 1, "class": "x", "old": {"kind": "system-unit", "units": ["x.service"]}}, s=s)
        self.assertEqual((r.log_unit, r.compare), ("x.service", "x"))


class Upgrade(Base):
    def test_upgrade_swaps_the_link_and_undo_swaps_back(self):
        self.install_core()
        before = os.readlink(self.p("/usr/local/lib/i17-fw"))
        src = os.path.join(self.d, "newtree")
        subprocess.run(["bash", "-c", f"cd {REPO} && tar --exclude=./vendor --exclude=./.git --exclude=__pycache__ "
                        f"-cf - . | (mkdir -p {src} && tar -C {src} -xf -)"], check=True)
        with open(os.path.join(src, "NEWFILE"), "w") as f:
            f.write("v2\n")
        r = self.sim("upgrade", "--from", src, env=dict(self.env, SIM_NOW="20261128T130000"))
        after = os.readlink(self.p("/usr/local/lib/i17-fw"))
        self.assertNotEqual(before, after)
        self.assertTrue(os.path.isfile(self.p("/usr/local/lib/i17-fw/NEWFILE")))
        self.assertTrue(os.path.isdir(self.p("/usr/local/lib", before)), "the old version stays beside it")
        self.assertIn("SIM (not run): systemctl restart i17-mint.service", r.stdout)
        self.undo([i for i in self.undo_ids() if i.startswith("undo-upgrade-")][0])
        self.assertEqual(os.readlink(self.p("/usr/local/lib/i17-fw")), before)
        shellcheck_bundle(self, self.out)


class Close(Base):
    def test_close_build_refuses_blockers_and_sim_writes_policy(self):
        from cli import ops
        from common import config
        s = config.load(GENERIC_SITE)
        with config.using(s):
            with self.assertRaises(ops.OpError):
                ops.build_close(s, {"blockers": [{"kind": "enabled", "unit": "x.timer", "why": "still on"}]},
                                "/home/operator/.config/systemd/user")
        self.install_core()
        udir = self.p("/home/operator/.config/systemd/user")
        os.makedirs(udir)
        with open(os.path.join(udir, "old.timer"), "w") as f:
            f.write("[Timer]\n")
        with config.using(s):
            b = ops.build_close(s, {"blockers": [], "removable": [{"scope": "user", "unit": "old.timer",
                                                                    "class": "hello"}]},
                                "/home/operator/.config/systemd/user")
        dest = b.write(self.out)
        en = os.path.join(self.d, "en.json")
        with open(en, "w") as f:
            f.write("{}")
        env = dict(self.env, SIMULATE="1", ROOT=self.root, SIM_ENABLED_JSON=en)
        r = subprocess.run(["bash", os.path.join(dest, "run.sh"), "--yes"], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('"enforce"', read(self.p("/etc/i17/secret-guard.json")))
        self.assertTrue(os.path.isfile(self.p("/etc/i17/stage8-closed")))
        self.assertFalse(os.path.exists(os.path.join(udir, "old.timer")))
        self.undo("undo-close-20261128T120000")
        self.assertFalse(os.path.exists(self.p("/etc/i17/stage8-closed")))
        self.assertTrue(os.path.isfile(os.path.join(udir, "old.timer")))
        shellcheck_bundle(self, self.out)


class Misc(unittest.TestCase):
    def test_negtest_env_from_site(self):
        from common import config
        from install import negtest_env
        out = negtest_env.env(config.load(GENERIC_SITE))
        self.assertIn("PREFIX=i17\nPORT=16100\nFETCH_PORT=16130\n", out)
        self.assertIn("16120:i17-login:i17-login.service", out)
        out = negtest_env.env(config.load(TESTBOX_SITE))
        self.assertIn("16110:root:/system.slice/i17-adapt.socket", negtest_env.env(config.load(GENERIC_SITE)))   # issue #11
        self.assertNotIn("init.scope", negtest_env.env(config.load(GENERIC_SITE)))
        self.assertIn("STOP_UNITS=(tbx-agw.service tbx-adapt.socket tbx-adapt.service tbx-fetch.service tbx-login.service "
                      "tbx-route.service tbx-relay.service tbx-mailmcp.service)", out)

    def test_render_core_snippet_follows_the_sender(self):
        from common import config
        from install import render
        g = render.render(config.load(GENERIC_SITE))
        lg = render.render(config.load(TESTBOX_SITE))
        self.assertNotIn("LoadCredentialEncrypted", g["alert/units/i17-alert.service"])
        self.assertIn("LoadCredentialEncrypted=bot:/etc/credstore.encrypted/tbx-alert-bot\n",
                      lg["alert/units/tbx-alert.service"])

    def test_journal_sender(self):
        from alert import sender
        buf = io.StringIO()
        self.assertEqual(sender.JournalSender(buf).send("[homebox] unit-failed\nx"), 200)
        self.assertEqual(buf.getvalue(), "<4>ALERT [homebox] unit-failed | x\n")

    def test_inventory_runs_read_only(self):
        """inventory is tested in tests/test_inventory.py; here only that the CLI answers on an empty tree."""
        with tempfile.TemporaryDirectory() as root:
            r = subprocess.run([sys.executable, "-I", CLI, "inventory", "--site", GENERIC_SITE, "--root", root],
                               capture_output=True, text=True,
                               env=dict(os.environ, PYTHONPATH=os.path.join(REPO, "vendor")))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("- job candidates: 0", r.stdout)


if __name__ == "__main__":
    unittest.main()
