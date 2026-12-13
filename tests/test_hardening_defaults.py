"""The default hardening (generate.EXTRA_HARDENING) and its opt-outs, the plan over installed manifests
(install/hardening_plan.py), and the read sweep (install/read_sweep.py)."""
import json
import os
import stat
import tomllib
import unittest

from common import config
from install import hardening_plan as HP
from install import read_sweep as RS
from manifest import generate as g
from manifest.newjob import System, check
from manifest.schema import HARDENING_OPT_OUTS, ManifestError, parse
from tests.helpers import TmpDir

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REASON = "a reason long enough to say why (test)"
HOME = config.site().v("operator", "home")


def base(**over):
    d = {"schema": 1, "class": "demo", "uid": 20900, "command": ["/usr/bin/python3", "-I", "/srv/jobs/demo/x.py"],
         "sandbox": {"bind_read_only": ["/srv/jobs/demo"]}}
    d.update(over)
    return d


def sb(**extra):
    return dict({"bind_read_only": ["/srv/jobs/demo"]}, **extra)


def lines(m, helper=None):
    return g.service(m, helper).splitlines()


class Defaults(unittest.TestCase):
    def test_lists_agree(self):
        self.assertEqual(tuple(HARDENING_OPT_OUTS), tuple(g.EXTRA_HARDENING))

    def test_every_default_on(self):
        u = lines(parse(base(io={"publishes": True})))
        for want in ["PrivateIPC=yes", "MemoryDenyWriteExecute=yes", "LimitCORE=0", "PrivateMounts=yes",
                     "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged:EPERM @resources:EPERM",
                     "SystemCallFilter=~capset",   # issue #17: systemd's own bounding-set drop
                     "IPAddressDeny=any", "IPAddressAllow=127.0.0.0/8 ::1/128",
                     "NoExecPaths=/dev/shm -/srv/pub/demo /tmp -/var/lib/demo /var/tmp",
                     "InaccessiblePaths=" + " ".join(g.job_inaccessible()),
                     # the reviewer's four, unchanged and never droppable
                     "ProtectSystem=strict", "ProtectHome=tmpfs", "PrivateTmp=yes"]:
            self.assertIn(want, u)

    def test_noexec_covers_every_writable_path(self):
        m = parse(base(io={"publishes": True, "submits_to": ["other"]},
                       sandbox=sb(bind_read_write=["/srv/pub/other/x"])))
        ne = next(x for x in lines(m) if x.startswith("NoExecPaths=")).split("=", 1)[1].split()
        rw = next(x for x in lines(m) if x.startswith("ReadWritePaths=")).split("=", 1)[1].split()
        bp = next(x for x in lines(m) if x.startswith("BindPaths=")).split("=", 1)[1].split()
        for p in rw + bp + ["/tmp", f"/var/lib/{m.job_class}"]:
            self.assertTrue(p in ne or "-" + p in ne, p)

    def test_host_network_class_keeps_its_allow_list(self):
        m = parse(base(sandbox=sb(private_network=False, ip_address_allow=["192.0.2.10"])))
        u = lines(m)
        self.assertIn("IPAddressAllow=192.0.2.10", u)
        self.assertNotIn("IPAddressAllow=127.0.0.0/8 ::1/128", u)

    def test_shell_properties_parse_through_systemd_run(self):
        # systemd-run 255 refuses the word localhost through -p: numeric ranges only
        props = g.unit_properties(parse(base()))
        self.assertFalse([p for p in props if "localhost" in p])
        self.assertIn("NoExecPaths=/dev/shm /tmp -/var/lib/demo /var/tmp", props)



class OptOuts(unittest.TestCase):
    def refuses(self, d, frag):
        with self.assertRaises(ManifestError) as cm:
            parse(d)
        self.assertIn(frag, str(cm.exception))

    def test_each_opt_out_drops_its_line(self):
        for k, gone in [("PrivateIPC", "PrivateIPC="), ("MemoryDenyWriteExecute", "MemoryDenyWriteExecute="),
                        ("LimitCORE", "LimitCORE="), ("NoExecPaths", "NoExecPaths="), ("IPAddressDeny", "IPAddressDeny=")]:
            with self.subTest(k=k):
                m = parse(base(sandbox=sb(hardening_opt_out={k: REASON})))
                self.assertEqual(m.hardening_opt_out, {k: REASON})
                self.assertFalse([x for x in lines(m) if x.startswith(gone)])

    def test_syscall_groups_drop_one_at_a_time(self):
        m = parse(base(sandbox=sb(hardening_opt_out={"SystemCallFilterPrivileged": REASON})))
        self.assertIn("SystemCallFilter=~@resources:EPERM", lines(m))
        self.assertNotIn("SystemCallFilter=~capset", lines(m))    # only the errno form of @privileged needs it
        m = parse(base(sandbox=sb(hardening_opt_out={"SystemCallFilterResources": REASON})))
        sc = [x for x in lines(m) if x.startswith("SystemCallFilter=")]
        self.assertEqual(sc, ["SystemCallFilter=@system-service", "SystemCallFilter=~@privileged:EPERM",
                              "SystemCallFilter=~capset"])
        m = parse(base(sandbox=sb(hardening_opt_out={"SystemCallFilterPrivileged": REASON,
                                                     "SystemCallFilterResources": REASON})))
        self.assertEqual([x for x in lines(m) if x.startswith("SystemCallFilter=")], ["SystemCallFilter=@system-service"])

    def test_refusals(self):
        self.refuses(base(sandbox=sb(hardening_opt_out={"ProtectSystem": REASON})), "cannot be dropped")
        self.refuses(base(sandbox=sb(hardening_opt_out={"PrivateIPC": "short"})), "needs a reason")
        self.refuses(base(sandbox=sb(hardening_opt_out={"PrivateIPC": 5})), "needs a reason")
        self.refuses(base(sandbox=sb(hardening_opt_out=["PrivateIPC"])), "a table of")
        self.refuses(base(sandbox=sb(private_network=False, ip_address_allow=["198.51.100.1"],
                                     hardening_opt_out={"IPAddressDeny": REASON})), "only PrivateNetwork classes")

    def test_claude_class_must_say_it(self):
        claude = dict(routes={"anthropic": {}}, credentials={"raw": ["claude-token"]})
        self.refuses(base(**claude), "MemoryDenyWriteExecute")
        m = parse(base(sandbox=sb(hardening_opt_out={"MemoryDenyWriteExecute": REASON}), **claude))
        self.assertNotIn("MemoryDenyWriteExecute=yes", lines(m))

    def test_examples_carry_their_opt_outs(self):
        for d in (os.path.join(REPO, "examples", "classes"), os.path.join(REPO, "tests", "fixtures", "manifests")):
            for n in sorted(os.listdir(d)):
                p = os.path.join(d, n, "job.toml")
                if not os.path.exists(p):
                    continue
                with open(p) as f:
                    text = f.read()
                if "[routes.anthropic]" in text:
                    with self.subTest(p=p):
                        # The public example uses the example prefix; this test runs at the testbox site.
                        data = tomllib.loads(text.replace("/usr/local/lib/i17-fw/", config.site().fw_lib + "/"))
                        self.assertIn("MemoryDenyWriteExecute", parse(data).hardening_opt_out)

    def test_check_reports_opt_outs(self):
        with TmpDir() as dd:
            man = os.path.join(dd, "jobs")
            os.makedirs(man)
            with open(os.path.join(man, "daily-score.toml"), "w") as f:
                f.write(HP.with_opt_outs(open(os.path.join(REPO, "examples/classes/daily-score/job.toml")).read(),
                                         {"PrivateIPC": REASON}))
            res = check(man, System(os.path.join(dd, "root")), os.path.join(dd, "none"))
            self.assertEqual(res["opt_out"], [f"daily-score: PrivateIPC: {REASON}"])


class Plan(unittest.TestCase):
    def test_needs_and_append(self):
        claude = {"class": "x", "routes": {"anthropic": {}}}
        self.assertEqual(list(HP.needs(claude)), ["MemoryDenyWriteExecute"])
        self.assertEqual(HP.needs({"class": "plain"}), {})
        self.assertEqual(HP.needs(dict(claude, sandbox={"hardening_opt_out": {"MemoryDenyWriteExecute": REASON}})), {})
        t = 'schema = 1\n[sandbox]\nruntime_max_sec = 60\n'
        self.assertEqual(HP.with_opt_outs(t, {}), t)
        out = tomllib.loads(HP.with_opt_outs(t, {"PrivateIPC": 'say "why" here, long enough'}))
        self.assertEqual(out["sandbox"], {"runtime_max_sec": 60, "hardening_opt_out": {"PrivateIPC": 'say "why" here, long enough'}})

    def test_plan_over_a_folder(self):
        with TmpDir() as dd:
            man, root, wr = (os.path.join(dd, x) for x in ("jobs", "root", "out"))
            for x in (man, wr):
                os.makedirs(x)
            src = open(os.path.join(REPO, "examples/classes/claude-digest/job.toml")).read()
            # an installed manifest from before the defaults: no opt-out table yet
            src = src.split("\n# the default hardening")[0] + "\n"
            with open(os.path.join(man, "claude-digest.toml"), "w") as f:
                f.write(src)
            printed = []
            self.assertEqual(HP.plan(man, root, wr, out=printed.append), 0)
            self.assertIn("   opt-out MemoryDenyWriteExecute (new): " + HP.CLAUDE_REASON, printed)
            self.assertIn("summary: 1 opt-out(s), 0 manifest(s) that do not parse", printed)
            m = parse(tomllib.loads(open(os.path.join(wr, "claude-digest.toml")).read()))
            self.assertIn("MemoryDenyWriteExecute", m.hardening_opt_out)


class Access(unittest.TestCase):
    def st(self, mode, uid=0, gid=0):
        return os.stat_result((mode, 0, 0, 1, uid, gid, 0, 0, 0, 0))

    def test_mode_bits(self):
        who = RS.Identity(20001, {20001, 900})
        self.assertTrue(RS.allowed(self.st(stat.S_IFREG | 0o644), [], who, RS.R))
        self.assertFalse(RS.allowed(self.st(stat.S_IFREG | 0o640), [], who, RS.R))
        self.assertTrue(RS.allowed(self.st(stat.S_IFREG | 0o640, gid=900), [], who, RS.R))
        self.assertFalse(RS.allowed(self.st(stat.S_IFREG | 0o044, uid=20001), [], who, RS.R))   # owner bits win

    def test_acl_entries_and_mask(self):
        who = RS.Identity(20001, {20001, 900})
        mode = stat.S_IFREG | 0o640
        user = [(RS.ACL_USER_OBJ, 6, 0), (RS.ACL_USER, 4, 20001), (RS.ACL_GROUP_OBJ, 0, 0), (RS.ACL_MASK, 4, 0),
                (RS.ACL_OTHER, 0, 0)]
        self.assertTrue(RS.allowed(self.st(mode), user, who, RS.R))
        masked = [e if e[0] != RS.ACL_MASK else (RS.ACL_MASK, 0, 0) for e in user]
        self.assertFalse(RS.allowed(self.st(mode), masked, who, RS.R))
        group = [(RS.ACL_USER_OBJ, 6, 0), (RS.ACL_GROUP_OBJ, 0, 0), (RS.ACL_GROUP, 4, 900), (RS.ACL_MASK, 4, 0),
                 (RS.ACL_OTHER, 0, 0)]
        self.assertTrue(RS.allowed(self.st(mode), group, who, RS.R))
        # a named user entry that matches decides, even when other would allow
        nouser = [(RS.ACL_USER_OBJ, 6, 0), (RS.ACL_USER, 0, 20001), (RS.ACL_GROUP_OBJ, 4, 0), (RS.ACL_MASK, 4, 0),
                  (RS.ACL_OTHER, 4, 0)]
        self.assertFalse(RS.allowed(self.st(stat.S_IFREG | 0o644), nouser, who, RS.R))


MANIFEST = """schema = 1
class = "{cls}"
uid = {uid}
command = ["/usr/bin/python3", "-I", "/srv/jobs/{cls}/x.py"]
[io]
publishes = {pub}
"""


class Sweep(unittest.TestCase):
    def setUp(self):
        self.td = TmpDir()
        d = self.td.__enter__()
        self.addCleanup(self.td.__exit__, None, None, None)
        self.root, self.man = os.path.join(d, "root"), os.path.join(d, "jobs")
        os.makedirs(self.man)
        for cls, uid in (("alpha", 20901), ("beta", 20902)):
            with open(os.path.join(self.man, f"{cls}.toml"), "w") as f:
                f.write(MANIFEST.format(cls=cls, uid=uid, pub="true"))

    def put(self, path, mode=0o644, dmode=0o755):
        full = self.root + path
        os.makedirs(os.path.dirname(full), exist_ok=True)
        p = os.path.dirname(full)
        while p.startswith(self.root) and p != self.root:
            os.chmod(p, dmode)
            p = os.path.dirname(p)
        with open(full, "w") as f:
            f.write("x")
        os.chmod(full, mode)

    GIDS = {"job-alpha": 20901, "job-beta": 20902, "job-gamma": 20903, "job-backup": 20904}

    def run_sweep(self, allow=None, ids=None, gids=None, acl=None, mountinfo=None, full=False):
        ids = ids or {"job-alpha": RS.Identity(20901, {20901}), "job-beta": RS.Identity(20902, {20902}),
                      "job-gamma": RS.Identity(20903, {20903}), "job-backup": RS.Identity(20904, {20904})}
        gids = dict(self.GIDS, **(gids or {}))

        def gid(name):
            return gids[name]
        out = []
        try:
            res = RS.sweep(self.man, allow, identity_of=ids.get, acl=acl or (lambda p, n: []), out=out.append,
                           root=self.root, group_gid=gid, mountinfo=mountinfo)
        finally:
            RS.ROOT = ""
        return res if full else res["findings"]

    def test_other_class_state_and_secrets(self):
        self.put("/var/lib/alpha/state/s.json")                 # world-readable: beta reads alpha's state
        self.put("/etc/credstore/k", 0o600)                      # not readable (owner is not a job)
        self.put(f"{config.site().etc}/jobs/alpha.toml")          # built-in allow
        self.put("/srv/pub/beta/out.txt")                          # beta's own folder; alpha reads it: a finding
        f = self.run_sweep()
        self.assertIn(f"read beta /var/lib/alpha/state/s.json: readable (class alpha's state)", f)
        self.assertIn("read alpha /srv/pub/beta/out.txt: readable (class beta's published folder)", f)
        self.assertFalse([x for x in f if "credstore" in x or "/jobs/alpha.toml" in x])
        self.assertFalse([x for x in f if x.startswith("read alpha /var/lib/alpha") or x.startswith("read beta /srv/pub/beta")])

    def test_closed_folder_is_not_walked(self):
        self.put("/var/lib/alpha/state/s.json", 0o644, dmode=0o700)
        self.assertEqual(self.run_sweep(), [])

    def test_hidden_from_the_unit(self):
        self.put(g.job_inaccessible()[0].lstrip("-") + "/undo-x.sh")   # hidden from jobs
        self.put("/etc/ssh/ssh_host_ed25519_key.pub")             # a public key in a secret root
        self.assertEqual(self.run_sweep(), [])

    def test_allow_file(self):
        self.put(f"{config.site().etc}/alert.json")
        self.assertEqual(len(self.run_sweep()), 2)
        allow = os.path.join(os.path.dirname(self.man), "allow.json")
        with open(allow, "w") as f:
            json.dump([{"class": "*", "path": f"{config.site().etc}/alert.json", "reason": "the alert chat id and topic, no secret"}], f)
        self.assertEqual(self.run_sweep(allow), [])
        with open(allow, "w") as f:
            json.dump([{"class": "*", "path": f"{config.site().etc}/alert.json", "reason": "short"}], f)
        with self.assertRaises(ValueError):
            self.run_sweep(allow)

    def test_secret_shaped_name_in_a_home_bind(self):
        with open(os.path.join(self.man, "beta.toml"), "a") as f:
            f.write(f'[sandbox]\nbind_read_only = ["{HOME}/jobs/beta"]\n')
        self.put(f"{HOME}/jobs/beta/main.py")
        self.put(f"{HOME}/jobs/beta/.env")
        self.put(f"{HOME}/jobs/other/.env")                         # not bound: hidden by ProtectHome
        f = self.run_sweep()
        self.assertEqual(f, [f"read beta {HOME}/jobs/beta/.env: readable (home (bound), secret-shaped name)"])


# ---------------------------------------------------------------- fixes from the two-model review, round 1

def noexec(m, helper=None):
    return next(x for x in lines(m, helper) if x.startswith("NoExecPaths=")).split("=", 1)[1].split()


def ingress_manifest():
    d = base(token={"ttl_seconds": 900, "max_lifetime_seconds": 28800},
             service={"heartbeat_sec": 60, "ingress": {"panel": "127.0.0.1:8090"}},
             helpers={"test": ["/usr/bin/python3", "-I", "/srv/jobs/demo/x.py", "--test"]})
    return parse(d)


class ReviewR1Generator(unittest.TestCase):
    def test_f1_ingress_runtime_dir_is_noexec(self):
        m = ingress_manifest()
        ingress = f"/run/{config.site().prefix}-job-demo"
        self.assertIn(f"BindPaths={ingress}", lines(m))
        self.assertIn("-" + ingress, noexec(m))

    def test_f2_test_helper_runs_under_the_main_units_noexec(self):
        from manifest.schema import entry_point
        m = ingress_manifest()
        self.assertEqual(noexec(m, "test"), noexec(m))
        self.assertEqual(entry_point(m.helpers["test"]), entry_point(m.command))

    def test_f2_command_under_a_noexec_path_is_refused(self):
        for argv in (["/var/lib/demo/state/bin/run"], ["/tmp/run"], ["/srv/pub/demo/x"]):
            with self.subTest(argv=argv), self.assertRaises(ManifestError) as cm:
                parse(base(command=argv, io={"publishes": True}))
            self.assertIn("NoExecPaths= makes non-executable", str(cm.exception))
        with self.assertRaises(ManifestError):
            parse(base(helpers={"recover": ["/var/lib/demo/state/r"]}))
        with self.assertRaises(ManifestError):
            parse(base(stop_post=["/var/tmp/x"]))
        # the opt-out lets it run (the reason is in the manifest)
        parse(base(command=["/var/lib/demo/state/bin/run"], sandbox=sb(hardening_opt_out={"NoExecPaths": REASON})))

    def test_f2_test_helper_must_run_the_entry_point(self):
        with self.assertRaises(ManifestError) as cm:
            parse(base(helpers={"test": ["/usr/bin/true"]}))
        self.assertIn("the TEST must start with the class's own entry point", str(cm.exception))
        with self.assertRaises(ManifestError):
            parse(base(helpers={"test": ["/usr/bin/python3", "-I", "/srv/jobs/demo/other.py"]}))
        parse(base(helpers={"test": ["/usr/bin/python3", "-I", "/srv/jobs/demo/x.py", "--test"]}))


class ReviewR1CorePattern(unittest.TestCase):
    def finding(self, pattern):
        from manifest.newjob import core_pattern_finding
        with TmpDir() as d:
            os.makedirs(os.path.join(d, "proc/sys/kernel"))
            with open(os.path.join(d, "proc/sys/kernel/core_pattern"), "w") as f:
                f.write(pattern + "\n")
            return core_pattern_finding(System(d))[0]

    def test_f3_piped_handlers(self):
        self.assertEqual(self.finding("|/bin/false"), "ok")
        self.assertEqual(self.finding("core"), "ok")
        self.assertEqual(self.finding("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h"), "ok")
        # a constant in the limit slot hides the job's LimitCORE=0; a look-alike name elsewhere is not it
        self.assertEqual(self.finding("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 9223372036854775808 %h"), "bad")
        self.assertEqual(self.finding("|/usr/local/bin/systemd-coredump %P %u %g %s %t %c %h"), "bad")
        self.assertEqual(self.finding("|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E"), "bad")
        self.assertEqual(self.finding("|/usr/local/bin/collect %p"), "bad")

    def test_f3_check_reports_it(self):
        with TmpDir() as dd:
            man = os.path.join(dd, "jobs")
            os.makedirs(man)
            with open(os.path.join(REPO, "tests/fixtures/manifests/gw-probe/job.toml")) as src, \
                    open(os.path.join(man, "gw-probe.toml"), "w") as f:
                f.write(src.read())
            os.makedirs(os.path.join(dd, "root/proc/sys/kernel"))
            with open(os.path.join(dd, "root/proc/sys/kernel/core_pattern"), "w") as f:
                f.write("|/usr/share/apport/apport %p\n")
            res = check(man, System(os.path.join(dd, "root")), operator_user_units=os.path.join(dd, "none"))
            self.assertTrue([x for x in res["mismatch"] if x.startswith("core_pattern ")], res["mismatch"])


class ReviewR1PackageDropins(unittest.TestCase):
    def test_f12_package_dropins_that_weaken_a_class(self):
        from tests.test_newjob import fake_root
        P = config.site().prefix
        U = f"{P}-job-gw-probe.service"
        with TmpDir() as d:
            root = fake_root(d)
            with open(os.path.join(REPO, "tests/fixtures/manifests/gw-probe/job.toml")) as f:
                m = parse(tomllib.loads(f.read()))
            for p, text in g.files_for(m).items():
                os.makedirs(os.path.dirname(root + p), exist_ok=True)
                with open(root + p, "w") as f:
                    f.write(text)
            pk = os.path.join(root, "usr/lib/systemd/system")
            for folder, body in (("service.d/10-timeout-abort.conf", "[Service]\nTimeoutStopFailureMode=abort\n"),
                                 ("service.d/90-compat.conf", "[Service]\nMemoryDenyWriteExecute=no\n"),
                                 (f"{P}-job-.service.d/50-x.conf", "[Service]\nX=1\n")):
                os.makedirs(os.path.dirname(os.path.join(pk, folder)), exist_ok=True)
                with open(os.path.join(pk, folder), "w") as f:
                    f.write(body)
            from manifest.newjob import override_findings
            bad, _ = override_findings(m, System(root))
            joined = "\n".join(bad)
            self.assertIn(f"service.d/90-compat.conf sets MemoryDenyWriteExecute for {U}", joined)
            self.assertIn(f"drop-in /usr/lib/systemd/system/{P}-job-.service.d/50-x.conf changes", joined)
            self.assertNotIn("10-timeout-abort", joined)


class ReviewR1Plan(unittest.TestCase):
    def test_f4_existing_table_gets_the_missing_key(self):
        with TmpDir() as dd:
            man, root, wr = (os.path.join(dd, x) for x in ("jobs", "root", "out"))
            for x in (man, wr):
                os.makedirs(x)
            with open(os.path.join(REPO, "examples/classes/claude-digest/job.toml")) as f:
                src = f.read().split("\n# the default hardening this class drops")[0]
            # partly migrated: the table is there (PrivateIPC), MemoryDenyWriteExecute is still missing; a table after
            src += f'\n[sandbox.hardening_opt_out]\nPrivateIPC = "{REASON}"\n\n[environment]\nX = "1"\n'
            with open(os.path.join(man, "claude-digest.toml"), "w") as f:
                f.write(src)
            with open(os.path.join(man, "broken.toml"), "w") as f:
                f.write("schema = 1\n[sandbox\n")
            printed = []
            self.assertEqual(HP.plan(man, root, wr, out=printed.append), 1)       # broken.toml, reported
            self.assertTrue([x for x in printed if x.startswith("broken.toml: DOES NOT PARSE")], printed)
            with open(os.path.join(wr, "claude-digest.toml")) as f:
                m = parse(tomllib.loads(f.read()))
            self.assertEqual(sorted(m.hardening_opt_out), ["MemoryDenyWriteExecute", "PrivateIPC"])
            self.assertEqual(m.environment, {"X": "1"})

    def test_f4_inline_table_is_refused_not_crashed(self):
        t = 'schema = 1\n[sandbox]\nhardening_opt_out = { PrivateIPC = "x" }\n'
        with self.assertRaises(ValueError):
            HP.with_opt_outs(t, {"LimitCORE": REASON})


QUEUE_MANIFEST = """schema = 1
class = "{cls}"
uid = {uid}
command = ["/usr/bin/python3", "-I", "/srv/jobs/{cls}/x.py"]
[io]
{io}
"""
SKIP_ALLOW = '[{"class": "*", "path": "/home/dave", "skip": true, "reason": "another person\'s home: never entered"}]'


class ReviewR1Sweep(Sweep):
    def manifest(self, cls, uid, io="publishes = false"):
        with open(os.path.join(self.man, f"{cls}.toml"), "w") as f:
            f.write(QUEUE_MANIFEST.format(cls=cls, uid=uid, io=io))

    def bind_beta(self):
        with open(os.path.join(self.man, "beta.toml"), "a") as f:
            f.write(f'[sandbox]\nbind_read_only = ["{HOME}/jobs/beta"]\n')

    def backup(self):
        with open(os.path.join(REPO, "examples/classes/backup/job.toml")) as f:
            t = f.read()
        t = t.replace("/usr/local/lib/i17-fw/", f"/usr/local/lib/{config.site().prefix}-fw/")
        t = "\n".join("uid = 20904" if x.startswith("uid = ") else x for x in t.splitlines()) + "\n"
        with open(os.path.join(self.man, "backup.toml"), "w") as f:
            f.write(t)

    def allow(self, text):
        p = os.path.join(os.path.dirname(self.man), "allow.json")
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_f5_bind_below_a_closed_host_folder(self):
        # a home is often 0750; inside the unit, systemd's tmpfs folder above the bind is 0755
        self.bind_beta()
        self.put(f"{HOME}/jobs/beta/.env")
        os.chmod(self.root + f"{HOME}", 0o750)
        self.assertEqual(self.run_sweep(),
                         [f"read beta {HOME}/jobs/beta/.env: readable (home (bound), secret-shaped name)"])

    def test_f3_f6_backup_class_is_swept(self):
        self.backup()
        self.put(f"{HOME}/.config/newtool/credentials.json", 0o600)
        self.put(f"{HOME}/.ssh/id_ed25519", 0o600)
        self.put(f"{HOME}/.ssh/id_ed25519.pub", 0o600)
        self.put(f"{HOME}/.config/op/config", 0o600)           # in InaccessiblePaths: hidden from it
        self.put(f"{HOME}/src/repo/token.txt", 0o600)          # not a credential place: said in the note
        self.put("/home/carol/.netrc", 0o600)
        self.put("/home/dave/.netrc", 0o600)                       # the site says: never enter
        mi = os.path.join(os.path.dirname(self.man), "mountinfo")
        with open(mi, "w") as f:
            f.write("22 1 8:2 / / rw shared:1 - ext4 /dev/sda2 rw\n"
                    "90 22 8:2 /etc/credstore /srv/alias rw shared:1 - ext4 /dev/sda2 rw\n")
        res = self.run_sweep(self.allow(SKIP_ALLOW), mountinfo=mi, full=True)
        f = [x for x in res["findings"] if x.startswith("read backup ")]
        # ~/.ssh is one of the test site's [operator] secret_paths: hidden from the class, not a finding
        self.assertEqual(sorted(f), sorted([
            f"read backup {HOME}/.config/newtool/credentials.json: readable (home credentials, secret-shaped name)",
            "read backup /home/carol/.netrc: readable (credential store)",
            "read backup /srv/alias: readable (secret /etc/credstore mounted here too, outside InaccessiblePaths)"]))
        self.assertIn("note backup /home/dave: not swept (site: another person's home: never entered)", res["notes"])
        self.assertTrue([n for n in res["notes"] if n.startswith("note backup: not swept: each home")])

    def test_f7_queue_writer_reads_another_writers_request(self):
        self.manifest("gamma", 20903, "consumes_queue = true")
        self.manifest("alpha", 20901, 'submits_to = ["gamma"]')
        self.manifest("beta", 20902, 'submits_to = ["gamma"]')
        self.put("/srv/queue/gamma/req-1.json", 0o644)       # a request readable by the other writer
        want = "read alpha /srv/queue/gamma/req-1.json: readable (class gamma's queue)"
        self.assertIn(want, self.run_sweep())
        # its own request is its own
        ids = {"job-alpha": RS.Identity(os.getuid(), {20901}), "job-beta": RS.Identity(20902, {20902}),
               "job-gamma": RS.Identity(20903, {20903})}
        self.assertNotIn(want, self.run_sweep(ids=ids))

    def test_f8_supplementary_groups_from_the_unit(self):
        self.manifest("alpha", 20901, "publishes = true")
        self.manifest("beta", 20902, 'reads_pub = ["alpha"]')
        self.put("/var/lib/alpha/state/s.json", 0o640)        # group: the test's own gid, the unit's pub-alpha
        os.chown(self.root + "/var/lib/alpha/state/s.json", -1, os.getgid())
        f = self.run_sweep(gids={"pub-alpha": os.getgid()})
        self.assertIn("read beta /var/lib/alpha/state/s.json: readable (class alpha's state)", f)

    def test_f9_link_with_a_secret_name(self):
        self.bind_beta()
        self.put(f"{HOME}/jobs/beta/settings.cfg")
        os.symlink("settings.cfg", self.root + f"{HOME}/jobs/beta/.env")
        self.assertEqual(self.run_sweep(), [f"read beta {HOME}/jobs/beta/.env: readable through the link to "
                                            f"{HOME}/jobs/beta/settings.cfg (home (bound), secret-shaped name)"])

    def test_f10_no_folder_is_skipped_by_name(self):
        self.bind_beta()
        self.put(f"{HOME}/jobs/beta/.venv/.env")
        self.put("/var/lib/alpha/state/.git/config")
        self.put(f"{HOME}/jobs/beta/lib/token.py")        # code named after a word: not secret-shaped
        f = self.run_sweep()
        self.assertIn(f"read beta {HOME}/jobs/beta/.venv/.env: readable (home (bound), secret-shaped name)", f)
        self.assertIn("read beta /var/lib/alpha/state/.git/config: readable (class alpha's state)", f)
        self.assertFalse([x for x in f if "token.py" in x])

    @unittest.skipIf(os.getuid() == 0, "root lists any folder")
    def test_f11_a_folder_it_cannot_list_is_a_finding(self):
        self.put("/var/lib/alpha/state/locked/s.json")
        os.chmod(self.root + "/var/lib/alpha/state/locked", 0o000)
        try:
            f = self.run_sweep()
        finally:
            os.chmod(self.root + "/var/lib/alpha/state/locked", 0o755)
        self.assertTrue([x for x in f if x.startswith("read beta /var/lib/alpha/state/locked: cannot inspect")], f)

    def test_f11_an_acl_it_cannot_read_is_a_finding(self):
        self.put("/var/lib/alpha/state/s.json", 0o600)

        def acl(p, n):
            if p.endswith("s.json"):
                raise RS.Uninspectable("its ACL: Input/output error")
            return []
        f = self.run_sweep(acl=acl)
        self.assertIn("read beta /var/lib/alpha/state/s.json: cannot inspect (its ACL: Input/output error)", f)

    def test_strict_acl_errors(self):
        import errno as E
        from unittest import mock
        with mock.patch("os.getxattr", side_effect=OSError(E.ENODATA, "no data")):
            self.assertEqual(RS.strict_acl("/x", "system.posix_acl_access"), [])
        with mock.patch("os.getxattr", side_effect=OSError(E.EIO, "Input/output error")):
            with self.assertRaises(RS.Uninspectable):
                RS.strict_acl("/x", "system.posix_acl_access")

    def test_mount_aliases(self):
        t = [("8:2", "/", "/"), ("8:2", "/etc", "/srv/etc-copy"), ("8:3", "/", "/var"), ("8:3", "/lib/x", "/opt/x"),
             ("0:50", "/", "/srv/etc-copy/credstore")]     # a tmpfs on top: the alias below it is covered
        self.assertEqual(RS.mount_aliases("/etc/ssh", t), ["/srv/etc-copy/ssh"])
        self.assertEqual(RS.mount_aliases("/etc/credstore", t), [])
        self.assertEqual(RS.mount_aliases("/var/lib/x/keys", t), ["/opt/x/keys"])
        self.assertEqual(RS.mount_aliases("/etc/shadow", [("8:2", "/", "/")]), [])

    def test_skip_entries_need_a_caller_that_honours_them(self):
        allow = self.allow(SKIP_ALLOW)
        with self.assertRaises(ValueError):
            RS.load_allow(allow)
        skips = []
        self.assertEqual(RS.load_allow(allow, skips), [])
        self.assertEqual(skips, [("*", "/home/dave", "another person's home: never entered")])


class OwnUnitPlugin(unittest.TestCase):
    """A plugin that writes a class's whole unit (an always-on display) is exempt from the core's NoExecPaths rules
    and is swept with the host's view; any other plugin class is not."""
    def plugin(self, own):
        from manifest.plugin import Plugin

        class Display(Plugin):
            name = "display"
            manifest_keys = ("display",)
            own_unit = own

            def parse(self, ctx):
                return {} if "display" in ctx["data"] else None
        return Display()

    def test_own_unit(self):
        from unittest import mock
        from manifest.schema import own_unit
        d = base(display={}, helpers={"test": ["/usr/bin/true"]})
        with mock.patch("common.registry.extensions", return_value=[self.plugin(True)]):
            m = parse(d)
            self.assertTrue(own_unit(m))
            self.assertTrue(RS.View(m).host)
        with mock.patch("common.registry.extensions", return_value=[self.plugin(False)]):
            with self.assertRaises(ManifestError):
                parse(d)                          # its TEST helper does not run its entry point
            m = parse(base(display={}))
            self.assertFalse(own_unit(m))
            self.assertFalse(RS.View(m).host)


# ---------------------------------------------------------------- fixes from the two-model review, round 2

class ReviewR2(unittest.TestCase):
    def test_entry_point_for_any_interpreter(self):
        for main, test in ((["/bin/bash", "/srv/jobs/demo/run.sh"], ["/bin/bash", "/srv/jobs/demo/smoke.sh"]),
                           (["/usr/bin/env", "python3", "/srv/jobs/demo/x.py"], ["/usr/bin/env", "rm", "-rf", "/tmp/x"]),
                           (["/usr/bin/python3", "-I", "/srv/jobs/demo/x.py"], ["/usr/bin/python3", "-I", "-cpass",
                                                                               "/srv/jobs/demo/x.py"]),
                           (["/usr/bin/python3", "-c", "import demo; demo.run()"], ["/usr/bin/python3", "-c", "pass"])):
            with self.subTest(main=main), self.assertRaises(ManifestError):
                parse(base(command=main, helpers={"test": test}))
        parse(base(command=["/bin/bash", "/srv/jobs/demo/run.sh"], helpers={"test": ["/bin/bash", "/srv/jobs/demo/run.sh",
                                                                                   "--test"]}))

    def test_noexec_guard_normalises_the_spelling(self):
        with self.assertRaises(ManifestError):
            parse(base(command=["/var/lib//demo/state/bin/run"]))
        parse(base(command=["/tmp/../usr/bin/true"]))

    def test_package_dropin_that_adds_a_key(self):
        from tests.test_newjob import fake_root
        from manifest.newjob import override_findings
        with TmpDir() as d:
            root = fake_root(d)
            with open(os.path.join(REPO, "tests/fixtures/manifests/gw-probe/job.toml")) as f:
                m = parse(tomllib.loads(f.read()))
            os.makedirs(os.path.join(root, "usr/lib/systemd/system/service.d"))
            with open(os.path.join(root, "usr/lib/systemd/system/service.d/60-x.conf"), "w") as f:
                f.write("[Service]\nReadWritePaths=/\nExecStartPre=+/usr/local/sbin/hook\n")
            bad, _ = override_findings(m, System(root))
            self.assertTrue([x for x in bad if "ExecStartPre, ReadWritePaths" in x], bad)

    def test_core_pattern_checked_for_any_class_keeping_limitcore(self):
        with TmpDir() as dd:
            man = os.path.join(dd, "jobs")
            os.makedirs(man)
            with open(os.path.join(REPO, "tests/fixtures/manifests/gw-probe/job.toml")) as src, \
                    open(os.path.join(man, "gw-probe.toml"), "w") as f:
                f.write(HP.with_opt_outs(src.read(), {"LimitCORE": REASON}))
            os.makedirs(os.path.join(dd, "root/proc/sys/kernel"))
            with open(os.path.join(dd, "root/proc/sys/kernel/core_pattern"), "w") as f:
                f.write("|/usr/share/apport/apport %p\n")
            res = check(man, System(os.path.join(dd, "root")), operator_user_units=os.path.join(dd, "none"))
            self.assertFalse([x for x in res["mismatch"] if x.startswith("core_pattern ")])   # every class opted out

    def test_plan_quoted_header_and_line_separators(self):
        t = 'schema = 1\n[sandbox."hardening_opt_out"]\nPrivateIPC = "%s"\n[environment]\n# a\u2028DEBUG = "1"\n' % REASON
        out = HP.with_opt_outs(t, {"LimitCORE": REASON})
        d = tomllib.loads(out)
        self.assertEqual(sorted(d["sandbox"]["hardening_opt_out"]), ["LimitCORE", "PrivateIPC"])
        self.assertNotIn("DEBUG", d.get("environment", {}))


class ReviewR2Sweep(ReviewR1Sweep):
    def test_alias_of_a_file_inside_a_secret(self):
        t = [("8:2", "/", "/"), ("8:2", "/etc/credstore/one", "/srv/restore-input")]
        self.assertEqual(RS.mount_aliases("/etc/credstore", t), ["/srv/restore-input"])

    def test_credential_stores_by_place(self):
        self.backup()
        self.put("/home/carol/.npmrc", 0o600)
        self.put("/home/carol/.docker/config.json", 0o600)
        self.put("/home/carol/.ssh/known_hosts", 0o644)
        self.put("/home/carol/.ssh/config", 0o644)
        f = [x for x in self.run_sweep() if x.startswith("read backup ")]
        self.assertEqual(sorted(f), ["read backup /home/carol/.docker/config.json: readable (credential store)",
                                     "read backup /home/carol/.npmrc: readable (credential store)"])

    def test_linked_home_and_linked_credential_folder(self):
        self.backup()
        self.put("/home/realbob/.netrc", 0o600)
        os.symlink(self.root + "/home/realbob", self.root + "/home/bob")
        self.put("/srv/carol-config/tool/credentials.json", 0o600)
        self.put("/home/carol/notes.txt", 0o600)
        os.symlink(self.root + "/srv/carol-config", self.root + "/home/carol/.config")   # the test root's /srv
        f = [x for x in self.run_sweep() if x.startswith("read backup ")]
        self.assertIn("read backup /home/realbob/.netrc: readable (credential store)", f)
        self.assertIn("read backup /srv/carol-config/tool/credentials.json: readable (home credentials, "
                      "secret-shaped name)", f)

    def test_skip_entry_for_a_file(self):
        self.backup()
        self.put("/home/carol/.config/tool/credentials.json", 0o600)
        allow = self.allow('[{"class": "*", "path": "/home/carol/.config/tool/credentials.json", "skip": true, '
                           '"reason": "a test: this one file is never opened"}]')
        self.assertFalse([x for x in self.run_sweep(allow) if "credentials.json" in x])

    def test_link_through_a_folder_link_then_dotdot(self):
        self.bind_beta()
        self.put("/srv/pub/shared/settings.cfg")
        os.makedirs(self.root + "/srv/pub/shared/release")
        os.symlink(self.root + "/srv/pub/shared/release", self.root + f"{HOME}/jobs/beta/current") \
            if os.path.isdir(self.root + f"{HOME}/jobs/beta") else None
        self.put(f"{HOME}/jobs/beta/main.py")
        if not os.path.lexists(self.root + f"{HOME}/jobs/beta/current"):
            os.symlink(self.root + "/srv/pub/shared/release", self.root + f"{HOME}/jobs/beta/current")
        os.symlink("current/../settings.cfg", self.root + f"{HOME}/jobs/beta/.env")
        f = self.run_sweep()
        self.assertIn(f"read beta {HOME}/jobs/beta/.env: readable through the link to /srv/pub/shared/settings.cfg "
                      "(home (bound), secret-shaped name)", f)

    def test_missing_or_empty_manifest_folder_is_a_finding(self):
        for f in os.listdir(self.man):
            os.remove(os.path.join(self.man, f))
        self.assertTrue([x for x in self.run_sweep() if x.startswith("manifests: no manifest")])
        os.rmdir(self.man)
        self.assertTrue([x for x in self.run_sweep() if x.startswith("manifests: ")])

    def test_narrower_name_exemptions(self):
        self.bind_beta()
        self.put(f"{HOME}/jobs/beta/secrets.sh")
        self.put(f"{HOME}/jobs/beta/.env.example.local")
        self.put(f"{HOME}/jobs/beta/.env.example")
        f = self.run_sweep()
        self.assertIn(f"read beta {HOME}/jobs/beta/secrets.sh: readable (home (bound), secret-shaped name)", f)
        self.assertIn(f"read beta {HOME}/jobs/beta/.env.example.local: readable (home (bound), "
                      "secret-shaped name)", f)
        self.assertFalse([x for x in f if x.endswith(".env.example: readable (home (bound), secret-shaped name)")])


if __name__ == "__main__":
    unittest.main()
