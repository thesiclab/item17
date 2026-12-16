"""newjob: generated files, refusals, the operator-run apply script (simulated under a temp ROOT), --check."""

import os
import shutil
import subprocess
import unittest
from pathlib import Path

from common import config
from manifest import generate
from manifest.newjob import System, build, check, credential_findings, main, next_free_uid
from manifest.schema import ManifestError, ManifestIndex, load, load_dir, parse
from tests.helpers import EXAMPLES, ROOT as REPO, TmpDir

STUBS = ["getent", "systemctl", "systemd-sysusers", "systemd-tmpfiles", "passwd", "chown", "systemd-analyze",
         "userdel", "groupdel"]


def stub_env(d):
    stubs = os.path.join(d, "stubs")
    os.makedirs(stubs)
    log = os.path.join(d, "stub.log")
    for n in STUBS:
        with open(os.path.join(stubs, n), "w") as f:
            rc = 2 if n == "getent" else 0
            f.write(f'#!/bin/sh\necho "{n} $*" >> "{log}"\nexit {rc}\n')
        os.chmod(os.path.join(stubs, n), 0o755)
    return {"PATH": f"{stubs}:/usr/bin:/bin", "HOME": d, "LANG": "C.UTF-8", "ITEM17_SITE": os.environ["ITEM17_SITE"]}, log


def fake_root(d):
    root = os.path.join(d, "root")
    for p in ["etc/systemd/system", "etc/tbx/jobs", "etc/tbx/agentgateway"]:
        os.makedirs(os.path.join(root, p), exist_ok=True)
    for s in ["tbx-mint.service", "tbx-gate.service", "tbx-agw.service"]:
        open(os.path.join(root, "etc/systemd/system", s), "w").close()
    with open(os.path.join(root, "etc/tbx/stage1-signoff"), "w") as f:
        f.write("signed_off=test\n")
    with open(os.path.join(root, "etc/passwd"), "w") as f:
        f.write("root:x:0:0:root:/root:/bin/bash\noperator:x:1500:1500::/home/operator:/bin/bash\n")
    with open(os.path.join(root, "etc/group"), "w") as f:
        f.write("root:x:0:\npub-operator:x:900:\n")
    seal(root, ALL_CREDS)
    # the framework and site config install-core puts in place: the apply script regenerates the agentgateway config
    # with them
    os.makedirs(os.path.join(root, "usr/local/lib"))
    os.symlink(REPO, os.path.join(root, "usr/local/lib/tbx-fw"))
    shutil.copy(os.environ["ITEM17_SITE"], os.path.join(root, "etc/tbx/site.toml"))
    return root


ALL_CREDS = ["telegram-bot-token", "tracker-mcp-acme"]
STORE = "etc/credstore.encrypted/tbx-agw"
DROPIN = "etc/systemd/system/tbx-agw.service.d/10-credentials.conf"


def seal(root, names, load=None):
    """Fake sealed gateway credentials (empty files) and the installer's drop-in loading `load`
    (default: the same names)."""
    store = os.path.join(root, STORE)
    shutil.rmtree(store, ignore_errors=True)
    os.makedirs(store)
    for n in names:
        open(os.path.join(store, n), "w").close()
    os.makedirs(os.path.dirname(os.path.join(root, DROPIN)), exist_ok=True)
    with open(os.path.join(root, DROPIN), "w") as f:
        f.write("[Service]\n" + "".join(f"LoadCredentialEncrypted={n}:/{STORE}/{n}\n"
                                          for n in (names if load is None else load)))


class TestGenerate(unittest.TestCase):
    def setUp(self):
        self.ms = load_dir(EXAMPLES)

    def test_unit_has_plan_hardening(self):
        u = generate.service(self.ms["scores"])
        for line in ["User=job-scores", "PrivateNetwork=yes", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
                     "ProtectSystem=strict", "ProtectHome=tmpfs", "PrivateTmp=yes", "PrivateDevices=yes",
                     "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
                     "ProtectControlGroups=yes", "ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes",
                     "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "ProcSubset=pid",
                     "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "SystemCallFilter=@system-service",
                     "Environment=PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1", "OnFailure=tbx-notify-fail@%n.service",
                     "LoadCredential=run-token:/run/tbx-mint/mint.sock", "StateDirectory=scores/state",
                     "Environment=HOME=/var/lib/scores/home", "WorkingDirectory=/var/lib/scores/state",
                     "ReadWritePaths=/srv/pub/scores", "UMask=0027"]:
            self.assertIn(line + "\n", u, line)
        # the rest of systemd's hardening by default (this class drops nothing)
        for line in ["PrivateIPC=yes", "MemoryDenyWriteExecute=yes", "SystemCallFilter=~@privileged:EPERM @resources:EPERM",
                     "LimitCORE=0", "IPAddressDeny=any", "IPAddressAllow=127.0.0.0/8 ::1/128", "PrivateMounts=yes"]:
            self.assertIn(line + "\n", u, line)
        self.assertIn("AssertPathExists=/etc/tbx/stage1-signoff\n", u)
        self.assertIn("bridge/bridge.py -- /usr/bin/python3 -I /srv/jobs/scores/scores.py", u)

    def _lines(self, unit, key):
        return [x.split("=", 1)[1] for x in unit.splitlines() if x.startswith(key + "=")]

    def test_host_ipc_hidden_from_every_job_unit(self):
        """A private network does not stop filesystem sockets: the resolver's varlink socket and the system bus in /run
        are world-connectable, and a name lookup is a road out. Every job unit gets an empty read-only /run with only
        the framework's own folders bound back."""
        units = []
        for m in self.ms.values():
            for path, text in generate.files_for(m).items():
                if path.endswith(".service") and "/tbx-job-" in path and "[Service]\nType=exec" in text:
                    units.append((path, text))
        data = dict(self.ms["scores"].raw)
        data["sandbox"] = {"private_network": False, "ip_address_allow": ["149.154.160.0/20"]}
        units.append(("exception", generate.service(parse(data))))
        self.assertGreater(len(units), 4)
        allowed = {"/run/tbx-mint", "/run/tbx-gate", "-/run/tbx-alert", "-/run/systemd/journal/socket",
                   "-/run/systemd/journal/stdout", "-/run/systemd/journal/dev-log", "-/run/tbx-jread", "-/run/tbx-fwd",
                   "-/run/systemd/resolve/stub-resolv.conf", "-/run/systemd/resolve/resolv.conf"}
        for path, u in units:
            self.assertEqual(self._lines(u, "TemporaryFileSystem"), ["/run:ro"], path)
            ro = " ".join(self._lines(u, "BindReadOnlyPaths")).split()
            rw = " ".join(self._lines(u, "BindPaths")).split()
            self.assertIn("/run/tbx-mint", ro, path)    # the refresh socket's folder, never the socket file
            self.assertIn("/run/tbx-gate", ro, path)
            for b in ro + rw:
                if b.lstrip("-").startswith("/run/"):
                    self.assertTrue(b in allowed or b.startswith("/run/tbx-job-"), (path, b))
            self.assertNotIn("dbus", u, path)
            self.assertNotIn("io.systemd.Resolve", u, path)

    def test_service_class_gets_its_ingress_and_forward_folders_back(self):
        data = dict(self.ms["scores"].raw)
        data.pop("schedule", None)
        data["token"] = {"ttl_seconds": 900, "max_lifetime_seconds": 28800}
        data["service"] = {"heartbeat_sec": 60, "ingress": {"panel": "127.0.0.1:8090"}}
        data["sandbox"] = {"forward": {"mail": {"to": "mail.example.com:993", "allow": ["198.51.100.0/24"]}}}
        u = generate.service(parse(data))
        self.assertEqual(self._lines(u, "BindPaths"), ["/run/tbx-job-scores"])
        self.assertIn("-/run/tbx-fwd", " ".join(self._lines(u, "BindReadOnlyPaths")).split())
        self.assertEqual(self._lines(u, "TemporaryFileSystem"), ["/run:ro"])

    def test_resolv_conf_only_for_a_host_network_class(self):
        self.assertNotIn("resolv.conf", generate.service(self.ms["scores"]))
        data = dict(self.ms["scores"].raw)
        data["sandbox"] = {"private_network": False, "ip_address_allow": ["149.154.160.0/20"]}
        u = generate.service(parse(data))
        self.assertIn("-/run/systemd/resolve/stub-resolv.conf", u)
        self.assertNotIn("/run/systemd/resolve ", u + " ")   # the folder (with the varlink socket) stays hidden

    def test_jread_bound_only_for_a_class_that_reads_journals(self):
        self.assertNotIn("tbx-jread", generate.service(self.ms["scores"]))
        data = dict(self.ms["scores"].raw)
        data["io"] = dict(data.get("io", {}), journal_units=["tbx-job-scores.service"])
        self.assertIn("-/run/tbx-jread", generate.service(parse(data)))

    def test_timer_persistent(self):
        t = generate.timer(self.ms["scores"])
        self.assertIn("OnCalendar=*-*-* 07:10:00\n", t)
        self.assertIn("Persistent=true\n", t)

    def test_helper_unit_same_class(self):
        files = generate.files_for(self.ms["digest"])
        h = files["/etc/systemd/system/tbx-job-digest-recover.service"]
        self.assertIn("User=job-digest", h)
        self.assertIn("digest.py --recover", h)
        self.assertIn("LoadCredentialEncrypted=claude-token:/etc/credstore.encrypted/job-digest/claude-token", h)

    def test_exception_job_has_no_tcp_bridge(self):
        data = dict(load_dir(EXAMPLES)["scores"].raw)
        data["sandbox"] = {"private_network": False, "ip_address_allow": ["149.154.160.0/20"]}
        m = parse(data)
        u = generate.service(m)
        self.assertNotIn("bridge.py", u)
        self.assertNotIn("PrivateNetwork=yes", u)
        self.assertIn("IPAddressDeny=any\n", u)
        self.assertIn("IPAddressAllow=149.154.160.0/20\n", u)
        self.assertIn("TBX_GATE_SOCKET=", u)

    def test_sysusers_and_tmpfiles(self):
        s = generate.sysusers(self.ms["scores"])
        self.assertIn('u job-scores 20010:20010 "tbx job scores" /var/lib/scores/home /usr/sbin/nologin', s)
        self.assertIn("g pub-scores -", s)
        # systemd-sysusers refuses "u name uid:gid" unless the group exists ("please create GID n"):
        # the job's own group is declared first, same id.
        self.assertLess(s.index("g job-scores 20010\n"), s.index("u job-scores 20010:20010"))
        t = generate.tmpfiles(self.ms["scores"])
        self.assertIn("d /var/lib/scores/home 0755 root root -", t)
        self.assertIn("d /srv/pub/scores 2750 job-scores pub-scores -", t)

    def test_sysusers_real_tool(self):
        """Run the real systemd-sysusers against a scratch root (skipped where it cannot run unprivileged)."""
        import shutil
        import subprocess
        import tempfile
        tool = shutil.which("systemd-sysusers")
        if not tool:
            self.skipTest("systemd-sysusers not installed")
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "etc", "sysusers.d"))
            for name in ("passwd", "group"):
                with open(os.path.join(root, "etc", name), "w") as f:
                    f.write("root:x:0:0:root:/root:/bin/sh\n" if name == "passwd" else "root:x:0:\n")
            conf = os.path.join(root, "etc", "sysusers.d", "j.conf")
            with open(conf, "w") as f:
                f.write(generate.sysusers(self.ms["scores"]))
            r = subprocess.run([tool, f"--root={root}", conf], capture_output=True, text=True)
            if r.returncode != 0 and ("Permission denied" in r.stderr or "Operation not permitted" in r.stderr):
                self.skipTest("systemd-sysusers needs privileges here: " + r.stderr.strip()[:120])
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(root, "etc", "passwd")) as f:
                self.assertIn("job-scores:x:20010:20010:", f.read())

    def test_systemd_analyze_verify(self):
        if not shutil.which("systemd-analyze"):
            self.skipTest("no systemd-analyze")
        with TmpDir() as d:
            names = []
            for path, content in generate.files_for(self.ms["digest"]).items():
                if path.startswith("/etc/systemd/system/"):
                    n = os.path.basename(path)
                    with open(os.path.join(d, n), "w") as f:
                        f.write(content)
                    names.append("./" + n)
            r = subprocess.run(["systemd-analyze", "verify", "--man=no"] + names, cwd=d, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


class TestManifestValidation(unittest.TestCase):
    def base(self):
        return dict(load_dir(EXAMPLES)["scores"].raw)

    def test_refusals(self):
        cases = [
            ("uid", 1500), ("uid", 63614), ("class", "Bad_Name"), ("command", ["relative"]),
            ("command", ["/home/operator/jobs/x.py"]), ("unknown_key", 1),
            ("sandbox", {"bind_read_only": ["/home/operator/.claude/settings.json"]}),
            ("sandbox", {"bind_read_only": ["/etc/credstore.encrypted"]}),
            ("sandbox", {"bind_read_only": ["/srv/pub/../etc"]}),
            ("sandbox", {"bind_read_write": ["/srv/jobs/scores"]}),
            ("sandbox", {"private_network": False}),
            ("routes", {"telegram": {"chat_id": "-1", "verbs": ["setWebhook"]}}),
            ("routes", {"fetch": {"hosts": ["*.example.com"]}}),
            ("routes", {"bogus": {}}),
            ("credentials", {"raw": ["github-token"]}),
            ("environment", {"LD_PRELOAD": "/x.so"}),
            ("environment", {"ANTHROPIC_API_KEY": "x"}),
            ("token", {"ttl_seconds": 86400}),
        ]
        for k, v in cases:
            data = self.base()
            data[k] = v
            with self.assertRaises(ManifestError, msg=(k, v)):
                parse(data)

    def test_helper_named_shell_refused(self):
        """i17-job-<class>-shell.service is the transient unit of `jobctl shell`; a helper of that name would make the
        mint's index refuse to load, for every class."""
        data = self.base()
        data["helpers"] = {"shell": ["/usr/bin/python3", "-I", "/srv/jobs/scores/x.py"]}
        with self.assertRaisesRegex(ManifestError, "reserved"):
            parse(data)

    def test_load_dir_refuses_a_unit_two_classes_name(self):
        with TmpDir() as d:
            for cls, uid, helper in (("daily", 20100, "score-x"), ("daily-score", 20101, "x")):
                os.makedirs(os.path.join(d, cls))
                with open(os.path.join(d, cls, "job.toml"), "w") as f:
                    f.write(f'schema = 1\nclass = "{cls}"\nuid = {uid}\n'
                            f'command = ["/usr/bin/python3", "-I", "/srv/jobs/{cls}/a.py"]\n'
                            f'[helpers]\n{helper} = ["/usr/bin/python3", "-I", "/srv/jobs/{cls}/b.py"]\n')
            with self.assertRaisesRegex(ManifestError, "tbx-job-daily-score-x.service is named by both"):
                load_dir(d)


class TestReadEverythingCode(unittest.TestCase):
    """The backup class (read_everything: CAP_DAC_READ_SEARCH) runs only root-owned framework code, in every command
    its unit runs, judged by the program that actually executes."""
    FW = "/usr/local/lib/tbx-fw"

    def base(self, **kw):
        d = {"schema": 1, "class": "backup", "uid": 20002,
             "command": ["/usr/bin/python3", "-I", f"{self.FW}/backup/run.py"],
             "sandbox": {"private_network": False, "ip_address_allow": ["192.0.2.10/32"], "read_everything": True},
             "credentials": {"raw": ["restic"]}}
        d.update(kw)
        return d

    def test_framework_code_accepted(self):
        m = parse(self.base(helpers={"test": ["/usr/bin/python3", "-I", f"{self.FW}/backup/run.py", "--dry-run"]},
                            stop_post=[f"{self.FW}/backup/after.sh"]))
        self.assertTrue(m.read_everything)

    def test_other_code_refused(self):
        py = "/usr/bin/python3"
        cases = [
            # the stop hook runs in the same unit with the same capability (C11)
            {"stop_post": ["/srv/jobs/backup/stop.sh"]},
            {"stop_post": [py, "-I", "/srv/jobs/backup/stop.py"]},
            # the framework path only as a later argument: python runs the -c code or the module (C12)
            {"command": [py, "-c", "import os", f"{self.FW}/backup/run.py"]},
            {"command": [py, "-m", "evil", f"{self.FW}/backup/run.py"]},
            {"command": [py, f"{self.FW}/backup/run.py"]},
            {"command": [py, "-I", "-c", "x", f"{self.FW}/backup/run.py"]},
            # a lexical prefix with parent components (C12)
            {"command": [py, "-I", f"{self.FW}/../../../../srv/jobs/x.py"]},
            {"command": [f"{self.FW}/../../bin/sh", "-c", "x"]},
            {"helpers": {"test": [py, "-I", "/srv/jobs/backup/t.py"]}},
        ]
        for kw in cases:
            with self.assertRaises(ManifestError, msg=kw):
                parse(self.base(**kw))

    def test_unit_hides_every_password_database_copy(self):
        u = generate.service(parse(self.base()))
        line = next(x for x in u.splitlines() if x.startswith("InaccessiblePaths="))
        hidden = line.split("=", 1)[1].split()
        for p in ["/etc/shadow", "-/etc/gshadow", "-/etc/shadow-", "-/etc/gshadow-", "-/etc/security/opasswd",
                  "-/var/backups/shadow.bak", "-/var/backups/gshadow.bak", "/var/lib/tbx-mint/keys", "-/root"]:
            self.assertIn(p, hidden)
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH", u)

    def test_link_out_of_the_tree_refused(self):
        with TmpDir() as d:
            fw = os.path.join(d, "fw.d", "v1")
            os.makedirs(os.path.join(fw, "backup"))
            os.symlink(fw, os.path.join(d, "fw"))     # the framework folder is a link to the installed version
            open(os.path.join(fw, "backup", "run.py"), "w").close()
            os.symlink("/srv/jobs/backup/evil.py", os.path.join(fw, "backup", "evil.py"))
            from manifest import schema
            real = schema._v
            schema_v = lambda n: os.path.join(d, "fw") + "/" if n == "READ_EVERYTHING_CODE_PREFIX" else real(n)
            from unittest import mock
            with mock.patch.object(schema, "_v", schema_v):
                ok = os.path.join(d, "fw", "backup", "run.py")
                self.assertIsNone(schema._check_framework_code(["/usr/bin/python3", "-I", ok], "t"))
                with self.assertRaisesRegex(ManifestError, "framework code"):
                    schema._check_framework_code(["/usr/bin/python3", "-I", os.path.join(d, "fw", "backup", "evil.py")], "t")


class TestUnitInjection(unittest.TestCase):
    """review re-review: no manifest field may carry a newline into generated unit text."""

    def test_injected_newline_refused_everywhere(self):
        evil = "\nExecStartPost=+/bin/sh -c id"
        base = dict(load_dir(EXAMPLES)["scores"].raw)
        cases = [
            ("description", "ok" + evil),
            ("schedule", {"on_calendar": ["*-*-* 07:10:00" + evil]}),
            ("schedule", {"on_calendar": ["*-*-* 07:10:00\n"]}),  # trailing newline: `$` would accept it
            ("class", "scores\n"),
            ("command", ["/usr/bin/python3", "-I", "/srv/jobs/scores/scores.py" + evil]),
            ("environment", {"SCORES_MODE": "live" + evil}),
            ("helpers", {"recover": ["/usr/bin/python3", "x" + evil]}),
            ("sandbox", {"bind_read_only": ["/srv/pub/operator/x\n"]}),
            ("routes", {"telegram": {"chat_id": "-1001\n"}}),
            ("routes", {"fetch": {"hosts": ["scores.example.com\n"]}}),
        ]
        for k, v in cases:
            data = dict(base)
            data[k] = v
            with self.assertRaises(ManifestError, msg=(k, v)):
                parse(data)

    def test_fullmatch_without_the_control_char_guard(self):
        """Each regex check rejects a trailing newline on its own (fullmatch, not match + `$`)."""
        from manifest import schema
        for rx in (schema.CLASS_RE, schema.HELPER_RE, schema.TOPIC_ID_RE, schema.HOST_RE, schema.ONCAL_RE,
                   schema.ABS_PATH_RE):
            self.assertIsNone(rx.fullmatch("abc\n"), rx.pattern)
        src = open(schema.__file__).read()
        self.assertNotIn(".match(", src)

    def test_generated_unit_has_no_injected_directive(self):
        for m in load_dir(EXAMPLES).values():
            for content in generate.files_for(m).values():
                self.assertNotIn("ExecStartPost=", content)


class TestNewjob(unittest.TestCase):
    def test_build_and_refusals(self):
        with TmpDir() as d:
            root = fake_root(d)
            sysv = System(root)
            dest = build("scores", EXAMPLES, os.path.join(d, "out"), sysv)
            for p in ["payload/etc/systemd/system/tbx-job-scores.service", "payload/etc/systemd/system/tbx-job-scores.timer",
                      "payload/etc/sysusers.d/tbx-job-scores.conf", "payload/etc/tbx/jobs/scores.toml",
                      "payload/etc/tbx/gate/scores.json",
                      "SHA256SUMS", "apply-scores.sh"]:
                self.assertTrue(os.path.exists(os.path.join(dest, p)), p)
            with open(os.path.join(root, "etc/passwd"), "a") as f:
                f.write("job-scores:x:20010:20010::/var/lib/scores/home:/usr/sbin/nologin\n")
            with self.assertRaisesRegex(ManifestError, "user job-scores already exists"):
                build("scores", EXAMPLES, os.path.join(d, "out"), sysv)
            open(os.path.join(root, "etc/systemd/system/tbx-job-digest.service"), "w").close()
            with self.assertRaisesRegex(ManifestError, "already installed"):
                build("digest", EXAMPLES, os.path.join(d, "out"), sysv)
            with open(os.path.join(root, "etc/passwd"), "a") as f:
                f.write("someone:x:20001:20001::/:/bin/sh\n")
            with self.assertRaisesRegex(ManifestError, "uid 20001 already used by someone"):
                build("gw-probe", EXAMPLES, os.path.join(d, "out"), sysv)

    def test_bundle_manifest_loads_without_telegram_alias(self):
        with TmpDir() as d:
            root = fake_root(d)
            source = Path(d, "jobs", "scores", "job.toml")
            source.parent.mkdir(parents=True)
            text = Path(EXAMPLES, "scores", "job.toml").read_text(encoding="utf-8")
            text = text.replace('chat_id = "-1001234567890"\ntopic = 105', 'target = "daily-score"')
            # Dotted keys and inline tables must work just like an explicit route table.
            start = text.index("[routes.telegram]")
            end = text.index("\n\n", start)
            fields = ", ".join(text[start:end].splitlines()[1:])
            text = text[:start].replace("\n[", f'\nroutes.telegram = {{ {fields} }}\n\n[', 1) + text[end:]
            source.write_text(text, encoding="utf-8")
            site_text = Path(os.environ["ITEM17_SITE"]).read_text(encoding="utf-8")
            site_text = site_text.replace('daily-score = { chat_id = "-1001234567890", topic = 101 }',
                                          'daily-score = { chat_id = -1001234567890 }')
            with config.using(config.loads(site_text)):
                grant = load(source).tctx()["telegram"]
                self.assertEqual(grant["topic"], 0)
                bundle = build("scores", str(source.parent.parent), os.path.join(d, "out"), System(root))
                installed_dir = os.path.join(bundle, "payload/etc/tbx/jobs")
                shutil.copytree(installed_dir, os.path.join(root, "etc/tbx/jobs"), dirs_exist_ok=True)
                res = check(str(source.parent.parent), System(root))
                self.assertNotIn(f"scores: installed manifest differs from {source}", res["mismatch"])
            without_targets = config.loads(site_text.split("[telegram.targets]", 1)[0])
            with config.using(without_targets):
                installed = ManifestIndex.from_dir(installed_dir).by_class["scores"]
                self.assertEqual(installed.tctx()["telegram"], grant)

    def test_skeleton_next_uid(self):
        with TmpDir() as d:
            root = fake_root(d)
            jobs = os.path.join(d, "jobs")
            shutil.copytree(EXAMPLES, jobs)
            rc = main(["newclass", "--jobs-dir", jobs, "--root", root])
            self.assertEqual(rc, 2)
            ms = load_dir(jobs)
            self.assertEqual(ms["newclass"].uid, next_free_uid(System(root), {k: v for k, v in ms.items() if k != "newclass"}))
            self.assertNotIn(ms["newclass"].uid, {m.uid for k, m in ms.items() if k != "newclass"})

    def test_apply_script_shellcheck_and_simulation(self):
        with TmpDir() as d:
            root = fake_root(d)
            dest = build("scores", EXAMPLES, os.path.join(d, "out"), System(root))
            script = os.path.join(dest, "apply-scores.sh")
            subprocess.run(["bash", "-n", script], check=True)
            if shutil.which("shellcheck"):
                r = subprocess.run(["shellcheck", script], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout)
            env, log = stub_env(d)
            # "n" answers: nothing written
            r = subprocess.run(["bash", script], input="n\n", env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("Go ahead? [y/N]", r.stdout)
            self.assertIn("nothing changed", r.stdout)
            self.assertFalse(os.path.exists(os.path.join(root, "etc/systemd/system/tbx-job-scores.service")))
            # --yes refused outside simulation
            r = subprocess.run(["bash", script, "--yes"], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            # simulated apply
            before = set(os.listdir(d))
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("undo: sudo bash", r.stdout)
            self.assertEqual(set(os.listdir(d)), before)
            with open(os.path.join(root, "etc/systemd/system/tbx-job-scores.service")) as f:
                self.assertIn("PrivateNetwork=yes", f.read())
            with open(log) as f:
                calls = f.read()
            self.assertIn(f"systemd-sysusers --root={root} {root}/etc/sysusers.d/tbx-job-scores.conf", calls)
            # nothing on the running system: the service manager, accounts and passwords are only printed
            for c in calls.splitlines():
                self.assertFalse(c.startswith(("systemctl", "passwd", "userdel", "groupdel")), c)
            self.assertIn("SIM (not run): systemctl daemon-reload", r.stdout)
            test_line = "SIM (not run): systemctl start --wait tbx-job-scores.service"
            self.assertIn(test_line, r.stdout)
            self.assertLess(r.stdout.index(test_line), r.stdout.index("SIM (not run): systemctl enable --now tbx-job-scores.timer"))
            # the agentgateway config is regenerated from the installed manifests, never shipped
            self.assertFalse(os.path.exists(os.path.join(dest, "payload/etc/tbx/agentgateway/config.yaml")))
            with open(os.path.join(root, "etc/tbx/agentgateway/config.yaml")) as f:
                self.assertIn("job/scores", f.read())
            undo = [x for x in os.listdir(os.path.join(root, "usr/local/lib/tbx-fw-install")) if x.startswith("undo-job-scores")]
            self.assertEqual(len(undo), 1)
            undo = os.path.join(root, "usr/local/lib/tbx-fw-install", undo[0])
            subprocess.run(["bash", "-n", undo], check=True)
            if shutil.which("shellcheck"):
                r = subprocess.run(["shellcheck", undo], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout)
            # the undo, simulated: nothing live, and the config regenerated from the manifests that remain (a class
            # installed after this one keeps its routes; an old copy moved back would drop them)
            other = load_dir(EXAMPLES)["digest"]
            shutil.copy(other.source, os.path.join(root, "etc/tbx/jobs/digest.toml"))
            os.remove(os.path.join(root, "etc/tbx/jobs/scores.toml"))
            open(log, "w").close()
            r = subprocess.run(["bash", undo], env={**env, "SIMULATE": "1", "ROOT": root}, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("SIM (not run): systemctl disable --now tbx-job-scores.timer", r.stdout)
            self.assertIn("SIM (not run): userdel job-scores", r.stdout)
            with open(log) as f:
                for c in f.read().splitlines():
                    self.assertFalse(c.startswith(("systemctl", "passwd", "userdel", "groupdel")), c)
            self.assertFalse(os.path.exists(os.path.join(root, "etc/systemd/system/tbx-job-scores.service")))
            with open(os.path.join(root, "etc/tbx/agentgateway/config.yaml")) as f:
                cfg = f.read()
            self.assertIn("job/digest", cfg)
            self.assertNotIn("job/scores", cfg)
            self.assertEqual([x for x in os.listdir(os.path.join(root, "etc/tbx/agentgateway")) if "before" in x], [])
            # a failing TEST: nothing enabled, the script fails
            shutil.rmtree(root)
            root = fake_root(d)
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root, "SIM_TEST_RC": "4"},
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("the TEST run of tbx-job-scores.service exited 4", r.stderr)
            self.assertNotIn("enable --now", r.stdout)
            shutil.rmtree(root)
            root = fake_root(d)
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            # a second run refuses (unit now installed): nothing changes
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("already installed", r.stdout)
            # no stage-1 sign-off (nft negative test never passed): refused, nothing written
            shutil.rmtree(root)
            root = fake_root(d)
            os.remove(os.path.join(root, "etc/tbx/stage1-signoff"))
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("install-core is not signed off", r.stdout)
            self.assertFalse(os.path.exists(os.path.join(root, "etc/systemd/system/tbx-job-scores.service")))
            # tampered payload refused
            shutil.rmtree(root)
            root = fake_root(d)
            with open(os.path.join(dest, "payload/etc/systemd/system/tbx-job-scores.service"), "a") as f:
                f.write("ExecStartPre=+/bin/sh -c evil\n")
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("payload changed", r.stdout)

    def test_refuses_job_whose_gateway_credential_is_not_sealed(self):
        """agentgateway v1.7.0 does not start when a route's key file is missing: newjob refuses at
        check time, before writing anything, and names the route, class and credential."""
        only = {"scores": load_dir(EXAMPLES)["scores"]}
        with TmpDir() as d:
            jobs = os.path.join(d, "jobs")
            os.makedirs(os.path.join(jobs, "scores"))
            shutil.copy(only["scores"].source, os.path.join(jobs, "scores", "job.toml"))
            root = fake_root(d)
            out = os.path.join(d, "out")
            seal(root, ["tracker-mcp-acme"])  # no telegram-bot-token
            with self.assertRaisesRegex(ManifestError, "route telegram of class scores needs gateway credential "
                                                       "telegram-bot-token, not sealed"):
                build("scores", jobs, out, System(root))
            self.assertFalse(os.path.exists(out), "nothing may be written on refusal")
            # the CLI says so and exits 1, still writing nothing
            self.assertEqual(main(["scores", "--jobs-dir", jobs, "--root", root, "--out", out]), 1)
            self.assertFalse(os.path.exists(out))
            # sealed but the drop-in does not load it (sealed after install-core ran): also refused
            seal(root, ["telegram-bot-token"], load=[])
            with self.assertRaisesRegex(ManifestError, "telegram-bot-token: sealed but not loaded by tbx-agw"):
                build("scores", jobs, out, System(root))
            self.assertFalse(os.path.exists(out))
            # sealed and loaded: builds
            seal(root, ["telegram-bot-token"])
            self.assertTrue(os.path.isdir(build("scores", jobs, out, System(root))))

    def test_credential_check_covers_every_manifest_in_the_config(self):
        """The agentgateway config newjob installs is generated from every manifest in the jobs dir, so a
        missing credential of ANOTHER class there also takes the gateway down: refused, naming that class."""
        with TmpDir() as d:
            root = fake_root(d)
            seal(root, ["telegram-bot-token"])
            with self.assertRaisesRegex(ManifestError, "class digest needs gateway credential tracker-mcp-acme"):
                build("scores", EXAMPLES, os.path.join(d, "out"), System(root))

    def test_credstore_not_visible_falls_back_to_the_dropin(self):
        """As the operator, /etc/credstore.encrypted is root 0700: lstat gives EACCES. Then the world-readable
        drop-in decides; without it newjob cannot verify and refuses."""
        with TmpDir() as d:
            root = fake_root(d)
            parent = os.path.join(root, "etc/credstore.encrypted")
            os.chmod(parent, 0)
            try:
                if os.access(parent, os.X_OK):
                    self.skipTest("running as root")
                ok, problems, _ = credential_findings(load_dir(EXAMPLES), System(root))
                self.assertEqual(problems, [])
                self.assertTrue(any("not visible without root" in x for x in ok))
                with open(os.path.join(root, DROPIN), "w") as f:
                    f.write("[Service]\nLoadCredentialEncrypted=telegram-bot-token:/x\n")
                _, problems, _ = credential_findings(load_dir(EXAMPLES), System(root))
                self.assertTrue(any("tracker-mcp-acme: not loaded by tbx-agw" in x for x in problems), problems)
                os.chmod(os.path.join(root, DROPIN), 0)
                _, problems, _ = credential_findings(load_dir(EXAMPLES), System(root))
                self.assertTrue(any("cannot verify it is sealed" in x for x in problems), problems)
            finally:
                os.chmod(parent, 0o755)

    def test_credential_check_never_opens_the_sealed_file(self):
        with TmpDir() as d:
            root = fake_root(d)
            f = os.path.join(root, STORE, "telegram-bot-token")
            os.chmod(f, 0)  # unreadable: an open() would raise; lstat does not
            ok, problems, _ = credential_findings(load_dir(EXAMPLES), System(root))
            self.assertEqual(problems, [])
            self.assertTrue(any("telegram-bot-token sealed and loaded" in x for x in ok))

    def test_apply_script_refuses_missing_credential_before_writing(self):
        with TmpDir() as d:
            root = fake_root(d)
            dest = build("scores", EXAMPLES, os.path.join(d, "out"), System(root))
            script = os.path.join(dest, "apply-scores.sh")
            with open(script) as f:
                self.assertIn("AGW_CREDS=(telegram-bot-token tracker-mcp-acme)", f.read())
            env, log = stub_env(d)
            os.remove(os.path.join(root, STORE, "telegram-bot-token"))  # gone after the build
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("gateway credential telegram-bot-token not sealed", r.stdout)
            self.assertIn("nothing changed", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(root, "etc/systemd/system/tbx-job-scores.service")))
            self.assertFalse(os.path.exists(os.path.join(root, "usr/local/lib/tbx-fw-install")))
            # sealed again but not in the drop-in: refused too
            seal(root, ALL_CREDS, load=["tracker-mcp-acme"])
            r = subprocess.run(["bash", script, "--yes"], env={**env, "SIMULATE": "1", "ROOT": root},
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("gateway credential telegram-bot-token not loaded by tbx-agw", r.stdout)
            self.assertFalse(os.path.exists(os.path.join(root, "etc/systemd/system/tbx-job-scores.service")))

    def test_check_reports_unsealed_credential(self):
        with TmpDir() as d:
            root = fake_root(d)
            self.install_into(root, "scores")
            res = check(os.path.join(root, "etc/tbx/jobs"), System(root))
            self.assertEqual(res["mismatch"], [])
            self.assertTrue(any("telegram-bot-token sealed and loaded" in x for x in res["ok"]))
            os.remove(os.path.join(root, STORE, "telegram-bot-token"))
            res = check(os.path.join(root, "etc/tbx/jobs"), System(root))
            self.assertTrue(any("route telegram of class scores needs gateway credential telegram-bot-token, "
                                "not sealed" in x for x in res["mismatch"]), res["mismatch"])
            self.assertEqual(main(["--check", "--root", root, "--manifests", "/etc/tbx/jobs"]), 1)

    def install_into(self, root, cls):
        m = load_dir(EXAMPLES)[cls]
        for path, content in generate.files_for(m).items():
            fp = os.path.join(root, path.lstrip("/"))
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w") as f:
                f.write(content)
        shutil.copy(m.source, os.path.join(root, "etc/tbx/jobs", f"{cls}.toml"))
        with open(os.path.join(root, "etc/passwd"), "a") as f:
            f.write(f"job-{cls}:x:{m.uid}:{m.uid}::/var/lib/{cls}/home:/usr/sbin/nologin\n")
        if m.reads_pub:
            with open(os.path.join(root, "etc/group")) as f:
                g = f.read()
            g = g.replace("pub-operator:x:900:", f"pub-operator:x:900:job-{cls}")
            with open(os.path.join(root, "etc/group"), "w") as f:
                f.write(g)
        for c in m.raw_credentials:
            store = os.path.join(root, f"etc/credstore.encrypted/job-{cls}")
            os.makedirs(store, exist_ok=True)
            open(os.path.join(store, c), "w").close()
        os.makedirs(os.path.join(root, f"var/lib/{cls}/home"), exist_ok=True)
        os.makedirs(os.path.join(root, f"var/lib/{cls}/state"), exist_ok=True)

    def test_check(self):
        with TmpDir() as d:
            root = fake_root(d)
            for c in ("scores", "digest", "gw-probe"):
                self.install_into(root, c)
            sysv = System(root)
            res = check(os.path.join(root, "etc/tbx/jobs"), sysv)
            self.assertEqual(res["mismatch"], [])
            self.assertTrue(any("no config growth" in x for x in res["ok"]))
            # drift: edited unit, planted CLAUDE.md, unknown block user, operator user unit running a job
            u = os.path.join(root, "etc/systemd/system/tbx-job-scores.service")
            with open(u, "a") as f:
                f.write("Environment=CLAUDE_CONFIG_DIR=/tmp/x\n")
            open(os.path.join(root, "var/lib/digest/state/CLAUDE.md"), "w").close()
            os.makedirs(os.path.join(root, "var/lib/digest/state/.claude"))
            with open(os.path.join(root, "etc/passwd"), "a") as f:
                f.write("job-rogue:x:20999:20999::/:/usr/sbin/nologin\n")
            ud = os.path.join(root, "home/operator/.config/systemd/user")
            os.makedirs(ud)
            with open(os.path.join(ud, "old-scores.service"), "w") as f:
                f.write("[Service]\nExecStart=/usr/bin/python3 /srv/jobs/scores/scores.py\n")
            res = check(os.path.join(root, "etc/tbx/jobs"), sysv)
            joined = "\n".join(res["mismatch"])
            self.assertIn("tbx-job-scores.service differs", joined)
            self.assertIn("config growth under /var/lib/digest/state", joined)
            self.assertIn("job-rogue", joined)
            self.assertIn("operator user unit file old-scores.service", joined)
            # unreadable -> reported as not visible, not as ok
            os.chmod(u, 0)
            try:
                if os.access(u, os.R_OK):
                    self.skipTest("running as root")
                res = check(os.path.join(root, "etc/tbx/jobs"), sysv)
                self.assertTrue(any("tbx-job-scores.service (permission)" in x for x in res["not_visible"]))
            finally:
                os.chmod(u, 0o644)

    def test_check_reports_what_changes_a_unit_beyond_its_file(self):
        """The base unit can match byte for byte while a drop-in (its own, a prefix one, a type-wide one) or a unit
        file of the same name earlier in systemd's search path changes it: each is drift."""
        with TmpDir() as d:
            root = fake_root(d)
            self.install_into(root, "scores")
            sysv = System(root)
            self.assertEqual(check(os.path.join(root, "etc/tbx/jobs"), sysv)["mismatch"], [])
            planted = {
                "etc/systemd/system/tbx-job-scores.service.d/override.conf": "drop-in /etc/systemd/system/tbx-job-scores.service.d/override.conf changes tbx-job-scores.service",
                "run/systemd/system/tbx-job-scores.service.d/net.conf": "drop-in /run/systemd/system/tbx-job-scores.service.d/net.conf",
                "etc/systemd/system/tbx-job-.service.d/x.conf": "drop-in /etc/systemd/system/tbx-job-.service.d/x.conf",
                "run/systemd/system.control/tbx-job-scores.service.d/50-PrivateNetwork.conf": "system.control/tbx-job-scores.service.d/50-PrivateNetwork.conf",
                "etc/systemd/system/timer.d/y.conf": "drop-in /etc/systemd/system/timer.d/y.conf changes tbx-job-scores.timer",
                "run/systemd/transient/tbx-job-scores.service": "/run/systemd/transient/tbx-job-scores.service replaces the installed",
            }
            for path, want in planted.items():
                fp = os.path.join(root, path)
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "w") as f:
                    f.write("[Service]\nPrivateNetwork=no\n")
                joined = "\n".join(check(os.path.join(root, "etc/tbx/jobs"), sysv)["mismatch"])
                self.assertIn(want, joined)
            # a distribution's type-wide drop-in under /usr/lib is the package's, not drift
            shutil.rmtree(os.path.join(root, "etc/systemd/system/timer.d"))
            fp = os.path.join(root, "usr/lib/systemd/system/service.d/10-timeout-abort.conf")
            os.makedirs(os.path.dirname(fp))
            open(fp, "w").close()
            self.assertNotIn("10-timeout-abort", "\n".join(check(os.path.join(root, "etc/tbx/jobs"), sysv)["mismatch"]))

    def test_check_reports_extra_memberships_and_unsealed_raw_credentials(self):
        with TmpDir() as d:
            root = fake_root(d)
            self.install_into(root, "digest")
            sysv = System(root)
            self.assertEqual(check(os.path.join(root, "etc/tbx/jobs"), sysv)["mismatch"], [])
            # a membership the manifest does not grant (a reads_pub removed: systemd-sysusers never takes it away)
            with open(os.path.join(root, "etc/group"), "a") as f:
                f.write("pub-old:x:901:job-digest\njob-digest:x:20020:\n")
            res = check(os.path.join(root, "etc/tbx/jobs"), sysv)
            self.assertEqual(res["mismatch"], ["digest: job-digest is a member of pub-old, which the manifest does not grant"])
            # the raw credential its units load, not sealed: the unit would never start
            os.remove(os.path.join(root, "etc/credstore.encrypted/job-digest/claude-token"))
            res = check(os.path.join(root, "etc/tbx/jobs"), sysv)
            self.assertIn("digest: class credential claude-token not sealed in /etc/credstore.encrypted/job-digest/",
                          "\n".join(res["mismatch"]))

    def test_long_running_class_is_enabled_by_the_apply_script(self):
        """Every generated unit with an [Install] section is enabled, not only timers: a [service] class's own unit."""
        with TmpDir() as d:
            root = fake_root(d)
            jobs = os.path.join(d, "jobs")
            os.makedirs(os.path.join(jobs, "bot"))
            with open(os.path.join(jobs, "bot", "job.toml"), "w") as f:
                f.write('schema = 1\nclass = "bot"\nuid = 20040\ncommand = ["/usr/bin/python3", "-I", "/srv/jobs/bot/bot.py"]\n\n'
                        "[service]\nrestart_sec = 30\nheartbeat_sec = 300\nstop_timeout_sec = 30\nrecycle_grace_sec = 30\n\n"
                        '[sandbox]\nbind_read_only = ["/srv/jobs/bot"]\n\n[routes.fetch]\nhosts = ["status.example.com"]\n')
            dest = build("bot", jobs, os.path.join(d, "out"), System(root))
            env, _log = stub_env(d)
            r = subprocess.run(["bash", os.path.join(dest, "apply-bot.sh"), "--yes"],
                               env={**env, "SIMULATE": "1", "ROOT": root}, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("SIM (not run): systemctl enable --now tbx-job-bot.service", r.stdout)
            self.assertNotIn("start --wait", r.stdout)

    def test_retired_uid_is_skipped_and_refused(self):
        with TmpDir() as d:
            root = fake_root(d)
            with open(os.path.join(root, "etc/tbx/retired-uids"), "w") as f:
                f.write("20010 oldclass 20261101T000000\n")
            sysv = System(root)
            self.assertNotEqual(next_free_uid(sysv, {}), 20010)
            with self.assertRaisesRegex(ManifestError, "uid 20010 was class oldclass's"):
                build("scores", EXAMPLES, os.path.join(d, "out"), sysv)

    def test_check_cli_exit_codes(self):
        with TmpDir() as d:
            root = fake_root(d)
            self.install_into(root, "scores")
            self.assertEqual(main(["--check", "--root", root, "--manifests", "/etc/tbx/jobs"]), 0)
            os.remove(os.path.join(root, "etc/systemd/system/tbx-job-scores.timer"))
            self.assertEqual(main(["--check", "--root", root, "--manifests", "/etc/tbx/jobs"]), 1)

    def test_check_real_system_readonly(self):
        """With no installed manifests: runs unprivileged, reports, changes nothing. An empty root of its own, never
        the box's passwd and group (real NSS) or its files."""
        with TmpDir() as d:
            os.makedirs(os.path.join(d, "etc"))
            for n in ("passwd", "group"):
                open(os.path.join(d, "etc", n), "w").close()
            res = check(os.path.join(d, "nonexistent/jobs"), System(d))
        self.assertIsInstance(res["ok"], list)


if __name__ == "__main__":
    unittest.main()
