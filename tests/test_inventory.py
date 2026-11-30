"""item17 inventory on a planted tree: an operator with three user-unit jobs (a fetch, a
secret reader, a writer), a root unit and a cron line that run the operator's code, a distribution unit enabled by a
link, an OnFailure= handler, planted credentials. The report and the drafts must match the hand-written expected file
(tests/fixtures/inventory/expected.json), and no credential file is ever opened (Host.opened, and strace when it is
installed). Also the vault-call logger (inventory/vault_log.py): names only."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

from common import config
from inventory import inventory as inv
from inventory import vault_log
from tests import GENERIC_SITE
from tests.helpers import ROOT

EXPECTED = os.path.join(ROOT, "tests", "fixtures", "inventory", "expected.json")
HOME = "home/operator"
UD = f"{HOME}/.config/systemd/user"

FILES = {
    # 1. a fetch job: timer + service + script naming one host
    f"{UD}/feed.timer": "[Unit]\nDescription=feed\n\n[Timer]\nOnCalendar=*-*-* 06:00:00\nPersistent=true\n\n"
                        "[Install]\nWantedBy=timers.target\n",
    f"{UD}/feed.service": "[Unit]\nOnFailure=notify@%n.service\n\n[Service]\nType=oneshot\n"
                          "ExecStart=/usr/bin/python3 -I %h/jobs/feed/feed.py\n",
    f"{HOME}/jobs/feed/feed.py": "import urllib.request\nURL = 'https://feeds.example.org/rss.xml'\n"
                                 "print(urllib.request.urlopen(URL).read()[:10])\n",
    # 2. a secret reader: vault CLI in the code, an EnvironmentFile, a login file and a credential file named
    f"{UD}/secrets.timer": "[Timer]\nOnCalendar=hourly\n\n[Install]\nWantedBy=timers.target\n",
    f"{UD}/secrets.service": "[Unit]\nOnFailure=notify@%n.service\n\n[Service]\nType=oneshot\n"
                             "EnvironmentFile=-%h/.config/secrets/api.env\nEnvironment=MODE=quiet \"LEVEL=2\"\n"
                             "WorkingDirectory=%h/jobs/secrets\nExecStart=/usr/bin/python3 %h/jobs/secrets/run.py\n",
    f"{HOME}/jobs/secrets/run.py": "import subprocess\nimport helper\nimport token_store\n"
                                   "tok = subprocess.run(['pass-cli', 'item', 'view', 'pass://demo/demo-api/token'], capture_output=True)\n"
                                   "KUBE = '~/.kube/config'\nCRED = '~/.config/demo/credentials.json'\n",
    f"{HOME}/jobs/secrets/helper.py": "API = 'https://api.example.net/v1'\n",
    f"{HOME}/jobs/secrets/token_store.py": "SECRET = 'not-a-real-value'\n",
    f"{HOME}/.config/secrets/api.env": "API_TOKEN=planted-value-never-read\n",
    f"{HOME}/.config/demo/credentials.json": "{\"token\": \"planted\"}\n",
    f"{HOME}/.ssh/id_ed25519": "planted\n",
    f"{HOME}/.config/proton-pass/session": "planted\n",
    f"{HOME}/.kube/config": "planted\n",
    # 3. a writer started by a path unit
    f"{UD}/writer.path": "[Path]\nPathChanged=%h/inbox/new.txt\n\n[Install]\nWantedBy=paths.target\n",
    f"{UD}/writer.service": "[Service]\nType=oneshot\nExecStart=/bin/bash %h/jobs/writer/write.sh\n"
                            "ReadWritePaths=%h/out\n",
    f"{HOME}/jobs/writer/write.sh": "#!/bin/bash\nset -eu\ncp \"$HOME/inbox/new.txt\" \"$HOME/out/\"\n",
    # the failure handler (a template named in OnFailure=)
    f"{UD}/notify@.service": "[Service]\nType=oneshot\nExecStart=%h/bin/notify.sh %i\n",
    # a root unit and a cron line running the operator's code; one root unit that does not
    "etc/systemd/system/notes-sync.service": "[Service]\nUser=operator\nExecStart=/home/operator/bin/notes-sync.sh\n",
    "etc/systemd/system/other.service": "[Service]\nExecStart=/usr/bin/true\n",
    "etc/systemd/system/i17-gate.service": "[Service]\nUser=operator\nExecStart=/home/operator/x\n",
    "etc/cron.d/operator-cron": "SHELL=/bin/sh\n# notes\n15 3 * * * operator /home/operator/bin/backup-notes.sh\n"
                                "0 4 * * * root /usr/sbin/logrotate /etc/logrotate.conf\n",
    "etc/crontab": "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
    f"{HOME}/bin/notes-sync.sh": "#!/bin/sh\necho sync\n",
    f"{HOME}/bin/backup-notes.sh": "#!/bin/sh\necho backup\n",
    f"{HOME}/bin/notify.sh": "#!/bin/sh\necho notify\n",
    "usr/lib/systemd/user/pipewire.service": "[Service]\nExecStart=/usr/bin/pipewire\n",
}
LINKS = {
    f"{UD}/timers.target.wants/feed.timer": "../feed.timer",
    f"{UD}/timers.target.wants/secrets.timer": "../secrets.timer",
    f"{UD}/paths.target.wants/writer.path": "../writer.path",
    f"{UD}/default.target.wants/pipewire.service": "/usr/lib/systemd/user/pipewire.service",
}
SECRET_LOG = ("2026-01-01T00:00:00Z\tpass-cli\tsecrets.service\tpython3\tdemo-api/token\n"
              "2026-01-01T00:01:00Z\tpass-cli\tsession-3.scope\tbash\tdemo-api/token\n"
              "2026-01-01T00:02:00Z\tpass-cli\tgone.service\tpython3\told-item\n")
EGRESS_LOG = "feed.service feeds.example.org\n{\"unit\": \"gone.service\", \"host\": \"old.example.com\"}\n"


def plant(root: str) -> None:
    for rel, text in FILES.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    for rel, target in LINKS.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(target, p)


class Planted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="i17-inv-")
        plant(cls.root)
        cls.site = config.load(GENERIC_SITE)
        cls.host = inv.Host(cls.root, euid=1000)
        with open(EXPECTED) as f:
            cls.exp = json.load(f)
        with config.using(cls.site):
            cls.rep = inv.scan(cls.site, None, cls.host, SECRET_LOG, EGRESS_LOG, now=0)
            cls.text = inv.render(cls.rep, cls.site)
            cls.drafts = inv.drafts(cls.rep, cls.site)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_jobs_match_the_expected_file(self):
        got = {j.name: j for j in self.rep.jobs}
        for name, want in self.exp["jobs"].items():
            self.assertIn(name, got, sorted(got))
            for k, v in want.items():
                self.assertEqual(getattr(got[name], k), v, f"{name}.{k}")
        cands = sorted(j.name for j in self.rep.by_category("job"))
        self.assertEqual(cands, sorted(n for n, w in self.exp["jobs"].items() if w["category"] == "job"))

    def test_no_false_findings(self):
        names = {j.name for j in self.rep.jobs}
        for n in ("other.service", "i17-gate.service", "feed.service", "secrets.service", "writer.service"):
            self.assertNotIn(n, names)       # not the operator's / the framework's own / claimed by its timer
        self.assertFalse(any("logrotate" in " ".join(j.exec_start) for j in self.rep.jobs))
        self.assertEqual(self.rep.unmatched_vault, ["gone.service: old-item (pass-cli)"])   # the session line is no finding
        self.assertEqual(self.rep.unmatched_egress, ["gone.service: old.example.com"])

    def test_drafts_match_and_parse(self):
        from manifest.schema import parse
        self.assertEqual(sorted(self.drafts), sorted(self.exp["drafts"]))
        for name, lines in self.exp["drafts"].items():
            for line in lines:
                self.assertIn(line, self.drafts[name], name)
            with config.using(self.site):
                m = parse(tomllib.loads(self.drafts[name]), source=name)
            self.assertEqual(m.job_class, name)

    def test_never_opens_a_credential(self):
        opened = set(self.host.opened)
        for rel in self.exp["never_opened"]:
            self.assertNotIn(f"/{HOME}/{rel}", opened)
        self.assertNotIn(f"/{HOME}/jobs/secrets/token_store.py", opened)
        self.assertTrue(any("token_store.py: not opened (a credential-like name)" in r for r in self.rep.refused))
        self.assertIn(f"/{HOME}/jobs/secrets/helper.py", opened)       # a local import is read
        self.assertNotIn("planted", self.text)
        self.assertNotIn("not-a-real-value", self.text)

    def test_login_files_and_report(self):
        self.assertEqual([p for p, _ in self.rep.login_files], self.exp["login_files"])
        self.assertIn("- job candidates: 5", self.text)
        self.assertIn("| `secrets.timer` | user | OnCalendar=hourly |", self.text)
        self.assertIn("environment names: `LEVEL`, `MODE`", self.text)
        self.assertIn("api.env\"] (not opened)", self.drafts["secrets"])
        js = json.loads(inv.to_json(self.rep))
        self.assertEqual(len(js["jobs"]), len(self.rep.jobs))

    def test_host_read_rule(self):
        for rel in (".config/proton-pass/session", ".ssh/id_ed25519", ".config/secrets/api.env", ".kube/config"):
            with self.assertRaises(inv.ReadRefused):
                self.host.read(f"/{HOME}/{rel}")
        # a link to a denied file is refused by its real path
        link = os.path.join(self.root, HOME, "jobs", "innocent.py")
        os.symlink(os.path.join(self.root, HOME, ".config", "proton-pass", "session"), link)
        try:
            with self.assertRaises(inv.ReadRefused):
                self.host.read(f"/{HOME}/jobs/innocent.py")
        finally:
            os.unlink(link)


class Units(unittest.TestCase):
    def test_parse_unit(self):
        u = inv.parse_unit("[Service]\nExecStart=/a \\\n  b\nEnvironment=A=1\nEnvironment=\nEnvironment=B=2\n# c\n")
        self.assertEqual(u["Service"]["ExecStart"], ["/a    b"])
        self.assertEqual(u["Service"]["Environment"], ["B=2"])

    def test_templates_and_specifiers(self):
        self.assertEqual(inv.split_template("a@b.timer"), ("a@.timer", "b"))
        self.assertEqual(inv.split_template("notify@x@y.service.service"), ("notify@.service", "x@y.service"))
        self.assertEqual(inv.split_template("a.timer"), ("a.timer", None))
        self.assertEqual(inv.specifiers("%h/x %i %%", "/home/o", "o", "inst", "a@inst.service"), "/home/o/x inst %")


class Cli(unittest.TestCase):
    def test_cli_writes_report_and_drafts_never_over_a_file(self):
        from cli import main
        root = tempfile.mkdtemp(prefix="i17-inv-")
        out = tempfile.mkdtemp(prefix="i17-inv-out-")
        try:
            plant(root)
            report, drafts = os.path.join(out, "r.md"), os.path.join(out, "drafts")
            saved = os.environ.get("ITEM17_SITE")
            try:     # main() with --site sets ITEM17_SITE and the in-process site: put both back afterwards
                rc = main.main(["inventory", "--site", GENERIC_SITE, "--root", root, "--out", report, "--drafts",
                                drafts])
                again = main.main(["inventory", "--site", GENERIC_SITE, "--root", root, "--out", report])
            finally:
                os.environ["ITEM17_SITE"] = saved
                config.use(None)
            self.assertEqual((rc, again), (0, 2))
            with open(EXPECTED) as f:
                want = json.load(f)["drafts"]
            self.assertEqual(sorted(os.listdir(drafts)), sorted(f"{n}.toml" for n in want))
            self.assertEqual(os.stat(report).st_mode & 0o777, 0o600)
        finally:
            shutil.rmtree(root, ignore_errors=True)
            shutil.rmtree(out, ignore_errors=True)

    @unittest.skipUnless(shutil.which("strace"), "strace not installed")
    def test_strace_no_open_of_a_credential(self):
        """The strace check: the whole CLI run opens no credential file of the planted tree."""
        root = tempfile.mkdtemp(prefix="i17-inv-")
        try:
            plant(root)
            trace = os.path.join(root, "trace.txt")
            env = dict(os.environ, ITEM17_SITE=GENERIC_SITE)
            r = subprocess.run(["strace", "-f", "-qq", "-e", "trace=open,openat,openat2", "-o", trace,
                                sys.executable, os.path.join(ROOT, "cli", "main.py"), "inventory", "--root", root],
                               env=env, capture_output=True, text=True, timeout=120)
            if r.returncode != 0 and "ptrace" in r.stderr:
                self.skipTest("ptrace not permitted here")
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            with open(trace) as f:
                text = f.read()
            self.assertIn("feed.py", text)                      # the trace does see the code reads
            for bad in (".config/secrets/api.env", "credentials.json", ".ssh/id_ed25519", ".config/proton-pass/session",
                        ".kube/config", "token_store.py"):
                self.assertNotIn(bad, text, bad)
        finally:
            shutil.rmtree(root, ignore_errors=True)


class VaultLog(unittest.TestCase):
    def test_names_only(self):
        self.assertEqual(vault_log.item_of(["vault", "kv", "get", "demo/item"]), "kv get demo/item")
        self.assertEqual(vault_log.item_of(["demo-vault", "item", "view", "demo://vault/item/field"]),
                         "item view <arg>")
        self.assertEqual(vault_log.item_of(["demo-vault", "item", "create", "password=hunter2"]), "item create <arg>")
        self.assertEqual(vault_log.item_of(["x", "a" * 40]), "<arg>")
        self.assertEqual(vault_log.item_of(["get", "reason text", "item", "Secret"], "2,3"), "item Secret")

    def test_values_are_never_logged_by_their_shape(self):
        # a short, name-like password passed as an argument: the old shape heuristic logged it verbatim
        self.assertEqual(vault_log.item_of(["bw", "unlock", "Hunter2pass"]), "unlock <arg>")
        self.assertEqual(vault_log.item_of(["/usr/bin/bw", "unlock", "Hunter2pass", "--raw"]), "unlock <arg> <arg>")
        self.assertEqual(vault_log.item_of(["op", "item", "get", "Demo Login", "--fields", "password"]),
                         "item get Demo Login <arg> <arg>")
        self.assertEqual(vault_log.item_of(["op", "read", "op://Demo/Login/password"]), "read op://Demo/Login/password")
        self.assertEqual(vault_log.item_of(["bw", "get", "password", "demo-item"]), "get password demo-item")
        # a known CLI with a subcommand the table does not list: nothing but <arg>
        self.assertEqual(vault_log.item_of(["bw", "encode", "Hunter2pass"]), "<arg> <arg>")
        # an unknown CLI: up to two leading subcommand words, every other argument <arg>
        self.assertEqual(vault_log.item_of(["demo-vault", "read", "demo-item", "Hunter2pass"]), "read <arg> <arg>")
        self.assertEqual(vault_log.item_of(["demo-vault", "Hunter2pass"]), "<arg>")
        # an item position still refuses a token-shaped or key=value argument
        self.assertEqual(vault_log.item_of(["op", "read", "k=v"]), "read <arg>")
        self.assertEqual(vault_log.unit_of("0::/user.slice/user-1000.slice/user@1000.service/app.slice/feed.service\n"),
                         "feed.service")
        self.assertEqual(vault_log.unit_of("0::/\n"), "-")

    def test_wrapper_logs_then_runs_the_real_cli(self):
        d = tempfile.mkdtemp(prefix="i17-vlog-")
        try:
            real = os.path.join(d, "real", "demo-vault")
            os.makedirs(os.path.dirname(real))
            with open(real, "w") as f:
                f.write("#!/bin/sh\necho \"value-for-$2\"\n")
            os.chmod(real, 0o755)
            wrap = os.path.join(d, "wrap", "demo-vault")
            os.makedirs(os.path.dirname(wrap))
            os.symlink(os.path.join(ROOT, "inventory", "vault_log.py"), wrap)
            logf = os.path.join(d, "state", "calls.tsv")
            env = {"PATH": f"{os.path.dirname(wrap)}:{os.path.dirname(real)}:/usr/bin:/bin", "ITEM17_VAULT_LOG": logf}
            r = subprocess.run([sys.executable, "-I", wrap, "read", "demo-item", "k=v"], env=env, capture_output=True,
                               text=True, timeout=20)
            self.assertEqual((r.returncode, r.stdout), (0, "value-for-demo-item\n"), r.stderr)
            with open(logf) as f:
                line = f.read()
            self.assertNotIn("value-for", line)
            self.assertEqual(line.rstrip("\n").split("\t")[1:2] + line.rstrip("\n").split("\t")[4:],
                             ["demo-vault", "read <arg> <arg>"])
            # the operator names the item position of a CLI the table does not know
            os.unlink(logf)
            r = subprocess.run([sys.executable, "-I", wrap, "read", "demo-item", "k=v"],
                               env=dict(env, ITEM17_VAULT_ARGS="1,2"), capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(logf) as f:
                self.assertEqual(f.read().rstrip("\n").split("\t")[4], "read demo-item")
            self.assertEqual(os.stat(logf).st_mode & 0o777, 0o600)
            # no real CLI: 127, and the log line is still written
            env["PATH"] = os.path.dirname(wrap)
            r = subprocess.run([sys.executable, "-I", wrap, "x"], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 127)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
