"""The site config (common/config.py): discovery, strict validation, the lazy accessor, two sites in
one process, templated names, the forwarder allow-list fix and the golden compare."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
import unittest

from cli import core
from common import config, paths, tokens
from manifest import generate
from manifest.schema import ManifestError, parse
from tests import GENERIC_SITE, TESTBOX_SITE
from tests.helpers import ROOT, TmpDir

GENERIC_MANIFEST = """
schema = 1
class = "daily-score"
uid = 30010
description = "fetch one page and post a line"
command = ["/usr/bin/python3", "-I", "/srv/jobs/daily-score/run.py"]

[schedule]
on_calendar = ["*-*-* 07:00:00"]

[sandbox]
bind_read_only = ["/srv/jobs/daily-score"]

[routes.fetch]
hosts = ["www.example.com"]
max_bytes = 100000
"""


def minimal(extra: str = "", site: str = 'name = "box"') -> str:
    return f"schema = 1\n[site]\n{site}\n{extra}"


class Discovery(unittest.TestCase):
    def test_pointer_file(self):
        with TmpDir() as d:
            self.assertIsNone(config.pointer_path(d))
            with open(os.path.join(d, "SITE"), "w") as f:
                f.write("/etc/i17/site.toml\n")
            self.assertEqual(config.pointer_path(d), "/etc/i17/site.toml")
            with open(os.path.join(d, "SITE"), "w") as f:
                f.write("relative/site.toml\n")
            with self.assertRaises(config.SiteError):
                config.pointer_path(d)

    def test_env_names_the_file_and_missing_is_an_error(self):
        env = {"PATH": "/usr/bin:/bin", "ITEM17_SITE": "/nonexistent/site.toml"}
        r = subprocess.run([sys.executable, "-c", "from common import config; config.site()"], cwd=ROOT,
                           env=env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not found", r.stderr)

    def test_no_module_reads_the_site_at_import(self):
        """Every framework module imports with no site config at all: values are read when asked for."""
        code = (
            "import importlib, os, sys\n"
            "bad = []\n"
            "for root in ['common','mint','gate','bridge','agentgateway','manifest','alert','jread','adapt','install',"
            "'backup','tools']:\n"
            "    for f in sorted(os.listdir(root)):\n"
            "        if f.endswith('.py') and f != '__init__.py':\n"
            "            try: importlib.import_module(f'{root}.{f[:-3]}')\n"
            "            except Exception as e: bad.append(f'{root}/{f}: {e}')\n"
            "print('\\n'.join(bad)); sys.exit(1 if bad else 0)\n")
        env = {"PATH": "/usr/bin:/bin", "ITEM17_SITE": "/nonexistent/site.toml",
               "PYTHONPATH": os.path.join(ROOT, "vendor")}
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class Validation(unittest.TestCase):
    def test_defaults(self):
        s = config.loads(minimal())
        self.assertEqual(s.prefix, "i17")
        self.assertEqual((s.issuer, s.audience, s.sub_prefix), ("i17-mint/box", "i17-gw", "spiffe://box/job/"))
        self.assertEqual(s.operator, "operator")
        self.assertEqual(s.v("operator", "protected_parents"), ["/home/operator", "/home/operator/.claude",
                                                               "/home/operator/.config"])
        self.assertEqual(s.v("alert", "sender"), "journal")
        self.assertEqual(s.v("operator", "host_label"), "box")
        self.assertNotIn("fetch", s.v("fetch", "user_agent").lower())

    def test_path_defaults_for_both_prefixes(self):
        for site_line, prefix in [('name = "box"', "i17"), ('name = "box"\nprefix = "lab"', "lab")]:
            with self.subTest(prefix=prefix):
                s = config.loads(minimal(site=site_line))
                self.assertEqual(s.data["paths"], {
                    "key_sweep_config": f"/etc/{prefix}/key-sweep.toml",
                    "wallet_config": f"/etc/{prefix}/wallet.toml",
                    "wallet_credstore": f"/etc/credstore.encrypted/{prefix}-wallet",
                })

    def test_path_refusals(self):
        for key in config.SCHEMA["paths"]:
            for bad in ('""', '"relative"', '"~/config"', '"/"', '"//etc/config"', '"/etc/../config"',
                        '"/etc//config"', '"/etc/config/"', '"/etc/*"', '"/etc/@OTHER@"', '1'):
                with self.subTest(key=key, value=bad), self.assertRaisesRegex(config.SiteError, rf"paths\.{key}"):
                    config.loads(minimal(f"[paths]\n{key} = {bad}"))

    def test_wallet_unit_uses_configured_paths(self):
        from install import render
        s = config.loads(minimal('[ports]\nwallet = 15140\n[paths]\nwallet_config = "/etc/lab/custom.toml"\n'
                                 'wallet_credstore = "/etc/credstore.encrypted/lab-keys"',
                                 site='name = "box"\nprefix = "lab"'))
        unit = render.render(s)["install/units/lab-wallet.service"]
        self.assertIn(" --conf /etc/lab/custom.toml --state /var/lib/lab-wallet serve ", unit)
        self.assertIn("LoadCredentialEncrypted=wallet-key:/etc/credstore.encrypted/lab-keys/wallet-key\n", unit)
        self.assertIn("LoadCredentialEncrypted=wallet-door-secret:/etc/credstore.encrypted/lab-keys/wallet-door-secret\n", unit)

    def test_wallet_config_must_be_visible_in_service_namespace(self):
        for folder in ("/home", "/root", "/run/user", "/tmp", "/var/tmp", "/dev"):
            with self.subTest(folder=folder), self.assertRaisesRegex(config.SiteError, r"paths\.wallet_config"):
                config.loads(minimal(f'[paths]\nwallet_config = "{folder}/wallet.toml"'))
        s = config.loads(minimal('[paths]\nwallet_config = "/srv/keys/wallet.toml"'))
        self.assertEqual(s.v("paths", "wallet_config"), "/srv/keys/wallet.toml")

    def test_egress_proxy_is_optional_and_must_be_ipv4_loopback(self):
        s = config.loads(minimal())
        self.assertEqual(s.data["egress"], {"proxy": "", "allow_dns": False, "dns_address": "127.0.0.53",
                                           "docker": False, "docker_archive_url": ""})
        for invalid in ("192.0.2.1:8080", "localhost:8080", "[::1]:8080", "127.0.0.1", "127.0.0.1:0",
                        "127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:１２３", "http://127.0.0.1:8080"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(config.SiteError, r"egress\.proxy"):
                config.loads(minimal(f'[egress]\nproxy = "{invalid}"'))
        with self.assertRaisesRegex(config.SiteError, r"egress\.docker needs egress\.proxy"):
            config.loads(minimal('[egress]\ndocker = true'))
        for key in ("docker", "allow_dns", "dns_address", "proxy", "docker_archive_url"):
            with self.subTest(key=key), self.assertRaisesRegex(config.SiteError, f"egress.{key}"):
                config.loads(minimal(f'[egress]\n{key} = 1'))
        s = config.loads(minimal('[egress]\nproxy = "127.0.0.2:08080"\ndocker = true\nallow_dns = true\n'
                                 'dns_address = "127.0.0.54"\n'
                                 'docker_archive_url = "https://example.com/docker/"'))
        self.assertEqual(s.data["egress"], {"proxy": "127.0.0.2:8080", "allow_dns": True, "docker": True,
                                           "dns_address": "127.0.0.54", "docker_archive_url": "https://example.com/docker"})

    def test_dns_address_refuses_non_loopback_and_address_with_port(self):
        for value in ("", "192.0.2.1", "::1", "localhost", "127.0.0.53:53", "127.0.0.53/32"):
            with self.subTest(value=value), self.assertRaisesRegex(config.SiteError, r"egress\.dns_address"):
                config.loads(minimal(f'[egress]\ndns_address = "{value}"'))

    def test_archive_directory_must_be_an_https_url_without_credentials_or_query(self):
        for value in ("http://example.com/docker", "https://operator@example.com/", "https://example.com/x?y",
                      "https://example.com/x#y"):
            with self.subTest(value=value), self.assertRaisesRegex(config.SiteError, r"egress\.docker_archive_url"):
                config.loads(minimal(f'[egress]\ndocker_archive_url = "{value}"'))

    def test_default_secret_paths_cover_the_usual_credentials_of_no_one_vendor(self):
        s = config.loads(minimal())
        sp = s.v("operator", "secret_paths")
        for p in (".ssh", ".gnupg", ".claude/.credentials.json", ".config/gh", ".kube", ".aws"):
            self.assertIn(f"/home/operator/{p}", sp)
        # nothing but the neutral list: a site adds its own vault CLI's folder
        self.assertEqual(sp, [p.replace("~", "/home/operator", 1) for p in config.DEFAULT_SECRET_PATHS])
        from manifest import generate
        hidden = generate.read_everything_inaccessible(s)
        self.assertIn("-/home/operator/.ssh", hidden)
        self.assertIn("-/home/operator/.claude/.credentials.json", hidden)
        # the example site ships the same list
        ex = config.load(os.path.join(ROOT, "examples", "site.toml"))
        self.assertEqual(ex.v("operator", "secret_paths"), sp)

    def test_strict(self):
        for text, frag in (
                ("schema = 2\n[site]\nname = \"box\"", "schema"),
                ("schema = 1\n[operator]\nuser = \"x\"", "name is required"),
                (minimal("[bogus]\nx = 1"), "unknown section"),
                (minimal("[operator]\nusr = \"x\""), "unknown key operator.usr"),
                (minimal(site='name = "box"\nprefix = "My-Prefix"'), "site.prefix"),
                (minimal("[fetch]\nuser_agent = \"myfetcher/1\""), "fetch"),
                (minimal("[ports]\nagw = 70000"), "not a port"),
                (minimal("[network]\nlan_cidrs = [\"nope\"]"), "not a CIDR"),
                (minimal("[mcp.servers.x]\nurl = \"http://203.0.113.9/mcp\"\nread_tools = []"), "plain http"),
                (minimal("[mcp.servers.x]\nurl = \"https://mcp.example.com/mcp\"\nwrite = true"), "unknown key"),
                (minimal(site='name = "box"\njob_uid_min = 10\njob_uid_max = 20'), "at or above 1000"),
                # install-core would die with a KeyError (or write broken JSON) on these
                (minimal('[alert]\nsender = "telegram"\ntelegram = {}'), "alert.telegram.chat_id: a numeric chat id"),
                (minimal('[alert]\nsender = "telegram"\ntelegram = { chat_id = "-1\\" x" }'), "alert.telegram.chat_id"),
                (minimal('[alert]\nsender = "telegram"\ntelegram = { chat_id = "-100", topic = "a" }'), "alert.telegram.topic"),
                (minimal('[alert]\nsender = "telegram"\ntelegram = { chat_id = "-100", chat = 1 }'), "unknown key(s) chat"),
                (minimal('[probe]\ntelegram = { topic = 103 }'), "probe.telegram.chat_id"),
                (minimal('[alert]\nsender = "telegram"\ntelegram = { chat_id = "-100", topics = { check = 0 } }'),
                 "alert.telegram.topics"),
                (minimal('[probe]\ntelegram = { chat_id = "-100", topics = { check = 101 } }'),
                 "unknown key(s) topics")):
            with self.subTest(frag=frag):
                with self.assertRaises(config.SiteError) as cm:
                    config.loads(text)
                self.assertIn(frag, str(cm.exception))

    def test_telegram_targets_accepted(self):
        s = config.loads(minimal('[alert]\nsender = "telegram"\n'
                                 'telegram = { chat_id = "-1001234567890", topic = 101, credential = "alert-bot" }'))
        self.assertEqual(s.v("alert", "telegram")["chat_id"], "-1001234567890")
        config.loads(minimal('[alert]\nsender = "journal"\ntelegram = {}'))
        s = config.loads(minimal('[alert]\nsender = "telegram"\n'
                                 'telegram = { chat_id = "-1001234567890", topics = { check = 101 } }'))
        self.assertEqual(json.loads(core.alert_json(s))["topics"], {"check": 101})
        s = config.loads(minimal('[alert]\nsender = "telegram"\ntelegram = { chat_id = "-1001234567890" }'))
        self.assertNotIn("topics", json.loads(core.alert_json(s)))

    def test_named_telegram_target_resolves_to_manifest_grant(self):
        data = tomllib.loads(GENERIC_MANIFEST)
        data["routes"]["telegram"] = {"target": "reports", "topics": [104]}
        base = '[site]\nname = "host1"\njob_uid_max = 39999\n'
        disabled = config.loads("schema = 1\n" + base)
        self.assertEqual(disabled.v("telegram", "targets"), {})
        with config.using(disabled), self.assertRaisesRegex(ManifestError, r"target: not configured"):
            parse(data)
        for fields, chat, thread in (('chat_id = "-1001234567890", topic = 103', "-1001234567890", 103),
                                     ('chat_id = -1001234567890', "-1001234567890", 0)):
            s = config.loads(f"schema = 1\n{base}[telegram.targets]\nreports = {{ {fields} }}")
            with config.using(s):
                grant = parse(data).tctx()["telegram"]
                self.assertEqual((grant["chat_id"], grant["topic"], grant["topics"]), (chat, thread, [104]))
                self.assertNotIn("target", grant)
                for change in ({"chat_id": chat}, {"topic": thread}, {"target": 103}):
                    with self.subTest(change=change), self.assertRaisesRegex(ManifestError, r"telegram.target"):
                        parse(dict(data, routes={"telegram": dict(data["routes"]["telegram"], **change)}))

    def test_invalid_named_telegram_targets(self):
        for entry in ('"Not a name" = {}', 'reports = 101', 'reports = {}',
                      'reports = { chat_id = "wrong" }', 'reports = { chat_id = "-1001234567890", topic = true }',
                      'reports = { chat_id = "-1001234567890", credential = "alert-bot" }',
                      f'reports = {{ chat_id = "-1001234567890", topic = {-1} }}',
                      f'reports = {{ chat_id = "-1001234567890", topic = {2 ** 31} }}'):
            with self.subTest(entry=entry), self.assertRaisesRegex(config.SiteError, r"telegram\.targets\."):
                config.loads(minimal(f"[telegram.targets]\n{entry}"))

    def test_the_example_site_loads(self):
        s = config.load(os.path.join(ROOT, "examples", "site.toml"))
        self.assertEqual((s.prefix, s.issuer), ("i17", "i17-mint/homebox"))

    def test_adapter_tables_are_free_form(self):
        s = config.loads(minimal("[adapters.monitor]\nanything = [1, 2]\nnested = { a = 1 }"))
        self.assertEqual(s.data["adapters"]["monitor"]["nested"], {"a": 1})

    def test_plain_http_to_a_listed_lan_is_allowed(self):
        s = config.loads(minimal("[network]\nlan_cidrs = [\"10.20.0.0/16\"]\n"
                                 "[mcp.servers.hub]\nhost = \"10.20.0.5:3000\"\ntls = false\nread_tools = [\"search\"]"))
        self.assertEqual(s.data["mcp"]["servers"]["hub"]["host"], "10.20.0.5:3000")


class TwoSitesOneProcess(unittest.TestCase):
    def test_names_follow_the_site(self):
        legacy, generic = config.load(TESTBOX_SITE), config.load(GENERIC_SITE)
        with config.using(legacy):
            self.assertEqual(tokens.ISSUER, "tbx-mint/tbx")
            self.assertEqual(paths.MINT_SOCKET, "/run/tbx-mint/mint.sock")
            self.assertEqual(paths.AGW_PORT, 15100)
        with config.using(generic):
            self.assertEqual(tokens.ISSUER, "i17-mint/homebox")
            self.assertEqual(tokens.AUDIENCE, "i17-gw")
            self.assertEqual(paths.MINT_SOCKET, "/run/i17-mint/mint.sock")
            self.assertEqual(paths.AGW_PORT, 16100)
            self.assertEqual(paths.TOKEN_HEADER, "x-i17-token")
            self.assertEqual(paths.FW_LIB, "/usr/local/lib/i17-fw")
        with config.using(legacy):
            self.assertEqual(paths.FW_LIB, "/usr/local/lib/tbx-fw")      # nothing stuck from the other site

    def test_a_token_from_one_site_is_refused_by_the_other(self):
        from tests.helpers import signer
        with config.using(config.load(GENERIC_SITE)):
            s = signer()
            tok = s.sign(tokens.build_claims(tokens.MintRequest("daily-score", "i17-job-daily-score.service", 30010,
                                                                ["fetch"], {})))
            self.assertEqual(tokens.verify(tok, s.keyset())["sub"], "spiffe://homebox/job/daily-score")
        with config.using(config.load(TESTBOX_SITE)):
            with self.assertRaises(tokens.TokenError):
                tokens.verify(tok, s.keyset())

    def test_generated_unit_for_the_generic_site(self):
        with config.using(config.load(GENERIC_SITE)):
            m = parse(tomllib.loads(GENERIC_MANIFEST), source="/etc/i17/jobs/daily-score.toml")
            files = generate.files_for(m)
            self.assertIn("/etc/systemd/system/i17-job-daily-score.service", files)
            self.assertIn("/etc/i17/gate/daily-score.json", files)
            u = files["/etc/systemd/system/i17-job-daily-score.service"]
            for line in ("OnFailure=i17-notify-fail@%n.service", "After=i17-mint.service i17-gate.service",
                         "AssertPathExists=/etc/i17/stage1-signoff", "Environment=I17_CLASS=daily-score",
                         "LoadCredential=run-token:/run/i17-mint/mint.sock",
                         "ExecStart=/usr/bin/python3 -I /usr/local/lib/i17-fw/bridge/bridge.py -- /usr/bin/python3 -I "
                         "/srv/jobs/daily-score/run.py"):
                self.assertIn(line + "\n", u)
            for path, text in files.items():
                body = "".join(ln for ln in text.splitlines(True) if not ln.lstrip().startswith(("#", "//")))
                self.assertNotIn("tbx", body, path)
                self.assertNotIn("/home/operator", body, path)

    def test_uid_block_follows_the_site(self):
        with config.using(config.load(GENERIC_SITE)):
            bad = GENERIC_MANIFEST.replace("uid = 30010", "uid = 20010")
            with self.assertRaisesRegex(ManifestError, "outside 30000-30999"):
                parse(tomllib.loads(bad), source="x")

    def test_operator_home_binds_only_on_a_site_that_allows_them(self):
        home_bind = GENERIC_MANIFEST.replace('bind_read_only = ["/srv/jobs/daily-score"]',
                                             'bind_read_only = ["/home/operator/jobs/daily-score"]')
        with config.using(config.load(GENERIC_SITE)):
            with self.assertRaisesRegex(ManifestError, "class code folders"):
                parse(tomllib.loads(home_bind), source="x")

    def test_templates_render_for_the_generic_site(self):
        from install import render
        with config.using(config.load(GENERIC_SITE)) as s:
            out = render.render(s)
        self.assertIn("install/units/i17-mint.service", out)
        self.assertIn("install/nft/i17_agw.nft", out)
        self.assertIn("install/queues/operator-queues.tmpfiles.conf", out)
        # site adapters' units render only where the site configures that adapter
        self.assertNotIn("install/units/i17-login.service", out)
        nft = out["install/nft/i17_agw.nft"]
        self.assertIn('tcp dport 16100 meta skuid != "i17-gate"', nft)
        self.assertIn("tcp dport { 16110, 16120, 16130 }", nft)
        self.assertIn("ExecStart=/usr/bin/python3 -I /usr/local/lib/i17-fw/gate/server.py --socket "
                      "/run/i17-gate/api.sock --jwks /var/lib/i17-mint/pub/jwks.json --agw 127.0.0.1:16100\n",
                      out["install/units/i17-gate.service"])
        self.assertIn("OnCalendar=*-*-* 01:15:00 UTC\n", out["install/units/i17-check.timer"])
        self.assertIn("m operator       pub-operator", out["install/sysusers/i17-fw.conf"])
        for rel, text in out.items():
            body = "".join(ln for ln in text.splitlines(True) if not ln.lstrip().startswith("#"))
            self.assertNotIn("tbx", body.lower(), rel)
            self.assertIsNone(render.PLACEHOLDER_RE.search(text), rel)       # nothing half-rendered

    def test_unknown_placeholder_is_an_error(self):
        from install import render
        with self.assertRaises(render.RenderError):
            render.fill("x=@NOPE@", config.load(GENERIC_SITE))


class ForwarderAllowList(unittest.TestCase):
    """schema.py's string-prefix test missed 172.17-31 and 100.70-127 and refused public 100.6.x (fixed with
    ipaddress)."""

    def manifest(self, allow: list[str]) -> dict:
        return tomllib.loads(f"""
schema = 1
class = "fwd-test"
uid = 20900
command = ["/usr/bin/python3", "-I", "/srv/jobs/fwd-test/run.py"]
[service]
heartbeat_sec = 60
[sandbox.forward.up]
to = "api.example.com:443"
allow = {allow!r}
""".replace("'", '"'))

    def test_private_ranges_refused(self):
        for a in ("172.20.0.0/16", "172.31.255.1", "100.70.0.1", "100.127.1.1", "10.1.2.3", "127.0.0.1",
                  "169.254.1.1", "0.0.0.0/0", "fd00::1/128"):
            with self.subTest(a=a):
                with self.assertRaisesRegex(ManifestError, "not a fixed upstream"):
                    parse(self.manifest([a]), source="x")

    def test_public_addresses_that_looked_private_accepted(self):
        for a in ("100.6.1.1", "100.60.0.1", "100.63.255.254", "172.32.0.1", "203.0.113.7"):
            with self.subTest(a=a):
                parse(self.manifest([a]), source="x")


class Golden(unittest.TestCase):
    """install/golden.py against a root it wrote itself: identical, then one changed line is found and one changed
    comment is not."""

    def test_compare(self):
        from install import golden
        from tests.helpers import EXAMPLES
        with TmpDir() as root, config.using(config.load(TESTBOX_SITE)) as s:
            mdir = os.path.join(root, "etc/tbx/jobs")
            os.makedirs(mdir)
            for cls in os.listdir(EXAMPLES):
                src = os.path.join(EXAMPLES, cls, "job.toml")
                if os.path.exists(src):
                    with open(src) as f, open(os.path.join(mdir, f"{cls}.toml"), "w") as g:
                        g.write(f.read())
            for path, text in golden.expected(s, root=root).items():
                p = os.path.join(root, path.lstrip("/"))
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w") as f:
                    f.write(text)
            res = golden.compare(s, root)
            self.assertEqual((res["differ"], res["missing"]), ([], []))
            self.assertGreater(len(res["same"]), 10)
            unit = os.path.join(root, "etc/systemd/system/tbx-mint.service")
            with open(unit) as f:
                text = f.read()
            with open(unit, "w") as f:
                f.write("# a scrubbed comment\n" + text)
            self.assertEqual(golden.compare(s, root)["differ"], [])
            self.assertEqual(golden.compare(s, root, comments=True)["differ"], ["/etc/systemd/system/tbx-mint.service"])
            with open(unit, "w") as f:
                f.write(text.replace("NoNewPrivileges=yes", "NoNewPrivileges=no"))
            self.assertEqual(golden.compare(s, root)["differ"], ["/etc/systemd/system/tbx-mint.service"])
            os.remove(os.path.join(root, "etc/systemd/system/tbx-job-scores.timer"))
            self.assertIn("/etc/systemd/system/tbx-job-scores.timer", golden.compare(s, root)["missing"])


if __name__ == "__main__":
    unittest.main()
