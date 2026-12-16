"""The site package registry (common/registry.py): the core alone, the example site package with its sample zabbix
adapter, plugins, the compare engine, and the loader's path-safety rules. Fake values only."""

from __future__ import annotations

import ast
import importlib
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import tomllib
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from adapt import ops_base, ops_verbs
from common import config, registry
from common.httpmini import Request
from gate import verbs
from manifest import generate
from manifest.schema import ManifestError, parse
from tests import GENERIC_SITE
from tests.helpers import ROOT

EXAMPLE_PKG = os.path.join(ROOT, "examples", "site-package")
EPS = ('{ adapters = "item17_example.adapters", compare_rules = "item17_example.compare", '
       'generators = "fixture_plugin.generators", secret_patterns = "item17_example.secret_shapes", '
       'ops_verbs = "item17_example.ops_verbs" }')

MANIFEST = """
schema = 1
class = "monitor"
uid = 30020
command = ["/usr/bin/python3", "-I", "/srv/jobs/monitor/run.py"]
[schedule]
on_calendar = ["hourly"]
[sandbox]
bind_read_only = ["/srv/jobs/monitor"]
[routes.zabbix]
verbs = ["problems", "history_push"]
items = ["web01:jobs.age"]
"""

PLUGIN = '''
from manifest.plugin import Plugin
from manifest.schema import ManifestError, opt


class Banner(Plugin):
    """A fixture plugin: [banner] text = "..." adds an Environment= line and one more installed file."""
    name = "banner"
    manifest_keys = ("banner",)

    def parse(self, ctx):
        d = ctx["data"].get("banner")
        if d is None:
            return None
        text = opt(d, "text", str, "", ctx["where"] + ".banner")
        if not text.isalnum():
            raise ManifestError(ctx["where"] + ".banner.text: letters and digits")
        return {"text": text}

    def service_env(self, m):
        b = m.ext.get("banner")
        return [f"Environment=BANNER={b['text']}"] if b else []

    def files(self, m):
        b = m.ext.get("banner")
        return {f"/etc/banner/{m.job_class}": b["text"] + "\\n"} if b else {}


EXTENSIONS = [Banner()]
'''


def purge() -> None:
    """Forget the example package: each test class loads its own private copy."""
    registry.clear(modules=True)
    for name in [n for n in sys.modules if n.split(".")[0] in ("item17_example", "fixture_plugin")]:
        del sys.modules[name]
    sys.path[:] = [p for p in sys.path if not p.startswith(tempfile.gettempdir() + "/i17-sitepkg-")]


def private_copy() -> str:
    """The example package in a 0700 temp folder, writable by nobody else (the loader refuses anything looser)."""
    d = tempfile.mkdtemp(prefix="i17-sitepkg-")
    dst = os.path.join(d, "pkg")
    shutil.copytree(EXAMPLE_PKG, dst, ignore=shutil.ignore_patterns("__pycache__"))
    os.makedirs(os.path.join(dst, "fixture_plugin"))
    for n, text in (("__init__.py", ""), ("generators.py", PLUGIN)):
        with open(os.path.join(dst, "fixture_plugin", n), "w") as f:
            f.write(text)
    for dirpath, dirnames, filenames in os.walk(dst):
        os.chmod(dirpath, 0o755)
        for n in filenames:
            os.chmod(os.path.join(dirpath, n), 0o644)
    return d


def site_with(pkg_path: str, extra: str = "") -> config.Site:
    with open(GENERIC_SITE) as f:
        text = f.read()
    return config.loads(text + f'\n[site_package]\npath = "{pkg_path}"\nentry_points = {EPS}\n' + extra, "test")


def req(path, obj):
    return Request("POST", path, "HTTP/1.1", [("content-type", "application/json")], json.dumps(obj).encode())


class CoreAlone(unittest.TestCase):
    def test_no_site_package(self):
        with config.using(GENERIC_SITE) as s:
            self.assertEqual(registry.adapters(s), {})
            self.assertEqual(registry.routes(s), registry.CORE_ROUTES)
            self.assertEqual(registry.compare_rules(s), {})
            self.assertEqual(registry.extensions(s), [])
            self.assertEqual(registry.secret_patterns(s), ())
            self.assertIsNone(verbs.secret_shaped("key exk_" + "A1" * 15))
            self.assertIsNone(verbs.route_for("/zabbix/problems"))
            with self.assertRaises(ManifestError) as e:
                parse(tomllib.loads(MANIFEST))
            self.assertIn("unknown route 'zabbix'", str(e.exception))

    def test_render_drops_site_snippets(self):
        from install import render
        with config.using(GENERIC_SITE) as s:
            text = render.render(s)[f"install/sysusers/{s.prefix}-fw.conf"]
        self.assertNotIn("@SITE", text)
        self.assertNotIn("-login", text)


class ExamplePackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        purge()
        cls.tmp = private_copy()
        cls.pkg = os.path.join(cls.tmp, "pkg")
        cls.site = site_with(cls.pkg)
        cls.ctx = config.using(cls.site)
        cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)
        shutil.rmtree(cls.tmp, ignore_errors=True)
        purge()

    def test_ops_extension_is_available_only_in_its_declared_table(self):
        site = site_with(self.pkg, '\n[ops]\nenabled = true\ncallers = { worker = "agent", requester = "requester" }\n')
        with ops_base.Context('worker', 20001, 42, None, site=site) as worker:
            ops_verbs.validate(worker, 'example-check', [], 0)
            plan = ops_verbs.prepare(worker, 'example-check', [], b'')
            self.assertEqual(ops_verbs.checked_rows(worker, 'example-check', plan), ['root-example-check'])
        with ops_base.Context('requester', 20002, 42, None, site=site) as requester:
            with self.assertRaises(ops_base.Refusal):
                ops_verbs.validate(requester, 'example-check', [], 0)

    def test_adapter_registered_and_parsed(self):
        self.assertEqual(registry.route_adapters(), ("zabbix",))
        self.assertIn("zabbix", registry.routes())
        m = parse(tomllib.loads(MANIFEST))
        self.assertEqual(m.routes["zabbix"], {"verbs": ["problems", "history_push"], "items": ["web01:jobs.age"]})
        bad = tomllib.loads(MANIFEST)
        bad["routes"]["zabbix"]["verbs"] = ["delete"]
        with self.assertRaises(ManifestError):
            parse(bad)
        bad["routes"]["zabbix"] = {"verbs": ["problems"], "extra": 1}
        with self.assertRaises(ManifestError):
            parse(bad)

    def test_site_secret_patterns(self):
        key = "key exk_" + "A1" * 15
        self.assertEqual([w for _, w in registry.secret_patterns()], ["an example.com API key"])
        self.assertEqual([w for _, w in registry.secret_patterns(use="scrub")], ["an example.com API key"])
        self.assertEqual(verbs.secret_shaped(key), "an example.com API key")
        self.assertIsNone(verbs.secret_shaped("exk_short"))
        # the core's shapes still come first
        self.assertEqual(verbs.secret_shaped("gh" + "p_" + "A1" * 18), "a GitHub token")
        with self.assertRaises(ValueError):
            registry.secret_patterns(use="nope")
        # the client stamp carries the scrub shapes
        from install import client_stamp
        self.assertEqual(client_stamp.values(self.site)["SECRET_SHAPES"], (r"\bexk_[A-Za-z0-9]{24,}",))

    def test_gate_validates_with_the_adapter(self):
        tctx = {"zabbix": {"verbs": ["problems", "history_push"], "items": ["web01:jobs.age"]}}
        self.assertEqual(verbs.route_for("/zabbix/problems"), "zabbix")
        self.assertTrue(verbs.adapter_route("zabbix"))
        up = verbs.build(req("/zabbix/history_push", {"items": [{"host": "web01", "key": "jobs.age", "value": 3}]}),
                         "zabbix", tctx)
        self.assertEqual((up.path, up.response_cap), ("/zabbix/history_push", 262_144))
        for path, obj, status in (("/zabbix/history_push", {"items": [{"host": "web02", "key": "jobs.age",
                                                                         "value": 1}]}, 403),
                                  ("/zabbix/history_push", {"items": []}, 400),
                                  ("/zabbix/nope", {}, 404)):
            with self.assertRaises(verbs.Reject) as e:
                verbs.build(req(path, obj), "zabbix", tctx)
            self.assertEqual(e.exception.status, status, path)
        with self.assertRaises(verbs.Reject) as e:
            verbs.build(req("/zabbix/problems", {}), "zabbix", {"zabbix": {"verbs": ["history_push"]}})
        self.assertEqual(e.exception.status, 403)

    def test_gateway_route_and_credential_check(self):
        from agentgateway import gen
        from manifest import newjob
        m = parse(tomllib.loads(MANIFEST))
        cfg = gen.generate({"monitor": m})
        text = json.dumps(cfg)
        self.assertIn('"adapt-zabbix"', text)
        self.assertIn(f"127.0.0.1:{self.site.port('adapt')}", text)
        with tempfile.TemporaryDirectory() as d:
            ok, bad, hidden = newjob.login_findings({"monitor": m}, newjob.System(d))
        self.assertTrue(any("zabbix-token, not sealed" in x for x in bad), bad)
        self.assertTrue(any(f"{self.site.prefix}-login.service not installed" in x for x in bad), bad)

    def test_plugin_hooks(self):
        data = tomllib.loads(MANIFEST + '\n[banner]\ntext = "hello"\n')
        m = parse(data)
        self.assertEqual(m.ext, {"banner": {"text": "hello"}})
        self.assertIn("Environment=BANNER=hello\n", generate.service(m))
        self.assertEqual(generate.files_for(m)["/etc/banner/monitor"], "hello\n")
        data["banner"]["text"] = "no spaces"
        with self.assertRaises(ManifestError):
            parse(data)
        with config.using(GENERIC_SITE):
            with self.assertRaises(ManifestError):   # without the plugin [banner] is an unknown key
                parse(tomllib.loads('schema = 1\nclass = "monitor"\nuid = 30020\ncommand = ["/bin/true"]\n'
                                    '[banner]\ntext = "x"\n'))

    def test_compare_engine_with_example_rules(self):
        from migrate import compare

        def journal(*lines, inv="a"):
            return "\n".join(json.dumps({"MESSAGE": ln, "_SYSTEMD_INVOCATION_ID": inv}) for ln in lines)
        test = journal("daily-score test: fetch ok", "daily-score test: would post 3 lines",
                       "daily-score test: done, 0 failed")
        old = journal("daily-score: posted 3 lines")
        ok, out = compare.compare("daily-score", test, old, 0)
        self.assertTrue(ok, out)
        ok, out = compare.compare("daily-score", journal("daily-score test: done, 1 failed"), old, 0)
        self.assertFalse(ok)
        ok, out = compare.compare("nope", test, old, 0)
        self.assertFalse(ok)
        self.assertIn("no compare rule", out[0])

    def test_compare_cli_flags(self):
        from migrate import compare
        with tempfile.TemporaryDirectory() as d:
            t, o = os.path.join(d, "t.json"), os.path.join(d, "o.json")
            with open(t, "w") as f:
                f.write(json.dumps({"MESSAGE": "daily-score test: done, 0 failed", "_SYSTEMD_INVOCATION_ID": "t"}))
            with open(o, "w") as f:
                f.write(json.dumps({"MESSAGE": "daily-score: posted 3 lines", "_SYSTEMD_INVOCATION_ID": "o"}))
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertIn(compare.main(["daily-score", "--test", t, "--old", o, "--old-unit", "x.service"]), (0, 1))
            # the older --agent/--agent-unit spellings are gone from the public engine
            for argv in (["daily-score", "--test", t, "--agent", o],
                         ["daily-score", "--test", t, "--old", o, "--agent-unit", "x.service"]):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as e:
                    compare.main(argv)
                self.assertEqual(e.exception.code, 2)


class SampleAdapterService(unittest.TestCase):
    """examples/site-package/item17_example/zabbix_adapter.py against a fake monitoring API."""

    def setUp(self):
        purge()
        self.addCleanup(purge)
        self.tmp = private_copy()
        sys.path.append(os.path.join(self.tmp, "pkg"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        calls = self.calls = []

        class Fake(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                d = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append((d["method"], self.headers.get("Authorization")))
                res = {"problem.get": [{"name": "disk full", "severity": "4", "clock": "1", "objectid": "7"}],
                       "trigger.get": [{"triggerid": "7", "hosts": [{"host": "web01"}]}],
                       "history.push": {"response": "success", "data": [{"itemid": "1"}]}}[d["method"]]
                body = json.dumps({"jsonrpc": "2.0", "result": res, "id": 1}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def test_verbs_recheck_and_projection(self):
        from item17_example import zabbix_adapter as za
        api = za.Zabbix(f"http://127.0.0.1:{self.srv.server_port}/api_jsonrpc.php", "S3cretT0ken")
        ad = za.ZabbixAdapter(api, {"monitor": {"verbs": ["problems", "history_push"], "items": ["web01:jobs.age"]}})
        r = ad.call("problems", {}, "monitor")
        self.assertEqual((r.status, r.body["problems"]), (200, [{"severity": "4", "clock": "1", "name": "disk full",
                                                                  "host": "web01"}]))
        r = ad.call("history_push", {"items": [{"host": "web01", "key": "jobs.age", "value": 1}]}, "monitor")
        self.assertEqual((r.status, r.body), (200, {"response": "success", "failed": 0}))
        self.assertEqual(ad.call("problems", {}, "other").status, 403)      # the class named by the gate, again
        self.assertEqual(ad.call("history_push", {"items": [{"host": "web09", "key": "jobs.age", "value": 1}]},
                                 "monitor").status, 403)
        self.assertTrue(all(auth == "Bearer S3cretT0ken" for _m, auth in self.calls))
        r = za.ZabbixAdapter(za.Zabbix(f"http://127.0.0.1:{self.srv.server_port}/", None),
                             ad.allow).call("problems", {}, "monitor")
        self.assertEqual(r.status, 503)
        self.assertNotIn("S3cretT0ken", json.dumps(r.body))


class LoaderSafety(unittest.TestCase):
    def setUp(self):
        purge()
        self.addCleanup(purge)
        self.tmp = private_copy()
        self.pkg = os.path.join(self.tmp, "pkg")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def load(self, s):
        return registry.adapters(s)

    def test_group_or_world_writable_refused(self):
        for mode in (0o775, 0o757):
            os.chmod(self.pkg, mode)
            try:
                if mode & stat.S_IWGRP and registry._upg_only(os.stat(self.pkg)):
                    continue      # a private group with no other members is accepted
                with self.assertRaises(registry.RegistryError):
                    registry.check_path(self.pkg)
            finally:
                os.chmod(self.pkg, 0o755)
        os.chmod(os.path.join(self.pkg, "item17_example", "adapters.py"), 0o666)
        with self.assertRaises(registry.RegistryError):
            registry.check_tree(self.pkg)
        os.chmod(os.path.join(self.pkg, "item17_example", "adapters.py"), 0o644)
        registry.check_tree(self.pkg)
        # a writable __pycache__ or a stray compiled file is refused too (Python imports a .pyc with no source)
        cache = os.path.join(self.pkg, "item17_example", "__pycache__")
        os.makedirs(cache, exist_ok=True)
        os.chmod(cache, 0o777)
        with self.assertRaises(registry.RegistryError):
            registry.check_tree(self.pkg)
        os.chmod(cache, 0o755)
        stray = os.path.join(self.pkg, "item17_example", "stray.pyc")
        with open(stray, "wb"):
            pass
        os.chmod(stray, 0o666)
        with self.assertRaises(registry.RegistryError):
            registry.check_tree(self.pkg)

    def test_missing_package_and_bad_entry_points(self):
        with self.assertRaises(registry.RegistryError):
            self.load(site_with(os.path.join(self.tmp, "nope")))
        s = config.loads(open(GENERIC_SITE).read() + f'\n[site_package]\npath = "{self.pkg}"\n'
                         'entry_points = { adapters = "os.path" }\n', "t")
        with self.assertRaises(registry.RegistryError):      # resolved outside the package
            self.load(s)
        s = config.loads(open(GENERIC_SITE).read() + f'\n[site_package]\npath = "{self.pkg}"\n'
                         'entry_points = { nonsense = "x" }\n', "t")
        with self.assertRaises(registry.RegistryError):
            registry.package(s)

    def test_bad_secret_patterns_refused(self):
        bad = {"notalist": '"x"', "short": '[("x",)]', "emptyre": '[("", "a")]', "nowhat": '[("abc", " ")]',
               "badre": '[("(", "a")]', "matchesempty": '[("a*", "a")]', "baduse": '[("abc", "a", ("log",))]',
               "nouse": '[("abc", "a", ())]'}
        for name, val in bad.items():
            with self.subTest(name):
                purge()
                path = os.path.join(self.pkg, "fixture_plugin", f"sp_{name}.py")
                with open(path, "w") as f:
                    f.write(f"SECRET_PATTERNS = {val}\n")
                os.chmod(path, 0o644)
                importlib.invalidate_caches()
                s = config.loads(open(GENERIC_SITE).read() + f'\n[site_package]\npath = "{self.pkg}"\n'
                                 f'entry_points = {{ secret_patterns = "fixture_plugin.sp_{name}" }}\n', "t")
                with self.assertRaises(registry.RegistryError):
                    registry.secret_patterns(s)
        purge()
        path = os.path.join(self.pkg, "fixture_plugin", "sp_scoped.py")
        with open(path, "w") as f:
            f.write('SECRET_PATTERNS = [("gatex_[0-9]{8}", "g", ("gate",)), ("scrubx_[0-9]{8}", "s", ["scrub"])]\n')
        os.chmod(path, 0o644)
        importlib.invalidate_caches()
        s = config.loads(open(GENERIC_SITE).read() + f'\n[site_package]\npath = "{self.pkg}"\n'
                         'entry_points = { secret_patterns = "fixture_plugin.sp_scoped" }\n', "t")
        self.assertEqual([w for _, w in registry.secret_patterns(s, use="gate")], ["g"])
        self.assertEqual([w for _, w in registry.secret_patterns(s, use="scrub")], ["s"])

    def test_core_route_names_refused(self):
        with open(os.path.join(self.pkg, "fixture_plugin", "badad.py"), "w") as f:
            f.write("from common.registry import Adapter\n"
                    "def adapters(site):\n    return [Adapter('fetch', ('x',), lambda v, a, al: {}, lambda d, w: {})]\n")
        os.chmod(os.path.join(self.pkg, "fixture_plugin", "badad.py"), 0o644)
        s = config.loads(open(GENERIC_SITE).read() + f'\n[site_package]\npath = "{self.pkg}"\n'
                         'entry_points = { adapters = "fixture_plugin.badad" }\n', "t")
        with self.assertRaises(registry.RegistryError):
            self.load(s)


# Every import in core is on this allowlist (stdlib, core packages and scoped pip dependencies),
# including imports inside functions; none reaches a site package or a module that left core.
CORE_PACKAGES = {"common", "mint", "gate", "bridge", "agentgateway", "manifest", "alert", "jread", "adapt", "backup",
                 "install", "tools", "migrate", "inventory", "cli", "item17_client", "sasmode", "keysweep", "heal", "wallet",
                 "jobs"}  # jobs/ ships with the framework; the run executor reads the script-review attestation
THIRD_PARTY = {"cryptography", "jwt"}
HERMES_DEPS = {"tools/hermes_job.py": {"ruamel", "websockets"},
               "tools/hermes_dispatch.py": {"websockets"}}


def core_path(name: str) -> str:
    parts = name.split(".")
    # The bundled client is installed from its own Python import root.
    return os.path.join(ROOT, "client" if parts[0] == "item17_client" else "", *parts)


class CoreImports(unittest.TestCase):
    @staticmethod
    def exists(name: str) -> bool:
        base = core_path(name)
        return os.path.isfile(base + ".py") or os.path.isdir(base)

    def test_every_core_import_is_allowed(self):
        stdlib = set(sys.stdlib_module_names)
        bad = []
        for d in sorted(CORE_PACKAGES):
            for dirpath, dirnames, filenames in os.walk(core_path(d)):
                dirnames[:] = [x for x in dirnames if x != "__pycache__"]
                for n in filenames:
                    if not n.endswith(".py"):
                        continue
                    p = os.path.join(dirpath, n)
                    with open(p, encoding="utf-8") as f:
                        tree = ast.parse(f.read(), p)
                    for node in ast.walk(tree):
                        mods, froms = [], []
                        if isinstance(node, ast.Import):
                            mods = [a.name for a in node.names]
                        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                            mods = [node.module]
                            froms = [(node.module, a.name) for a in node.names]
                        where = os.path.relpath(p, ROOT)
                        for name in mods:
                            top = name.split(".")[0]
                            if (top == "__future__" or top in stdlib or top in THIRD_PARTY
                                    or top in HERMES_DEPS.get(where, ())):
                                continue
                            if top not in CORE_PACKAGES or not self.exists(name):
                                bad.append(f"{where}: {name}")
                        for mod, name in froms:
                            # `from <core package> import <x>`: x is a module of that package, or defined in its
                            # __init__ (a module that left core fails here)
                            pkg = core_path(mod)
                            if mod.split(".")[0] in CORE_PACKAGES and os.path.isdir(pkg) \
                                    and not self.exists(f"{mod}.{name}"):
                                init = Path(pkg, "__init__.py")
                                text = init.read_text(encoding="utf-8") if init.is_file() else ""
                                if name not in text:
                                    bad.append(f"{where}: {mod}.{name}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
