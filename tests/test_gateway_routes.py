"""The site package hooks for routes the gate builds and agentgateway forwards with a credential (common/registry.py
gateway_routes), the job client's site module and stamp values, the Claude job settings' site deny rules
(claude_settings) and the site's own template placeholders (templates values). A fixture site package with one made-up
route, `notes`; fake values only."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

from common import config, registry
from common.httpmini import Request
from gate import verbs
from manifest.schema import ManifestError, parse
from tests import GENERIC_SITE

ROUTES = '''
import os

from common.registry import GatewayRoute
from gate.verbs import Reject, Upstream, dumps, json_body, only
from manifest.schema import ManifestError, check_keys, strlist

CLIENT_SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "client_notes.py")


def build(req, tctx):
    t = tctx["notes"]
    if req.method != "POST" or req.path != "/notes/add" or req.query:
        raise Reject(404, "notes: POST /notes/add only")
    obj = json_body(req, 4096)
    only(obj, {"board", "text"})
    if obj.get("board") not in t["boards"]:
        raise Reject(403, "notes: board not allowed for this class")
    return Upstream("notes", "POST", "/notes/add", [("content-type", "application/json")], dumps(obj),
                    response_cap=65536, stream=False, class_header=True)


def params(d, where):
    check_keys(d, {"boards"}, where)
    boards = strlist(d, "boards", where)
    if not boards:
        raise ManifestError(f"{where}.boards: at least one")
    return {"boards": boards}


def agw(ctx, ms):
    ctx.add("notes", "notes", ms, [{"path": {"exact": "/notes/add"}, "method": "POST"}],
            ctx.backend(ctx.ups["notes"], ctx.key_auth("notes-key", "Authorization", "Bearer ")))


def findings(ms, sysv):
    return ([f"notes: {len(ms)} manifests seen"], [], [])


def doctor(tctx, args):
    return ("/notes/add", {"board": tctx["boards"][0], "text": "ping"})


def gateway_routes(site):
    return [GatewayRoute("notes", ("/notes/",), build, params, agw=agw,
                         upstreams=lambda s: {"notes": {"host": "notes.example.com:443", "tls": True}},
                         credentials=lambda s: {"notes-key": "notes"}, findings=findings, services=("notes",),
                         doctor=doctor)]


def client_stamp(site):
    return {"NOTES_BOARDS": ("ideas",)}
'''

CLIENT = '''from item17_client import _stamp, gw

__all__ = ("notes_add",)


def mcp_path(name):
    return "/notes/mcp" if name == "notes" else None


def notes_add(board, text, timeout=30):
    if board not in _stamp.NOTES_BOARDS:
        raise ValueError("gw.notes_add: unknown board")
    c, r = gw._post("/notes/add", {"board": board, "text": text}, timeout)
    return gw.json_answer(c, r)
'''

CLAUDE = 'DENY = ["mcp__notes__delete_note"]\n'

TEMPLATES = '''import os
TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
JOBS_DIR = None


def values(site):
    return {"NOTES_HOST": "notes.example.com", "NOTES_OFF": None}
'''

UNIT_ON = "[Unit]\nDescription=@PREFIX_TITLE@ notes relay (@NOTES_HOST@)\n"
UNIT_OFF = "[Unit]\nDescription=@PREFIX_TITLE@ not configured (@NOTES_OFF@)\n"

EPS = ('{ gateway_routes = "fixture_routes.routes", claude_settings = "fixture_routes.claude", '
       'templates = "fixture_routes.templates" }')

MANIFEST = """
schema = 1
class = "noter"
uid = 30030
command = ["/usr/bin/python3", "-I", "/srv/jobs/noter/run.py"]
[schedule]
on_calendar = ["hourly"]
[sandbox]
bind_read_only = ["/srv/jobs/noter"]
[routes.notes]
boards = ["ideas"]
"""


def make_package() -> str:
    d = tempfile.mkdtemp(prefix="i17-sitepkg-")
    pkg = os.path.join(d, "pkg")
    files = {"fixture_routes/__init__.py": "", "fixture_routes/routes.py": ROUTES,
             "fixture_routes/client_notes.py": CLIENT, "fixture_routes/claude.py": CLAUDE,
             "fixture_routes/templates.py": TEMPLATES,
             "templates/install/units/@PREFIX@-notes.service": UNIT_ON,
             "templates/install/units/@PREFIX@-off.service": UNIT_OFF}
    for rel, text in files.items():
        p = os.path.join(pkg, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    for dirpath, dirnames, filenames in os.walk(pkg):
        os.chmod(dirpath, 0o755)
        for n in filenames:
            os.chmod(os.path.join(dirpath, n), 0o644)
    return d


def purge() -> None:
    registry.clear(modules=True)
    for name in [n for n in sys.modules if n.split(".")[0] == "fixture_routes"]:
        del sys.modules[name]
    sys.path[:] = [p for p in sys.path if not p.startswith(tempfile.gettempdir() + "/i17-sitepkg-")]


def req(path, obj):
    return Request("POST", path, "HTTP/1.1", [("content-type", "application/json")], json.dumps(obj).encode())


class CoreAlone(unittest.TestCase):
    def test_no_gateway_routes_no_extras(self):
        from install import claude_settings, client_stamp
        with config.using(GENERIC_SITE) as s:
            self.assertEqual(registry.gateway_routes(s), {})
            self.assertEqual(registry.routes(s), registry.CORE_ROUTES)
            self.assertIsNone(verbs.route_for("/notes/add"))
            self.assertEqual(registry.claude_deny(s), ())
            self.assertEqual(registry.client_stamp_values(s), {})
            for kind, options in (("plain", {}), ("edit", {"edit": True}), ("agent", {"agent": True})):
                with open(os.path.join(claude_settings.FW, "install", "claude", claude_settings.SETTINGS[kind])) as f:
                    self.assertEqual(claude_settings.render(s, **options), f.read())   # the repository's bytes
            with open(os.path.join(client_stamp.CLIENT_SRC, client_stamp.SITE_GW_REL)) as f:
                self.assertEqual(client_stamp.site_gw(s), f.read())
            with self.assertRaises(ManifestError):
                parse(tomllib.loads(MANIFEST))


class FixturePackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        purge()
        cls.tmp = make_package()
        cls.pkg = os.path.join(cls.tmp, "pkg")
        with open(GENERIC_SITE) as f:
            text = f.read()
        cls.site = config.loads(text + f'\n[site_package]\npath = "{cls.pkg}"\nentry_points = {EPS}\n', "test")
        cls.ctx = config.using(cls.site)
        cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)
        shutil.rmtree(cls.tmp, ignore_errors=True)
        purge()

    def manifest(self):
        return parse(tomllib.loads(MANIFEST))

    def test_registered(self):
        self.assertEqual(list(registry.gateway_routes()), ["notes"])
        self.assertIn("notes", registry.routes())
        self.assertEqual(verbs.route_for("/notes/add"), "notes")
        self.assertFalse(verbs.adapter_route("notes"))

    def test_manifest_params(self):
        m = self.manifest()
        self.assertEqual(m.tctx()["notes"], {"boards": ["ideas"]})
        bad = tomllib.loads(MANIFEST)
        bad["routes"]["notes"]["color"] = "red"
        with self.assertRaises(ManifestError):
            parse(bad)

    def test_gate_builds_from_the_token(self):
        t = self.manifest().tctx()
        up = verbs.build(req("/notes/add", {"board": "ideas", "text": "x"}), "notes", t)
        self.assertEqual((up.route, up.path, up.class_header), ("notes", "/notes/add", True))
        for path, obj, st in (("/notes/add", {"board": "other", "text": "x"}, 403),
                              ("/notes/add", {"board": "ideas", "extra": 1}, 400),
                              ("/notes/delete", {}, 404)):
            with self.assertRaises(verbs.Reject) as cm:
                verbs.build(req(path, obj), "notes", t)
            self.assertEqual(cm.exception.status, st)
        with self.assertRaises(verbs.Reject) as cm:
            verbs.build(req("/notes/add", {"board": "ideas"}), "notes", {})
        self.assertEqual(cm.exception.status, 403)

    def test_agentgateway_route_and_credentials(self):
        from agentgateway import gen
        other = tomllib.loads(MANIFEST.replace("noter", "teller").replace("30030", "30031").replace(
            '[routes.notes]\nboards = ["ideas"]', '[routes.telegram]\nchat_id = "-1001234567890"\ntopic = 101\n'
            '[routes.fetch]\nhosts = ["example.com"]'))
        ms = {"teller": parse(other), "noter": self.manifest()}
        cfg = gen.generate(ms, creds_dir="/run/credentials/x")
        names = [r["name"] for r in cfg["routes"]]
        self.assertLess(names.index("telegram-sendMessage"), names.index("notes"))
        self.assertLess(names.index("notes"), names.index("fetch"))
        r = [r for r in cfg["routes"] if r["name"] == "notes"][0]
        self.assertEqual(r["backends"][0]["host"], "notes.example.com:443")
        self.assertEqual(r["backends"][0]["policies"]["backendAuth"]["key"],
                         {"value": {"file": "/run/credentials/x/notes-key"},
                          "location": {"header": {"name": "Authorization", "prefix": "Bearer "}}})
        self.assertIn('/job/noter"', r["policies"]["authorization"]["rules"][0]["require"])
        self.assertEqual(gen.required_credentials({"noter": ms["noter"]}),
                         {"notes-key": {"routes": ["notes"], "classes": ["noter"]}})

    def test_newjob_findings_and_restarts(self):
        from manifest import newjob
        ok, problems, hidden = newjob.route_findings({"noter": self.manifest()}, None)
        self.assertEqual((ok, problems, hidden), (["notes: 1 manifests seen"], [], []))
        self.assertEqual(newjob.restart_services(), ["i17-notes.service"])

    def test_doctor_probe(self):
        from tools import gw as doctor
        g = doctor._gateway_route("notes")
        self.assertEqual(g.doctor({"boards": ["ideas"]}, None), ("/notes/add", {"board": "ideas", "text": "ping"}))
        self.assertIsNone(doctor._gateway_route("nope"))

    def test_client_stamp_and_site_module(self):
        from install import client_stamp
        vals = list(client_stamp.values(self.site))
        self.assertLess(vals.index("ADAPTER_ROUTES"), vals.index("NOTES_BOARDS"))
        self.assertLess(vals.index("NOTES_BOARDS"), vals.index("SECRET_SHAPES"))
        self.assertEqual(client_stamp.site_gw(self.site), CLIENT)
        out = tempfile.mkdtemp()
        try:
            dest = client_stamp.build(out, self.site)
            code = ("import sys; sys.path.insert(0, sys.argv[1]); from item17_client import gw, claude; "
                    "print(callable(gw.notes_add), claude.gateway_mcp({'mcpServers': {'notes': {}, 'x': {}}}, "
                    "'http://127.0.0.1:8088')['mcpServers']['notes']['url'])")
            r = subprocess.run([sys.executable, "-I", "-c", code, dest], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "True http://127.0.0.1:8088/notes/mcp")
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_client_refuses_a_site_name_that_shadows_gw(self):
        out = tempfile.mkdtemp()
        try:
            from install import client_stamp
            dest = client_stamp.build(out, self.site)
            with open(os.path.join(dest, client_stamp.SITE_GW_REL), "w") as f:
                f.write('__all__ = ("fetch",)\n\ndef fetch():\n    pass\n')
            r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                                "from item17_client import gw; gw.anything", dest], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("not one of gw's own", r.stderr)
            self.assertNotIn("site_gw", subprocess.run(
                [sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                 "from item17_client import gw; print(gw.fetch.__module__)", dest],
                capture_output=True, text=True).stdout)
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_either_module_may_be_imported_first(self):
        """site_gw imports gw; a job (or claude.py) that imports site_gw first still gets gw.<name>."""
        out = tempfile.mkdtemp()
        try:
            from install import client_stamp
            dest = client_stamp.build(out, self.site)
            for first in ("site_gw", "claude", "gw"):
                r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                                    f"from item17_client import {first}; from item17_client import gw; "
                                    "print(callable(gw.notes_add))", dest], capture_output=True, text=True)
                self.assertEqual((r.returncode, r.stdout.strip()), (0, "True"), first + r.stderr)
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_claude_settings_merge(self):
        from install import claude_settings
        for kind, options in (("plain", {}), ("edit", {"edit": True}), ("agent", {"agent": True})):
            doc = json.loads(claude_settings.render(self.site, **options))
            deny = doc["permissions"]["deny"]
            i = deny.index("mcp__notes__delete_note")
            self.assertTrue(deny[i + 1].startswith("Read("))
            self.assertFalse(any(d.startswith("Read(") for d in deny[:i]))
            with open(os.path.join(claude_settings.FW, "install", "claude", claude_settings.SETTINGS[kind])) as f:
                core = json.load(f)
            self.assertEqual([d for d in deny if d != "mcp__notes__delete_note"], core["permissions"]["deny"])
        r = subprocess.run([sys.executable, "-I", claude_settings.__file__, "--print"],
                           env=dict(os.environ, ITEM17_SITE=GENERIC_SITE), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_template_values(self):
        from install import render
        out = render.render(self.site)
        self.assertEqual(out["install/units/i17-notes.service"],
                         "[Unit]\nDescription=I17 notes relay (notes.example.com)\n")
        self.assertNotIn("install/units/i17-off.service", out)

    def test_install_core_writes_the_site_files(self):
        import base64
        from cli import core
        from install import claude_settings, client_stamp
        files = core.site_files_b64(self.site)
        self.assertEqual(base64.b64decode(files["SITE_GW_B64"]).decode(), client_stamp.site_gw(self.site))
        self.assertEqual(base64.b64decode(files["JOB_SETTINGS_EDIT_B64"]).decode(),
                         claude_settings.render(self.site, edit=True))
        self.assertEqual(base64.b64decode(files["JOB_SETTINGS_AGENT_B64"]).decode(),
                         claude_settings.render(self.site, agent=True))
        self.assertIn("site_gw.py", core.SITE_FILES_SH)


class Refusals(unittest.TestCase):
    def setUp(self):
        purge()
        self.tmp = make_package()
        self.pkg = os.path.join(self.tmp, "pkg")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        purge()

    def site(self, routes_py=None, claude_py=None):
        if routes_py is not None:
            with open(os.path.join(self.pkg, "fixture_routes", "routes.py"), "a") as f:
                f.write(routes_py)
        if claude_py is not None:
            with open(os.path.join(self.pkg, "fixture_routes", "claude.py"), "w") as f:
                f.write(claude_py)
        with open(GENERIC_SITE) as f:
            text = f.read()
        return config.loads(text + f'\n[site_package]\npath = "{self.pkg}"\nentry_points = {EPS}\n', "test")

    def test_core_route_name_or_prefix(self):
        for extra in ('\ndef gateway_routes(site):\n    return [GatewayRoute("telegram", ("/telegram/",), build, '
                      'params)]\n',
                      '\ndef gateway_routes(site):\n    return [GatewayRoute("notes", ("/mcp/",), build, params)]\n',
                      '\ndef gateway_routes(site):\n    return [GatewayRoute("notes", ("notes",), build, params)]\n',
                      '\ndef gateway_routes(site):\n    return [GatewayRoute("notes", ("/notes/",), build, params), '
                      'GatewayRoute("notes", ("/n2/",), build, params)]\n'):
            purge()
            self.tearDown()
            self.setUp()
            s = self.site(routes_py=extra)
            with self.assertRaises(registry.RegistryError, msg=extra):
                registry.gateway_routes(s)

    def test_client_stamp_cannot_replace_a_core_value(self):
        from install import client_stamp
        s = self.site(routes_py='\ndef client_stamp(site):\n    return {"PREFIX": "evil"}\n')
        with self.assertRaises(registry.RegistryError):
            client_stamp.values(s)

    def test_claude_deny_shapes(self):
        from install import claude_settings
        for bad in ('DENY = "x"\n', 'DENY = ["a", "a"]\n', 'DENY = [" x"]\n', 'DENY = ["Bash"]\n'):
            purge()
            self.tearDown()
            self.setUp()
            s = self.site(claude_py=bad)
            with self.assertRaises(registry.RegistryError, msg=bad):
                claude_settings.render(s)


if __name__ == "__main__":
    unittest.main()
