"""Doors (common/doors.py, cli/door.py): one description per door, built mint -> gate -> agentgateway, and a generator
that refuses anything else. Temporary directories stand in for /etc; the end-to-end test runs the pinned agentgateway
against a local fake upstream."""

import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from agentgateway import gen
from cli import door as dm
from cli import native
from common import config, doors, paths, tiers, tokens
from common.httpmini import Request
from gate import verbs
from gate.server import Gate
from gate.verbs import Reject
from manifest import schema
from manifest.schema import ManifestIndex
from mint.server import Mint, Refused
from tests.helpers import quiet_log
from tests.test_agentgateway_live import Agw, HAVE_BIN, SKIP_MSG, free_port

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "doors"
UIDS = {"agent": 41001, "nobody": 65534}
KEY = b"sk-test-door-key"


def door_doc(name="owui", upstream="http://127.0.0.1:9", **over):
    d = json.loads((FIXTURES / "open-webui.json").read_text())
    d["door"] = name
    d["upstream"] = upstream
    for r in d["rows"]:
        r["id"] = name + r["id"][len("open-webui"):]
    d.update(over)
    return d


class Site(unittest.TestCase):
    """A temporary site: doors, tier list, credential store and gateway config under one folder."""

    def setUp(self):
        self.site = config.loads(native.site_text(REPO, "agent"))
        self.enterContext(config.using(self.site))
        self.tmp = tempfile.mkdtemp(prefix="doors-")
        self.addCleanup(shutil.rmtree, self.tmp)
        e = self.site.env_prefix
        t = self.tmp
        self.enterContext(patch.dict(os.environ, {
            f"{e}_DOORS_DIR": f"{t}/etc/doors", f"{e}_TIERS": f"{t}/etc/approve/tiers.json",
            f"{e}_AGW_CONFIG": f"{t}/etc/agentgateway/config.yaml", f"{e}_CREDSTORE": f"{t}/credstore",
            f"{e}_APPROVE_STATE": f"{t}/var/approve", f"{e}_MANIFEST_DIR": f"{t}/etc/jobs"}))
        for d in ("etc/doors", "etc/approve", "etc/agentgateway", "etc/jobs", "var/approve/gate"):
            os.makedirs(f"{t}/{d}")
        os.makedirs(doors.cred_dir(), mode=0o700)
        Path(paths.TIERS).write_bytes(tiers.dumps({"v": 1, "rows": []}))
        os.chmod(paths.TIERS, 0o644)
        self.uid = os.getuid()
        self.assertEqual(gen.write_checked({}, owner=self.uid), [])     # the install's empty config and its record

    def put_door(self, doc):
        """By hand, all three pieces: what the pipeline leaves behind."""
        d = doors.parse(doc)
        Path(doors.doors_dir(), d.name + ".json").write_bytes(doors.dumps(d))
        Path(doors.cred_dir(), d.cred).write_bytes(KEY)
        t = tiers.read(paths.TIERS, self.uid)
        Path(paths.TIERS).write_bytes(tiers.dumps(tiers.add_rows(t, d.tier_rows(), now=1)))
        return d

    def config_text(self):
        return Path(paths.AGW_CONFIG).read_text()


class DoorFile(unittest.TestCase):
    def setUp(self):
        self.enterContext(config.using(config.loads(native.site_text(REPO, "agent"))))

    def test_open_webui_and_github_doors(self):
        ow = doors.load(str(FIXTURES / "open-webui.json"))
        self.assertEqual((ow.host, ow.tls, ow.header, ow.prefix), ("127.0.0.1:3000", False, "Authorization", "Bearer "))
        self.assertEqual(ow.rows_for("GET", "/api/models"), ["open-webui-read"])
        self.assertEqual(ow.rows_for("GET", "/api/v1/auths/API_KEY"), ["open-webui-read", "open-webui-secret-read"])
        self.assertEqual(ow.rows_for("POST", "/api/v1/models/create"), ["open-webui-write"])
        gh = doors.load(str(FIXTURES / "github.json"))
        self.assertEqual((gh.host, gh.tls), ("api.example.com:443", True))
        self.assertEqual(gh.rows_for("PUT", "/repos/o/r/pulls/7/merge"), ["github-write", "github-merge"])
        self.assertEqual([r["tier"] for r in gh.tier_rows()], ["free", "touch", "touch"])
        tiers.add_rows({"v": 1, "rows": []}, gh.tier_rows() + ow.tier_rows(), now=1)   # valid tier rows

    def test_manifest_accepts_inventory_names_without_granting_job_scope(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(doors, "doors_dir", return_value=tmp):
            generic = doors.generic("inventory", "api.example.com", "/health")
            Path(tmp, "inventory.json").write_bytes(doors.dumps(generic))
            legacy = {"v": 1, "door": "catalog", "service": "Catalog", "account": "reporter",
                      "routes": ["job-catalog-list"], "creds": [], "rows": [], "users": ["jobs"],
                      "probe": {"access": "read only"}}
            Path(tmp, "catalog.json").write_text(json.dumps(legacy))
            Path(tmp, "unregistered.json").write_text("{}")
            data = {"schema": 1, "class": "reporter", "uid": config.site().uid_min,
                    "command": ["/usr/bin/true"],
                    "routes": {"inventory": {}, "catalog": {"verbs": ["list"]}, "job-catalog-list": {}}}
            m = schema.parse(data)
            self.assertEqual(m.scope, [])
            self.assertEqual(gen.generate({m.job_class: m}, doors={"inventory": generic})["routes"][0]["name"],
                             "door-inventory")
            for name in ("unregistered", "job-catalog", "wallet-subs"):
                with self.subTest(name=name), self.assertRaisesRegex(schema.ManifestError, "unknown route|only the wallet"):
                    schema.parse(dict(data, routes={name: {}}))

    def test_refused_descriptions(self):
        def bad(**over):
            with self.assertRaises(doors.DoorError):
                doors.parse(door_doc(**over))
        bad(upstream="http://example.com")                         # the key would cross the internet in clear
        bad(upstream="https://example.com/api")                    # no path
        bad(name="telegram")                                       # a core route's name
        bad(test={"method": "POST", "path": "/x"})                 # TEST is a read
        rows = door_doc()["rows"]
        bad(rows=[dict(rows[2], tier="free")] + rows[:2])          # a free write
        bad(rows=rows[:2])                                         # writes with no row
        bad(rows=[dict(r, id="other-" + r["id"]) for r in rows])   # rows belong to the door
        self.assertEqual(doors.generic("api", "api.example.com", "/v1/me").rows_for("DELETE", "/x"), ["api-write"])


class Generator(Site):
    def test_door_route_only_for_the_operator_session(self):
        self.put_door(door_doc())
        self.assertEqual(gen.write_checked({}, owner=self.uid), [])
        cfg = json.loads(self.config_text().partition("\n")[2])
        (r,) = [r for r in cfg["routes"] if r["name"] == "door-owui"]
        self.assertIn(f'jwt.sub == "{doors.subject()}"', r["policies"]["authorization"]["rules"][0]["require"])
        self.assertEqual(r["backends"][0]["policies"]["backendAuth"]["key"]["location"]["header"],
                         {"name": "Authorization", "prefix": "Bearer "})
        self.assertEqual(r["matches"], [{"path": {"pathPrefix": "/owui/"}}])

    def assert_refused(self, why):
        before = self.config_text()
        probs = gen.write_checked({}, owner=self.uid)
        self.assertTrue(any(why in p for p in probs), probs)
        self.assertEqual(self.config_text(), before)                  # the last good config stays
        lines, problems = dm.Pipeline(FakeHost(self), state=self.tmp).doctor()
        self.assertTrue(any(why in p for p in problems), problems)

    def test_deleted_gate_row_is_refused_and_reported(self):
        self.put_door(door_doc())
        self.assertEqual(gen.write_checked({}, owner=self.uid), [])
        t = tiers.read(paths.TIERS, self.uid)
        Path(paths.TIERS).write_bytes(tiers.dumps(tiers.remove_rows(t, ["owui-write"])))
        self.assert_refused("tier rows missing from")

    def test_hand_added_route_is_refused_and_reported(self):
        cfg = json.loads(self.config_text().partition("\n")[2])
        cfg["routes"].append({"name": "door-sneaky", "gateways": self.site.prefix,
                              "matches": [{"path": {"pathPrefix": "/sneaky/"}}], "backends": [{"host": "127.0.0.1:1"}]})
        Path(paths.AGW_CONFIG).write_text("# hand edit\n" + json.dumps(cfg))
        self.assert_refused("routes not from a door or a class: door-sneaky")
        lines, problems = dm.Pipeline(FakeHost(self), state=self.tmp).doctor()
        self.assertIn(f"route door-sneaky in {paths.AGW_CONFIG} has no door file (not from the pipeline)", problems)

    def test_hand_dropped_door_file_and_lone_key_are_refused(self):
        d = doors.parse(door_doc())
        Path(doors.doors_dir(), "owui.json").write_bytes(doors.dumps(d))
        self.assert_refused("no sealed credential")
        os.unlink(Path(doors.doors_dir(), "owui.json"))
        Path(doors.cred_dir(), "stray").write_bytes(KEY)
        self.assert_refused("sealed credential stray")


class FakeHost(dm.Host):
    """Seals as plain files, runs the pinned agentgateway from the generated config, and calls a door through an
    in-process mint and gate: the same objects the services run."""

    def __init__(self, t, upstream_fail=False):
        self.t = t
        self.port = free_port()
        self.key = tokens.generate_key()
        self.signer = tokens.Signer(self.key)
        self.jwks = os.path.join(t.tmp, "jwks.json")
        tokens.write_jwks(self.jwks, [self.key.public_key()])
        self.agw = None
        self.mint = Mint(self.signer, ManifestIndex({}), uid_of=UIDS.get, invocation_id=lambda _: None,
                         log=quiet_log())
        self.gate = Gate(self.signer.keyset)

    def gen_kwargs(self):
        return {"port": self.port, "jwks_path": self.jwks, "creds_dir": doors.cred_dir(), "readiness": "off"}

    def owner(self):
        return os.getuid()

    def seal(self, name, value):
        p = os.path.join(doors.cred_dir(), name)
        Path(p).write_bytes(value)
        return f"sealed (test): {p}"

    def load(self):
        self.stop()
        cfg = json.loads(Path(paths.AGW_CONFIG).read_text().partition("\n")[2])
        self.agw = Agw(cfg, self.t.tmp)
        self.agw.start()
        self.gate.agw = ("127.0.0.1", self.port)

    def stop(self):
        if self.agw:
            self.agw.stop()
            self.agw = None

    def call(self, user, name, method, path, body=b""):
        try:
            token = self.mint.handle_request(UIDS[user], {"op": "issue"})["token"]
        except Refused as e:
            return 0, str(e).encode()
        req = Request(method, f"/{name}{path}", "HTTP/1.1", [(paths.TOKEN_HEADER, token)], body)
        try:
            with patch.object(verbs, "DOOR_STATE_OWNER", os.getuid()):
                _, up, tok = self.gate.authorize(req, UIDS[user])
        except Reject as e:
            return e.status, e.msg.encode()
        conn, resp = self.gate._send(up, tok, up.path, None)
        try:
            return resp.status, resp.read()
        finally:
            conn.close()


class Upstream(BaseHTTPRequestHandler):
    seen: list = []
    fail = False

    def _any(self):
        Upstream.seen.append((self.command, self.path, self.headers.get("authorization"),
                              self.headers.get(paths.TOKEN_HEADER)))
        out = b'[{"email":"admin@example.com","role":"admin"}]'
        self.send_response(500 if Upstream.fail else 200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_HEAD = _any

    def log_message(self, *a):
        pass


@unittest.skipUnless(HAVE_BIN, SKIP_MSG)
class Pipeline(Site):
    def setUp(self):
        super().setUp()
        Upstream.seen, Upstream.fail = [], False
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.addCleanup(self.up.server_close)
        self.addCleanup(self.up.shutdown)
        self.host = FakeHost(self)
        self.addCleanup(self.host.stop)
        self.log = []
        self.p = dm.Pipeline(self.host, out=self.log.append, state=self.tmp + "/state")
        self.door = doors.parse(door_doc(upstream=f"http://127.0.0.1:{self.up.server_address[1]}"))

    def test_add_tests_through_the_gateway_then_remove_in_reverse(self):
        self.p.check_add(self.door)
        self.assertEqual(self.p.add(self.door, KEY), 0, "\n".join(self.log))
        steps = [line for line in self.log if line.startswith("step ")]
        self.assertEqual(steps, ["step 1/3 mint", "step 2/3 gate", "step 3/3 agentgateway"])
        undo = [line for line in self.log if line.startswith("Undo: sudo bash ")][0].split()[-1]
        self.assertIn("door remove owui --operator agent --description " + self.tmp + "/state/door-owui-",
                      Path(undo).read_text())
        # the upstream saw the sealed key, the path without /owui, and never the session's pass
        self.assertIn(("GET", "/api/models", "Bearer " + KEY.decode(), None), Upstream.seen)
        self.assertIn("PASS: nobody refused", "\n".join(self.log))
        probe = json.loads(Path(doors.probe_path("owui")).read_text())
        self.assertEqual((probe["status"], probe["path"], probe["access"]), (200, "/api/v1/users/all", "admin"))
        self.assertEqual(self.p.doctor()[1], [])
        # the rows decide at the gate: a write takes owui-write (window, closed), a secret read too
        self.assertEqual(self.host.call("agent", "owui", "POST", "/api/v1/models/create", b"{}")[0], 403)
        self.assertEqual(self.host.call("agent", "owui", "GET", "/api/v1/auths/api_key")[0], 403)
        self.assertEqual(self.p.remove(self.door), 0, "\n".join(self.log))
        self.assertEqual(self.p.traces("owui", self.door), [])
        self.assertEqual(json.loads(self.config_text().partition("\n")[2])["routes"], [])
        self.assertEqual(self.p.doctor(), ([], []))

    def test_failed_test_takes_everything_back(self):
        Upstream.fail = True
        self.assertEqual(self.p.add(self.door, KEY), 1)
        self.assertIn("FAILED at step 3 (agentgateway): TEST GET /api/models as agent: HTTP 500", "\n".join(self.log))
        self.assertEqual(self.p.traces("owui", self.door), [])
        self.assertEqual(self.p.doctor(), ([], []))

    def test_add_refuses_a_door_that_is_partly_there(self):
        Path(doors.cred_dir(), "owui").write_bytes(KEY)
        with self.assertRaisesRegex(dm.StepFailed, "already has: sealed key"):
            self.p.check_add(self.door)


if __name__ == "__main__":
    unittest.main()
