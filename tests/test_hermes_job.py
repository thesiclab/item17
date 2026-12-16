"""Enrollment and real-socket dispatch boundary tests; no live credentials or model calls."""
import asyncio
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import tomllib
import unittest
from http import HTTPStatus
from types import SimpleNamespace
from unittest.mock import patch

from websockets.asyncio.client import unix_connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosedError, InvalidStatus

from common import config, paths
from manifest import generate, newjob, schema
from tools import hermes_job as job
from tools.hermes_dispatch import dispatch


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.site = self.enterContext(config.using(config.parse({
            "schema": 1, "site": {"name": "fixture"}, "gateway": {"ollama_port": 11434},
        })))
        args = ["hermes-research", "--root", self.tmp.name, "--jobs-dir", self.tmp.name,
                "--skeleton", "--kind", "agent", "--engine", "hermes"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(newjob.main(args), 2)
        self.doc = tomllib.loads((self.path / "hermes-research/job.toml").read_text())

    def test_service_enrolls_only_its_uid_and_scoped_unix_listener(self):
        self.doc["agent"].update(profile="researcher", toolsets=["memory"], dispatch_users=["reader"])
        m = schema.parse(self.doc)
        files = generate.files_for(m)
        unit = files[f"/etc/systemd/system/{m.unit}"]
        test_unit = files[f"/etc/systemd/system/{m.test_unit}"]
        dispatch = f"/run/{self.site.prefix}-job-{m.job_class}/dispatch.sock"
        for line in (f"User=job-{m.job_class}", "PrivateNetwork=yes", "StateDirectoryMode=0700",
                     "IPAddressDeny=any", "Restart=always", " --service ", f"={dispatch}"):
            self.assertIn(line, unit)
        self.assertNotIn(dispatch, test_unit)
        self.assertEqual(newjob.activators(m), [m.unit])
        self.assertFalse(any(s.endswith((".socket", ".timer")) for s in files))
        self.assertNotIn("reader", generate.sysusers(m))
        self.assertIn(f"d {Path(dispatch).parent} 0700 {m.user} {m.user} -\n", generate.tmpfiles(m))
        self.assertIn(f"a+ {Path(dispatch).parent} - - - - u:reader:--x,d:u:reader:rw-\n", generate.tmpfiles(m))
        policy = json.loads(files[f"{self.site.etc}/hermes/{m.job_class}/config.yaml"])
        self.assertEqual(policy["platform_toolsets"]["cli"], ["memory"])
        self.assertEqual(policy["model"]["base_url"], f"http://127.0.0.1:{paths.BRIDGE_PORT}/ollama/v1")
        self.assertEqual(policy["model"]["default"], self.doc["routes"]["ollama"]["models"][0])
        self.assertIn(m.test_unit, newjob.apply_script(m, list(files)))

    def test_refuses_privilege_and_policy_bypasses(self):
        agent = self.doc["agent"]
        cases = (
            (dict(agent=dict(agent, profile="default")), "named Hermes profile"),
            (dict(agent=dict(agent, toolsets=["terminal"])), "toolsets"),
            (dict(agent=dict(agent, dispatch_users=["root"])), "unprivileged Unix users"),
            (dict(agent=dict(agent, model="different")), "explicitly granted"),
            (dict(agent=dict(agent, python="/home/user/venv/python")), "root-installed"),
            (dict(service={"heartbeat_sec": 60, "ingress": {"webapp": "127.0.0.1:9080"}}), "without TCP ingress"),
            (dict(command=["/usr/bin/bash"]), "exactly the agent job runner"),
            (dict(schedule={}), "without TCP ingress or a schedule"),
            (dict(sandbox={"private_network": False, "ip_address_allow": ["127.0.0.1"]}), "gateway only"),
            (dict(credentials={"raw": []}), "not allowed for a Hermes agent job"),
            (dict(environment={"HERMES_HOME": "/tmp"}), "not allowed for a Hermes agent job"),
        )
        for update, error in cases:
            with self.subTest(update=update), self.assertRaisesRegex(schema.ManifestError, error):
                schema.parse(dict(self.doc, **update))


def rpc(method, params, id="request"):
    return json.dumps({"jsonrpc": "2.0", "id": id, "method": method, "params": params})


class DispatchSocket(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        self.role = "researcher"
        self.authority = str(self.home / ".hermes/profiles" / self.role)
        self.path = self.root / "dispatch.sock"
        self.ticket = "B" * 43
        self.received = []
        self.admitted = False
        self.profile_match = True
        self.settings = job.Settings(self.root, self.root / "policy", self.role,
                                    "http://127.0.0.1:8088/ollama/v1", self.path,
                                    frozenset({os.getuid()}), self.root / "heartbeat", 60, ["memory"])

    def boundary(self, conn, request):
        if (request.path != "/api/ws" or
                f"hermes-gateway-ticket.{self.ticket}" not in request.headers.get("Sec-WebSocket-Protocol", "")):
            return conn.respond(HTTPStatus.FORBIDDEN, "Denied")

    async def gateway(self, ws):
        async for raw in ws:
            msg = json.loads(raw)
            method, params = msg["method"], msg["params"]
            if method == "runtime.describe":
                result = {"profile_id": self.authority if self.profile_match else "default"}
            else:
                self.received.append((method, params))
                if method == "session.create":
                    result = {"session_id": "role-session"}
                elif method == "prompt.submit":
                    self.admitted = True
                    result = {"admission_id": "turn-1", "status": "queued"}
                elif method == "prompt.receipt" and self.admitted:
                    result = {"status": "terminal", "outcome": "completed", "result": {"reply": "Done"}}
                else:
                    result = {"session_id": "role-session", "previous_turn_admitted": self.admitted}
            await ws.send(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}))

    @contextlib.asynccontextmanager
    async def listening(self, settings=None):
        async with serve(self.gateway, "127.0.0.1", 0, process_request=self.boundary,
                         subprotocols=["hermes-gateway-v1"]) as native:
            async def target(settings, home):
                self.assertEqual((settings.profile, home), (self.role, self.home))
                return (f"ws://127.0.0.1:{native.sockets[0].getsockname()[1]}/api/ws",
                        ["hermes-gateway-v1", f"hermes-gateway-ticket.{self.ticket}"])
            with patch.object(job, "_attach_target", target):
                dispatch = job.Dispatch(settings or self.settings, self.home)
                async with dispatch.serve():
                    yield dispatch

    def dial(self, profile="researcher", **kwargs):
        return unix_connect(self.path, uri=f"ws://localhost/api/ws?profile={profile}", **kwargs)

    async def test_admission_is_forwarded_then_second_client_resumes_same_profile(self):
        async with self.listening():
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o660)
            events = []
            send = SimpleNamespace(create="stable-create", session=None, admission=None, submission="stable-turn",
                                   text="Review the supplied notes.", wait=False, timeout=3)
            self.assertEqual(await dispatch(self.path, self.role, send, events.append), 0)
            self.assertEqual(events[-1], {"phase": "admission", "session_id": "role-session", "status": "queued",
                                         "admission_id": "turn-1", "submission_id": "stable-turn"})
            follow = SimpleNamespace(create=None, session="role-session", admission="turn-1", submission=None,
                                     timeout=3)
            self.assertEqual(await dispatch(self.path, self.role, follow, events.append), 0)
            self.assertEqual(events[-1], {"phase": "settlement", "session_id": "role-session", "admission_id": "turn-1",
                                         "status": "terminal", "outcome": "completed", "result": {"reply": "Done"}})
            self.assertEqual(self.received[0], ("session.create", {"request_id": "stable-create", "source": "tool",
                                                                    "toolsets": ["memory"]}))
        self.assertFalse(self.path.exists())

    async def test_rejects_oversized_utf8_submission_before_forwarding_a_turn(self):
        async with self.listening():
            send = SimpleNamespace(create="test", session=None, admission=None, submission="turn",
                                   text="🦉" * (64 * 1024), wait=False, timeout=3)
            with self.assertRaisesRegex(ValueError, "frame limit"):
                await dispatch(self.path, self.role, send, lambda _event: None)
            self.assertFalse(self.admitted)

    async def test_refuses_default_foreign_browser_and_wrong_uid(self):
        from dataclasses import replace
        async with self.listening():
            for role in ("default", "release-verifier", "researcher&token=attacker"):
                with self.subTest(role=role), self.assertRaises(InvalidStatus) as err:
                    async with self.dial(role):
                        self.fail("unexpected foreign profile connection")
                self.assertEqual(err.exception.response.status_code, 404)
            with self.assertRaises(InvalidStatus) as err:
                async with self.dial(origin="http://localhost"):
                    self.fail("unexpected browser connection")
            self.assertEqual(err.exception.response.status_code, 403)
        async with self.listening(replace(self.settings, uids=frozenset({os.getuid() + 1}))):
            with self.assertRaises(InvalidStatus) as err:
                async with self.dial():
                    self.fail("unexpected UID authorized")
            self.assertEqual(err.exception.response.status_code, 403)

    async def test_policy_and_raw_operator_requests_never_reach_hermes(self):
        async with self.listening():
            for raw in (rpc("session.create", {"request_id": "x", "toolsets": ["terminal"]}),
                        rpc("session.create", {"request_id": "x", "provider": "other"}),
                        rpc("session.create", {"request_id": "x", "profile": "default"}),
                        rpc("session.create", {"request_id": "x", "cwd": "/etc"}),
                        rpc("approval.respond", {}), rpc("terminal.run", {}),
                        '{"jsonrpc":"2.0","id":1,"method":"ping","params":{},"params":{}}'):
                with self.subTest(raw=raw):
                    async with self.dial() as client:
                        await client.send(raw)
                        with self.assertRaises(ConnectionClosedError) as err:
                            await asyncio.wait_for(client.recv(), 3)
                        self.assertEqual(err.exception.rcvd.code, 1008)
            self.assertEqual(self.received, [])

    async def test_handshake_with_wrong_native_authority_fails_before_admission(self):
        self.profile_match = False
        async with self.listening():
            async with self.dial() as client:
                await client.send(rpc("session.create", {"request_id": "x"}))
                with self.assertRaises(ConnectionClosedError) as err:
                    await asyncio.wait_for(client.recv(), 3)
                self.assertEqual(err.exception.rcvd.code, 1011)
            self.assertEqual(self.received, [])
