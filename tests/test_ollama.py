"""Ollama door: the class's exact models, one operation, one site-owned destination."""

import json
import os
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from agentgateway import gen
from common import config, paths, tokens
from gate.server import Gate, serve
from manifest.schema import ManifestError, parse
from tests.fakes import FakeUpstream, sse_responder, unix_http, wait_for
from tests.helpers import quiet_log
from tests.test_agentgateway_live import Agw, HAVE_BIN, SKIP_MSG, free_port, req

CHAT = "/ollama/v1/chat/completions"
MODEL = "qwen3:8b"
PROMPT = {"model": MODEL, "messages": [{"role": "user", "content": "Hello"}], "stream": True}
EVENT = b'data: {"choices":[{"delta":{"content":"Hi"}}]}\n\n'



def site(port):
    return config.parse({"schema": 1, "site": {"name": "fixture"}, "gateway": {"ollama_port": port}})


def manifest(role="researcher", grant=None):
    data = {"schema": 1, "class": role, "uid": 20035 if role == "researcher" else 20036,
            "command": ["/usr/bin/python3", "/srv/jobs/fake.py"]}
    if grant is not None:
        data["routes"] = {"ollama": grant}
    return parse(data)


class TestOllamaConfig(unittest.TestCase):
    def test_site_and_class_must_both_opt_in(self):
        with self.assertRaisesRegex(ManifestError, "configure gateway.ollama_port"):
            manifest(grant={"models": [MODEL]})
        with config.using(site(11434)):
            other = manifest("release-verifier")
            self.assertNotIn("ollama-chat", [r["name"] for r in gen.generate({other.job_class: other})["routes"]])
            for grant in ({"models": []}, {"models": ["*"]}, {"models": [MODEL], "host": "example.com"}):
                with self.subTest(grant=grant), self.assertRaises(ManifestError):
                    manifest(grant=grant)
            researcher = manifest(grant={"models": [MODEL]})
        self.assertNotIn("ollama-chat", [r["name"] for r in gen.generate({researcher.job_class: researcher})["routes"]])


@unittest.skipUnless(HAVE_BIN, SKIP_MSG)
class TestOllamaChain(unittest.TestCase):
    def test_streaming_inference_and_refusals(self):
        with ExitStack() as close:
            workdir = Path(close.enter_context(TemporaryDirectory()))
            upstream = close.enter_context(FakeUpstream({"/v1/chat/completions": sse_responder([EVENT, b"data: [DONE]\n\n"])}))
            other_upstream = close.enter_context(FakeUpstream())
            close.enter_context(config.using(site(upstream.port)))
            researcher = manifest(grant={"models": [MODEL]})
            verifier = manifest("release-verifier")
            key = tokens.generate_key()
            signer = tokens.Signer(key)
            jwks = str(workdir / "jwks.json")
            tokens.write_jwks(jwks, [key.public_key()])
            agw = Agw(gen.generate({m.job_class: m for m in (researcher, verifier)}, port=free_port(),
                                   jwks_path=jwks, readiness=f"unix:{workdir / 'ready.sock'}"), str(workdir))
            close.callback(agw.stop)
            agw.start()
            socket_path = str(workdir / "gate.sock")
            gate = Gate(signer.keyset, ("127.0.0.1", agw.port), log=quiet_log(), agw_uid=os.getuid())
            stop = threading.Event()
            thread = threading.Thread(target=serve, args=(gate, socket_path, stop), daemon=True)
            thread.start()
            close.callback(thread.join, 2)
            close.callback(stop.set)
            self.assertTrue(wait_for(socket_path))

            def token(job, *, scoped=False):
                grant = researcher if scoped else job
                return signer.sign(tokens.build_claims(tokens.MintRequest(job.job_class, job.unit, os.getuid(),
                                                                           grant.scope, grant.tctx())))

            def call(path=CHAT, payload=PROMPT, *, job=researcher, method="POST", headers=None):
                return unix_http(socket_path, method, path,
                                 {paths.TOKEN_HEADER_NAME: token(job), "Content-Type": "application/json",
                                  **(headers or {})}, json.dumps(payload).encode())

            status, headers, body = call(headers={"Authorization": "Bearer placeholder"})
            self.assertEqual(status, 200, body)
            self.assertEqual(headers["content-type"], "text/event-stream")
            self.assertEqual(body, EVENT + b"data: [DONE]\n\n")
            forwarded, = upstream.seen
            self.assertEqual(forwarded["path"], "/v1/chat/completions")
            self.assertEqual(json.loads(forwarded["body"]), PROMPT)
            self.assertNotIn("authorization", forwarded["headers"])
            self.assertNotIn(paths.TOKEN_HEADER, forwarded["headers"])
            upstream.seen.clear()

            self.assertEqual(call(job=verifier)[0], 403)
            self.assertEqual(call(payload={**PROMPT, "model": "unlisted:latest"})[0], 403)
            destination = f"http://127.0.0.1:{other_upstream.port}"
            self.assertEqual(call(payload={**PROMPT, "base_url": destination})[0], 400)
            self.assertEqual(call(path=f"{CHAT}?url={destination}")[0], 404)
            self.assertEqual(call(path="/ollama/api/pull")[0], 404)
            self.assertEqual(call(method="GET")[0], 404)
            wrong_class = {paths.TOKEN_HEADER_NAME: token(verifier, scoped=True)}
            self.assertEqual(req(agw.port, CHAT, headers=wrong_class)[0], 403)
            self.assertEqual(req(agw.port, "/ollama/api/pull", headers={paths.TOKEN_HEADER_NAME: token(researcher)})[0], 404)
            self.assertEqual(upstream.seen, [])
            self.assertEqual(other_upstream.seen, [])
