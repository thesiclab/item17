"""Offline native profile checks; no host units, accounts, firewall, or public upstream."""
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from unittest.mock import patch

from adapt import telegram_shim
from cli import credential_status, native
from common import config, paths, tokens
from common.httpmini import Request
from gate.server import Gate
from gate.verbs import Reject
from install import native_runtime
from manifest import schema
from mint.server import Mint
from tests.test_agentgateway_live import Agw, HAVE_BIN, free_port
from agentgateway import gen

REPO = Path(__file__).resolve().parents[1]
NOW = 2_000_000_000
STUB_TOKEN = '12345:stub_token'


@contextmanager
def serving(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


class NativeTests(unittest.TestCase):
    def setUp(self):
        self.site = config.loads(native.site_text(REPO, 'nobody'))
        self.enterContext(config.using(self.site))

    def model(self, uid=20042, chat=-42, topic=103):
        return schema.parse(tomllib.loads(native.notifier(self.site, uid, chat, topic)))

    def run_bundle(self, bundle, root, answer='y', suffix='01', path=None):
        env = dict(native.ENV, SIMULATE='1', ROOT=str(root), NATIVE_SIM_PY=sys.executable,
                   SIM_NOW='20261211T0000' + suffix)
        if path:
            env['PATH'] = f"{path}:{env['PATH']}"
        with tempfile.TemporaryDirectory(dir=root) as stage:
            dest = bundle.write(stage)
            return subprocess.run(['bash', str(Path(dest) / 'run.sh')], input=answer + '\n', text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=10)

    def install_bundle(self, root):
        return native.build_install(self.site, REPO, 65534, b'test gateway payload')

    def test_transaction_empty_uninstall_and_undo(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            bundle = self.install_bundle(root)
            cfg = root / 'etc/trailcam/agentgateway/config.yaml'
            result = self.run_bundle(bundle, root, answer='n')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertFalse(cfg.exists())
            result = self.run_bundle(bundle, root)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('TEST: empty policy', result.stdout)
            self.assertEqual(json.loads(cfg.read_text().split('\n', 1)[1])['routes'], [])
            units = root / 'etc/systemd/system'
            self.assertFalse((units / 'trailcam-adapt.socket').exists())
            self.assertFalse(list(units.glob('*job*')))
            state = root / native.native_state(self.site).lstrip('/')
            undo = next(state.glob('undo-native-install-*.sh'))
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)
            unrelated = units / 'trailcam-adapt.socket'
            unrelated.write_text('owned by another local component')
            self.assertEqual(undo.stat().st_mode & 0o777, 0o700)
            result = self.run_bundle(bundle, root)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            key = next((root / 'var/lib/trailcam-mint/keys').glob('*.pem'))
            original_key = key.read_bytes()
            for present in ('etc/trailcam/jobs/occupied.toml', 'etc/credstore.encrypted/trailcam-agw/occupied',
                            'etc/trailcam/local-policy.backup'):
                marker = root / present
                marker.touch()
                result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='02')
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertTrue(marker.exists())
                marker.unlink()
            original_config = cfg.read_bytes()
            cfg.write_text('preserve a local replacement')
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='02')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual(cfg.read_text(), 'preserve a local replacement')
            cfg.write_bytes(original_config)
            status_dir = root / credential_status.LIB.lstrip('/')
            moved = root / 'moved-status'
            status_dir.rename(moved)
            status_dir.symlink_to(moved, target_is_directory=True)
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='02')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn('replaced path', result.stdout)
            self.assertTrue(status_dir.is_symlink())
            self.assertTrue(key.exists())
            status_dir.unlink()
            moved.rename(status_dir)
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='02')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertFalse(cfg.exists())
            self.assertFalse(key.exists())
            restore = next(state.glob('undo-native-uninstall-*.sh'))
            result = subprocess.run(['bash', str(restore), '--yes'], text=True, capture_output=True, timeout=10,
                                    env=dict(native.ENV, SIMULATE='1', ROOT=str(root)))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(key.read_bytes(), original_key)
            self.assertTrue(cfg.exists())
            self.assertEqual(unrelated.read_text(), 'owned by another local component')

    def test_failed_install_and_failed_uninstall_restore(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            bundle = self.install_bundle(root)
            bundle.verify += '\nv "forced failed test" false\n'
            result = self.run_bundle(bundle, root)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn('running the recorded undo', result.stdout)
            self.assertFalse((root / 'etc/trailcam').exists())
            self.assertFalse((root / credential_status.LIB.lstrip('/')).exists())
            self.assertFalse(list((root / 'etc/systemd/system').iterdir()))
            result = self.run_bundle(self.install_bundle(root), root, suffix='02')
            self.assertEqual(result.returncode, 0, result.stdout)
            remove = native.build_uninstall(self.site, root)
            remove.verify += '\nv "forced removal TEST failure" false\n'
            result = self.run_bundle(remove, root, suffix='03')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn('empty native pipe restored', result.stdout)
            self.assertTrue((root / 'etc/trailcam/native-owner').exists())
            self.assertTrue((root / credential_status.LIB.lstrip('/')).is_dir())

    def creds_stub(self, root, tpm):
        # systemd-creds: has-tpm2 answers as asked; encrypt writes a marker (never the value) to its output
        stubs = root / 'stubs'
        stubs.mkdir()
        (stubs / 'systemd-creds').write_text(
            f'#!/bin/bash\n[[ "$1" == has-tpm2 ]] && exit {0 if tpm else 1}\n'
            'if [[ "$1" == encrypt ]]; then v="$(cat)"; printf "sealed:%s" "${#v}" >"${!#}"; fi\n')
        (stubs / 'systemd-creds').chmod(0o755)
        return stubs

    def test_seal_then_undo_then_uninstall(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            self.assertEqual(self.run_bundle(self.install_bundle(root), root).returncode, 0)
            stubs = self.creds_stub(root, tpm=False)
            result = self.run_bundle(native.build_seal(self.site, 'github-token'), root, answer='y\ns3cret',
                                     suffix='02', path=stubs)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('sealed with the host key (trial mode, weaker: a copy of this disk can open it)', result.stdout)
            self.assertNotIn('s3cret', result.stdout)
            sealed = root / 'etc/credstore.encrypted/trailcam-agw/github-token'
            self.assertEqual(sealed.read_text(), 'sealed:6')
            dropin = root / 'etc/systemd/system/trailcam-agw.service.d'
            self.assertIn('LoadCredentialEncrypted=github-token:', (dropin / '10-credentials.conf').read_text())
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='03')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertTrue(sealed.exists())
            state = root / native.native_state(self.site).lstrip('/')
            undo = next(state.glob('undo-seal-github-token-*.sh'))
            result = subprocess.run(['bash', str(undo), '--yes'], text=True, capture_output=True, timeout=10,
                                    env=dict(native.ENV, SIMULATE='1', ROOT=str(root)))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(sealed.exists())
            self.assertFalse(dropin.exists())
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='04')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertFalse((root / 'etc/trailcam').exists())

    def test_seal_with_a_tpm_says_so(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            self.assertEqual(self.run_bundle(self.install_bundle(root), root).returncode, 0)
            result = self.run_bundle(native.build_seal(self.site, 'github-token'), root, answer='y\nv',
                                     suffix='02', path=self.creds_stub(root, tpm=True))
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('sealed to the TPM', result.stdout)
            self.assertNotIn('weaker', result.stdout)

    def test_native_seal_needs_the_installed_profile(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch) / 'root'
            root.mkdir()
            p = subprocess.run([str(REPO / 'tools/item17-native'), 'seal', 'github-token', '--operator', 'nobody',
                                '--simulate', '--root', str(root)], text=True, capture_output=True, timeout=5)
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(list(root.iterdir()), [])

    def test_service_ids_exclude_delegated_user_and_group_ranges(self):
        with tempfile.TemporaryDirectory() as tmp:
            etc = Path(tmp)
            (etc / 'nsswitch.conf').write_text('subid: files\n')
            (etc / 'login.defs').write_text('UID_MIN 300\nGID_MIN 300\n')
            (etc / 'subuid').write_text('user:298:2\n')
            (etc / 'subgid').write_text('group:296:2\n')
            with patch.object(native.pwd, 'getpwuid', side_effect=KeyError), patch.object(native.grp, 'getgrgid', side_effect=KeyError):
                self.assertEqual(native.service_ids(2, etc), [295, 294])
                (etc / 'nsswitch.conf').write_text('subid: sss\n')
                with self.assertRaisesRegex(ValueError, 'subordinate ID backend'):
                    native.service_ids(2, etc)

    def test_rejects_nonvendor_binary_before_install(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            exe = Path(scratch) / 'untrusted'
            exe.write_bytes(b'not agentgateway')
            root = Path(scratch) / 'root'
            root.mkdir()
            p = subprocess.run([str(REPO / 'tools/item17-native'), 'install', '--operator', 'nobody',
                                '--gateway', str(exe), '--simulate', '--root', str(root)], text=True,
                               capture_output=True, timeout=5)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn('VENDOR.md', p.stderr)
            self.assertEqual(list(root.iterdir()), [])

    def test_gate_matches_peer_class_operation_destination_and_ttl(self):
        m = self.model()
        s1, s2 = socket.socketpair()
        self.addCleanup(s1.close)
        self.addCleanup(s2.close)
        signer = tokens.Signer(tokens.generate_key())
        mint = Mint(signer, schema.ManifestIndex({m.job_class: m}), invocation_id=lambda _: None, clock=lambda: NOW)
        token = mint.mint_for(m, m.unit)
        gate = Gate(signer.keyset, clock=lambda: NOW, policy=native_runtime.policy({m.job_class: m}))

        def request(t=token, target='/telegram/send', body=b'{"text":"test ready"}', method='POST'):
            return Request(method, target, 'HTTP/1.1',
                           [(paths.TOKEN_HEADER, t), ('content-type', 'application/json')], body)

        peer_uid = gate.peer_uid(s1)
        self.assertEqual(peer_uid, os.getuid())
        if peer_uid != m.uid:
            with self.assertRaisesRegex(Reject, 'does not own this token'):
                gate.authorize(request(), peer_uid)
        claims, upstream, _ = gate.authorize(request(), m.uid)
        self.assertEqual(upstream.path, '/telegram/sendMessage')
        self.assertEqual(json.loads(upstream.body)['message_thread_id'], 103)
        bad_destination = self.model(chat=-43).tctx()
        for changed in ({'tctx': bad_destination}, {'req_wl': 'other.service'}, {'exp': NOW + 301},
                        {'sub': tokens.sub_prefix() + 'other'}):
            with self.subTest(changed=changed), self.assertRaisesRegex(Reject, 'no matching native grant'):
                gate.authorize(request(signer.sign(dict(claims, **changed))), m.uid)
        for req in (request(target='/telegram/react'), request(target='/telegram/send?'), request(method='GET'),
                    request(body=b'{"text":"test ready","reply_to":5}'),
                    request(body=b'{"text":"test ready","topic":104}'),
                    request(body=b'{"text":"test ready","chat_id":"-43"}')):
            with self.subTest(req=req.target, body=req.body), self.assertRaises(Reject):
                gate.authorize(req, m.uid)
        for expired_or_invalid in (signer.sign(dict(claims, exp=NOW - 60)), 'bad'):
            with self.assertRaisesRegex(Reject, 'token:'):
                gate.authorize(request(expired_or_invalid), m.uid)
        gate.policy = native_runtime.policy({})
        with self.assertRaisesRegex(Reject, 'no matching native grant'):
            gate.authorize(request(), m.uid)

    @unittest.skipUnless(HAVE_BIN, 'stage the pinned gateway to check a real empty startup')
    def test_empty_gateway_reports_ready_but_exposes_no_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            ready = tmp + '/ready.sock'
            cfg = gen.generate({}, port=free_port(), readiness='unix:' + ready)
            gateway = Agw(cfg, tmp)
            try:
                gateway.start()
                self.assertTrue(native_runtime.probe(ready, 'GET', '/healthz/ready', 200))
                conn = http.client.HTTPConnection('127.0.0.1', gateway.port, timeout=2)
                try:
                    conn.request('POST', '/telegram/sendMessage', b'{}')
                    self.assertEqual(conn.getresponse().status, 404)
                finally:
                    conn.close()
            finally:
                gateway.stop()

    def test_offline_enrollment_check_uses_installed_table(self):
        for topic in (0, 103):
            m = self.model(topic=topic)
            rows = {m.job_class: m}
            key = tokens.generate_key()
            token = Mint(tokens.Signer(key), schema.ManifestIndex(rows), invocation_id=lambda _: None).mint_for(m, m.unit)
            with self.subTest(topic=topic), tempfile.TemporaryDirectory() as tmp, patch.object(schema, 'load_dir', return_value=rows):
                Path(tmp, 'run-token').write_text(token)
                jwks = str(Path(tmp, 'keys.json'))
                tokens.write_jwks(jwks, [key.public_key()])
                with patch.dict(os.environ, CREDENTIALS_DIRECTORY=tmp), patch.object(paths, 'JWKS_PATH', jwks), patch.object(os, 'getuid', return_value=m.uid):
                    native_runtime.test_notifier()

    @unittest.skipUnless(HAVE_BIN, 'stage the pinned agentgateway binary to test the complete offline service path')
    def test_telegram_stub(self):
        m = self.model()
        key = tokens.generate_key()
        signer = tokens.Signer(key)
        mint = Mint(signer, schema.ManifestIndex({m.job_class: m}), invocation_id=lambda _: None)
        tok = mint.mint_for(m, m.unit)
        req = Request('POST', '/telegram/send', 'HTTP/1.1',
                      [(paths.TOKEN_HEADER, tok), ('content-type', 'application/json')], b'{"text":"test ready"}')
        gate = Gate(signer.keyset, policy=native_runtime.policy({m.job_class: m}))
        _, upstream, token = gate.authorize(req, m.uid)
        seen = []

        class Bot(BaseHTTPRequestHandler):
            def do_POST(inner):
                obj = json.loads(inner.rfile.read(int(inner.headers['content-length'])))
                seen.append((inner.path, obj, inner.headers.get(paths.TOKEN_HEADER)))
                inner.send_response(200)
                inner.end_headers()
                inner.wfile.write(b'{"ok":true,"result":{"message_id":12}}')

            def log_message(self, *args):
                pass

        with serving(ThreadingHTTPServer(('127.0.0.1', 0), Bot)) as bot:
            with serving(telegram_shim.serve(0, f'http://127.0.0.1:{bot}', direct=True)) as shim:
                with tempfile.TemporaryDirectory(dir=REPO) as scratch:
                    creds = Path(scratch, 'telegram-bot-token')
                    creds.write_text(STUB_TOKEN)
                    jwks = Path(scratch, 'jwks.json')
                    tokens.write_jwks(str(jwks), [key.public_key()])
                    cfg = gen.generate({m.job_class: m}, port=free_port(), jwks_path=str(jwks), creds_dir=scratch,
                                       readiness='off', upstreams={'telegram': {'host': f'127.0.0.1:{shim}'}})
                    agw = Agw(cfg, scratch)
                    self.assertEqual(agw.validate().returncode, 0)
                    try:
                        agw.start()
                        gate.agw = ('127.0.0.1', agw.port)
                        conn, resp = gate._send(upstream, token, upstream.path, None)
                        self.assertEqual(resp.status, 200)
                        conn.close()
                    finally:
                        agw.stop()
        self.assertEqual(seen, [(f'/bot{STUB_TOKEN}/sendMessage',
                                 {'chat_id': '-42', 'message_thread_id': 103, 'text': 'test ready',
                                  'link_preview_options': {'is_disabled': True}}, None)])
