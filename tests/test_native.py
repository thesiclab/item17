"""Offline native profile checks; no host units, accounts, firewall, or public upstream."""
import configparser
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
from types import SimpleNamespace
from unittest.mock import patch

from adapt import telegram_shim
from cli import credential_status, native
from common import config, paths, tiers, tokens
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

    def test_install_seeds_site_answers(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch) / 'root'
            root.mkdir(mode=0o700)
            site = Path(scratch) / 'site.toml'
            site.write_text('schema = 1\n[site]\nname = "example"\n'
                            '[tiers.answers]\nadd = [{ id = "local-status", area = "local", '
                            'action = "Read status", what = "Reads local status", tier = "touch" }]\n'
                            '[paths]\nwallet_config = "/etc/example/wallet.toml"\n')

            def run(bundle, install_root, simulate, lock_fd):
                self.assertTrue(simulate)
                result = self.run_bundle(bundle, install_root)
                self.assertEqual(result.returncode, 0, result.stdout)
                return result.returncode

            argv = ['install', '--operator', 'nobody', '--gateway', 'unused',
                    '--simulate', '--root', str(root), '--site', str(site)]
            with (patch.object(native, 'read_gateway', return_value=b'test gateway payload'),
                  patch.object(native.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534)),
                  patch.object(native.grp, 'getgrgid'),
                  patch.object(native, 'run_bundle', side_effect=run) as runner):
                site.chmod(0o666)
                self.assertEqual(native.main(argv, repo=REPO), 1)
                runner.assert_not_called()
                self.assertEqual(list(root.iterdir()), [])
                site.chmod(0o600)
                self.assertEqual(native.main(argv, repo=REPO), 0)
            tiers_path = root / paths.TIERS.lstrip('/')
            doc = tiers.read(tiers_path, os.geteuid())
            self.assertEqual(tiers.row(doc, 'local-status')['tier'], 'touch')
            self.assertTrue(tiers.row(doc, 'sas-on')['fixed'])
            self.assertEqual(tiers.row(doc, 'sas-on')['tier'], 'touch')
            self.assertEqual(tiers_path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(config.load(root / 'etc/trailcam/site.toml').name, 'trailcam')

    def test_desk_touch_templates_follow_a_different_prefix(self):
        from install import render

        s = config.loads(native.site_text(REPO, 'nobody').replace('prefix = "trailcam"', 'prefix = "deskbox"'))
        out = render.render(s)
        rule = out['approve/72-deskbox-approve-touch.rules']
        unit = out['approve/deskbox-approve-touch.service']
        self.assertIn('GROUP="deskbox-approve-touch"', rule)
        self.assertIn('TAG-="uaccess"', rule)
        self.assertIn('User=deskbox-approve-touch', unit)
        self.assertIn('Requires=deskbox-approve.service', unit)
        self.assertIn('LoadCredential=desk_key:/etc/deskbox/approve/desk/key.pem', unit)
        self.assertNotIn('trailcam', rule + unit)
        self.assertIsNone(render.PLACEHOLDER_RE.search(rule + unit))

    def test_installed_approval_services_keep_prf_memory_out_of_swap(self):
        base = native.site_text(REPO, 'nobody').replace('trailcam', 'deskbox')
        text = base + f'''
[vault]
vaults = {{ work = "op:abc123" }}
[sas]
vault_provider = "op"
vaults = ["work"]
provider_sha256 = "{'1' * 64}"
'''
        site = config.loads(text)
        payload = native.build_install(site, REPO, 65534, b'test gateway payload', site_config=text).files
        for name in ('approve', 'approve-touch'):
            with self.subTest(unit=name):
                ini = configparser.ConfigParser(interpolation=None)
                ini.read_string(payload[f'/etc/systemd/system/deskbox-{name}.service'])
                self.assertEqual(ini['Service'].get('MemorySwapMax'), '0')
                self.assertEqual(ini['Service'].get('LimitCORE'), '0')

    def test_transaction_empty_uninstall_and_undo(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            bundle = self.install_bundle(root)
            cfg = root / 'etc/trailcam/agentgateway/config.yaml'
            desk_assets = [root / p for p in ('etc/systemd/system/trailcam-approve.service',
                                              'etc/systemd/system/trailcam-approve-touch.service',
                                              'etc/systemd/system/trailcam-approve-web.service',
                                              'etc/systemd/system/trailcam-approve-cert.timer',
                                              'etc/udev/rules.d/72-trailcam-approve-touch.rules',
                                              'usr/local/lib/trailcam-fw/adapt/approve_touch.py',
                                              'usr/local/lib/trailcam-fw/adapt/approve_web.py',
                                              'usr/local/lib/trailcam-fw/adapt/static/approve.html',
                                              'usr/local/lib/trailcam-fw/tools/approve-cert')]
            sas_units = [root / f'etc/systemd/system/trailcam-sas{suffix}' for suffix in
                         ('.service', '-elevate.service', '-stop.timer', '-stop.service')]
            fw = root / 'usr/local/lib/trailcam-fw'
            sas_tools = [root / 'usr/local/bin/trailcam-sas-root', fw / 'tools/trailcam-sas-root',
                         fw / 'tools/item17-operator-shell']
            sas_assets = [*sas_units, *sas_tools, fw / 'sasmode/service.py', fw / 'sasmode/elevate.py',
                          fw / 'common/session_scope.py', fw / 'hooks/session_gate.py']
            status = root / 'srv/pub/trailcam-mode/status.json'
            sas_runtime = [root / 'run' / d for d in ('trailcam-sas-approval', 'trailcam-sas-elevate', 'trailcam-mode')]
            log = root / 'var/lib/trailcam-elevate/root-commands.jsonl'
            result = self.run_bundle(bundle, root, answer='n')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertFalse(cfg.exists())
            self.assertFalse(any(p.exists() for p in desk_assets))
            self.assertFalse(any(p.exists() for p in sas_assets))
            self.assertFalse(status.parent.exists())
            result = self.run_bundle(bundle, root)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('TEST: empty policy', result.stdout)
            self.assertEqual(json.loads(cfg.read_text().split('\n', 1)[1])['routes'], [])
            units = root / 'etc/systemd/system'
            self.assertFalse((units / 'trailcam-adapt.socket').exists())
            self.assertFalse(list(units.glob('*job*')))
            self.assertTrue(all(p.is_file() for p in desk_assets))
            self.assertIn('72-trailcam-approve-touch.rules', result.stdout)
            self.assertFalse(any('trailcam-approve' in line for line in result.stdout.splitlines()
                                 if 'SIM (not run): systemctl enable --now' in line))
            self.assertTrue(all(p.is_file() for p in sas_assets))
            for tool in sas_tools:
                self.assertEqual(tool.stat().st_mode & 0o777, 0o755)
            self.assertEqual(status.parent.stat().st_mode & 0o777, 0o755)
            self.assertFalse(status.exists())
            self.assertNotIn('systemctl start trailcam-sas', result.stdout)
            self.assertFalse(any('trailcam-sas' in line for line in result.stdout.splitlines()
                                 if 'SIM (not run): systemctl enable --now' in line))
            site_file = root / 'etc/trailcam/site.toml'
            site_text = site_file.read_text().replace('rp_id = ""', 'rp_id = "approve.example.org"')
            site_file.write_text(site_text)
            # Approval setup adds files and changes only its site settings; it must not make removal impossible.
            pub = root / 'etc/trailcam/approve/desk.pub'
            pub.write_text('site approval key')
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
            changed_site = site_text.replace('agw = 16100', 'agw = 16200')
            site_file.write_text(changed_site)
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='02')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn('preserve changed native site settings outside [approve]', result.stdout)
            self.assertEqual(site_file.read_text(), changed_site)
            site_file.write_text(site_text)
            status_dir = root / credential_status.LIB.lstrip('/')
            status_provider = status_dir / 'provider.py'
            original_provider = status_provider.read_bytes()
            status_provider.write_text('locally replaced status provider')
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='03')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn('installed file changed', result.stdout)
            self.assertEqual(status_provider.read_text(), 'locally replaced status provider')
            status_provider.write_bytes(original_provider)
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
            # Volatile Sas state may exist when uninstall runs, but is never part of the snapshot.
            status.write_text('{"mode":"sas"}')
            for directory in sas_runtime:
                directory.mkdir(parents=True, exist_ok=True)
                (directory / 'live').touch()
            log.parent.mkdir(parents=True, mode=0o700)
            log.write_text('{"command":"id -u"}\n')
            log.chmod(0o600)
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='02')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertFalse(cfg.exists())
            self.assertFalse(key.exists())
            self.assertFalse(any(p.exists() for p in desk_assets))
            self.assertFalse(pub.exists())
            self.assertIn('72-trailcam-approve-touch.rules', result.stdout)
            self.assertFalse(status_provider.exists())
            self.assertFalse(any(p.exists() for p in sas_assets))
            self.assertFalse(any(p.exists() for p in [status.parent, log.parent, *sas_runtime]))
            self.assertIn('systemctl stop -- trailcam-sas.service trailcam-sas-elevate.service', result.stdout)
            saved = state / 'uninstall-20261211T000002.before'
            self.assertFalse((saved / status.relative_to(root)).exists())
            self.assertFalse(any((saved / p.relative_to(root)).exists() for p in sas_runtime))
            restore = state / 'undo-native-uninstall-20261211T000002.sh'
            result = subprocess.run(['bash', str(restore), '--yes'], text=True, capture_output=True, timeout=10,
                                    env=dict(native.ENV, SIMULATE='1', ROOT=str(root)))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(key.read_bytes(), original_key)
            self.assertTrue(cfg.exists())
            self.assertEqual(status_provider.read_bytes(), original_provider)
            self.assertEqual(unrelated.read_text(), 'owned by another local component')
            self.assertTrue(all(p.is_file() for p in desk_assets))
            self.assertEqual(site_file.read_text(), site_text)
            self.assertEqual(pub.read_text(), 'site approval key')
            self.assertTrue(all(p.is_file() for p in sas_assets))
            self.assertEqual(status.parent.stat().st_mode & 0o777, 0o755)
            self.assertFalse(status.exists())
            self.assertFalse(any(p.exists() for p in sas_runtime))
            self.assertEqual(log.read_text(), '{"command":"id -u"}\n')
            self.assertEqual(log.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('systemctl start trailcam-sas', result.stdout)
            self.assertFalse(any('trailcam-sas' in line for line in result.stdout.splitlines()
                                 if 'SIM (not run): systemctl enable --now' in line))

    def test_vault_install_and_uninstall_keep_sweep_runtime_out_of_undo(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            source = root / 'site.toml'
            source.write_text(native.site_text(REPO, 'nobody') + f'''
[vault]
vaults = {{ work = "op:abc123" }}
[sas]
vault_provider = "op"
vaults = ["work"]
provider_sha256 = "{'1' * 64}"
tpm_pcrs = ""
[tiers.answers]
add = [{{ id = "local-status", area = "local", action = "Read status", what = "Reads local status", tier = "free" }}]
''')
            site, text, answers = native.install_site(REPO, 'nobody', source)
            names = paths.table(site)
            sweep = root / names['SAS_SWEEP_DIR'].lstrip('/')
            report = root / names['SAS_SWEEP_REPORT'].lstrip('/')
            audit = root / names['SAS_AUDIT_DIR'].lstrip('/')
            provider = root / names['SAS_RUN_DIR'].lstrip('/') / 'provider'
            installed_site = root / site.etc.lstrip('/') / 'site.toml'
            with config.using(site):
                bundle = native.build_install(site, REPO, 65534, b'test gateway payload',
                                              site_config=text, site_answers=answers)
                result = self.run_bundle(bundle, root)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual(config.load(installed_site).v('sas', 'vault_provider'), 'op')
                doc = tiers.read(root / names['TIERS'].lstrip('/'), os.geteuid())
                self.assertEqual(tiers.row(doc, 'local-status')['tier'], 'free')
                self.assertEqual(sweep.stat().st_mode & 0o777, 0o700)
                self.assertFalse(provider.exists())
                registry = root / names['SAS_DEVICES'].lstrip('/')
                registry.touch(mode=0o600)
                result = self.run_bundle(native.build_uninstall(site, root), root, suffix='02')
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn('undo Sas enrollment', result.stdout)
                registry.unlink()
                (sweep / 'pending').touch()
                report.write_text('report')
                (audit / 'reads.jsonl').write_text('audit')
                result = self.run_bundle(native.build_uninstall(site, root), root, suffix='03')
                self.assertEqual(result.returncode, 0, result.stdout)
            state = root / native.native_state(site).lstrip('/')
            restore = state / 'undo-native-uninstall-20261211T000003.sh'
            self.assertFalse(sweep.exists())
            self.assertFalse(report.exists())
            result = subprocess.run(['bash', str(restore), '--yes'], text=True, capture_output=True, timeout=10,
                                    env=dict(native.ENV, SIMULATE='1', ROOT=str(root)))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(sweep.is_dir())
            self.assertFalse((sweep / 'pending').exists())
            self.assertEqual(report.read_text(), 'report')
            self.assertEqual((audit / 'reads.jsonl').read_text(), 'audit')
            self.assertFalse(provider.exists())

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
            command = root / 'usr/local/bin/trailcam-sas-root'
            public = root / 'srv/pub/trailcam-mode'
            self.assertFalse(command.exists())
            self.assertFalse(public.exists())
            result = self.run_bundle(self.install_bundle(root), root, suffix='02')
            self.assertEqual(result.returncode, 0, result.stdout)
            status = public / 'status.json'
            status.write_text('{"mode":"sas"}')
            remove = native.build_uninstall(self.site, root)
            remove.verify += '\nv "forced removal TEST failure" false\n'
            result = self.run_bundle(remove, root, suffix='03')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn('empty native pipe restored', result.stdout)
            self.assertTrue((root / 'etc/trailcam/native-owner').exists())
            self.assertTrue((root / credential_status.LIB.lstrip('/')).is_dir())
            self.assertTrue(command.is_file())
            self.assertTrue(public.is_dir())
            self.assertFalse(status.exists())

    def test_installed_tree_runs_the_approval_services(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            self.assertEqual(self.run_bundle(self.install_bundle(root), root).returncode, 0)
            fw = root / 'usr/local/lib/trailcam-fw'
            # only the staged tree on the path: a module the install leaves out stops the service at start
            p = subprocess.run([sys.executable, '-IB', '-c', 'import sys; sys.path[:0] = [sys.argv[1]]; '
                                'import adapt.approve_gate, adapt.approve_web, adapt.approve_touch', str(fw)],
                               cwd=scratch, capture_output=True, text=True, timeout=20)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse((root / 'etc/systemd/system/trailcam-approve-web.socket').exists())

    def test_approval_page_setup_and_undo(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            self.assertEqual(self.run_bundle(self.install_bundle(root), root).returncode, 0)
            site_file = root / 'etc/trailcam/site.toml'
            with self.assertRaisesRegex(ValueError, 'rp_id'):
                native.build_approve_page(self.site, REPO, root)
            base = site_file.read_text().replace('rp_id = ""', 'rp_id = "approve.example.com"\ncert_tool = ""')
            site_file.write_text(base)
            with self.assertRaisesRegex(ValueError, 'listen'):
                native.build_approve_page(self.site, REPO, root)
            for listen, devices, error in (
                    ('not-an-ip', '{}', 'listen'), ('192.0.2.1', '{}', 'listen'),
                    ('100.64.0.1', '{ phone = "100.64.0.1" }', 'operator_devices'),
                    ('100.64.0.1', '{ Phone = "100.64.0.7" }', 'operator_devices'),
                    ('100.64.0.1', '{ phone = "192.0.2.7" }', 'operator_devices'),
                    ('100.64.0.1', '{ phone = "100.64.0.7", laptop = "100.64.0.7" }', 'operator_devices')):
                with self.subTest(listen=listen, devices=devices), self.assertRaisesRegex(ValueError, error):
                    site_file.write_text(base + f'listen = "{listen}"\noperator_devices = {devices}\n')
                    native.build_approve_page(self.site, REPO, root)
            before = base + 'listen = "100.64.0.1"\n[approve.operator_devices]\nphone = "100.64.0.7"\nlaptop = "192.168.1.5"\n'
            site_file.write_text(before)
            bundle = native.build_approve_page(self.site, REPO, root)
            result = self.run_bundle(bundle, root, suffix='02')
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn('FAIL certificate installed by hand', result.stdout)
            tls = root / 'etc/trailcam/approve/tls'
            tls.mkdir(mode=0o700)
            for name in ('cert.pem', 'key.pem'):
                (tls / name).write_text(name)
            result = self.run_bundle(bundle, root, suffix='03')
            self.assertEqual(result.returncode, 0, result.stdout)
            site = config.load(str(site_file))
            self.assertEqual(site.v('approve', 'web_user'), 'trailcam-approve-web')
            self.assertEqual(site.v('approve', 'listen'), '100.64.0.1')
            self.assertEqual(site.v('approve', 'operator_devices'), {'phone': '100.64.0.7', 'laptop': '192.168.1.5'})
            self.assertTrue(native_runtime.check_site(str(site_file), 'nobody'))
            socket_unit = root / 'etc/systemd/system/trailcam-approve-web.socket'
            self.assertIn('ListenStream=100.64.0.1:443\n', socket_unit.read_text())
            self.assertIn('SIM (not run): systemctl restart trailcam-approve.service', result.stdout)
            self.assertIn('SIM (not run): systemctl enable --now trailcam-approve-web.socket', result.stdout)
            self.assertNotIn('approve-cert', result.stdout)
            with self.assertRaisesRegex(ValueError, 'already set up'):
                native.build_approve_page(self.site, REPO, root)
            undo = root / native.native_state(self.site).lstrip('/') / 'undo-native-approve-page-20261211T000003.sh'
            result = subprocess.run(['bash', str(undo), '--yes'], text=True, capture_output=True, timeout=10,
                                    env=dict(native.ENV, SIMULATE='1', ROOT=str(root)))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('systemctl disable --now trailcam-approve-web.socket', result.stdout)
            self.assertEqual(site_file.read_text(), before)
            self.assertFalse(socket_unit.exists())
            self.assertEqual((tls / 'key.pem').read_text(), 'key.pem')
            # with a certificate tool the setup gets the pair itself and renews it weekly
            site_file.write_text(base.replace('cert_tool = ""', 'cert_tool = "/bin/true"') + 'listen = "10.1.2.3"\n')
            result = self.run_bundle(native.build_approve_page(self.site, REPO, root), root, suffix='04')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('tools/approve-cert', result.stdout)
            self.assertIn('systemctl enable --now trailcam-approve-cert.timer', result.stdout)
            self.assertEqual(config.load(str(site_file)).v('approve', 'operator_devices'), {})
            result = self.run_bundle(native.build_uninstall(self.site, root), root, suffix='05')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertFalse(socket_unit.exists())

    def creds_stub(self, root, tpm):
        # systemd-creds: has-tpm2 answers as asked; encrypt writes a marker (never the value) to its output
        stubs = root / 'stubs'
        stubs.mkdir()
        (stubs / 'systemd-creds').write_text(
            f'#!/bin/bash\n[[ "$1" == has-tpm2 ]] && exit {0 if tpm else 1}\n'
            'if [[ "$1" == encrypt ]]; then\n'
            '  [[ "$2" == --with-key=host && "$SYSTEMD_CREDENTIAL_SECRET" == "$ROOT/"* ]] || exit 1\n'
            '  v="$(cat)"; printf "sealed:%s" "${#v}" >"${!#}"\n'
            'fi\n')
        (stubs / 'systemd-creds').chmod(0o755)
        return stubs

    def test_seal_then_undo_then_uninstall(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            self.assertEqual(self.run_bundle(self.install_bundle(root), root).returncode, 0)
            installed = root / self.site.fw_lib.lstrip('/') / 'tools/item17-native'
            preview = subprocess.run([sys.executable, '-IB', str(installed), 'seal', 'github-token',
                                      '--operator', 'nobody', '--simulate', '--root', str(root)],
                                     input='n\n', text=True, capture_output=True, timeout=5)
            self.assertEqual(preview.returncode, 0, preview.stdout + preview.stderr)
            self.assertIn('Stopped. Nothing was changed.', preview.stdout)
            stubs = self.creds_stub(root, tpm=False)
            result = self.run_bundle(native.build_seal(self.site, 'github-token', root), root, answer='y\ns3cret',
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
            result = self.run_bundle(native.build_seal(self.site, 'github-token', root), root, answer='y\nv',
                                     suffix='02', path=self.creds_stub(root, tpm=True))
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('sealed to the TPM', result.stdout)
            self.assertNotIn('weaker', result.stdout)

    def test_seal_refuses_to_replace_a_door_credential(self):
        with tempfile.TemporaryDirectory(dir=REPO) as scratch:
            root = Path(scratch)
            self.assertEqual(self.run_bundle(self.install_bundle(root), root).returncode, 0)
            sealed = root / 'etc/credstore.encrypted/trailcam-agw/github-token'
            sealed.write_text('existing door seal')
            dropin = root / 'etc/systemd/system/trailcam-agw.service.d'
            dropin.mkdir()
            (dropin / '20-doors.conf').write_text('[Service]\nLoadCredentialEncrypted=github-token:/example\n')
            result = self.run_bundle(native.build_seal(self.site, 'github-token', root), root, answer='y\nreplacement',
                                     suffix='02', path=self.creds_stub(root, tpm=False))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('no gateway door or enrollment drop-ins', result.stdout)
            self.assertEqual(sealed.read_text(), 'existing door seal')
            self.assertFalse((dropin / '10-credentials.conf').exists())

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
