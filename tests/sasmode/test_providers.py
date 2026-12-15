# SPDX-License-Identifier: Apache-2.0
"""Exercise both adapters without root, network, or installed vault tools."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, mock_open, patch

from common import config, paths
from sasmode.providers import Item, ProviderFailure, VALUE_LIMIT, configured
from sasmode.providers import runtime
from sasmode.providers.pass_cli import PassCLI


class _Cancelled(Exception):
    pass


class _Gate:
    deadline = 2**63 - 1
    cancel_after_dispatch = False
    child = None

    def checkpoint(self):
        if self.cancel_after_dispatch and self.child is not None:
            raise _Cancelled()

    def dispatch(self, start, kill):
        self.child = start()
        self.kill = kill
        return self.child

    def retire_child(self, child):
        self.kill(child)


_FAKE = r'''
import json, os, stat, sys
from pathlib import Path

args = sys.argv[1:]
env = os.environ
root = Path.cwd()
if env.get('UNRELATED_PARENT_SETTING') or env.get('http_proxy') or env.get('PATH'):
    sys.exit(7)
if env.get('HTTP_PROXY') != 'fixture-proxy' or 'HTTPS_PROXY' in env:
    sys.exit(8)
for name in ('HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'TMPDIR'):
    p = Path(env[name])
    if p.parent != root or stat.S_IMODE(p.stat().st_mode) != 0o700:
        sys.exit(9)
with (root / 'calls').open('a') as calls:
    calls.write(json.dumps(args) + '\n')

if provider == 'pass':
    pat = env.get('PROTON_PASS_PERSONAL_ACCESS_TOKEN')
    if not env.get('PROTON_PASS_ENCRYPTION_KEY') or Path(env['PROTON_PASS_SESSION_DIR']).parent != root:
        sys.exit(10)
    if args == ['login']:
        sys.exit(0 if pat == 'fixture-pass' else 11)
    if pat is not None or 'OP_SERVICE_ACCOUNT_TOKEN' in env:
        sys.exit(12)
    if args == ['info']:
        sys.exit(0)
    if args == ['vault', 'list', '--output', 'json']:
        print(json.dumps({'vaults': [{'name': 'Fixture vault', 'share_id': v} for v in visible_vaults]}))
        sys.exit(0)
    if args == ['item', 'list', '--share-id=fixture-vault', '--output', 'json']:
        print(json.dumps({'items': rows}))
        sys.exit(0)
    if args == ['item', 'view', '--share-id=fixture-vault', '--item-id=-immutable', '--field=secret label']:
        if env.get('PROTON_PASS_AGENT_REASON') != 'fixture read':
            sys.exit(13)
        print('fixture value', end='')
        sys.exit(0)
else:
    if env.get('OP_SERVICE_ACCOUNT_TOKEN') != 'fixture-op' or 'PROTON_PASS_PERSONAL_ACCESS_TOKEN' in env:
        sys.exit(14)
    if args == ['vault', 'list', '--format', 'json']:
        print(json.dumps([{'id': v, 'name': 'Fixture vault'} for v in visible_vaults]))
        sys.exit(0)
    if args == ['item', 'list', '--vault', 'fixture-vault', '--format', 'json']:
        print(json.dumps(rows))
        sys.exit(0)
    if args in (['item', 'get', '--vault=fixture-vault', '--format', 'json', '--', '-immutable'],
                ['item', 'get', '--vault=fixture-vault', '--reveal', '--format', 'json', '--', '-immutable']):
        fields = field_response if isinstance(field_response, list) else [field_response]
        if '--reveal' not in args:
            fields = [{k: v for k, v in row.items() if k != 'value'} for row in fields]
        print(json.dumps({'id': '-immutable', 'vault': {'id': 'fixture-vault'}, 'fields': fields}))
        sys.exit(0)
sys.exit(15)
'''


class Providers(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.runtime = self.root / "provider"
        self.runtime.mkdir(mode=0o700)
        self.enterContext(patch.object(paths, "SAS_RUN_DIR", str(self.root)))
        self.enterContext(patch.object(runtime, "_verified_runtime"))
        self.enterContext(patch.object(runtime, "open_root_directory",
                                       side_effect=lambda p: os.open(p, os.O_RDONLY | os.O_DIRECTORY)))
        real_fstat = os.fstat

        def root_owned(fd):
            fields = list(real_fstat(fd))
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)

        self.enterContext(patch.object(os, "fstat", side_effect=root_owned))
        self.enterContext(patch.dict(os.environ, {
            "UNRELATED_PARENT_SETTING": "ignore", "HTTP_PROXY": "fixture-proxy", "http_proxy": "ignore",
            "PROTON_PASS_PERSONAL_ACCESS_TOKEN": "ignore", "OP_SERVICE_ACCOUNT_TOKEN": "ignore",
        }, clear=True))
        self.scripts = {}
        run = runtime._run

        def with_fixture(gate, argv, *args, **kwargs):
            return run(gate, (argv[0], '-I', '-S', '-c', self.scripts[argv[0]], *argv[1:]), *args, **kwargs)

        self.enterContext(patch.object(runtime, '_run', side_effect=with_fixture))

    def _provider(self, name, *, rows=None, visible_vaults=("fixture-vault",), aliases=("alias",),
                  field_response=None):
        if rows is None:
            rows = [{"id": "-immutable", "title": "Fixture Item", "share_id": "fixture-vault",
                     "vault": {"id": "fixture-vault"}}]
        if field_response is None:
            field_response = {"id": "immutable-field", "label": "secret label", "value": "fixture value"}
        exe = self.bin / name
        self.scripts[str(exe)] = (f"provider = {name!r}\nvisible_vaults = {visible_vaults!r}\n"
                                  f"rows = {rows!r}\nfield_response = {field_response!r}\n" + _FAKE)
        shutil.copyfile(os.path.realpath(sys.executable), exe)
        exe.chmod(0o700)
        site = config.parse({"schema": 1, "site": {"name": "box"},
                             "vault": {"vaults": {"alias": f"{name}:fixture-vault", "hidden": f"{name}:hidden-vault"},
                                       "pass_cli" if name == "pass" else "op": str(exe)},
                             "sas": {"vault_provider": name, "vaults": list(aliases),
                                     "provider_sha256": hashlib.sha256(exe.read_bytes()).hexdigest()}})
        with config.using(site):
            return configured(), exe

    def test_both_providers_read_only_from_the_pinned_image_and_allowed_vault(self):
        for name in ("pass", "op"):
            with self.subTest(name=name):
                cli, exe = self._provider(name)
                cli.check_executable()
                gate = _Gate()
                session = cli.open(gate, lambda: f"fixture-{name}".encode())
                try:
                    lease, = self.runtime.iterdir()
                    self.assertEqual(stat.S_IMODE(lease.stat().st_mode), 0o700)
                    original = exe.with_suffix(".old")
                    exe.rename(original)
                    exe.write_text("replacement")
                    original.write_text("in-place edit")
                    with self.assertRaisesRegex(ProviderFailure, "^unknown_vault$"):
                        session.resolve(gate, "hidden-vault", "Fixture Item")
                    item = session.resolve(gate, "fixture-vault", "fiXtURe iTem")
                    self.assertEqual(item, Item("fixture-vault", "-immutable", "Fixture Item"))
                    self.assertEqual(session.read(gate, item, "secret label", "fixture read"), b"fixture value")
                    session.revoke()
                    with self.assertRaisesRegex(ProviderFailure, "^provider_error$"):
                        session.read(gate, item, "secret label", "fixture read")
                finally:
                    session.close()
                self.assertEqual(list(self.runtime.iterdir()), [])

    def test_tampered_pin_never_loads_the_credential(self):
        cli, exe = self._provider("pass")
        exe.write_bytes(exe.read_bytes() + b"\n# modified build")
        load = Mock(return_value=b"fixture-pass")
        with self.assertRaisesRegex(OSError, "SHA-256 pin"):
            cli.open(_Gate(), load)
        load.assert_not_called()
        self.assertEqual(list(self.runtime.iterdir()), [])

    def test_authentication_or_missing_share_failure_rolls_back(self):
        for name, token, visible in (("pass", b"wrong-token", ("fixture-vault",)),
                                     ("pass", b"fixture-pass", ("lookalike-share",)),
                                     ("op", b"wrong-token", ("fixture-vault",))):
            with self.subTest(name=name, visible=visible):
                cli, _ = self._provider(name, visible_vaults=visible)
                gate = _Gate()
                with self.assertRaisesRegex(ProviderFailure, "^provider_error$"):
                    cli.open(gate, lambda: token)
                self.assertIsNotNone(gate.child.returncode)
                self.assertEqual(list(self.runtime.iterdir()), [])

    def test_item_resolution_rejects_ambiguity_duplicates_and_cross_vault_rows(self):
        for rows, error in (
            ([dict(id="one", title="same"), dict(id="two", title="SAME")], "ambiguous_item"),
            ([dict(id="same", title="first"), dict(id="two", title="Same")], "ambiguous_item"),
            ([dict(id="one", title="same", share_id="hidden-vault")], "provider_error"),
            ([dict(id="one", title="same"), dict(id="one", title="other")], "provider_error"),
            ([dict(id="one", item_id="two", title="same")], "provider_error"),
            ([dict(id="one", title="other")], "not_in_vault"),
        ):
            with self.subTest(rows=rows):
                cli, _ = self._provider("pass", rows=rows)
                gate = _Gate()
                session = cli.open(gate, lambda: b"fixture-pass")
                try:
                    with self.assertRaisesRegex(ProviderFailure, f"^{error}$"):
                        session.resolve(gate, "fixture-vault", "same")
                    lease, = self.runtime.iterdir()
                    self.assertEqual(len((lease / "calls").read_text().splitlines()), 4)
                finally:
                    session.close()

    def test_op_checks_all_vaults_in_one_metadata_call(self):
        aliases = ("alias", "hidden")
        cli, _ = self._provider("op", aliases=aliases)
        with self.assertRaisesRegex(ProviderFailure, "^provider_error$"):
            cli.open(_Gate(), lambda: b"fixture-op")
        self.assertEqual(list(self.runtime.iterdir()), [])

        cli, _ = self._provider("op", aliases=aliases, visible_vaults=("hidden-vault", "fixture-vault"))
        session = cli.open(_Gate(), lambda: b"fixture-op")
        try:
            lease, = self.runtime.iterdir()
            self.assertEqual([json.loads(line) for line in (lease / "calls").read_text().splitlines()],
                             [["vault", "list", "--format", "json"]])
        finally:
            session.close()

    def test_op_rejects_cross_vault_metadata_and_multi_field_requests(self):
        cli, _ = self._provider("op", rows=[{"id": "one", "title": "Title", "vault": {"id": "hidden-vault"}}])
        gate = _Gate()
        session = cli.open(gate, lambda: b"fixture-op")
        try:
            with self.assertRaisesRegex(ProviderFailure, "^provider_error$"):
                session.resolve(gate, "fixture-vault", "Title")
        finally:
            session.close()
        cli, _ = self._provider("op")
        gate = _Gate()
        session = cli.open(gate, lambda: b"fixture-op")
        try:
            item = session.resolve(gate, "fixture-vault", "Fixture Item")
            with self.assertRaisesRegex(ProviderFailure, "^provider_error$"):
                session.read(gate, item, "password,username", "fixture read")
            lease, = self.runtime.iterdir()
            self.assertEqual(len((lease / "calls").read_text().splitlines()), 2)
        finally:
            session.close()

    def test_op_selects_a_field_by_immutable_id_not_just_label(self):
        cli, _ = self._provider('op', field_response={'id': 'immutable-field', 'label': 'secret label',
                                                       'value': 'fixture value'})
        gate = _Gate()
        session = cli.open(gate, lambda: b'fixture-op')
        try:
            item = session.resolve(gate, 'fixture-vault', 'Fixture Item')
            self.assertEqual(session.read(gate, item, 'immutable-field', 'fixture read'), b'fixture value')
        finally:
            session.close()

    def test_op_rejects_unexpected_field_output(self):
        field = {"id": "immutable-field", "label": "secret label", "value": "fixture value"}
        for response in ([field, field], dict(field, label="other label"), dict(field, value="x" * (VALUE_LIMIT + 1))):
            cli, _ = self._provider("op", field_response=response)
            gate = _Gate()
            session = cli.open(gate, lambda: b"fixture-op")
            try:
                item = session.resolve(gate, "fixture-vault", "Fixture Item")
                with self.assertRaisesRegex(ProviderFailure, "^provider_error$"):
                    session.read(gate, item, "secret label", "fixture read")
            finally:
                session.close()


class Runtime(unittest.TestCase):
    def test_requires_noswap_on_the_exact_mount_before_credential_or_runtime_creation(self):
        for fs, opts, mount, valid in (
            ("tmpfs", "rw,noswap", "42", True), ("tmpfs", "rw", "42", False),
            ("ext4", "rw,noswap", "42", False), ("tmpfs", "rw,noswap", "43", False),
        ):
            with (self.subTest(fs=fs, mount=mount, opts=opts), tempfile.TemporaryDirectory() as root,
                  patch.object(runtime, "open_root_directory", return_value=91),
                  patch.object(runtime, "open", create=True, side_effect=(
                      mock_open(read_data="mnt_id:\t42\n")(),
                      mock_open(read_data=f"{mount} 1 0:1 / /run rw - {fs} none {opts}\n")(),
                  )), patch.object(runtime.os, "close") as close):
                if valid:
                    runtime._verified_runtime(root)
                else:
                    load = Mock()
                    cli = PassCLI({"fixture-vault"}, root, executable="/bin/false", sha256="0" * 64)
                    with self.assertRaisesRegex(OSError, "noswap tmpfs"):
                        cli.open(_Gate(), load)
                    load.assert_not_called()
                    self.assertEqual(list(Path(root).iterdir()), [])
                close.assert_called_once_with(91)

    def setUp_transport(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        fd = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        return root, fd

    def test_transport_bounds_output_and_suppresses_diagnostics(self):
        root, fd = self.setUp_transport()
        for code, expected in (
            ("import os; os.write(2, b'fixture stderr'); os.write(1, b'field')", b"field"),
            ("import os; os.write(1, b'fixture error stdout'); raise SystemExit(9)", None),
            (f"import os; os.write(1, b'x' * {VALUE_LIMIT + 1})", None),
        ):
            with self.subTest(code=code):
                gate = _Gate()
                argv = (sys.executable, "-I", "-c", code)
                if expected is None:
                    with self.assertRaisesRegex(ProviderFailure, "^provider_error$"):
                        runtime._run(gate, argv, {}, root, VALUE_LIMIT, executable_fd=fd)
                else:
                    self.assertEqual(runtime._run(gate, argv, {}, root, VALUE_LIMIT, executable_fd=fd), expected)
                self.assertIsNotNone(gate.child.returncode)

    def test_revoked_or_expired_child_never_executes(self):
        root, fd = self.setUp_transport()
        argv = (sys.executable, "-I", "-c", "open('ran', 'w').close()")
        for expired in (False, True):
            with self.subTest(expired=expired):
                gate = _Gate()
                if expired:
                    gate.deadline = 0
                else:
                    gate.cancel_after_dispatch = True
                with self.assertRaises(ProviderFailure if expired else _Cancelled):
                    runtime._run(gate, argv, {}, root, VALUE_LIMIT, executable_fd=fd)
                self.assertFalse(Path(root, "ran").exists())
                self.assertIsNotNone(gate.child.returncode)
