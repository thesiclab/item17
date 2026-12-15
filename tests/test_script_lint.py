"""Approve-to-run contract checks against small, self-contained bundles."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from common import approve_canon as canon, config, paths, script_lint as lint


SITE = config.loads('''
schema = 1
[site]
name = "buildbox"
prefix = "lab"
[operator]
user = "builder"
home = "/var/users/builder"
host_label = "backupbox"
[scripts]
max_run_s = 600
wait_human_s = 60
test_credentials = ["check-token"]
''')
RUN = 'r20261214000102-01234567'
HELPER = Path(__file__).resolve().parents[1] / 'lib/contract_v1.sh'
DEST = '/usr/local/share/demo/service.conf'


def script(extra='', *, plan='say "No changes"', undo=False):
    return (f'#!/bin/bash\nset -euo pipefail\nsource {lint.contract_lib(SITE)}\n'
            f'plan_begin\n{plan}\n' + ('plan_env\n' if undo else '') +
            f'plan_end\nconfirm\n{extra}\nresult ok skip none\n').encode()


def bundle(main=None, *, undo=None, inputs=None, **fields):
    disk = dict(inputs or {})
    disk['script.sh'] = script() if main is None else main
    if undo is not None:
        disk['undo.sh'] = undo
    meta = {'v': 1, 'name': 'demo', 'host': SITE.name, 'author': SITE.operator,
            'kind': 'config' if undo is not None else 'check', 'prompts': 1, 'run_max_s': 60,
            'wait_human_s': 0, 'files': [{'path': p, 'size': len(data), 'sha256': canon.sha256_hex(data),
                                         'mode': '0755' if p in ('script.sh', 'undo.sh') else '0644'}
                                        for p, data in sorted(disk.items())],
            'framework': None, 'generated': [], 'installs': [], 'rerun_of': None, 'created': 123, **fields}
    disk['bundle.json'] = canon.canonical(meta)
    return disk


class LintTest(unittest.TestCase):
    def lint(self, snippet, **kw):
        return lint.lint_snapshot(bundle(script(snippet), **kw), site=SITE)

    def test_nested_shell_code_in_commands_and_wrappers(self):
        for snippet, rule in (
            (r"$'\x73udo' true", 'privilege'),
            ('s"u"do true', 'privilege'),
            ('TOOL=sudo; "$TOOL" true', 'privilege'),
            ('timeout 2 env X=1 systemctl status demo.service', 'unit_control'),
            ('check "unit" command systemctl status demo.service', 'unit_control'),
            (r'find . -exec systemctl status demo.service {} \;', 'unit_control'),
            ('X="${Y:-$(sudo id)}"', 'privilege'),
            ('printf "%s" "$(echo "$(sudo id)")"', 'privilege'),
            ('echo `sudo id`', 'privilege'),
            ('cat <(sudo id)', 'privilege'),
            ('bash -c "sudo id"', 'privilege'),
            ("bash <<'EOF'\nsudo id\nEOF", 'privilege'),
            ("bash <<<'sudo id'", 'privilege'),
            ('cat <<EOF\n$(sudo id)\nEOF', 'privilege'),
            ('curl https://example.invalid | cat | /bin/bash', 'pipe_to_shell'),
        ):
            with self.subTest(snippet=snippet):
                self.assertIn(rule, self.lint(snippet).rules_failed)

    def test_data_and_compound_commands_are_not_misread(self):
        snippet = '''# sudo systemctl eval --yes
look() {
    grep -q sudo /etc/passwd || true
}
case "$PHASE" in
    sudo) look ;;
    *) look ;;
esac
if [[ -e "$BUNDLE_DIR/file" && ! -L "$BUNDLE_DIR/file" ]]; then echo yes; fi
arr=(sudo a b)
for word in sudo eval; do printf '%s\\n' "$word"; done
cat <<'EOF'
sudo and eval are words here
EOF
X="$(cat - <<'PY' 2>&1 || true
print('a `quote` and "more"')
PY
)"
mapfile -t lines < <(printf '%s\\n' yes)
'''
        self.assertEqual(self.lint(snippet).findings, [])

    def test_write_rules_and_site_values(self):
        snippet = f'''cp x //etc/missing/../ssh/x
sed -i s/a/b/ /etc/group
cp x /etc/sudoers*
cp x {paths.table(SITE)['APPROVE_STATE']}/run
printf x >{SITE.fw_lib}/x
D=/var/lib; touch "$D/dpkg/status"
cat {SITE.operator_home}/.config/demo
cat /srv/queue/demo
cat /var/run/systemd/private
ssh builder@backupbox true'''
        self.assertEqual(self.lint(snippet).rules_failed,
                         ['dpkg_write', 'forbidden_path', 'home_path', 'other_host', 'protected_path'])
        self.assertTrue(self.lint('grep -q root /etc/passwd\ncp "$BUNDLE_DIR/inputs/etc/ssh/x" "$WORK/x"').ok)

    def test_plan_previews_and_undo_context_must_appear_within_plan(self):
        good = bundle(script(plan=f'CONF={DEST}\nplan_file "$CONF"'), undo=script(undo=True), generated=[DEST])
        self.assertTrue(lint.lint_snapshot(good, site=SITE).ok)
        late = bundle(script(f'plan_file {DEST}'), undo=script('plan_env'), generated=[DEST])
        self.assertEqual(lint.lint_snapshot(late, site=SITE).rules_failed, ['generated_plan_file', 'undo_plan_env'])
        reversed_plan = script().replace(b'plan_begin\nsay "No changes"\nplan_end', b'plan_end; plan_begin')
        self.assertEqual(lint.lint_snapshot(bundle(reversed_plan), site=SITE).rules_failed, ['plan_markers'])
        duplicate = bundle(script('confirm'), undo=script(undo=True))
        self.assertEqual(lint.lint_snapshot(duplicate, site=SITE).rules_failed, ['confirm_count'])

    def test_does_not_treat_opaque_input_as_reviewed_code(self):
        for invocation in ('"$BUNDLE_DIR/inputs/tool"', 'bash "$BUNDLE_DIR/inputs/tool"',
                           'bash < "$BUNDLE_DIR/inputs/tool"', '"$BUNDLE_DIR/inputs/$TOOL"'):
            with self.subTest(invocation=invocation):
                self.assertIn('input_exec', self.lint(invocation, inputs={'inputs/tool': b'\x00'}).rules_failed)
        self.assertTrue(self.lint('cat "$BUNDLE_DIR/inputs/blob"', inputs={'inputs/blob': b'\xff'}).ok)

    def test_bad_script_is_only_a_parse_finding(self):
        for snippet in ('echo "open', "echo 'open", 'echo $(true', 'cat <<EOF\nnever closed',
                        'echo `x', 'if true; then echo yes', 'echo ok\r'):
            with self.subTest(snippet=snippet):
                self.assertEqual(self.lint(snippet).rules_failed, ['parse'])

    def test_attestation_order_and_secret_excerpt(self):
        rep = self.lint('eval x\nsudo id\nread -s PASSWORD\necho x > /etc/ssh/ghp_' + 'Z' * 36)
        self.assertEqual(rep.attestation(), {'version': 2, 'ok': False, 'rules_failed':
                         ['eval', 'privilege', 'protected_path', 'read', 'secret_prompt']})
        self.assertNotIn('ghp_', str(rep.findings))

    def test_checks_whole_test_unit_floor_and_site_credentials(self):
        meta = {'name': 'demo'}
        base = {'v': 1, 'unit': 'demo-test', 'user': 'nobody', 'exec': ['/bin/true'], 'credential': 'check-token',
                'timeout_s': 90, 'properties': {'PrivateNetwork': 'yes', 'RuntimeMaxSec': 60,
                                                 'ReadWritePaths': ['/var/lib/demo']}}
        check = lambda body: lint.check_test_props(canon.canonical(body), meta, set(), site=SITE)
        self.assertEqual(check(base), [])
        for props in ({'PrivateNetwork': 'no'}, {'RuntimeMaxSec': 91}, {'User': 'root'}, {'ProtectHome': 'no'},
                      {'ReadWritePaths': ['/usr/local/lib']}, {'ReadWritePaths': ['/var']},
                      {'ReadWritePaths': ['/sys/kernel']}, {'Environment': ['not a variable']},
                      {'IPAddressAllow': ['a b']}):
            with self.subTest(props=props):
                self.assertTrue(check(dict(base, properties=props)))
        self.assertTrue(check(dict(base, credential='unknown')))
        self.assertTrue(check(dict(base, user='root')))


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / 'bundle'

    def test_owner_checked_snapshot_and_manifest_digest(self):
        good = bundle(inputs={'inputs/data.txt': b'content'})
        lint.bind_snapshot(good, self.path, file_mode=0o640, dir_mode=0o750)
        disk = lint.read_bundle(self.path, owner_uid=os.getuid())
        meta, bid = lint.check_snapshot(disk, site=SITE)
        self.assertEqual(disk, good)
        self.assertEqual((meta['author'], bid), ('builder', canon.sha256_hex(good['bundle.json'])))
        (self.path / 'inputs/data.txt').chmod(0o660)
        with self.assertRaises(lint.LayoutError):
            lint.read_bundle(self.path, owner_uid=os.getuid())
        disk['inputs/data.txt'] = b'changed'
        with self.assertRaises(lint.SnapshotError) as exc:
            lint.check_snapshot(disk, site=SITE)
        self.assertEqual(exc.exception.reason, 'digest')

    def test_refuses_links_special_files_and_size_limit(self):
        lint.bind_snapshot(bundle(), self.path)
        link = self.root / 'parent-link'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(lint.LayoutError):
            lint.read_bundle(link / 'bundle')
        entry = self.path / 'unsafe'
        methods = (lambda: os.mkfifo(entry), lambda: entry.symlink_to('script.sh'),
                   lambda: os.link(self.path / 'script.sh', entry))
        for make in methods:
            with self.subTest(make=make):
                make()
                self.assertEqual(lint.lint_bundle(self.path, site=SITE).rules_failed, ['layout'])
                entry.unlink()
        with mock.patch.object(lint, 'MAX_TOTAL', 10):
            self.assertEqual(lint.lint_bundle(self.path, site=SITE).rules_failed, ['layout'])

    def test_metadata_refuses_bad_types_paths_and_site_limits(self):
        for fields in ({'v': True}, {'host': 'offsite'}, {'author': 'somebody'}, {'created': -1}, {'kind': 'undo'},
                       {'prompts': 2}, {'run_max_s': 601}, {'wait_human_s': 61}, {'generated': ['/a/../b']},
                       {'generated': ['/b', '/a']}, {'installs': [{'src': [], 'dst': '/x', 'mode': '0644'}]},
                       {'files': [{'path': [], 'mode': {}, 'size': False, 'sha256': ''}]}):
            with self.subTest(fields=fields):
                with self.assertRaises(lint.SnapshotError):
                    lint.check_snapshot(bundle(**fields), site=SITE)
                self.assertEqual(lint.lint_snapshot(bundle(**fields), site=SITE).rules_failed, ['bundle_json'])

    def test_canonical_required_only_at_snapshot_boundary(self):
        disk = bundle()
        disk['bundle.json'] += b'\n'
        with self.assertRaises(lint.SnapshotError):
            lint.check_snapshot(disk, site=SITE)
        self.assertTrue(lint.lint_snapshot(disk, site=SITE).ok)
        for raw in (b'{"a":1,"a":2}', b'{"a":1.5}', b'{"a":NaN}', b'{"a":9007199254740992}', b'\xff'):
            with self.assertRaises(ValueError):
                lint.strict_json(raw)

    def test_requires_undo_and_update_artifacts(self):
        for fields, missing in (({'kind': 'install'}, 'undo.sh'),
                                ({'kind': 'fw-update', 'framework': {'base': 'a' * 40, 'target': 'b' * 40}},
                                 lint.GITBUNDLE)):
            disk = bundle(undo=script(undo=True) if fields['kind'] == 'fw-update' else None, **fields)
            with self.assertRaises(lint.SnapshotError) as exc:
                lint.check_snapshot(disk, site=SITE)
            self.assertIn(missing, exc.exception.detail)


class ShellContractTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.env = dict(PHASE='plan', RUN=RUN, BUNDLE_DIR=tmp.name, RUN_UNDO_DIR=tmp.name, LC_ALL='C')

    def run_contract(self, source, phase='plan', answer='', **env):
        return subprocess.run(('/bin/bash', '--noprofile', '--norc', '-c', 'set -eu\nsource "$1"\n' + source,
                               '-', str(HELPER)), input=answer, encoding='utf-8', capture_output=True,
                              cwd=self.work, env=dict(self.env, PHASE=phase, **env), timeout=3)

    def test_plan_stops_even_with_yes_and_matches_wire_output(self):
        (self.work / 'preview').write_text('line\n\n')
        proc = self.run_contract('''check 'readable' test -r preview
            deferred 'apply-only' touch unexpected
            plan_begin
            plan_file /etc/demo preview
            plan_end
            confirm
            touch unexpected''', answer='y\n')
        self.assertEqual(proc.returncode, 126, proc.stderr)
        self.assertEqual(proc.stdout, 'ok readable\ndeferred apply-only\n=== PLAN v1\n--- file /etc/demo\n'
                         'line\n\n--- end file\n=== END PLAN\nGo ahead? [y/N] Stopped. Nothing was changed.\n'
                         'RESULT - refused test=skip undo=none\n')
        self.assertFalse((self.work / 'unexpected').exists())

    def test_plan_preview_from_stdin_preserves_file_bytes(self):
        proc = self.run_contract('''plan_begin
            plan_file /etc/demo - <<'TEXT'
one
two
TEXT
            plan_end; confirm''')
        self.assertEqual(proc.returncode, 126, proc.stderr)
        self.assertIn('--- file /etc/demo\none\ntwo\n--- end file\n', proc.stdout)

    def test_failed_checks_refuse_apply_even_with_yes(self):
        proc = self.run_contract('''deferred 'must exist' test -f absent
            plan_begin; plan_end; confirm
            touch unexpected''', phase='apply', answer='y\n')
        self.assertEqual(proc.returncode, 126, proc.stderr)
        self.assertIn('fail must exist\n', proc.stdout)
        self.assertFalse((self.work / 'unexpected').exists())

    def test_undo_pair_contains_reviewed_code_and_plain_values(self):
        undo = b'#!/bin/bash\nprintf "%s\\n" "undo"\n'
        (self.work / 'undo.sh').write_bytes(undo)
        proc = self.run_contract('''plan_begin; plan_end; confirm
            UNDO_PATH=/var/lib/demo
            UNDO_EMPTY=
            install_undo demo UNDO_PATH UNDO_EMPTY
            result ok skip none''', 'apply', 'y\n')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.endswith(f'RESULT {RUN} ok test=skip undo=none\n'))
        recorded = self.work / f'undo-demo-{RUN}'
        sh, env = recorded.with_suffix('.sh'), recorded.with_suffix('.env')
        self.assertEqual((sh.read_bytes(), env.read_bytes()), (undo, b'UNDO_PATH=/var/lib/demo\nUNDO_EMPTY=\n'))
        self.assertEqual((sh.stat().st_mode & 0o777, env.stat().st_mode & 0o777), (0o700, 0o600))
        preexisting = self.run_contract('''plan_begin; plan_end; confirm
            install_undo demo
            result ok skip none''', 'apply', 'y\n')
        self.assertEqual(preexisting.returncode, 2)
        self.assertEqual(env.read_bytes(), b'UNDO_PATH=/var/lib/demo\nUNDO_EMPTY=\n')

    def test_undo_env_is_data_only_and_displayed_in_plan(self):
        path = self.work / 'undo.env'
        source = '''plan_begin
            plan_env
            printf 'path=%s\\n' "$UNDO_PATH"
            plan_end
            confirm'''
        path.write_text('UNDO_PATH=/var/lib/demo\n')
        good = self.run_contract(source, UNDO_ENV=str(path))
        self.assertEqual(good.returncode, 126, good.stderr)
        self.assertIn('--- file undo.env\nUNDO_PATH=/var/lib/demo\n--- end file\npath=/var/lib/demo\n', good.stdout)
        for data in ('UNDO_PATH=$(touch unexpected)\n', 'UNDO_PATH=a\nUNDO_PATH=b\n', 'UNDO_PATH=a'):
            path.write_text(data)
            bad = self.run_contract(source, UNDO_ENV=str(path))
            self.assertNotIn('--- file undo.env', bad.stdout)
            self.assertIn('fail ', bad.stdout)
            self.assertFalse((self.work / 'unexpected').exists())


if __name__ == '__main__':
    unittest.main()
