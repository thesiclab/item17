import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from adapt import remote_apply as apply, remote_door as rd
from tests.test_remote_door import config, Q

PATH = 'manifests/web.yaml'


def response(obj=None, rc=0):
    return SimpleNamespace(returncode=rc, stdout=json.dumps(obj))


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.git('init', '-q', '-b', 'main')
        (self.root / 'manifests').mkdir()
        self.manifest = self.root / PATH
        self.cfg = config()
        self.cfg['kubernetes']['apply_repository']['mirror'] = str(self.root / '.git')
        self.enterContext(patch.object(apply, 'trusted', side_effect=lambda path, *, directory: Path(path)))
        self.obj = {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'namespace': 'apps', 'name': 'web'}}
        self.ctx = SimpleNamespace(cfg=self.cfg, prefix='i17', state=self.root, now=lambda: 1893456000,
                                   cmd=Mock(side_effect=self.run_git), kube=Mock(side_effect=self.kube))
        self.commit(json.dumps(self.obj))

    def run_git(self, argv, binary=False):
        return subprocess.run(argv, cwd=self.root, capture_output=True, text=not binary, check=False)

    def git(self, *argv):
        subprocess.run(['/usr/bin/git', '-c', 'user.name=Example', '-c', 'user.email=ci@example.com',
                        '-c', 'commit.gpgsign=false', *argv], cwd=self.root, capture_output=True, check=True)

    def commit(self, data):
        self.manifest.write_text(data, encoding='utf-8')
        self.git('add', PATH)
        self.git('commit', '-qm', 'manifest')

    def kube(self, role, *args, **kwargs):
        if args[0] == 'get':
            return response({'items': []})
        if '--dry-run=client' in args or '--dry-run=server' in args:
            return response(json.loads(kwargs['input']))
        return response()

    def test_local_blob_is_checked_then_same_bytes_are_applied(self):
        args = [PATH]
        target, _, before = apply.facts('k8s-apply-main', args, self.ctx)
        original = self.manifest.read_text()
        self.manifest.write_text('not committed')
        self.assertEqual(apply.prepare('k8s-apply-main', args, self.ctx, target, 'run', before)()[0], 0)
        calls = [c for c in self.ctx.kube.call_args_list if c.args[1] != 'get']
        self.assertEqual([c.kwargs['input'] for c in calls], [original] * 3)
        self.assertIn('--dry-run=server', calls[1].args)
        self.assertNotIn('--dry-run=server', calls[2].args)
        self.assertTrue(all('fetch' not in c.args[0] for c in self.ctx.cmd.call_args_list))

    def test_changed_blob_neither_spends_nor_applies(self):
        api = Mock()
        api.park.return_value = {'verdict': 'park', 'tier': 'touch', 'request': Q, 'link': 'https://example.com/approve'}
        api.status.return_value = {'state': 'granted'}
        door = rd.Door(self.ctx, 1, api=api, marker=lambda: -1)
        self.assertEqual(door.call({'v': 1, 'op': 'ask', 'verb': 'k8s-apply-main', 'args': [PATH]})['request'], Q)
        self.commit(json.dumps(dict(self.obj, data={'version': 'changed'})))
        door.tick()
        self.assertEqual(door.status(Q)['state'], 'target_changed')
        api.use.assert_not_called()
        self.assertTrue(all('--dry-run=server' in c.args for c in self.ctx.kube.call_args_list if c.args[0] == 'apply'))

    def test_paths_and_missing_or_nonregular_blobs(self):
        for name in ('../web.yaml', '/manifests/web.yaml', 'manifests/../web.yaml', 'other/web.yaml', 'manifests/-x.yaml'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'manifest_path'):
                apply.facts('k8s-apply-main', [name], self.ctx)
        with self.assertRaisesRegex(ValueError, 'manifest_missing'):
            apply.facts('k8s-apply-main', ['manifests/absent.yaml'], self.ctx)
        self.manifest.unlink()
        self.manifest.symlink_to('elsewhere')
        self.git('add', PATH)
        self.git('commit', '-qm', 'symlink')
        with self.assertRaisesRegex(ValueError, 'manifest_missing'):
            apply.facts('k8s-apply-main', [PATH], self.ctx)
        self.ctx.kube.assert_not_called()

    def test_policy_refusals_before_server_dry_run(self):
        cases = [(dict(self.obj, kind='Secret'), 'manifest_kind'),
                 (dict(self.obj, metadata={'name': 'web', 'namespace': 'protected'}), 'manifest_target'),
                 (dict(self.obj, kind='PersistentVolumeClaim', spec={'volumeName': 'disk'}), 'prebound_claim')]
        for spec in ({'hostNetwork': True}, {'volumes': [{'hostPath': {'path': '/'}}]},
                     {'containers': [{'securityContext': {'privileged': True}}]}, {'nodeName': 'host2'}):
            cases.append((dict(self.obj, apiVersion='apps/v1', kind='Deployment',
                               spec={'template': {'spec': spec}}), 'pod_host_access'))
        for obj, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                apply.checked(self.ctx, json.dumps(obj))
        self.assertTrue(all(c.args[0] == 'read' for c in self.ctx.kube.call_args_list))

    def test_refused_or_changed_server_projection_fails_closed(self):
        for result, reason in [(response(rc=1), 'dry_run_refused'),
                               (response(dict(self.obj, metadata={'namespace': 'apps', 'name': 'other'})), 'projection_changed')]:
            self.ctx.kube.side_effect = [response({'items': []}), response(self.obj), result]
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                apply.facts('k8s-apply-main', [PATH], self.ctx)
