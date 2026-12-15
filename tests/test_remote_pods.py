import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from adapt import remote_pods as pods
from tests.test_remote_door import config


def reply(obj=None, rc=0):
    return SimpleNamespace(returncode=rc, stdout=json.dumps(obj))


class PodVerbs(unittest.TestCase):
    def setUp(self):
        self.clock = 0
        self.ctx = SimpleNamespace(cfg=config(), now=lambda: 1893456000, monotonic=lambda: self.clock,
                                   sleep=self.wait, kube=Mock())
        self.owner = {'apiVersion': 'apps/v1', 'kind': 'StatefulSet', 'name': 'web', 'uid': 'workload', 'controller': True}
        self.pod = {'metadata': {'name': 'web-0', 'namespace': 'apps', 'uid': 'old',
                                 'creationTimestamp': '2029-12-31T00:00:00Z', 'ownerReferences': [self.owner]},
                    'spec': {'nodeName': 'host1'}, 'status': {'phase': 'Running'}}
        self.workload = {'metadata': {'name': 'web', 'namespace': 'apps', 'uid': 'workload'}, 'spec': {'replicas': 1}}

    def wait(self, seconds):
        self.clock += seconds

    def test_pod_replacement_only_once_with_apiserver_uid_precondition(self):
        replacement = {'metadata': dict(self.pod['metadata'], uid='new'),
                       'status': {'conditions': [{'type': 'Ready', 'status': 'True'}]}}
        self.ctx.kube.side_effect = [reply(self.pod), reply(self.workload), reply({'items': [self.pod]}),
                                     reply(), reply({'items': [self.pod, replacement]})]
        args = ['apps', 'web-0']
        target, notes, before = pods.facts('pod-restart', args, self.ctx)
        self.assertIn('Single replica', notes[-1])
        self.assertEqual(pods.prepare('pod-restart', args, self.ctx, target, 'run', before)(),
                         (0, 'replacement Ready', {'ready': True, 'name': 'web-0', 'uid': 'new'}))
        write, = [c for c in self.ctx.kube.call_args_list if c.args[0] == 'pod-restart']
        self.assertEqual(write.args, ('pod-restart', 'delete', '--raw=/api/v1/namespaces/apps/pods/web-0', '-f', '-'))
        self.assertEqual(json.loads(write.kwargs['input']),
                         {'apiVersion': 'v1', 'kind': 'DeleteOptions', 'preconditions': {'uid': 'old'}})

    def test_refusals_cover_unmanaged_terminating_protected_and_changed_pods(self):
        for attrs, reason in [({'ownerReferences': []}, 'not_managed'), ({'deletionTimestamp': 'today'}, 'terminating'),
                              ({'labels': {'app': 'monitor'}}, 'protected_workload'),
                              ({'ownerReferences': [dict(self.owner, uid='different')]}, 'target_changed')]:
            self.ctx.kube.side_effect = [reply(dict(self.pod, metadata=dict(self.pod['metadata'], **attrs))),
                                         reply(self.workload)]
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                pods.facts('pod-restart', ['apps', 'web-0'], self.ctx)
        self.assertTrue(all(c.args[0] == 'read' for c in self.ctx.kube.call_args_list))

    def test_refused_delete_never_polls_or_retries(self):
        self.ctx.kube.return_value = reply(rc=1)
        self.assertEqual(pods.restart(self.ctx, 'apps', 'web-0', 'old', 'workload', {'old'})[0], 1)
        self.ctx.kube.assert_called_once()

    def test_no_ready_replacement_is_not_a_second_write(self):
        self.ctx.kube.side_effect = lambda role, *_a, **_k: reply() if role == 'pod-restart' else reply({'items': []})
        self.assertEqual(pods.restart(self.ctx, 'apps', 'web-0', 'old', 'workload', {'old'})[2], {'ready': False})
        self.assertEqual(self.clock, 180)
        self.assertEqual(sum(c.args[0] == 'pod-restart' for c in self.ctx.kube.call_args_list), 1)

    def test_scale_uid_and_old_count_in_patch(self):
        self.ctx.kube.side_effect = [reply(self.workload), reply({'spec': {'replicas': 0}})]
        args = ['apps', 'statefulset', 'web', '0']
        target, notes, before = pods.facts('k8s-scale', args, self.ctx)
        self.assertIn('Zero replicas', notes[-1])
        self.assertEqual(pods.prepare('k8s-scale', args, self.ctx, target, 'run', before)()[2]['replicas'], 0)
        call = self.ctx.kube.call_args.args
        self.assertIn('--subresource=scale', call)
        self.assertEqual(json.loads(call[call.index('-p') + 1]), [
            {'op': 'test', 'path': '/metadata/uid', 'value': 'workload'},
            {'op': 'test', 'path': '/spec/replicas', 'value': 1},
            {'op': 'replace', 'path': '/spec/replicas', 'value': 0},
        ])

    def test_scale_argument_and_no_change_refusals(self):
        for args, reason in [(['protected', 'deployment', 'web', '1'], 'namespace'),
                             (['apps', 'pod', 'web', '1'], 'kind'), (['apps', 'deployment', '-x', '1'], 'resource_name'),
                             (['apps', 'deployment', 'web', '11'], 'replicas'),
                             (['apps', 'deployment', 'web', '-1'], 'replicas')]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                pods.facts('k8s-scale', args, self.ctx)
        self.ctx.kube.assert_not_called()
        self.ctx.kube.return_value = reply(self.workload)
        with self.assertRaisesRegex(ValueError, 'no_change'):
            pods.facts('k8s-scale', ['apps', 'statefulset', 'web', '1'], self.ctx)
