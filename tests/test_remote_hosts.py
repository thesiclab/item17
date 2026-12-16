import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from adapt import remote_hosts as host, remote_transport as rt
from common.config import site
from tests.test_remote_door import config


def result(rc=0, out='ALLOWED\n'):
    return SimpleNamespace(returncode=rc, stdout=out)


class HostVerbs(unittest.TestCase):
    def setUp(self):
        self.cfg = config()
        self.ctx = SimpleNamespace(cfg=self.cfg, ssh=Mock(return_value=result()))

    def test_refusals_are_before_any_host_change(self):
        for verb, args, reason in (
            ('remote-reboot', ['unknown'], 'host'), ('remote-reboot', [], 'usage'),
            ('remote-systemctl', ['host1', 'daemon-reload', 'app.service'], 'operation'),
            ('remote-systemctl', ['host1', 'restart', 'a;id.service'], 'unit'),
            ('remote-docker', ['host2', 'restart', 'web'], 'host_verb'),
            ('remote-docker', ['host1', 'restart', 'monitor'], 'protected_container'),
            ('remote-docker', ['host1', 'kill', '--help'], 'container'),
            ('remote-docker', ['host1', 'pull', 'example.com/a bad:b'], 'image'),
            ('remote-compose', ['host1', '/tmp/p', 'up'], 'stack'),
            ('remote-compose', ['host1', 'web', 'stop'], 'operation'),
        ):
            with self.subTest(verb=verb, args=args), self.assertRaisesRegex(ValueError, reason):
                host.facts(verb, args, self.ctx)
        self.ctx.ssh.assert_not_called()

    def test_compose_keeps_site_project_and_file_out_of_ssh_words(self):
        args = ['host1', 'web', 'up']
        target, _, _ = host.facts('remote-compose', args, self.ctx)
        self.assertEqual((target['project'], target['file']), ('web', f'{site().etc}/remote/stacks/web.yaml'))
        host.run('remote-compose', args, self.ctx, target, '0' * 16)
        self.assertEqual([c.args[2] for c in self.ctx.ssh.call_args_list], [('check', 'web', 'up'), ['web', 'up']])

    def test_gate_refusal_unavailable_and_detail_redaction(self):
        args = ['host1', 'restart', 'web']
        for res, reason in [(result(126, 'REFUSED unknown\n'), 'unknown'),
                            (result(126, 'REFUSED bad detail\n'), 'refused_by_host'),
                            (result(126, 'REFUSED_NOT_A_DECISION\n'), 'host_gate_error'),
                            (result(255, 'REFUSED unknown\n'), 'host_gate_error'),
                            (result(0, 'unexpected'), 'host_gate_error')]:
            self.ctx.ssh.return_value = res
            with self.assertRaisesRegex(ValueError, reason):
                host.facts('remote-docker', args, self.ctx)
        self.ctx.ssh.return_value = result(out='ALLOWED\nready\n-----BEGIN PRIVATE KEY-----\n')
        _, summary, _ = host.facts('remote-docker', args, self.ctx)
        self.assertEqual(summary, ['Docker restart web on host1', 'ready'])

    def test_check_all_keeps_individual_gate_failures_visible(self):
        self.cfg['hosts']['host1']['allow'] = ['systemctl', 'docker', 'compose']
        self.cfg['hosts']['host2']['allow'] = []
        self.ctx.ssh.side_effect = [ValueError('identity_missing'), result(126, 'REFUSED usage\n'),
                                    result(255, 'REFUSED usage\n')]
        self.assertEqual(host.check_all(self.ctx), {'host1:systemctl': False, 'host1:docker': True,
                                                   'host1:compose': False})

    def test_reboot_and_runtime_action_refuse_a_protected_node(self):
        self.ctx.kube = Mock(return_value=result(out=json.dumps({'items': [{'spec': {'nodeName': 'host2'}}]})))
        for verb, words in [('remote-reboot', ['host2']), ('remote-systemctl', ['host2', 'stop', 'kubelet.service'])]:
            with self.assertRaisesRegex(ValueError, 'protected_node'):
                host.facts(verb, words, self.ctx)
        self.ctx.ssh.assert_not_called()

    def test_reboot_is_sent_once_and_observation_uses_only_check(self):
        clock = [0]
        self.ctx.monotonic = lambda: clock[0]
        self.ctx.sleep = lambda n: clock.__setitem__(0, clock[0] + n)
        self.ctx.ssh.side_effect = [result(), result(255, ''), result()]
        rid = '0' * 16
        args = ['host1']
        rc, _, after = host.run('remote-reboot', args, self.ctx, {}, rid)
        self.assertEqual((rc, after), (0, {'back': True, 'ready': None, 'waited_s': 100}))
        self.assertEqual([call.args[2] for call in self.ctx.ssh.call_args_list],
                         [('reboot', rid), ('check', 'reboot', rid), ('check', 'reboot', rid)])
        self.ctx.ssh.reset_mock()
        with self.assertRaisesRegex(ValueError, 'run_id'):
            host.run('remote-reboot', args, self.ctx, {}, '-n')
        self.ctx.ssh.assert_not_called()

    def test_ssh_consumes_only_fixed_identity_and_checked_endpoint(self):
        ctx = rt.Context(self.cfg, '/credential-files', '/state', '/runtime', 'i17')
        ctx.cmd = Mock(return_value=result())
        from unittest.mock import patch
        with patch.object(Path, 'is_file', return_value=True):
            ctx.ssh('systemctl', 'host2', ['check', 'restart', 'app.service'])
        argv = ctx.cmd.call_args.args[0]
        self.assertIn('StrictHostKeyChecking=yes', argv)
        self.assertIn('IdentityAgent=none', argv)
        self.assertEqual(argv[argv.index('-i') + 1], '/credential-files/ssh-systemctl')
        self.assertEqual(argv[argv.index('-p') + 1], '2222')
        self.assertEqual(argv[-2:], ['192.0.2.11', 'check restart app.service'])
