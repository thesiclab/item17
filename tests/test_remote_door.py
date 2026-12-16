import os
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from adapt import remote_door as rd, remote_transport as rt
from common import approve_canon as canon, door
from common.config import site
from install import render

Q = 'q20300102120000-01234567'


def config():
    path = Path(__file__).resolve().parents[1] / 'examples/remote/config.json'
    return canon.parse_canonical(render.fill(path.read_bytes().decode(), site(), str(path)).encode())


class RemoteDoorTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = 10000
        self.epoch = -1
        self.ctx = SimpleNamespace(state=self.state, cfg=config(), now=lambda: self.now)
        self.api = Mock()
        self.api.park.return_value = {'verdict': 'park', 'tier': 'touch', 'request': Q, 'link': 'https://example.com/approval'}
        self.api.status.return_value = {'state': 'parked'}
        self.api.use.return_value = {'ok': True}
        self.mod = SimpleNamespace(VERBS={'remote-systemctl': 'remote-systemctl'},
                                   validate=Mock(return_value='host1'),
                                   facts=Mock(return_value=({'unit': 'app.service'}, ['Restart app'], {})),
                                   run=Mock(return_value=(0, 'restarted', {})))
        self.recheck = Mock(return_value=True)
        self.remote = self.restart()

    def restart(self):
        return rd.Door(self.ctx, os.getuid(), api=self.api, verbs={'remote-systemctl': self.mod},
                       marker=lambda: self.epoch, recheck=self.recheck)

    def ask(self, words=('host1', 'restart', 'app.service')):
        return self.remote.call({'v': 1, 'op': 'ask', 'verb': 'remote-systemctl', 'args': list(words)})

    def record(self):
        return self.remote.status(Q)

    def test_shape_and_read_refusal_never_park(self):
        for request in (None, {'v': True, 'op': 'check-all'}, {'v': 1, 'op': 'ask'},
                        {'v': 1, 'op': 'ask', 'verb': 'remote-systemctl', 'args': [False]}):
            self.assertEqual(self.remote.call(request)['reason'], 'bad_shape')
        self.mod.facts.side_effect = ValueError('protected_node')
        self.assertEqual(self.ask()['reason'], 'protected_node')
        self.api.park.assert_not_called()
        self.assertEqual(self.remote.status('--week')['refusals']['protected_node'], 1)

    def test_binding_round_trip_and_claim_before_use(self):
        parked = self.ask()
        self.assertEqual(parked['request'], Q)
        r = self.record()
        digest = canon.sha256_hex(canon.canonical(r['binding']))
        self.assertEqual(self.api.park.call_args.args[2], digest)
        self.api.status.return_value = {'state': 'granted'}

        def use(*args):
            self.assertEqual(self.record()['state'], 'claimed')
            self.mod.run.assert_not_called()
            return {'ok': True}

        self.api.use.side_effect = use
        self.remote.tick()
        self.restart().tick()
        self.api.use.assert_called_once_with(Q, digest)
        self.mod.run.assert_called_once()
        record = self.record()
        self.assertEqual((record['state'], record['output']), ('ran', 'restarted'))
        self.assertEqual(record, self.remote.status(record['run']))
        self.assertEqual((self.state / 'runs' / (record['run'] + '.json')).stat().st_mode & 0o777, 0o600)

    def test_changed_target_and_changed_config_do_not_spend(self):
        self.ask()
        self.api.status.return_value = {'state': 'granted'}
        self.mod.facts.return_value = ({'unit': 'different.service'}, ['different'], {})
        self.remote.tick()
        self.assertEqual(self.record()['state'], 'target_changed')
        self.assertEqual(self.ask()['reason'], 'request_collision')
        self.api.park.return_value['request'] = 'q20300102120001-01234567'
        self.ask()
        self.ctx.cfg['hosts'].pop('host2')
        new = self.restart()
        new.tick()
        self.assertEqual(new.status(self.api.park.return_value['request'])['reason'], 'config_changed')
        self.api.use.assert_not_called()
        self.mod.run.assert_not_called()

    def test_expired_mismatched_or_unavailable_approval_never_spends(self):
        self.ask()
        self.api.status.side_effect = door.ParkUnavailable('unavailable')
        self.remote.tick()
        self.assertEqual(self.record()['state'], 'parked')
        self.api.status.side_effect = None
        self.api.status.return_value = {'state': 'window'}
        self.remote.tick()
        self.assertEqual(self.record()['state'], 'expired')
        self.api.park.return_value['request'] = 'q20300102120001-01234567'
        self.ask()
        self.now += rd.ASK_LIFE
        self.api.status.reset_mock()
        self.remote.tick()
        self.api.status.assert_not_called()
        self.api.use.assert_not_called()

    def test_use_refusal_or_lost_reply_is_terminal(self):
        self.ask()
        self.api.status.return_value = {'state': 'granted'}
        self.api.use.side_effect = door.ParkUnavailable('reply lost')
        self.remote.tick()
        self.restart().tick()
        self.assertEqual(self.record()['state'], 'expired')
        self.api.use.assert_called_once()
        self.mod.run.assert_not_called()

    def test_close_window_after_fact_refresh_never_reparks(self):
        self.api.park.return_value = {'verdict': 'run', 'tier': 'window'}
        self.recheck.return_value = False
        self.assertEqual(self.ask()['reason'], 'tier_or_window_changed')
        self.api.park.assert_called_once()
        self.mod.run.assert_not_called()

    def test_lock_up_during_final_facts(self):
        self.ask()
        self.api.status.return_value = {'state': 'granted'}
        facts = self.mod.facts.return_value

        def recheck(*args):
            self.epoch += 1
            return facts

        self.mod.facts.side_effect = recheck
        self.remote.tick()
        self.assertEqual(self.record()['reason'], 'lock_up')
        self.api.use.assert_not_called()
        self.mod.run.assert_not_called()

    def test_kernel_peer_check_precedes_read_and_protocol_is_strict(self):
        file = self.state / 's.sock'
        with rd.Server(file, self.remote) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
            thread.start()
            try:
                def query(raw):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                        sock.settimeout(2)
                        sock.connect(str(file))
                        if raw:
                            sock.sendall(raw)
                        return rt.receive(sock, rd.LINE_MAX, 2)
                self.remote.operator_uid += 1
                self.assertEqual(query(b'')['reason'], 'peer_uid')
                self.remote.operator_uid = os.getuid()
                self.assertEqual(query(b'{"op":"status","op":"ask","v":1}\n')['reason'], 'bad_shape')
                self.assertEqual(query(b'{}\n{}\n')['reason'], 'bad_shape')
                self.assertEqual(query(b'{"id":null,"op":"status","v":1}\n'), {'asks': [], 'runs': []})
            finally:
                server.shutdown()
                thread.join()
        self.api.park.assert_not_called()

    def test_config_refuses_unknown_keys_noncanonical_and_protected_namespace(self):
        c = config()
        with self.assertRaisesRegex(ValueError, 'config_keys'):
            rt.validate_config(dict(c, operator='operator'))
        c['kubernetes']['scale_namespaces'] = ['protected']
        with self.assertRaisesRegex(ValueError, 'protected_namespace'):
            rt.validate_config(c)
        file = self.state / 'config.json'
        file.write_bytes(canon.canonical(config()))
        self.assertEqual(rt.load_config(file, owner=os.getuid())['v'], 1)
        file.write_bytes(file.read_bytes() + b'\n')
        with self.assertRaises(canon.CanonError):
            rt.load_config(file, owner=os.getuid())
