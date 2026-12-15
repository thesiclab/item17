from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock

from adapt import remote_door as rd
from adapt.approve_gate_exec import read_gate_file
from common import approve_canon as canon, door
from tests.test_approve_gate import Base, DOOR
from tests.test_remote_door import config


class RemoteApproval(Base):
    def setUp(self):
        super().setUp()
        self.state_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ctx = SimpleNamespace(state=self.state_dir, cfg=config(), now=lambda: self.w.now)
        self.mod = SimpleNamespace(VERBS={'remote-reboot': 'remote-reboot'}, validate=lambda *_: 'host1',
                                   facts=lambda *_: ({'host': 'host1'}, ['Reboot host1'], {}),
                                   run=Mock(return_value=(0, 'scheduled', {})))
        self.api = SimpleNamespace(park=lambda d, a, h, s: self.request('park', door=d, actions=a, args_sha256=h, summary=s),
                                   status=lambda rid: self.request('status', request=rid),
                                   use=lambda rid, h: self.request('use', request=rid, args_sha256=h))
        self.remote = rd.Door(self.ctx, DOOR, api=self.api, verbs={'remote-reboot': self.mod}, marker=self.marker)

    def marker(self):
        try:
            return read_gate_file(self.g.lockup_path, self.g.owner)['at']
        except FileNotFoundError:
            return -1

    def request(self, op, **kwargs):
        ans = self.g.handle_line(canon.canonical({'v': 1, 'op': op, **kwargs}) + b'\n', DOOR)
        if ans.get('ok') is False:
            raise door.ParkRefused(ans['reason'])
        return ans

    def park(self):
        return self.remote.call({'v': 1, 'op': 'ask', 'verb': 'remote-reboot', 'args': ['host1']})['request']

    def test_real_touch_and_one_spend(self):
        rid = self.park()
        self.ok(self.approve(rid))
        self.remote.tick()
        self.remote.tick()
        self.mod.run.assert_called_once()
        self.assertEqual(self.remote.status(rid)['state'], 'ran')
        self.assertEqual(self.api.status(rid)['state'], 'used')

    def test_real_lockup_invalidates_grant(self):
        rid = self.park()
        self.ok(self.approve(rid))
        self.ok(self.op('lock_up'))
        self.remote.tick()
        self.mod.run.assert_not_called()
        self.assertEqual(self.remote.status(rid)['state'], 'expired')
