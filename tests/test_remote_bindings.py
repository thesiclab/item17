import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from adapt.remote_door import Door
from tests.test_remote_door import config


class Bindings(unittest.TestCase):
    def test_host_unit_and_operation_each_change_binding(self):
        with tempfile.TemporaryDirectory() as root:
            cfg = config()
            ctx = SimpleNamespace(state=Path(root), cfg=cfg, now=lambda: 10,
                                  ssh=lambda *args: SimpleNamespace(returncode=0, stdout='ALLOWED\n'))
            api = Mock()
            api.park.return_value = {'verdict': 'refused', 'reason': 'rate'}
            app = Door(ctx, 1, api=api, marker=lambda: -1)
            for host, op, unit in [('host1', 'start', 'app.service'), ('host2', 'start', 'app.service'),
                                   ('host1', 'stop', 'app.service'), ('host1', 'start', 'next.service')]:
                self.assertEqual(app.call({'op': 'ask', 'v': 1, 'verb': 'remote-systemctl',
                                           'args': [host, op, unit]})['reason'], 'rate')
            self.assertEqual(len({c.args[2] for c in api.park.call_args_list}), 4)
