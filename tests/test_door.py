"""A gate cannot mistake a broken approval reply for permission or retry a spent grant."""
import unittest
from unittest import mock

from adapt import approve_operator_wire as wire, door_wire
from common import approve_canon as canon

RID = 'q20261203000000-abcdef01'
ROW = ('reports-delete', 'touch')
DIGEST = 'ab' * 32


class Door(unittest.TestCase):
    def decide(self, *, approval=None):
        return door_wire.decide(ROW, 'session:operator', DIGEST, approval=approval)

    def connection(self):
        factory = self.enterContext(mock.patch.object(wire.socket, 'socket'))
        conn = factory.return_value.__enter__.return_value
        conn.getsockopt.return_value = b'\0' * 12
        return factory, conn

    def test_bad_replies_never_authorize(self):
        bad = [b'', b'not-json\n', b'{"v":1}', b'x' * (wire.MAX_PACKET + 2), b'[]\n']
        bad += [canon.canonical(reply) + b'\n' for reply in (
            {'v': 1, 'ok': False, 'verdict': 'allow'},
            {'v': 1, 'ok': True, 'verdict': 'run'},
            {'v': True, 'ok': True, 'verdict': 'allow'},
            {'v': 1, 'ok': True, 'verdict': 'needs_touch'},
            {'v': 1, 'ok': True, 'verdict': 'needs_window', 'request': RID, 'link': '/r/' + RID},
        )]
        _, conn = self.connection()
        for data in bad:
            with self.subTest(data=data[:100]):
                conn.recv.side_effect = [data, b'']
                with self.assertRaises(door_wire.ProtocolError):
                    self.decide()

    def test_untrusted_actor_is_never_sent_a_grant(self):
        _, conn = self.connection()
        with mock.patch.object(wire, 'peer_uid', return_value=1000):
            with self.assertRaises(door_wire.ProtocolError):
                self.decide(approval=RID)
        conn.sendall.assert_not_called()

    def test_lost_grant_reply_is_never_retried(self):
        factory, conn = self.connection()
        for error in (TimeoutError(), ConnectionResetError()):
            with self.subTest(error=type(error)):
                factory.reset_mock()
                conn.recv.side_effect = error
                with self.assertRaises(door_wire.ProtocolError):
                    self.decide(approval=RID)
                factory.assert_called_once()
                conn.sendall.assert_called_once()
