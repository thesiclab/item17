"""A door cannot mistake an error, incomplete reply or policy refusal for permission."""
import io
import unittest
from unittest import mock

from common import approve_canon as canon, door, paths

RID = 'q20261203000000-abcdef01'


class Door(unittest.TestCase):
    def test_hash_binds_action_not_presentation(self):
        args = {'b': 2, 'a': 1}
        expected = canon.sha256_hex(b'{"args":{"a":1,"b":2},"door":"d","v":1,"verb":"v"}')
        self.assertEqual(door.args_sha256('d', 'v', args), expected)
        for d, v, a in [('other', 'v', args), ('d', 'other', args), ('d', 'v', {'b': 3, 'a': 1})]:
            self.assertNotEqual(door.args_sha256(d, v, a), expected)
        for reason in ('one', 'two'):
            self.exchange(lambda: door.park('d', ['r'], expected, door.summary(['fact'], reason)),
                          {'v': 1, 'verdict': 'run', 'tier': 'free'},
                          {'op': 'park', 'door': 'd', 'actions': ['r'], 'args_sha256': expected,
                           'summary': ['fact', "Agent's reason: " + reason]})
        self.exchange(lambda: door.use(RID, expected), {'v': 1, 'ok': True},
                      {'op': 'use', 'request': RID, 'args_sha256': expected})

    def test_summary_leaves_last_line_for_attributed_text(self):
        facts = ['line\n1', 'x'*140, '3', '4', '5']
        self.assertEqual(door.summary(facts), ['line 1', 'x'*120, '3', '4'])
        self.assertEqual(door.summary(facts, 'why\nnow'), ['line 1', 'x'*120, '3', "Agent's reason: why now"])
        with self.assertRaises(ValueError):
            door.summary(facts, caller='someone-else')

    def exchange(self, call, response, fields):
        with mock.patch.object(door.socket, 'socket') as factory:
            sock = factory.return_value.__enter__.return_value
            sock.makefile.return_value = io.BytesIO(canon.canonical(response) + b'\n')
            self.assertEqual(call(), response)
            sock.sendall.assert_called_once_with(canon.canonical({'v': 1, **fields}) + b'\n')
            sock.connect.assert_called_once_with(paths.APPROVE_SOCKET)
            sock.settimeout.assert_called_once_with(10)

    def test_status_cancel_and_policy_refusal(self):
        self.exchange(lambda: door.status(RID), {'v': 1, 'state': 'granted'}, {'op': 'status', 'request': RID})
        self.exchange(lambda: door.cancel(RID), {'v': 1, 'ok': True}, {'op': 'cancel', 'request': RID})
        self.exchange(lambda: door.park('d', ['r'], '0'*64, ['fact']),
                      {'v': 1, 'verdict': 'refused', 'reason': 'row_refused'},
                      {'op': 'park', 'door': 'd', 'actions': ['r'], 'args_sha256': '0'*64, 'summary': ['fact']})

    def test_bad_park_responses(self):
        for data in (b'', b'not-json\n', b'{"v":1}', b'{"ok":false,"v":1}\n', b'x'*door.LINE_MAX + b'\n',
                     b'{"v":1,"verdict":"perhaps"}\n',
                     b'{"v":1,"verdict":"park"}\n', b'{"tier":"touch","v":1,"verdict":"run"}\n', b'[]\n'):
            with self.subTest(data=data[:100]), mock.patch.object(door.socket, 'socket') as factory:
                factory.return_value.__enter__.return_value.makefile.return_value = io.BytesIO(data)
                with self.assertRaises(door.ParkUnavailable):
                    door.park('d', ['r'], '0'*64, ['fact'])

    def test_explicit_negative_reason_is_distinct_from_malformed_reply(self):
        for response, reason in [({'v': 1, 'ok': False, 'reason': 'grant_expired'}, 'grant_expired'),
                                 ({'v': 1, 'ok': False, 'reason': 'window_closed', 'text': 'details'}, 'window_closed'),
                                 ({'v': 1, 'ok': False, 'reason': 'bad_shape', 'extra': 1}, None),
                                 ({'v': 1, 'ok': False, 'reason': 'not a reason'}, None)]:
            with self.subTest(response=response), mock.patch.object(door.socket, 'socket') as factory:
                factory.return_value.__enter__.return_value.makefile.return_value = io.BytesIO(
                    canon.canonical(response) + b'\n')
                with self.assertRaises(door.ParkUnavailable) as raised:
                    door.use(RID, '0' * 64)
                self.assertEqual(getattr(raised.exception, 'reason', None), reason)
                self.assertEqual(factory.call_count, 1)

    def test_lost_use_reply_is_never_retried(self):
        for err in (TimeoutError(), ConnectionResetError()):
            with self.subTest(err=err), mock.patch.object(door.socket, 'socket') as factory:
                sock = factory.return_value.__enter__.return_value
                sock.makefile.side_effect = err
                with self.assertRaises(door.ParkUnavailable):
                    door.use(RID, '0'*64)
                self.assertEqual(factory.call_count, 1)
                sock.sendall.assert_called_once()
