from __future__ import annotations

import importlib.machinery
import importlib.util
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock

from adapt import run_exec as rx
from common import approve_canon as canon
from common import config

TOOL = Path(__file__).resolve().parent.parent / 'tools' / 'script-ctl'
loader = importlib.machinery.SourceFileLoader('script_ctl', str(TOOL))
spec = importlib.util.spec_from_loader(loader.name, loader)
ctl = importlib.util.module_from_spec(spec)
loader.exec_module(ctl)


class ScriptCtl(unittest.TestCase):
    def test_client_refuses_shell_tokens_and_unavailable_action_shapes(self):
        for args in (['start', '--now'], ['reload', 'poweroff.target'], ['show', 'demo.service', 'Id --all'],
                     ['run-test', '../test.json'], ['daemon-reload', 'demo.service'], ['mask', 'demo.service']):
            with self.subTest(args=args), self.assertRaises(rx.Refuse):
                ctl.request(args)

    def test_client_and_fake_watcher_preserve_cmd_exit_and_binary_output(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            path = str(Path(tmp) / 'sock')
            listener.bind(path)
            listener.listen(1)
            raw = ctl.request(['is-active', 'demo.service'])
            received = []

            def watcher():
                conn, _ = listener.accept()
                with conn:
                    received.append(rx.parse_ctl_request(rx.read_line(conn, 1024, 2)))
                    conn.sendall(b'OUT ZGVhZAo=\nEXIT 3\nRESULT - failed test=skip undo=none\n')

            thread = threading.Thread(target=watcher)
            thread.start()
            with mock.patch.object(rx, 'peer_uid', return_value=0):
                output, refusal, code = ctl.send(raw, path, timeout=2)
            thread.join(2)
            self.assertEqual(received, [dict(v=1, verb='is-active', unit='demo.service', file=None, property=None)])
            self.assertEqual((output, refusal, code), ([b'dead\n'], None, 3))

    def test_answer_never_accepts_inconsistent_exit_outcome(self):
        for raw in (b'EXIT 1\nRESULT - ok test=skip undo=none\n',
                    b'OUT ZGVhZAo=\nrefused: no\nRESULT - refused test=skip undo=none\n',
                    b'OUT ?\nEXIT 0\nRESULT - ok test=skip undo=none\n'):
            with self.subTest(raw=raw), self.assertRaises(ctl.NotWired):
                ctl.parse_answer(raw)

    def test_watcher_refuses_controls_before_approval_and_checks_aliases_after(self):
        site = config.loads('schema = 1\n[site]\nname = "runner-test"\n')
        runner = rx.Executor(site, owner=os.getuid())
        run = 'r20260817120000-aaaaaaaa'
        rec = {'run': run, 'started': 1787000000}
        req = canon.parse(ctl.request(['start', 'harmless.service']).rstrip(b'\n'))
        with self.assertRaisesRegex(rx.Refuse, 'approved prompt'):
            runner._authorize_ctl(req, False, rec, {'kind': 'check'})
        unit = f'{runner.site.prefix}-approve.service'
        fake = {'LoadState': 'loaded', 'Names': 'harmless.service ' + unit, 'Id': unit}
        with mock.patch.object(runner.sysd, 'show', return_value=fake):
            with self.assertRaisesRegex(rx.Refuse, 'protected unit'):
                runner._authorize_ctl(req, True, rec, {'kind': 'check'})
