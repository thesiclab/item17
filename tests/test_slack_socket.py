"""The Slack Socket Mode door (common/slack_socket.py, adapt/slack_socket.py): the site switch, the verb check, the
manifest rule, the units, the queue file, the WebSocket frames, acknowledgement and the control endpoint."""

from __future__ import annotations

import http.client
import json
import os
import socket
import struct
import threading
import unittest

from adapt import slack_socket as rx
from adapt.slack_socket import WS
from common import config, registry, slack_socket as ss
from install import render
from manifest.schema import ManifestError, parse
from tests import TESTBOX_SITE
from tests.helpers import TmpDir, quiet_log

with open(TESTBOX_SITE, encoding="utf-8") as _f:
    TESTBOX = _f.read()


def site(extra: str = "", port: bool = True) -> config.Site:
    text = TESTBOX.replace("mailmcp = 15160\n", "mailmcp = 15160\nslack_socket = 985\n") if port else TESTBOX
    return config.loads(text + "\n[slack_socket]\n" + extra, "slack.toml")


ON = 'class = "chat-bot"\n'

MANIFEST = """
schema = 1
class = "{cls}"
uid = 20500
description = "answers mentions"
command = ["/usr/bin/python3", "-I", "/srv/jobs/chat-bot/run.py"]

[schedule]
on_calendar = ["*-*-* *:00/5:00"]

[sandbox]
bind_read_only = ["/srv/jobs/chat-bot"]

[io]
consumes_queue = {queue}

[routes.slack-socket]
"""


def mention(eid="Ev0123456789", text="hello", etype="app_mention"):
    return {"type": "events_api", "envelope_id": "env-12345678",
            "payload": {"event_id": eid, "event": {"type": etype, "user": "U1", "channel": "C1", "ts": "1.2",
                                                   "text": text, "blocks": [{"x": 1}], "client_msg_id": "m"}}}


class SiteSwitch(unittest.TestCase):
    def tearDown(self):
        registry.clear()

    def test_off_by_default_no_route(self):
        s = site(port=False)
        self.assertEqual(ss.consumer(s), "")
        self.assertNotIn(ss.ROUTE, registry.adapters(s))

    def test_class_and_port_go_together(self):
        with self.assertRaisesRegex(config.SiteError, "both"):
            site(ON, port=False)
        with self.assertRaisesRegex(config.SiteError, "both"):
            site("")
        with self.assertRaisesRegex(config.SiteError, "class name"):
            site('class = "Bad Name"\n')

    def test_on_registers_the_adapter_with_its_own_service(self):
        s = site(ON)
        a = registry.adapters(s)[ss.ROUTE]
        self.assertEqual((a.verbs, a.upstream, a.service, a.credential), (("connect",), "slack_socket",
                                                                           "slack-socket", "app-token"))
        self.assertTrue(a.own_service)
        self.assertEqual(ss.events(s), ("app_mention",))
        self.assertEqual(ss.events(site(ON + 'events = ["app_mention", "message"]\n')), ("app_mention", "message"))


class Verb(unittest.TestCase):
    def test_connect_bodies(self):
        self.assertEqual(ss.validate("connect", {}, {}), {})
        self.assertEqual(ss.validate("connect", {"fresh": True}, {}), {"fresh": True})
        for bad in ({"fresh": False}, {"fresh": 1}, {"x": 1}, []):
            with self.assertRaises(registry.VerbError) as e:
                ss.validate("connect", bad, {})
            self.assertEqual(e.exception.status, 400)
        with self.assertRaises(registry.VerbError) as e:
            ss.validate("send", {}, {})
        self.assertEqual(e.exception.status, 404)

    def test_wire_bodies_match_the_gate(self):
        # gate/verbs.py sends the normalized arguments compactly: these are the only bodies the receiver accepts
        self.assertEqual((rx.PLAIN, rx.FRESH), (b"{}", b'{"fresh":true}'))


class Manifest(unittest.TestCase):
    def tearDown(self):
        registry.clear()

    def test_only_the_named_class_with_a_queue(self):
        with config.using(site(ON)):
            m = parse(__import__("tomllib").loads(MANIFEST.format(cls="chat-bot", queue="true")), "m")
            self.assertIn(ss.ROUTE, m.routes)
            with self.assertRaisesRegex(ManifestError, r"only the class named in \[slack_socket\]"):
                parse(__import__("tomllib").loads(MANIFEST.format(cls="other-bot", queue="true")), "m")
            with self.assertRaisesRegex(ManifestError, "consumes_queue"):
                parse(__import__("tomllib").loads(MANIFEST.format(cls="chat-bot", queue="false")), "m")


class Units(unittest.TestCase):
    def tearDown(self):
        registry.clear()

    def test_rendered_only_when_on(self):
        names = [n for n in render.render(site(port=False)) if "slack-socket" in n]
        self.assertEqual(names, [])
        out = render.render(site(ON + "", port=True))
        unit = out["install/units/tbx-slack-socket.service"]
        self.assertIn("SupplementaryGroups=q-chat-bot\n", unit)
        self.assertIn("ReadWritePaths=/srv/queue/chat-bot\n", unit)
        self.assertIn("LimitCORE=0\n", unit)
        self.assertIn("ListenStream=127.0.0.1:985\n", out["install/units/tbx-slack-socket.socket"])
        self.assertIn("m tbx-slack-socket q-chat-bot\n", out["install/sysusers/tbx-slack-socket.conf"])
        # nft: only agentgateway reaches the port
        self.assertIn("985", out["install/nft/tbx_agw.nft"])

    def test_queue_alias(self):
        text = TESTBOX.replace("mailmcp = 15160\n", "mailmcp = 15160\nslack_socket = 985\n")
        text = text.replace("[classes]\n", '[classes]\nqueue_names = { chat-bot = "inbox" }\n', 1)
        out = render.render(config.loads(text + "\n[slack_socket]\n" + ON, "alias.toml"))
        self.assertIn("ReadWritePaths=/srv/queue/inbox\n", out["install/units/tbx-slack-socket.service"])


class QueueFile(unittest.TestCase):
    def test_fixed_fields_only(self):
        rec = rx.queue_record(mention(text="x" * 50000), 100.5)
        self.assertEqual(set(rec["event"]), {"type", "user", "channel", "ts", "text"})
        self.assertEqual(len(rec["event"]["text"]), rx.MAX_TEXT)
        self.assertEqual((rec["v"], rec["event_id"], rec["received"]), (1, "Ev0123456789", 100))

    def test_only_listed_events(self):
        self.assertIsNone(rx.queue_record(mention(etype="message"), 1))
        self.assertIsNotNone(rx.queue_record(mention(etype="message"), 1, ("app_mention", "message")))
        self.assertIsNone(rx.queue_record({"type": "slash_commands", "envelope_id": "env-12345678"}, 1))

    def test_name_follows_the_event_id(self):
        rec = rx.queue_record(mention(), 1)
        self.assertEqual(rx.file_id("env-12345678", rec), "Ev0123456789")
        self.assertEqual(rx.file_id("env-12345678", rx.queue_record(mention(eid="odd/../id"), 1)), "env-12345678")

    def test_write_by_rename_0640(self):
        with TmpDir() as d:
            name = rx.write_record(d, "env-12345678", rx.queue_record(mention(), 1))
            p = os.path.join(d, name)
            self.assertEqual(name, "slack-Ev0123456789.json")
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o640)
            with open(p, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["event"]["text"], "hello")
            self.assertEqual([n for n in os.listdir(d) if n.startswith(".")], [])


def server_frame(op: int, payload: bytes, fin: bool = True) -> bytes:
    head = bytes([(0x80 if fin else 0) | op])
    n = len(payload)
    head += bytes([n]) if n < 126 else bytes([126]) + struct.pack("!H", n)
    return head + payload


def read_client_frame(sock) -> tuple[int, bytes]:
    b1, b2 = sock.recv(2)
    n = b2 & 0x7F
    if n == 126:
        n = struct.unpack("!H", sock.recv(2))[0]
    mask = sock.recv(4)
    data = b""
    while len(data) < n:
        data += sock.recv(n - len(data))
    return b1 & 0x0F, bytes(c ^ mask[i % 4] for i, c in enumerate(data))


class Frames(unittest.TestCase):
    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        self.chan = WS(self.a)

    def test_accept_key(self):
        # RFC 6455 section 1.3's example
        self.assertEqual(rx.ws_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_fragments_ping_and_masking(self):
        self.b.sendall(server_frame(0x1, b"hel", fin=False) + server_frame(0x9, b"p") + server_frame(0x0, b"lo"))
        self.assertEqual(self.chan.message(), "hello")
        self.assertEqual(read_client_frame(self.b), (0xA, b"p"))

    def test_reserved_bits_and_close(self):
        self.b.sendall(bytes([0xC1, 0]))
        with self.assertRaises(rx.WSClosed):
            self.chan.frame()
        chan = WS(self.a)
        self.b.sendall(server_frame(0x8, b"\x03\xe8"))
        with self.assertRaises(rx.WSClosed):
            chan.message()


class Ack(unittest.TestCase):
    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        self.chan = WS(self.a)

    def test_mention_written_then_acked(self):
        with TmpDir() as d:
            r = rx.Receiver("xapp-x", d, quiet_log(), clock=lambda: 5.0)
            self.assertEqual(r.handle(self.chan, json.dumps(mention())), "mention")
            self.assertTrue(os.path.exists(os.path.join(d, "slack-Ev0123456789.json")))
            self.assertEqual(json.loads(read_client_frame(self.b)[1]), {"envelope_id": "env-12345678"})
            self.assertEqual(r.handle(self.chan, json.dumps(mention(etype="reaction_added"))), "acked")
            read_client_frame(self.b)
            self.assertEqual(r.counts, {"mentions": 1, "acked": 2, "dropped": 1})

    def test_no_ack_when_the_file_cannot_be_written(self):
        r = rx.Receiver("xapp-x", "/nonexistent/queue", quiet_log())
        with self.assertRaises(OSError):
            r.handle(self.chan, json.dumps(mention()))
        self.b.setblocking(False)
        with self.assertRaises(BlockingIOError):
            self.b.recv(1)
        self.assertEqual(r.counts["acked"], 0)

    def test_other_messages(self):
        r = rx.Receiver("xapp-x", "/nonexistent", quiet_log())
        self.assertEqual(r.handle(self.chan, '{"type":"hello"}'), "hello")
        self.assertEqual(r.handle(self.chan, '{"type":"disconnect"}'), "disconnect")
        self.assertEqual(r.handle(self.chan, "not json"), "ignored")
        self.assertEqual(r.handle(self.chan, '{"type":"events_api","envelope_id":"x"}'), "ignored")


class FakeReceiver:
    def __init__(self):
        self.opened = 0
        self.stop = threading.Event()
        self.log = quiet_log()
        self.counts = {}

    def open_socket(self):
        self.opened += 1
        return object()

    def receive(self, ws):
        self.stop.wait(5)


class Control(unittest.TestCase):
    def setUp(self):
        self.lst = socket.socket()
        self.lst.bind(("127.0.0.1", 0))
        self.lst.listen()
        self.recv = FakeReceiver()
        self.addCleanup(self.recv.stop.set)
        self.ctl = rx.Control(self.recv, self.lst, os.getuid(), "chat-bot", "x-tbx-class")
        self.addCleanup(self.ctl.server_close)

    def call(self, body: bytes, cls="chat-bot", path="/slack-socket/connect"):
        t = threading.Thread(target=self.ctl.handle_request)
        t.start()
        c = http.client.HTTPConnection(*self.lst.getsockname(), timeout=5)
        hdr = {"Content-Type": "application/json"}
        if cls is not None:
            hdr["x-tbx-class"] = cls
        c.request("POST", path, body, hdr)
        r = c.getresponse()
        out = (r.status, r.read())
        c.close()
        t.join(5)
        return out

    def test_connect_then_already_running(self):
        self.assertEqual(self.call(b'{"fresh":true}'), (200, b'{"connected":true,"fresh":true}'))
        self.assertEqual(self.call(b"{}"), (200, b'{"connected":true}'))
        self.assertEqual(self.call(b'{"fresh":true}')[0], 409)
        self.assertEqual(self.recv.opened, 1)

    def test_refusals(self):
        self.assertEqual(self.call(b"{}", cls="other")[0], 403)
        self.assertEqual(self.call(b"{}", cls=None)[0], 403)
        self.assertEqual(self.call(b"{}", path="/slack-socket/x")[0], 404)
        self.assertEqual(self.call(b'{"a":1}')[0], 400)
        self.assertEqual(self.recv.opened, 0)

    def test_wrong_uid_is_dropped(self):
        ctl = rx.Control(self.recv, self.lst, os.getuid() + 1, "chat-bot", "x-tbx-class")
        t = threading.Thread(target=ctl.handle_request)
        t.start()
        c = http.client.HTTPConnection(*self.lst.getsockname(), timeout=5)
        with self.assertRaises((http.client.HTTPException, OSError)):
            c.request("POST", "/slack-socket/connect", b"{}", {"x-tbx-class": "chat-bot"})
            c.getresponse()
        c.close()
        t.join(5)
        self.assertEqual(self.recv.opened, 0)


if __name__ == "__main__":
    unittest.main()
