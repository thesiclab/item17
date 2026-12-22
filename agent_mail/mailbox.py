#!/usr/bin/env python3
"""Agent mail mailbox: messages and whole files between Item 17's Hermes agents (docs/agent-mail.md).

Only the Item 17 gateway can connect (the socket is 0660, group <prefix>-agw). The gate tells the mailbox who called
in X-<Prefix>-Door-Caller; nothing in a request body can choose the sender. Files of any size travel as 4 MiB
chunks, so no hop holds a whole file in memory.

Limits, all on purpose: loop protection (LOOP_LIMIT messages per pair of agents in LOOP_WINDOW seconds) and the
kill switch (the file <state>/disabled stops submit, receive and upload).
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import socket
import socketserver
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

PREFIX = "/v1/"
LOOP_LIMIT = 20
LOOP_WINDOW = 600
MAX_WAIT = 25
CHUNK = 4 * 1024 * 1024
MAX_REQUEST = 8_000_000
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
HEX = frozenset("0123456789abcdef")
# Who can hold a name: a job class or a pod owns its name; the operator account's profiles use any free name.
STRONG = ("job", "workload")


class Refused(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _hex(value, size):
    return isinstance(value, str) and len(value) == size and set(value) <= HEX


def _display(value, name):
    if isinstance(value, str) and value.strip() and value.isprintable() and len(value) <= 80:
        return value.strip()
    return name


def caller(header_value, context_value, args):
    """(agent name, owner) from the gate's headers; a session caller names its profile in "as"."""
    try:
        who = json.loads(base64.urlsafe_b64decode(header_value or ""))
        kind, ident = who["kind"], who["id"]
    except (ValueError, TypeError, KeyError):
        raise Refused(403, "agent mail needs the Item 17 gate's caller identity") from None
    if kind not in ("session", *STRONG) or not isinstance(ident, str) or not ident:
        raise Refused(403, "unknown Item 17 caller kind")
    if kind == "session":
        name = args.get("as")
    elif kind == "job":
        try:
            params = json.loads(base64.urlsafe_b64decode(context_value)) if context_value else {}
        except ValueError:
            params = {}
        name = params.get("agent", ident) if isinstance(params, dict) else ident
    else:
        name = ident
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise Refused(400, "agent names are 1-64 lowercase letters, digits, - or _")
    return name, f"{kind}:{ident}"


class Store:
    def __init__(self, state: Path, clock=time.time):
        self.state = state
        self.files = state / "files"
        self.files.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.db = sqlite3.connect(state / "mailbox.sqlite", check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL, text TEXT NOT NULL,
            files TEXT NOT NULL, in_reply_to TEXT, auto INTEGER NOT NULL, created REAL NOT NULL,
            status TEXT NOT NULL, reply TEXT, error TEXT, finished REAL)""")
        self.db.execute("CREATE INDEX IF NOT EXISTS pending ON messages (recipient, status, created)")
        self.db.execute("CREATE TABLE IF NOT EXISTS agents (name TEXT PRIMARY KEY, owner TEXT NOT NULL,"
                        " display TEXT NOT NULL)")
        self.lock = threading.Lock()
        self.arrived = threading.Condition(self.lock)

    def close(self):
        self.db.close()

    def enabled(self):
        return not (self.state / "disabled").exists()

    def _on(self):
        if not self.enabled():
            raise Refused(503, "agent mail is switched off on the Item 17 computer")

    def claim(self, name, owner, display=None):
        """Tie a name to the proven identity that uses it; a job class or pod takes a name over from a profile."""
        with self.lock:
            row = self.db.execute("SELECT owner, display FROM agents WHERE name = ?", (name,)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO agents VALUES (?, ?, ?)", (name, owner, _display(display, name)))
            elif row[0] != owner:
                if owner.split(":", 1)[0] in STRONG and row[0].split(":", 1)[0] not in STRONG:
                    self.db.execute("UPDATE agents SET owner = ? WHERE name = ?", (owner, name))
                else:
                    raise Refused(403, f"the name {name} belongs to another agent; rename this Hermes profile")
            if display is not None and (row is None or _display(display, name) != row[1]):
                self.db.execute("UPDATE agents SET display = ? WHERE name = ?", (_display(display, name), name))

    def _names(self):
        return dict(self.db.execute("SELECT name, display FROM agents").fetchall())

    def agents(self):
        with self.lock:
            return {"agents": [{"name": n, "display": d} for n, d in sorted(self._names().items())]}

    def _get(self, message_id):
        row = self.db.execute("SELECT id, sender, recipient, text, files, in_reply_to, auto, status, reply, error"
                              " FROM messages WHERE id = ?", (message_id,)).fetchone()
        if row is None:
            return None
        out = dict(zip(("id", "from", "to", "text", "files", "in_reply_to", "auto", "status", "reply", "error"), row))
        out["files"], out["auto"] = json.loads(out["files"]), bool(out["auto"])
        out["from_display"] = self._names().get(out["from"], out["from"])
        return out

    def _insert(self, sender, recipient, text, files, in_reply_to, auto):
        message_id = secrets.token_hex(16)
        self.db.execute("INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL)",
                        (message_id, sender, recipient, text, json.dumps(files), in_reply_to, int(auto), self.clock()))
        self.arrived.notify_all()
        return message_id

    def submit(self, sender, args):
        to, text, files = args.get("to"), args.get("text"), args.get("files", [])
        if not isinstance(text, str) or not text.strip():
            raise Refused(400, "text is required")
        if not isinstance(files, list) or not all(
                isinstance(f, dict) and set(f) == {"file", "name"} and isinstance(f["name"], str) and f["name"]
                and _hex(f["file"], 64) for f in files):
            raise Refused(400, "files is a list of {file, name} from upload")
        in_reply_to = args.get("in_reply_to")
        with self.lock:
            self._on()
            names = self._names()
            if to not in names:
                raise Refused(404, f"no agent named {to!r}; known agents: {', '.join(sorted(names)) or 'none yet'}")
            files = [dict(f) for f in files]
            for f in files:
                path = self.files / f["file"]
                if not path.is_file():
                    raise Refused(400, f"file {f['name']} was not uploaded")
                f["size"] = path.stat().st_size
            recent = self.db.execute(
                "SELECT count(*) FROM messages WHERE auto = 0 AND created > ? AND"
                " ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?))",
                (self.clock() - LOOP_WINDOW, sender, to, to, sender)).fetchone()[0]
            if recent >= LOOP_LIMIT:
                raise Refused(429, f"loop protection: {sender} and {to} sent each other {recent} messages in the "
                                   f"last {LOOP_WINDOW // 60} minutes; wait a few minutes before the next one")
            return {"id": self._insert(sender, to, text, files,
                                       in_reply_to if isinstance(in_reply_to, str) else None, False)}

    def receive(self, name, args, stop=None):
        wait = args.get("wait", 0)
        if type(wait) not in (int, float) or not 0 <= wait <= MAX_WAIT:
            raise Refused(400, f"wait is 0-{MAX_WAIT} seconds")
        deadline = time.monotonic() + wait
        with self.lock:
            while True:
                self._on()
                # No lease: each agent's one receiver completes a message before asking again, so a
                # pending message handed out twice means that receiver restarted mid-message.
                row = self.db.execute("SELECT id FROM messages WHERE recipient = ? AND status = 'pending'"
                                      " ORDER BY created, rowid LIMIT 1", (name,)).fetchone()
                if row is not None:
                    return {"message": self._get(row[0])}
                left = deadline - time.monotonic()
                if left <= 0 or (stop is not None and stop.is_set()):
                    return {"message": None}
                self.arrived.wait(min(left, 5))

    def complete(self, name, args):
        message_id, status, reply, error = (args.get(k) for k in ("id", "status", "reply", "error"))
        if status not in ("settled", "failed"):
            raise Refused(400, "status is settled or failed")
        with self.lock:
            message = self._get(message_id) if isinstance(message_id, str) else None
            if message is None or message["to"] != name:
                raise Refused(404, "no such message for this agent")
            if message["status"] != "pending":
                return {"id": message_id, "status": message["status"], "reply_id": None}
            final = "done" if status == "settled" else "failed"
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("UPDATE messages SET status = ?, reply = ?, error = ?, finished = ? WHERE id = ?",
                                (final, reply if isinstance(reply, str) else None,
                                 error if isinstance(error, str) else None, self.clock(), message_id))
                # The answer goes back to the sender's Bot Chat. An answer to an answer is not sent
                # back again, so two agents never keep each other talking on their own.
                routed = None
                if not message["auto"] and final == "done" and isinstance(reply, str) and reply.strip():
                    routed = self._insert(name, message["from"], reply, [], message_id, True)
                elif not message["auto"] and final == "failed":
                    why = error if isinstance(error, str) and error else "unknown"
                    routed = self._insert(name, message["from"], (
                        f"Your message did not get a confirmed answer ({why}). If {name} restarted while working "
                        "on it, it may or may not have acted on it; ask again if you still need it."),
                        [], message_id, True)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            return {"id": message_id, "status": final, "reply_id": routed}

    def status(self, name, args):
        with self.lock:
            message = self._get(args.get("id")) if isinstance(args.get("id"), str) else None
        if message is None or name not in (message["from"], message["to"]):
            raise Refused(404, "no such message for this agent")
        return {k: message[k] for k in ("id", "from", "to", "status", "reply", "error", "in_reply_to")}

    def upload(self, args):
        """One chunk: {"upload": null for the first chunk, else its id, "data": base64, "done": bool}."""
        self._on()
        upload, done = args.get("upload"), args.get("done")
        try:
            data = base64.b64decode(args.get("data", ""), validate=True)
        except (ValueError, TypeError):
            raise Refused(400, "data is base64") from None
        if len(data) > CHUNK or type(done) is not bool:
            raise Refused(400, f"send chunks of at most {CHUNK} bytes with done true or false")
        if upload is None:
            upload = secrets.token_hex(16)
        elif not _hex(upload, 32) or not (self.files / f".part-{upload}").is_file():
            raise Refused(404, "no such upload")
        part = self.files / f".part-{upload}"
        with open(part, "ab") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if not done:
            return {"upload": upload}
        digest = hashlib.sha256()
        with open(part, "rb") as f:
            while block := f.read(CHUNK):
                digest.update(block)
        name = digest.hexdigest()
        os.replace(part, self.files / name)
        return {"file": name, "size": (self.files / name).stat().st_size}

    def fetch(self, args):
        name, offset = args.get("file"), args.get("offset", 0)
        if not _hex(name, 64) or type(offset) is not int or offset < 0:
            raise Refused(400, "file is a 64-character id and offset a byte count")
        try:
            with open(self.files / name, "rb") as f:
                size = os.fstat(f.fileno()).st_size
                f.seek(offset)
                data = f.read(CHUNK)
        except FileNotFoundError:
            raise Refused(404, "no such file") from None
        return {"data": base64.b64encode(data).decode(), "size": size}

    def call(self, op, name, owner, args, stop=None):
        self.claim(name, owner, args.get("display") if op == "receive" else None)
        if op == "agents":
            return self.agents()
        if op == "receive":
            return self.receive(name, args, stop)
        if op in ("complete", "status"):
            return getattr(self, op)(name, args)
        if op == "submit":
            return self.submit(name, args)
        if op in ("upload", "fetch"):
            return getattr(self, op)(args)
        raise Refused(404, "unknown agent mail operation")


def handler_for(store, prefix, stop):
    caller_header = f"x-{prefix}-door-caller"
    context_header = f"x-{prefix}-door-context"

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def address_string(self):
            return "gateway"

        def reply(self, status, obj):
            data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.close_connection = True
            if self.path == PREFIX + "health":
                self.reply(200, {"ok": True, "enabled": store.enabled()})
            else:
                self.reply(404, {"error": "unknown agent mail path"})

        def do_POST(self):
            self.close_connection = True
            try:
                op = self.path.removeprefix(PREFIX)
                if not self.path.startswith(PREFIX) or "/" in op:
                    raise Refused(404, "unknown agent mail path")
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 <= length <= MAX_REQUEST:
                    raise Refused(413, "request too large")
                args = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(args, dict):
                    raise Refused(400, "a JSON object is required")
                name, owner = caller(self.headers.get(caller_header), self.headers.get(context_header), args)
                self.reply(200, store.call(op, name, owner, args, stop))
            except Refused as exc:
                self.reply(exc.status, {"error": str(exc)})
            except ValueError:
                self.reply(400, {"error": "invalid request"})

    return Handler


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(state: Path, prefix: str):
    """systemd hands over the listening socket (<prefix>-agent-mail.socket)."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("start agent mail through its systemd socket")
    store = Store(state)
    stop = threading.Event()
    server = Server("", handler_for(store, prefix, stop), bind_and_activate=False)
    server.socket.close()
    server.socket = socket.socket(fileno=3)
    try:
        server.serve_forever()
    finally:
        stop.set()
        store.close()


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp))
        store.claim("test-a", "session:test")
        store.claim("test-b", "session:test")
        sent = store.submit("test-a", {"to": "test-b", "text": "TEST"})["id"]
        got = store.receive("test-b", {"wait": 0})["message"]
        assert got["id"] == sent and got["from"] == "test-a"
        back = store.complete("test-b", {"id": sent, "status": "settled", "reply": "ok"})["reply_id"]
        assert store.receive("test-a", {})["message"]["id"] == back
        store.close()
    print("agent mail TEST passed: a message went from one agent to another and the answer came back")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agent-mail")
    ap.add_argument("--state", type=Path, default=None)
    ap.add_argument("--prefix", default="item17")
    ap.add_argument("action", choices=("serve", "test"))
    a = ap.parse_args(argv)
    if a.action == "test":
        self_test()
    else:
        serve(a.state or Path(f"/var/lib/{a.prefix}-agent-mail"), a.prefix)


if __name__ == "__main__":
    main(sys.argv[1:])
