"""Shared bindings and bounded client framing for the local script executor."""
from __future__ import annotations

import base64
import re
import socket
import time
from dataclasses import dataclass

from common import approve_canon as canon, door
from gate.verbs import secret_shaped

DOOR = "scripts"
ACTIONS = {"apply": "root-script-run", "undo": "root-script-undo", "keep": "root-script-keep"}
MINIMUM = {"apply": "touch", "undo": "window", "keep": "free"}
RUN_RE = re.compile(r"r[0-9]{14}-[0-9a-f]{8}")
REQUEST_RE = re.compile(r"q[0-9]{14}-[0-9a-f]{8}")
PLAN_BEGIN, PLAN_END = "=== PLAN v1", "=== END PLAN"
PLAN_MAX = 65536
BIND_KEYS = {"bundle", "plan", "reviews", "fw_tar", "orig"}
OUTCOMES = {"ok", "refused", "started", "failed", "violation", "plan-changed", "test-failed-undo", "test-failed-manual"}
STATES = {"planned", "approved", "running", "done", "test_failed", "stopped_unchanged", "plan_changed",
          "checks_failed", "error", "interrupted", "violation", "kept", "undone", "unknown"}
TERMINAL = STATES - {"planned", "approved", "running"}


class WireError(ValueError):
    pass


def binding(verb: str, record: dict) -> str:
    return door.args_sha256(DOOR, verb, {k: record[k] for k in BIND_KEYS | {"run"}})


def keep_binding(run: str) -> str:
    return binding("keep", dict.fromkeys(BIND_KEYS, None) | {"run": run, "reviews": []})


def hex64(value) -> bool:
    return isinstance(value, str) and canon.HEX64_RE.fullmatch(value) is not None


def public_line(text: str, size=240) -> str:
    if secret_shaped(text):
        return "[redacted]"
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:size]


@dataclass(frozen=True)
class Reply:
    run: str
    outcome: str
    lines: list[str]

    def require(self, outcome="ok") -> None:
        if self.outcome != outcome:
            reason = next((line.split()[1] for line in self.lines if re.match(r"refused: [a-z_]+(?: |$)", line)),
                          self.outcome)
            raise WireError(reason)


def parse_reply(raw: bytes, run: str | None = None) -> Reply:
    if not raw.endswith(b"\n"):
        raise WireError("incomplete executor reply")
    try:
        lines = raw[:-1].decode("utf-8").split("\n")
    except UnicodeError as e:
        raise WireError("executor reply is not UTF-8") from e
    if any(len(line.encode()) > 4096 + (4 if line.startswith("OUT ") else 0) for line in lines):
        raise WireError("executor reply line too large")
    m = re.fullmatch(r"RESULT (\S+) ([a-z-]+) test=(pass|fail|skip) undo=(auto|none|manual)", lines[-1])
    if not m or m[2] not in OUTCOMES or any(line.startswith("RESULT ") for line in lines[:-1]):
        raise WireError("invalid RESULT line")
    if m[1] != "-" and (not RUN_RE.fullmatch(m[1]) or (run is not None and run != m[1])):
        raise WireError("RESULT names another run")
    if run is not None and m[1] == "-" and m[2] in ("ok", "started"):
        raise WireError("RESULT does not name the run")
    return Reply(m[1], m[2], lines[:-1])


@dataclass(frozen=True)
class Plan:
    facts: dict | None
    lines: list[str]
    checks: tuple[int, int, int]
    check_lines: list[str]

    @property
    def sha(self):
        return canon.sha256_hex(("\n".join(self.lines) + "\n").encode())


def parse_plan(reply: Reply) -> Plan:
    reply.require()
    lines = reply.lines
    begin = [i for i, line in enumerate(lines) if line == PLAN_BEGIN]
    end = [i for i, line in enumerate(lines) if line == PLAN_END]
    if len(begin) != 1 or len(end) != 1 or not 1 <= begin[0] < end[0] == len(lines) - 2:
        raise WireError("not exactly one plan block")
    b, e = begin[0], end[0]
    counts = re.fullmatch(r"CHECKS ([0-9]{1,6}) ([0-9]{1,6}) ([0-9]{1,6})", lines[-1])
    if not counts:
        raise WireError("invalid CHECKS")
    block = lines[b:e + 1]
    if sum(len(line.encode()) + 1 for line in block) > PLAN_MAX or any(secret_shaped(line) for line in block):
        raise WireError("plan too large or contains secret-shaped text")
    prefix = lines[:b - 1]
    bind = [line[5:] for line in prefix if line.startswith("BIND ")]
    facts = None
    if bind:
        try:
            facts = canon.parse_canonical(bind[0].encode())
        except canon.CanonError as e:
            raise WireError("invalid plan binding") from e
        if (len(bind) != 1 or not isinstance(facts, dict) or facts.keys() != BIND_KEYS
                or not hex64(facts["bundle"]) or not hex64(facts["plan"])
                or not isinstance(facts["reviews"], list) or not all(hex64(x) for x in facts["reviews"])
                or facts["fw_tar"] is not None and not hex64(facts["fw_tar"])
                or facts["orig"] is not None and not (isinstance(facts["orig"], str) and RUN_RE.fullmatch(facts["orig"]))):
            raise WireError("invalid plan binding")
    plan = Plan(facts, block, tuple(map(int, counts.groups())),
                [line for line in prefix if not line.startswith(("BIND ", "UNDO_BUNDLE "))])
    digest = plan.sha
    if lines[b - 1] != "PLAN_SHA256 " + digest or facts is not None and facts["plan"] != digest:
        raise WireError("plan digest mismatch")
    if plan.checks[1] or any(re.match(r"fail(?:\s|$)", line) for line in plan.check_lines):
        raise WireError("checks failed")
    return plan


def parse_status(reply: Reply, offset: int) -> dict:
    reply.require()
    state = undo = blocked = None
    chunks, waits = [], []
    for line in reply.lines:
        fields = line.split(" ")
        match fields:
            case ["STATE", run, value, next_offset] if state is None and run == reply.run and value in STATES and re.fullmatch(r"[0-9]{1,16}", next_offset):
                state = (value, int(next_offset))
            case ["OUT", b] if len(b) <= 4096 and len(chunks) < 16:
                try:
                    chunks.append(base64.b64decode(b, validate=True))
                except ValueError as e:
                    raise WireError("invalid OUT encoding") from e
            case ["UNDO", _path, digest] if undo is None and hex64(digest):
                undo = digest
            case ["BLOCKED", run] if blocked is None and RUN_RE.fullmatch(run):
                blocked = run
            case ["WAIT_HUMAN", secs, *rest] if re.fullmatch(r"[1-9][0-9]{0,3}", secs) and rest:
                waits.append((int(secs), public_line(" ".join(rest))))
            case _:
                raise WireError("invalid status line")
    data = b"".join(chunks)
    if state is None or state[1] != offset + len(data):
        raise WireError("invalid status offset")
    return {"state": state[0], "offset": state[1], "data": data, "undo": undo, "blocked": blocked, "waits": waits}


class LocalExec:
    def __init__(self, path: str):
        self.path = path

    def call(self, verb: str, **header) -> Reply:
        timeout = 420 if verb in ("plan", "undo_plan", "check") else 180
        limit = 256 * 1024
        deadline = time.monotonic() + timeout
        data = bytearray()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect(self.path)
                sock.sendall(canon.canonical({"v": 1, "verb": verb, **header}) + b"\n")
                sock.shutdown(socket.SHUT_WR)
                while len(data) <= limit:
                    sock.settimeout(max(0.001, deadline - time.monotonic()))
                    chunk = sock.recv(min(65536, limit + 1 - len(data)))
                    if not chunk:
                        return parse_reply(data, header.get("run"))
                    data.extend(chunk)
        except OSError as e:
            raise WireError("executor transport unavailable") from e
        raise WireError("executor reply too large")
