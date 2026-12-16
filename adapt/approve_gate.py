"""The approval service: requests, the window, cards and cancel on one root-owned Unix socket (docs/approve.md).

Root, on the machine where the agent runs, outside the agent's process. It keeps the waiting requests, makes the
record a key signs, relays each proof to the executor (adapt/approve_exec.py, in this process) and answers the doors.
Nothing here approves anything: every approval is a record signed by a touch (a YubiKey or a phone passkey) or the
recovery phrase, and the executor verifies it again before it writes a single gate file.

The socket (common/paths.py APPROVE_SOCKET, 0666 in a root 0755 folder) takes one JSON line and answers one. The
kernel names the caller (SO_PEERCRED); its user decides what it may ask:

  a door user ([approve] door_users) parks actions (common/door.py), one line {"v":1,"op":...} with op
      park    {"actions","args_sha256","door","summary"} -> {"verdict":"run"} | {"verdict":"park",...} | refused
      status  {"request"} -> {"state": parked|granted|window|used|expired|refused|...}
      use     {"request","args_sha256"} -> {"ok":true} once
      cancel  {"request"} -> {"ok":true} before the grant is spent, only for the door that parked it
  the operator ([operator] user) and root: {"v":1,"op":...,"body":{...}} with op
      reviews, pending, state, status, approvers, tiers, window/begin, tier/begin, lock_up, cancel, cancel/all,
      sas/devices, sas/off, sas/status. These ops are also available to signers for the approval protocol.
  only the configured operator UID: sas/begin, and the door's park shape for an ordinary Touch call that can run
      without a grant during Sas Mode in their verified session scope. Root is not an alternate Sas initiator.
  root and the signer users ([approve] signer_users, a touch service): also begin, finish, finish_batch (a key's
      proof; never the recovery phrase), desk_queue, connector/sync (the YubiKey connector's job and answer).
      Vault Sas On adds an in-memory PRF result to its one-request finish.
  the approval page's service ([approve] web_user): WEB_OPS, among them connector/poll and connector/answer, the
      YubiKey connector's signed calls (adapt/approve_connector.py)
A peer with no role is closed at accept; at most WORKERS_MAX connections are served at once.

Free operations only remove power: lock up, tightening a row, cancelling a waiting request. Loosening a row and opening
the window make a request that needs a touch. The door's own idea of the tier is never trusted: this service decides
with common/tiers_decide.py, and the executor checks the grant again before a door spends it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
import secrets
import socket
import stat
import struct
import sys
import threading
import time
from socketserver import StreamRequestHandler, ThreadingMixIn, UnixStreamServer

if __name__ == "__main__":  # the installed entry point runs with python3 -I
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adapt import approve_connector  # noqa: E402
from adapt import approve_exec as ax  # noqa: E402
from alert import sender as alert_sender  # noqa: E402
from adapt.approve_gate_exec import parse_gate_state, read_gate_file  # noqa: E402
from common import approve_canon as canon  # noqa: E402
from common import approve_enroll as enroll  # noqa: E402
from common import approve_verify as av  # noqa: E402
from common import config, paths  # noqa: E402
from common import tiers as tiersmod  # noqa: E402
from common import tiers_decide  # noqa: E402
from common.door import LINE_MAX  # noqa: E402
from common.log import Log  # noqa: E402
from gate.verbs import secret_shaped  # noqa: E402
from sasmode import access as sas_access, status as sas_status  # noqa: E402
from sasmode import ceremony as sas_ceremony  # noqa: E402
from sasmode import lease as sas_lease, service as sas_service  # noqa: E402

REQUEST_RE = re.compile(r"^q[0-9]{14}-[0-9a-f]{8}$")
B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
STATES = ("posted", "begun", "sending", "done", "refused", "expired", "using", "used", "unknown")
LIVE = ("posted", "begun")
ENTRY_KEYS = frozenset(("kind", "subject", "target", "state", "sent_at", "not_after", "record", "title", "door",
                        "actions", "peer", "tier", "args_sha256", "result", "new_key"))
ENROLL_MAX = 20                    # key enrolments open at once (the page is reachable on the network)
ENROLL_TOKEN_LIFE_S = 600
# Phone push (docs/approve.md, Phone alerts): a phone opts in with its own passkey; the push class reads the file
PUSH_PREFIX = b"item17-approve-push/v1\n"
PUSH_MAX = 8                       # subscriptions kept (the newest)
PUSH_PENDING_MAX = 8               # opt-ins open at once
PUSH_PENDING_LIFE_S = 600
PUSH_KEY_FIELDS = ("p256dh", "auth")
ENDPOINT_RE = re.compile(r"^https://fcm\.googleapis\.com/(fcm/send|wp)/[A-Za-z0-9_:-]{16,1024}$")
CANCELLED = "operator_cancelled"   # the result of an operator cancel
DENIED = "operator_denied"         # the result of a signed Deny: it holds for the same call until the request's life ends
DENY_PREFIX = b"item17-deny/v1\n"  # a Deny signs SHA-256(DENY_PREFIX + canonical(record)): never an approval challenge
CANCEL_ALL_MAX = 200
KEEP_S = 7 * 86400                 # an ended request is forgotten a week after its life
STATE_MAX = 4 * 1024 * 1024
REQUEST_LINE_MAX = 64 * 1024       # an operator or signer line (a finish carries an assertion)
SAS_FULL_AT = (1, 5, 20)

OPERATOR_OPS = ("reviews", "pending", "state", "status", "approvers", "tiers", "window/begin", "tier/begin",
                "sas/devices", "sas/begin", "sas/renew", "sas/off", "sas/status", "lock_up", "cancel", "cancel/all")
SIGNER_OPS = ("begin", "finish", "finish_batch", "desk_queue", "connector/sync")
TEXT_MAX = 120                     # one circle entry's text
WAITING_MAX = 50                   # request ids in the circle's file
WINDOW_ENTRY = "window"            # the folded entry of the closed window's waiting items in desk_queue
# the approval page's service ([approve] web_user): what a phone or browser may ask; the page service itself admits a
# cancel and the YubiKey connector only from a listed operator device. It never carries a desk proof or the recovery
# phrase.
WEB_OPS = ("reviews", "pending", "state", "status", "approvers", "tiers", "window/begin", "tier/begin", "tier/status",
           "lock_up", "cancel", "cancel/all", "begin", "finish", "finish_batch", "deny", "key/add/start",
           "key/add/attest", "key/remove/begin", "push/state", "push/begin", "push/finish", "push/off",
           "connector/poll", "connector/answer")


def push_challenge(endpoint: str, token: str, keys: dict) -> bytes:
    """What a phone's passkey signs to opt in: the endpoint, the one-time token and the subscription's keys."""
    return hashlib.sha256(PUSH_PREFIX + canon.canonical({"endpoint": endpoint, "token": token, **keys})).digest()


def mask_path(target: str) -> str:
    """`METHOD /path` with the names in it replaced by `*` (owners, repositories, organisations, users, numbers and
    commit ids): a card a tailnet device may list never names a private repository. Anything else is returned as is."""
    target = target.split("?", 1)[0].split("#", 1)[0]
    method, _, path = target.partition(" ")
    if not re.fullmatch(r"[A-Z]+", method) or not path.startswith("/"):
        return target
    parts = path.split("/")
    for i in range(1, len(parts)):
        if (parts[1] == "repos" and i in (2, 3)) or parts[i - 1] in ("orgs", "users") or parts[i].isdigit() or \
                re.fullmatch(r"[0-9a-fA-F]{7,}", parts[i]):
            parts[i] = "*"
    return method + " " + "/".join(parts)


def _read_lockup(path, owner, now):
    try:
        at = read_gate_file(path, owner).get("at")
        if type(at) is int:
            return at
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        pass
    return now     # a defective marker must not leave a window or a grant open


def read_window(path, lockup_path, owner, now):
    """The window the doors read: a live window.json no lock up has ended, else None."""
    try:
        window = read_gate_file(path, owner)
    except (OSError, ValueError):
        return None
    opened = window.get("opened")
    if type(opened) is not int or opened > now:
        return None
    at = _read_lockup(lockup_path, owner, now)
    return window if at is None or opened > at else None


def ts14(t: float) -> str:
    return time.strftime("%Y%m%d%H%M%S", time.gmtime(t))


def printable(s, cap: int) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in str(s)).split())[:cap]


def check_state(d) -> dict:
    """state.json, strictly (a lost "used" mark must never allow a second use)."""
    if not isinstance(d, dict) or set(d) not in ({"v", "requests"}, {"v", "requests", "sas_cards"}) or \
            type(d["v"]) is not int or d["v"] != 1 or not isinstance(d["requests"], dict):
        raise ValueError("state: keys")
    # The pre-Sas state file has no card counter. Retain all of its requests, including spent grants.
    cards = d.setdefault("sas_cards", {"asked": 0, "full": 0})
    for r in d["requests"].values():      # a state file from before page key enrolment has no new_key
        if isinstance(r, dict):
            r.setdefault("new_key", None)
    if not isinstance(cards, dict) or set(cards) != {"asked", "full"} or \
            type(cards["asked"]) is not int or not 0 <= cards["asked"] < canon.INT_MAX or \
            type(cards["full"]) is not int or cards["full"] != sum(n <= cards["asked"] for n in SAS_FULL_AT):
        raise ValueError("state.sas_cards: counts")
    for rid, r in d["requests"].items():
        if not REQUEST_RE.fullmatch(rid) or not isinstance(r, dict) or set(r) != ENTRY_KEYS:
            raise ValueError("state.requests: entry keys")
        if r["kind"] not in av.GATE_KINDS or r["state"] not in STATES:
            raise ValueError("state.requests: kind or state")
        if not all(type(r[k]) is int for k in ("sent_at", "not_after")):
            raise ValueError("state.requests: times")
    return d


class Bad(Exception):
    def __init__(self, reason: str, text: str = "", **details):
        super().__init__(text or reason)
        self.reason = reason if reason in av.REASONS else "bad_shape"
        self.text = text
        self.details = details


class Gate:
    def __init__(self, executor: ax.Executor, acfg: dict, *, state_path: str, door_uids=frozenset(),
                 operator_uid: int, signer_uids=frozenset(), web_uid: int | None = None, log: Log | None = None,
                 clock=time.time, spawn=None, notify=None, push_path: str | None = None):
        """acfg: rp_id, window_s, request_life_s, max_pending, optional away_reminder_s (the site's [approve]).
        spawn(fn, *args) runs a delivery off the socket thread (a thread by default; tests run it inline). web_uid:
        the approval page's service user, or None when the site has no page. notify(alert) sends one alert line
        (alert.sender.send_alert); None: no away reminder."""
        self.ex = executor
        self.acfg = dict(acfg, origin="https://" + acfg["rp_id"])
        self.state_path = state_path
        self.door_uids, self.operator_uid = frozenset(door_uids), operator_uid
        self.signer_uids = frozenset(signer_uids) | {0}
        self.web_uid = web_uid
        if self.door_uids & (self.signer_uids | {operator_uid}):
            raise ValueError("a door user may not also be the operator, root or a signer")
        if operator_uid != 0 and operator_uid in self.signer_uids:
            raise ValueError("the operator may not also be a signer")
        if web_uid is not None and web_uid in self.door_uids | self.signer_uids | {operator_uid}:
            raise ValueError("the page's user may not also be a door, a signer, root or the operator")
        self.log = log or Log("approve")
        self.clock = clock
        self.spawn = spawn or (lambda fn, *a: threading.Thread(target=fn, args=a, daemon=True).start())
        self.notify, self.nudged = notify, False
        self.enrolling: dict = {}      # key/add/start tokens -> {"at", "label"} (in memory: a restart asks again)
        self.push_pending: dict = {}   # push/begin tokens -> {"endpoint", "keys", "at"}
        self.push_path = push_path     # the subscriptions file (paths.APPROVE_PUSH_SUBS); None: no phone push
        self.lock = threading.RLock()
        self.data = self._load()
        p = executor.p
        self.tiers_path, self.owner = p.tiers, executor.owner
        self.window_path = os.path.join(p.gate_dir, "window.json")
        self.lockup_path = os.path.join(p.gate_dir, "lockup.json")
        # the YubiKey connector on the operator's own computer (adapt/approve_connector.py): memory only
        self.connector = approve_connector.Relay(os.path.join(os.path.dirname(p.approvers), "connectors.json"),
                                                 owner_uid=lambda: self.owner, clock=self.now, ev=self.ev)

    # -------------------------------------------------------------- state

    def _load(self) -> dict:
        try:
            fd = os.open(self.state_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return {"v": 1, "requests": {}, "sas_cards": {"asked": 0, "full": 0}}
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or \
                    st.st_size > STATE_MAX:
                raise ValueError("state.json: owner, mode or size")
            raw = os.read(fd, STATE_MAX + 1)
        finally:
            os.close(fd)
        return check_state(canon.parse_canonical(raw))

    def save(self) -> None:
        """Never a file _load refuses: past STATE_MAX the oldest ended requests are forgotten first (they only
        answer a door's status); when waiting ones alone do not fit, refuse (rate) and keep the old file."""
        data = canon.canonical(self.data)
        if len(data) > STATE_MAX:
            over = len(data) - STATE_MAX
            for _t, rid in sorted((r["not_after"], rid) for rid, r in self.requests.items()
                                  if r["state"] not in LIVE + ("sending", "using")):
                if over <= 0:
                    break
                over -= len(canon.canonical({rid: self.requests.pop(rid)}))
            data = canon.canonical(self.data)
            if len(data) > STATE_MAX:
                raise Bad("rate", "the request queue is full")
        tmp = f"{self.state_path}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.state_path)

    @property
    def requests(self) -> dict:
        return self.data["requests"]

    def ev(self, name: str, **f) -> None:
        self.log.event(name, **f)

    def now(self) -> int:
        return int(self.clock())

    def link(self, rid: str) -> str:
        return f"https://{self.acfg['rp_id']}/r/{rid}"

    def call(self, header: dict, payload: bytes = b"") -> ax.Answer:
        return self.ex.call(header, payload)

    # -------------------------------------------------------------- requests

    def _new(self, kind: str, subject, title: str, *, sas_cards: dict | None = None, sas_issue=None,
             **extra) -> tuple[str, dict]:
        now = self.now()
        # a key-remove names the key it removes (its target); every other kind its subject
        rid = f"q{ts14(now)}-{av.subject_id8(extra['target'] if kind == 'key-remove' else subject)}"
        with self.lock:
            live = sum(1 for r in self.requests.values() if r["state"] in LIVE and r["not_after"] > now)
            if live >= self.acfg["max_pending"]:
                raise Bad("rate", "too many requests are waiting")
            old = self.requests.get(rid)
            if old is not None:
                if old["state"] in LIVE:
                    return rid, old
                raise Bad("busy", "the same request this second; ask again")
            r = {"kind": kind, "subject": subject, "target": None, "state": "posted", "sent_at": now,
                 "not_after": now + self.acfg["request_life_s"], "record": None, "title": printable(title, 200),
                 "door": None, "tier": None, "args_sha256": None, "result": None, "actions": None, "peer": None,
                 "new_key": None}
            r.update(extra)
            if sas_issue is not None:
                sas_issue(rid, r, now)
            self.requests[rid] = r
            old_cards = self.data["sas_cards"]
            if sas_cards is not None:
                self.data["sas_cards"] = sas_cards
            try:
                self.save()
            except (Bad, OSError, canon.CanonError):
                if sas_issue is not None:
                    self.ex.sas_ceremony.discard(rid)
                del self.requests[rid]
                self.data["sas_cards"] = old_cards
                raise
        self.ev("gate_request", request=rid, gate_kind=kind)
        return rid, r

    @staticmethod
    def _keys(body, keys: set) -> None:
        if not isinstance(body, dict) or set(body) != keys:
            raise Bad("bad_shape", "body keys")

    def _review(self, rid: str, r: dict) -> dict:
        """The card: who asks, what, which tier. Built from the request's recorded facts, never the model's words."""
        if r["kind"] == "touch":
            try:
                who = pwd.getpwuid(r["peer"]).pw_name
            except (KeyError, TypeError):
                who = f"uid:{r['peer']}"
            operation = f"{', '.join(r['subject']['actions'])}: {mask_path(r['subject']['summary'][0])}"
        else:
            who, operation = "approval service", r["title"]

        def safe(value, limit):
            return "[redacted]" if secret_shaped(value) or any(secret_shaped(p) for p in value.split("/")) \
                else printable(value, limit)
        return {"id": rid, "who": safe(who, 120), "operation": safe(operation, 620), "tier": r["tier"] or "touch"}

    def op_reviews(self, body: dict) -> dict:
        """Every waiting request as a card. With the window open, Window items run by themselves and are left out."""
        self._keys(body, set())
        now = self.now()
        until = (self._window() or {}).get("not_after")
        out = []
        with self.lock:
            for rid, r in self.requests.items():
                if r["state"] not in LIVE or r["not_after"] <= now:
                    continue
                if not self._sas_waiting(rid, r):
                    continue
                if until and until > now and (r["kind"] == "window-open" or r["tier"] == "window"):
                    continue
                out.append(self._review(rid, r))
        out.sort(key=lambda c: c["id"])
        return {"v": 1, "ok": True, "at": now, "window_until": until, "reviews": out}

    def op_pending(self, body: dict) -> dict:
        """The waiting requests with what a signer needs: the batch a touch would cover now."""
        self._keys(body, set())
        now = self.now()
        with self.lock:
            out = []
            for rid, r in sorted(self.requests.items()):
                if r["state"] not in LIVE or r["not_after"] <= now:
                    continue
                row = {"request": rid, "kind": r["kind"], "title": r["title"], "not_after": r["not_after"],
                       "tier": r["tier"]}
                if r["kind"] == "sas-on":
                    if sas_ceremony.enabled():
                        ticket = self.ex.sas_ceremony.find(rid)
                        if ticket is None:
                            continue
                        row["sas_device"] = self._sas_device(ticket.choice)
                    elif "activation" in r["subject"]:
                        continue
                out.append(row)
            batch = self._batch_ids(now)
        return {"v": 1, "ok": True, "pending": out[:200], "batch": batch}

    def op_state(self, body: dict) -> dict:
        self._keys(body, set())
        a = self.call({"v": 1, "verb": "gate_state"})
        st = parse_gate_state(a.lines) if a.outcome == "ok" else None
        if st is None:
            raise Bad("busy", "the executor did not answer")
        return {"v": 1, "ok": True, "window": st["window"], "master": st["master"], "grants_live": st["grants_live"],
                "now": st["now"], "window_s": self.acfg["window_s"]}

    def op_approvers(self, body: dict) -> dict:
        """The enrolled keys: id, label and kind only."""
        self._keys(body, set())
        return {"v": 1, "ok": True, "approvers": [{"id": c.id, "label": c.label, "kind": c.kind}
                                                  for c in self.ex._approvers().values()]}

    def op_tiers(self, body: dict) -> dict:
        """The tier list as the operator browses it: each row without its history (the last change only)."""
        self._keys(body, set())
        out = []
        for r in self._tiers()["rows"]:
            h = r["history"]
            out.append({k: r[k] for k in ("id", "area", "action", "what", "tier", "fixed", "set_by", "count_14d")}
                       | {"last_change": h[-1] if h else None})
        return {"v": 1, "ok": True, "tier_edit": 1, "rows": out}

    # -------------------------------------------------------------- requests the operator makes

    def op_window_begin(self, body: dict) -> dict:
        self._keys(body, set())
        return self.window_request("terminal")

    def window_request(self, by: str) -> dict:
        """One live window-open request at a time, and none while the window is open: a renewal is never queued
        where the operator cannot see it (reviews leave window items out while it is open)."""
        until = (self._window() or {}).get("not_after")
        if until:
            return {"v": 1, "ok": True, "window_until": until}
        with self.lock:
            now = self.now()
            for rid, r in sorted(self.requests.items()):
                if r["kind"] == "window-open" and r["state"] in LIVE and r["not_after"] > now:
                    return {"v": 1, "ok": True, "request": rid, "link": self.link(rid)}
        rid, _r = self._new("window-open", {"window_s": self.acfg["window_s"]},
                            f"Open the {self.acfg['window_s'] // 3600}-hour window")
        self.ev("window_request", request=rid, by=by)
        return {"v": 1, "ok": True, "request": rid, "link": self.link(rid)}

    def _sas_waiting(self, rid: str, request: dict) -> bool:
        if request["kind"] != "sas-on":
            return True
        if not sas_ceremony.enabled():
            return "activation" not in request["subject"]
        return self.ex.sas_ceremony.find(rid) is not None

    @staticmethod
    def _sas_device(choice: sas_ceremony.Choice) -> dict:
        return {"id": choice.credential.id, "label": choice.credential.label, "policy": choice.policy}

    def _sas_choices(self) -> dict[str, sas_ceremony.Choice]:
        try:
            return self.ex._sas_choices()
        except (OSError, ValueError, av.FileCheck):
            raise Bad("not_eligible", "Sas Mode enrollment unavailable") from None

    def op_sas_devices(self, body: dict) -> dict:
        self._keys(body, set())
        if not sas_ceremony.enabled():
            raise Bad("not_eligible", "Sas Mode does not use a vault")
        try:
            with self.ex.sas_registry.locked():
                devices = [self._sas_device(c) for c in self._sas_choices().values()]
        except BlockingIOError:
            raise Bad("busy", "Sas Mode enrollment is being installed") from None
        except (OSError, ValueError):
            raise Bad("not_eligible", "Sas Mode enrollment unavailable") from None
        return {"v": 1, "ok": True, "devices": devices}

    def _sas_issue(self, rid: str, request: dict, now: int, choice: sas_ceremony.Choice, session) -> None:
        from sasmode.challenge import TTL

        record = self.make_record(rid, request, now)
        record["not_after"] = min(now + TTL, request["not_after"])
        envelope = self.ex.sas_registry.envelope(choice)
        self.ex.sas_ceremony.issue(record, choice, envelope, session)
        request.update(record=record, state="begun", not_after=record["not_after"])

    def _expire_sas(self) -> bool:
        changed = False
        for rid, r in self.requests.items():
            if r["kind"] == "sas-on" and r["state"] in LIVE and not self._sas_waiting(rid, r):
                r["state"] = "expired"
                changed = True
        return changed

    def _sas_options(self, ticket: sas_ceremony.Ticket) -> dict:
        from sasmode.factors import prf_input

        return {"record_b64u": canon.b64u_encode(canon.canonical(ticket.record)),
                "activation": ticket.activation, "challenge": canon.b64u_encode(ticket.challenge),
                "device": self._sas_device(ticket.choice), "prf_input": canon.b64u_encode(prf_input())}

    def op_sas_begin(self, body: dict, *, conn=None, purpose="on") -> dict:
        vault = sas_ceremony.enabled()
        self._keys({key: val for key, val in body.items() if key != "minutes"},
                   {"credential_id"} if vault else set())
        with self.lock:
            live = sas_status.read_status()
            if live is not None and live.mode != "sas":
                live = None
            if purpose == "on" and live is not None:
                raise Bad("sas_on", "Sas Mode is already on; use /sas renew",
                          until=sas_status.operator_status()["until"])
            if purpose == "renew" and live is None:
                raise Bad("sas_off", "Sas Mode is off; use /sas on", until=None)
            settings = sas_service.policy()
            try:
                minutes = settings.check(body.get("minutes", settings.default_minutes))
            except sas_lease.DurationError as e:
                raise Bad(e.reason, str(e)) from None
            terms = sas_lease.Terms(purpose, minutes, live.generation if live is not None else None)
            if tiersmod.row(self._tiers(), "sas-on") is None:
                raise Bad("not_eligible", "Sas On is missing from the tier list")
            old = self.data["sas_cards"]
            asked = old["asked"] + 1
            full = asked in SAS_FULL_AT
            card = "full" if full else "short"
            text = av.sas_card_text(card, terms)
            subject = {"action": "sas-on", "card": card, "text": text, "terms": terms.fields()}
            cards = {"asked": asked, "full": old["full"] + full}
            if not vault:
                rid, _r = self._new("sas-on", subject, text, sas_cards=cards, tier="touch")
                return {"v": 1, "ok": True, "request": rid, "card": card, "text": text}
            cid = body["credential_id"]
            if not isinstance(cid, str):
                raise Bad("bad_shape", "Sas Mode credential ID")
            from sasmode.broker import LeaseRefused, capture_session

            try:
                session = capture_session(conn, self.operator_uid)
            except (LeaseRefused, OSError):
                raise Bad("not_eligible", "request Sas On from the foreground operator session") from None
            if self._expire_sas():
                self.save()
            try:
                with self.ex.sas_registry.locked():
                    choice = self._sas_choices().get(cid)
                    if choice is None:
                        raise Bad("unknown_credential", "device not commissioned for Sas Mode")
                    subject.update(activation=secrets.token_hex(16), credential_id=cid)
                    rid, _r = self._new("sas-on", subject, text, sas_cards=cards, tier="touch",
                                       sas_issue=lambda rid, r, now: self._sas_issue(rid, r, now, choice, session))
            except BlockingIOError:
                raise Bad("busy", "Sas Mode enrollment is being installed") from None
            except (OSError, ValueError, av.FileCheck):
                raise Bad("not_eligible", "Sas Mode enrollment unavailable") from None
            ticket = self.ex.sas_ceremony.find(rid)
            if ticket is None:
                raise Bad("expired", "Sas Mode activation is no longer current")
            return {"v": 1, "ok": True, "request": rid, "card": card, "text": text, **self._sas_options(ticket)}

    def op_sas_off(self, body: dict) -> dict:
        self._keys(body, set())
        a = self.call({"v": 1, "verb": "sas_off"})
        if a.outcome != "ok":
            raise Bad(a.reason or "bad_shape", a.lines[0])
        return {"v": 1, "ok": True}

    def op_sas_status(self, body: dict) -> dict:
        self._keys(body, set())
        settings = sas_service.policy()
        return {"v": 1, "ok": True, **sas_status.operator_status(), "min_minutes": sas_lease.MIN_MINUTES,
                "default_minutes": settings.default_minutes, "max_minutes": settings.max_minutes}

    def _tiers(self) -> dict:
        try:
            return tiersmod.read(self.tiers_path, self.owner)
        except tiersmod.TierError as e:
            raise Bad("bad_shape", f"tier list: {e}") from None

    def op_tier_status(self, body: dict) -> dict:
        """Whether the executor can edit the tier list now (the page asks before it offers a tier edit)."""
        self._keys(body, set())
        a = self.call({"v": 1, "verb": "tier_status"})
        if a.outcome != "ok" or "TIER_EDIT 1" not in a.lines:
            raise Bad("busy", "the tier executor is unavailable")
        return {"v": 1, "ok": True, "tier_edit": 1}

    # -------------------------------------------------------------- keys from the page (another key approves)

    def op_key_add_start(self, body: dict) -> dict:
        """A one-time token the page's new passkey signs as its registration challenge (av.enroll_challenge)."""
        self._keys(body, {"label"})
        if not isinstance(body["label"], str) or not av.LABEL_RE.fullmatch(body["label"]):
            raise Bad("bad_shape", "label: lower case letters, digits and dashes, at most 32")
        now = self.now()
        tok = canon.b64u_encode(os.urandom(16))
        with self.lock:
            self.enrolling = {k: e for k, e in self.enrolling.items() if e["at"] + ENROLL_TOKEN_LIFE_S > now}
            if len(self.enrolling) >= ENROLL_MAX:
                raise Bad("rate", "too many key enrolments are open; wait 10 minutes")
            self.enrolling[tok] = {"at": now, "label": body["label"]}
        return {"v": 1, "ok": True, "token": tok, "label": body["label"]}

    def op_key_add_attest(self, body: dict) -> dict:
        """The new key's registration answer becomes a key-add request: its fingerprint is in the record another
        enrolled key signs; the executor parses the attestation again itself."""
        self._keys(body, {"token", "credential_id", "attestation_object", "client_data_json"})
        now = self.now()
        with self.lock:
            e = self.enrolling.pop(body["token"], None) if isinstance(body["token"], str) else None
        if e is None or e["at"] + ENROLL_TOKEN_LIFE_S <= now:
            raise Bad("not_eligible", "the enrolment token is unknown or older than 10 minutes")
        try:
            new = enroll.parse_new_credential(body["credential_id"], body["attestation_object"],
                                              body["client_data_json"], challenge=av.enroll_challenge(body["token"]),
                                              rp_id=self.acfg["rp_id"], origin=self.acfg["origin"])
        except enroll.EnrollRefused as x:
            raise Bad(x.reason, x.detail) from None
        if new.id in self.ex._approvers():
            raise Bad("not_eligible", "this key is enrolled already")
        subj = {"credential_id": new.id, "spki_sha256": new.spki_sha256, "label": e["label"],
                "enroll_token": body["token"]}
        nk = {k: body[k] for k in ("credential_id", "attestation_object", "client_data_json")}
        rid, _r = self._new("key-add", subj, f"Add key {e['label']} ({new.kind}, {new.spki_sha256[:8]})", new_key=nk)
        return {"v": 1, "ok": True, "request": rid, "fp8": new.spki_sha256[:8], "link": self.link(rid)}

    def op_key_remove_begin(self, body: dict) -> dict:
        """A request to remove an enrolled key; a different key approves it (the last key goes only at the terminal,
        with the recovery phrase: tools/approve-enroll --remove)."""
        self._keys(body, {"credential_id"})
        cred = self.ex._approvers().get(body["credential_id"]) if isinstance(body["credential_id"], str) else None
        if cred is None:
            raise Bad("unknown_credential", "not enrolled")
        rid, _r = self._new("key-remove", None, f"Remove key {cred.label}", target=cred.id)
        return {"v": 1, "ok": True, "request": rid, "link": self.link(rid)}

    # -------------------------------------------------------------- phone push (the push class reads the file)

    def _push_read(self) -> list:
        try:
            if self.push_path is None:
                return []
            with open(self.push_path, "rb") as f:
                d = canon.parse_canonical(f.read(65536).rstrip(b"\n"))
        except FileNotFoundError:
            return []
        except (OSError, canon.CanonError):
            raise Bad("bad_shape", "push subscriptions file") from None
        subs = d.get("subscriptions") if isinstance(d, dict) and d.get("v") == 1 else None
        if not isinstance(subs, list):
            raise Bad("bad_shape", "push subscriptions file")
        fields = {"id", "endpoint", "label", "added"}
        return [x for x in subs if isinstance(x, dict) and set(x) in (fields, fields | set(PUSH_KEY_FIELDS))]

    def _push_write(self, subs: list) -> None:
        """Atomic, 0640: the folder (made by tools/approve-push-key, root:job-<push class> 0750) lets the class read."""
        d = os.path.dirname(self.push_path) if self.push_path else ""
        if not d or not os.path.isdir(d):
            raise Bad("not_eligible", "phone push is not set up here (tools/approve-push-key)")
        tmp = os.path.join(d, f".subscriptions.json.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        try:
            os.fchmod(fd, 0o640)
            os.write(fd, canon.canonical({"v": 1, "subscriptions": subs}) + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.push_path)

    def _push_notice(self, on: bool, sid: str) -> None:
        """An alert says every change, so a phone the operator did not add (or remove) is seen."""
        if self.notify is not None:
            try:
                self.notify({"kind": "approve-push", "on": on, "id": sid})
            except (OSError, ValueError):
                self.ev("push_notice_failed", id=sid)

    def op_push_state(self, body: dict) -> dict:
        self._keys(body, set())
        return {"v": 1, "ok": True, "subscriptions": [{"id": x["id"], "label": x["label"], "added": x["added"]}
                                                       for x in self._push_read()]}

    def op_push_begin(self, body: dict) -> dict:
        if not isinstance(body, dict) or set(body) not in ({"endpoint"}, {"endpoint", *PUSH_KEY_FIELDS}):
            raise Bad("bad_shape", "push subscription fields")
        if not isinstance(body["endpoint"], str) or not ENDPOINT_RE.fullmatch(body["endpoint"]):
            raise Bad("bad_shape", "endpoint: Chrome's push service (https://fcm.googleapis.com/...) only")
        keys = {k: body[k] for k in PUSH_KEY_FIELDS if k in body}
        if keys and not (isinstance(keys["p256dh"], str) and re.fullmatch(r"[A-Za-z0-9_-]{87}", keys["p256dh"]) and
                         isinstance(keys["auth"], str) and re.fullmatch(r"[A-Za-z0-9_-]{22}", keys["auth"])):
            raise Bad("bad_shape", "push subscription keys")
        if not self.push_path or not os.path.isdir(os.path.dirname(self.push_path)):
            raise Bad("not_eligible", "phone push is not set up here (tools/approve-push-key)")
        now = self.now()
        tok = canon.b64u_encode(os.urandom(16))
        with self.lock:
            self.push_pending = {k: e for k, e in self.push_pending.items() if e["at"] + PUSH_PENDING_LIFE_S > now}
            if len(self.push_pending) >= PUSH_PENDING_MAX:
                raise Bad("rate", "too many push opt-ins are open; wait 10 minutes")
            self.push_pending[tok] = {"endpoint": body["endpoint"], "keys": keys, "at": now}
        return {"v": 1, "ok": True, "token": tok}

    def op_push_finish(self, body: dict) -> dict:
        """The phone's own passkey (never the desk key) signs push_challenge; then the subscription is written."""
        self._keys(body, {"token", "assertion"})
        now = self.now()
        with self.lock:
            e = self.push_pending.pop(body["token"], None) if isinstance(body["token"], str) else None
        if e is None or e["at"] + PUSH_PENDING_LIFE_S <= now:
            raise Bad("not_eligible", "the opt-in token is unknown or older than 10 minutes")
        try:
            cred = self.precheck(push_challenge(e["endpoint"], body["token"], e["keys"]), body["assertion"])
        except av.Refused as x:
            raise Bad(x.reason, x.detail) from None
        if cred.kind == "desk":
            raise Bad("desk_only", "a phone opts in with its own passkey")
        sid = hashlib.sha256(e["endpoint"].encode()).hexdigest()[:8]
        with self.lock:
            subs = [x for x in self._push_read() if x["id"] != sid]
            subs.append({"id": sid, "endpoint": e["endpoint"], "label": cred.label, "added": now, **e["keys"]})
            self._push_write(subs[-PUSH_MAX:])
        self.ev("push_on", id=sid, credential_label=cred.label)
        self._push_notice(True, sid)
        return {"v": 1, "ok": True, "id": sid, "label": cred.label}

    def op_push_off(self, body: dict) -> dict:
        """Free: it only removes a way to be told."""
        self._keys(body, {"id"})
        if not isinstance(body["id"], str) or not re.fullmatch(r"[0-9a-f]{8}", body["id"]):
            raise Bad("bad_shape", "id")
        with self.lock:
            subs = self._push_read()
            left = [x for x in subs if x["id"] != body["id"]]
            if len(left) == len(subs):
                raise Bad("not_eligible", "no such subscription")
            self._push_write(left)
        self.ev("push_off", id=body["id"])
        self._push_notice(False, body["id"])
        return {"v": 1, "ok": True}

    def op_tier_begin(self, body: dict) -> dict:
        """{"v":2,"row","from","to"}: tightening runs now (free); loosening makes a request for a touch."""
        self._keys(body, {"v", "row", "from", "to"})
        if type(body["v"]) is not int or body["v"] != 2 or body["from"] not in av.TIERS:
            raise Bad("bad_shape", "tier edit version or source tier")
        row, to = body["row"], body["to"]
        if not isinstance(row, str) or not av.ROW_RE.fullmatch(row) or to not in av.TIERS:
            raise Bad("bad_shape", "row or tier")
        return self.tier_change(row, to, "terminal", observed=body["from"])

    def tier_change(self, row: str, to: str, by: str, *, observed: str) -> dict:
        r = tiersmod.row(self._tiers(), row)
        if r is None:
            raise Bad("not_eligible", "no such row")
        if observed != r["tier"]:
            raise Bad("tier_moved", "the row changed; refresh its tier")
        if r["tier"] == to:
            return {"v": 1, "ok": True, "line": f"{row} is {to} already"}
        if tiersmod.is_loosen(r["tier"], to):
            if r["fixed"]:
                raise Bad("fixed_row", f"{row} is part of the approval system and stays Touch")
            rid, _e = self._new("tier-change", {"row": row, "from": r["tier"], "to": to},
                                f"Loosen {row}: {r['tier']} to {to}")
            return {"v": 1, "ok": True, "request": rid, "link": self.link(rid)}
        a = self.call({"v": 1, "verb": "tier_tighten", "row": row, "to": to, "by": by, "from": observed})
        if a.outcome != "ok":
            raise Bad(a.reason or "bad_shape", "tighten refused")
        self.ev("tier_tightened", row=row, frm=r["tier"], to=to, by=by)
        return {"v": 1, "ok": True, "line": next((ln for ln in a.lines if ln.startswith("TIER ")), f"TIER {row}")}

    def op_lock_up(self, body: dict) -> dict:
        self._keys(body, set())
        a = self.call({"v": 1, "verb": "lock_up", "by": "terminal"})
        if a.outcome != "ok":
            raise Bad(a.reason or "bad_shape", a.lines[0] if a.lines else "lock up refused")
        self.ev("locked_up", line=a.lines[0])
        return {"v": 1, "ok": True, "lines": a.lines[:-1]}

    # -------------------------------------------------------------- begin, finish, status

    def _find(self, body: dict, shapes: tuple) -> tuple[str, dict]:
        if not isinstance(body, dict) or set(body) not in [set(s) for s in shapes]:
            raise Bad("bad_shape", "body keys")
        rid = body["request"]
        r = self.requests.get(rid) if isinstance(rid, str) else None
        if r is None:
            raise Bad("not_eligible", "no such request")
        return rid, r

    def make_record(self, rid: str, r: dict, now: int) -> dict:
        return {"v": av.VERSION, "kind": r["kind"], "request": rid, "host": self.ex.cfg["host"],
                "target_credential": r["target"], "subject": r["subject"], "issued": now,
                "not_after": now + av.RECORD_LIFE_S, "nonce": os.urandom(16).hex(), "rp_id": self.acfg["rp_id"],
                "origin": self.acfg["origin"]}

    def op_begin(self, body: dict) -> dict:
        """The record a key signs now (a fresh nonce; it replaces an older unsigned one)."""
        now = self.now()
        with self.lock:
            rid, r = self._find(body, (("request",),))
            if r["state"] not in LIVE or now >= r["not_after"]:
                raise Bad("not_eligible", f"request is {r['state']}")
            if r["kind"] == "touch" and r["tier"] == "window":
                raise Bad("not_eligible", "a Window item runs when the window opens: approve the window request")
            if r["kind"] == "sas-on" and (sas_ceremony.enabled() or "activation" in r["subject"]):
                ticket = self.ex.sas_ceremony.find(rid)
                if ticket is None or not sas_ceremony.enabled():
                    raise Bad("expired", "Sas Mode challenge is no longer current")
                return {"v": 1, "ok": True, **self._sas_options(ticket),
                        "gate": {"title": r["title"], "tier": r["tier"], "door": r["door"]}}
            rec = self.make_record(rid, r, now)
            r["record"], r["state"] = rec, "begun"
            self.save()
        info = {"title": r["title"], "tier": r["tier"], "door": r["door"]}
        if r["kind"] == "tier-change":
            row = tiersmod.row(self._tiers(), r["subject"]["row"])
            if row is not None:     # the catalog row, never the request's wording; not signed
                info["row"] = {k: row[k] for k in ("id", "action", "what", "count_14d", "tier")}
        self.ev("gate_begin", request=rid)
        return {"v": 1, "ok": True, "record_b64u": canon.b64u_encode(canon.canonical(rec)), "gate": info}

    def precheck(self, challenge: bytes, asr) -> av.Credential:
        """The verifier's steps that need no executor state, once, to answer fast: the assertion's shape, that it
        signs THIS challenge (else record_replaced), the authenticator data, an enrolled key and its signature. The
        executor checks all of it again."""
        a = av.parse_assertion(asr)
        try:
            av.check_client_data(a["client_data_json"], challenge, self.acfg["origin"])
        except av.Refused as e:
            if e.reason == "bad_challenge":
                raise av.Refused("record_replaced", "the assertion signs another record") from None
            raise
        flags, _count = av.check_authenticator_data(a["authenticator_data"], self.acfg["rp_id"])
        cred = self.ex._approvers().get(a["credential_id"])
        if cred is None:
            raise av.Refused("unknown_credential")
        if cred.alg not in av.ALGS:
            raise av.Refused("bad_alg")
        if bool(flags & av.FLAG_BE) != cred.be:
            raise av.Refused("be_changed")
        av.verify_signature(cred.alg, cred.spki_der,
                            a["authenticator_data"] + hashlib.sha256(a["client_data_json"]).digest(), a["signature"])
        return cred

    def desk_precheck(self, challenge: bytes, proof) -> av.Credential:
        """A desk proof from the touch service: its shape, that it signs THIS challenge, an enrolled desk key. The
        executor verifies everything again, the touch service's own signature included."""
        if not isinstance(proof, dict) or set(proof) != {"kind", "assertion", "desk_sig"} or proof["kind"] != "desk" \
                or not isinstance(proof["desk_sig"], str) or not B64U_RE.fullmatch(proof["desk_sig"]):
            raise Bad("bad_shape", "desk proof")
        a = av.parse_assertion(proof["assertion"])
        try:
            c = canon.parse(a["client_data_json"])
        except canon.CanonError:
            raise Bad("bad_shape", "clientDataJSON") from None
        if not isinstance(c, dict) or c.get("item17_desk") is not True:
            raise Bad("bad_shape", "not a desk assertion")
        if c.get("challenge") != canon.b64u_encode(challenge):
            raise Bad("record_replaced", "the assertion signs another record")
        cred = self.ex._approvers().get(a["credential_id"])
        if cred is None or cred.kind != "desk":
            raise Bad("unknown_credential", "not an enrolled desk key")
        return cred

    def op_finish(self, body: dict) -> dict:
        """One proof for one begun request: {"request", "assertion"|"desk"}. The recovery phrase is never taken
        here: it only enrols a key, typed at the terminal (tools/approve-enroll)."""
        now = self.now()
        with self.lock:
            rid, r = self._find(body, (("request", "assertion"), ("request", "desk"),
                                      ("request", "assertion", "prf")))
            rec = r["record"]
            if rec is None or r["state"] != "begun":
                raise Bad("not_eligible", f"request is {r['state']}")
            if now >= rec["not_after"] or now >= r["not_after"]:
                raise Bad("expired", "record or request expired")
            if r["kind"] == "sas-on" and (sas_ceremony.enabled() or "activation" in r["subject"]):
                envelope = self._sas_finish(rid, r, body)
                cred = None
            else:
                if "prf" in body:
                    raise Bad("bad_shape", "PRF is only for vault Sas Mode")
                if "desk" in body:
                    cred = self.desk_precheck(av.challenge_of(rec), body["desk"])
                    proof = body["desk"]
                else:
                    try:
                        cred = self.precheck(av.challenge_of(rec), body["assertion"])
                    except av.Refused as e:
                        raise Bad(e.reason, e.detail) from None
                    if cred.kind == "desk":
                        raise Bad("desk_only", "the desk key approves through the touch service only")
                    proof = {"kind": "webauthn", "assertion": body["assertion"]}
                if r["kind"] == "key-remove" and cred.id == rec["target_credential"]:
                    raise Bad("last_credential", "use a different key")
                env = {"v": av.VERSION, "record": rec, "proof": proof}
                if r["kind"] == "key-add":
                    env["new_key"] = r["new_key"]
                envelope = canon.canonical(env)
            if len(envelope) > av.envelope_limit(rec):
                raise Bad("too_big", "envelope")
            r["state"] = "sending"
            self.save()
        if cred is not None:
            self.ev("gate_finish", request=rid, credential_label=cred.label)
        self.spawn(self.deliver, rid, envelope)
        return {"v": 1, "ok": True, "state": "sending"}

    def _sas_finish(self, rid: str, request: dict, body: dict) -> bytes:
        """Relay only a Sas proof for the live record; no factor data enters the queue state or logs."""
        if not sas_ceremony.enabled() or self.ex.sas_ceremony.find(rid) is None:
            raise Bad("expired", "Sas Mode challenge is no longer current")
        if "desk" in body:
            proof = body["desk"]
        else:
            proof = {"kind": "webauthn", "assertion": body["assertion"]}
            if "prf" in body:
                proof["prf"] = body["prf"]
        return canon.canonical({"v": av.VERSION, "record": request["record"], "proof": proof})

    def deliver(self, rid: str, envelope: bytes) -> None:
        a = self.call({"v": 1, "verb": "gate", "envelope_bytes": len(envelope)}, envelope)
        with self.lock:
            r = self.requests[rid]
            if r["kind"] == "sas-on" and "activation" in r["subject"]:
                self.ex.sas_ceremony.discard(rid)
            if a.error:
                r["state"], r["result"] = "unknown", printable(a.error, 120)
            elif a.outcome == "ok":
                r["state"], r["result"] = "done", printable(a.lines[0] if a.lines else "ok", 200)
            else:
                r["state"], r["result"] = "refused", a.reason or "bad_shape"
            self.save()
            kind, state = r["kind"], r["state"]
        self.ev("gate_result", request=rid, gate_kind=kind, state=state)

    # -------------------------------------------------------------- one touch for several items

    def batchable(self, r: dict, tiers: dict | None, window_open: bool) -> bool:
        """A window-open while the window is closed, or a parked Touch action whose matched rows all exist and none
        is fixed. Everything else needs a touch of its own; the executor decides again."""
        if r["kind"] == "window-open":
            return not window_open
        if r["kind"] != "touch" or r["tier"] == "window" or tiers is None:
            return False
        rows = [tiersmod.row(tiers, str(a)) for a in r["subject"]["actions"]]
        return all(row is not None and not row["fixed"] for row in rows)

    def _batch_ids(self, now: int) -> list:
        try:
            tiers = self._tiers()
        except Bad:
            tiers = None
        window_open = self._window() is not None
        live = sorted((r["sent_at"], rid) for rid, r in self.requests.items()
                      if r["state"] in LIVE and r["not_after"] > now and self.batchable(r, tiers, window_open))
        return [rid for _t, rid in live][:av.BATCH_MAX]

    def op_finish_batch(self, body) -> dict:
        """One proof for several begun requests: {"requests", "batch", "assertion"|"desk"}. batch[i] must be
        challenge_of(the live record of requests[i]); the proof signs approve_verify.batch_challenge(batch). Each
        member becomes its own envelope, delivered one after another; the executor verifies each again."""
        keys = set(body) if isinstance(body, dict) else set()
        if keys not in ({"requests", "batch", "assertion"}, {"requests", "batch", "desk"}):
            raise Bad("bad_shape", "body keys")
        rids = body["requests"]
        if not isinstance(rids, list) or not 1 <= len(rids) <= av.BATCH_MAX or len(set(rids)) != len(rids) or \
                not all(isinstance(x, str) and REQUEST_RE.fullmatch(x) for x in rids):
            raise Bad("bad_shape", "requests")
        raw = av.parse_batch(body["batch"])
        if len(raw) != len(rids):
            raise Bad("bad_shape", "batch and requests differ in length")
        tiers = self._tiers()
        now = self.now()
        window_open = self._window() is not None
        signed = av.batch_challenge(raw)
        with self.lock:
            members = []
            for rid, ch in zip(rids, raw):
                r = self.requests.get(rid)
                if r is None:
                    raise Bad("not_eligible", "no such request")
                rec = r["record"]
                if rec is None or r["state"] != "begun":
                    raise Bad("not_eligible", f"request is {r['state']}")
                if now >= rec["not_after"] or now >= r["not_after"]:
                    raise Bad("expired", "record or request expired")
                if not self.batchable(r, tiers, window_open):
                    raise Bad("not_eligible", "this item needs a touch of its own")
                if av.challenge_of(rec) != ch:
                    raise Bad("record_replaced", "the batch names another record")
                members.append((rid, rec))
            if "desk" in body:
                cred = self.desk_precheck(signed, body["desk"])
                proof = dict(body["desk"], batch=list(body["batch"]))
            else:
                try:
                    cred = self.precheck(signed, body["assertion"])
                except av.Refused as e:
                    raise Bad(e.reason, e.detail) from None
                if cred.kind == "desk":
                    raise Bad("desk_only", "the desk key approves through the touch service only")
                proof = {"kind": "webauthn", "assertion": body["assertion"], "batch": list(body["batch"])}
            envs = [(rid, canon.canonical({"v": av.VERSION, "record": rec, "proof": proof})) for rid, rec in members]
            for rid, _rec in members:
                self.requests[rid]["state"] = "sending"
            self.save()
        self.ev("gate_finish_batch", n=len(envs), credential_label=cred.label)
        self.spawn(self.deliver_batch, envs)
        return {"v": 1, "ok": True, "state": "sending", "n": len(envs)}

    def deliver_batch(self, envs: list) -> None:
        for rid, env in envs:
            self.deliver(rid, env)

    # -------------------------------------------------------------- operator cancel (free: it only removes power)

    def _cancel_locked(self, rid: str, now: int) -> bool | None:
        """Under the lock. A waiting request becomes refused (True); one already refused answers None; one whose
        approval is being delivered stays (the approval wins); used, done, expired and unknown ones are untouched."""
        r = self.requests.get(rid)
        if r is None:
            raise Bad("not_eligible", "no such request")
        if r["state"] == "refused":
            return None
        if r["state"] == "sending":
            raise Bad("busy", "an approval of this request is being delivered")
        if r["state"] not in LIVE:
            raise Bad("not_eligible", f"request is {r['state']}")
        if now >= r["not_after"]:
            raise Bad("expired", "request expired")
        r["state"], r["result"] = "refused", CANCELLED
        if r["kind"] == "sas-on" and "activation" in r["subject"]:
            self.ex.sas_ceremony.discard(rid)
        return True

    def op_cancel(self, body: dict) -> dict:
        self._keys(body, {"request"})
        rid = body["request"]
        if not isinstance(rid, str) or not REQUEST_RE.fullmatch(rid):
            raise Bad("bad_shape", "request")
        with self.lock:
            done = self._cancel_locked(rid, self.now())
            if done:
                self.save()
        if done:
            self.ev("request_cancelled", request=rid, by="terminal")
        return {"v": 1, "ok": True, "request": rid, "state": "refused", "already": done is None}

    def op_cancel_all(self, body: dict) -> dict:
        """The requests the operator was shown; one that arrived later is never included, one that no longer waits
        is skipped."""
        self._keys(body, {"requests"})
        rids = body["requests"]
        if not isinstance(rids, list) or not 1 <= len(rids) <= CANCEL_ALL_MAX or len(set(rids)) != len(rids) or \
                not all(isinstance(x, str) and REQUEST_RE.fullmatch(x) for x in rids):
            raise Bad("bad_shape", "requests")
        done = []
        with self.lock:
            now = self.now()
            for rid in rids:
                try:
                    if self._cancel_locked(rid, now):
                        done.append(rid)
                except Bad:
                    continue
            if done:
                self.save()
        for rid in done:
            self.ev("request_cancelled", request=rid, by="terminal")
        return {"v": 1, "ok": True, "cancelled": done}

    def op_status(self, body: dict) -> dict:
        with self.lock:
            rid, r = self._find(body, (("request",),))
            return {"v": 1, "ok": True, "request": rid, "kind": r["kind"],
                    "state": "ok" if r["state"] == "done" else r["state"], "line": r["result"],
                    "reason": r["result"] if r["state"] == "refused" else None}

    def op_deny(self, body: dict) -> dict:
        """A signed Deny of the exact live record: a phone passkey or security key (never the desk key, never the
        recovery phrase) signs SHA-256(DENY_PREFIX + canonical(record)). Nothing goes to the executor: a Deny only
        removes power. A denied parked call stays refused for its request's life, whatever its tier becomes."""
        self._keys(body, {"request", "assertion"})
        rid = body["request"]
        if not isinstance(rid, str) or not REQUEST_RE.fullmatch(rid):
            raise Bad("bad_shape", "request")
        with self.lock:
            r = self.requests.get(rid)
            if r is None or r["state"] != "begun" or r["record"] is None:
                raise Bad("not_eligible", "no such begun request")
            rec = r["record"]
            if self.now() >= min(rec["not_after"], r["not_after"]):
                raise Bad("expired", "record or request expired")
            try:
                cred = self.precheck(hashlib.sha256(DENY_PREFIX + canon.canonical(rec)).digest(), body["assertion"])
            except av.Refused as e:
                raise Bad(e.reason, e.detail) from None
            if cred.kind not in ("platform", "security-key"):
                raise Bad("desk_only", "a Deny is signed with a phone passkey or a security key")
            r["state"], r["result"] = "refused", DENIED
            self.save()
        self.ev("request_denied", request=rid, credential_label=cred.label)
        return {"v": 1, "ok": True, "state": "refused"}

    def _signed_denial(self, peer, door, args_sha256, actions) -> bool:
        """Under the lock: a signed Deny of the same call (door user, door, argument hash, matched rows) that is still
        inside its request's life. Only expiry lifts it: not a tier change, an open window or other display text."""
        now = self.now()
        for r in self.requests.values():
            if r["kind"] == "touch" and r["state"] == "refused" and r["result"] == DENIED and r["not_after"] > now \
                    and r["peer"] == peer and r["door"] == door and r["args_sha256"] == args_sha256 \
                    and set(r["actions"] or [r["subject"]["action"]]) == set(actions):
                return True
        return False

    # -------------------------------------------------------------- the doors

    def _lockup_at(self, now: int) -> int | None:
        return _read_lockup(self.lockup_path, self.owner, now)

    def _grant(self, rid: str) -> dict | None:
        try:
            return read_gate_file(os.path.join(os.path.dirname(self.window_path), "grants", rid + ".json"),
                                  self.owner)
        except (OSError, ValueError):
            return None

    def _window(self) -> dict | None:
        return read_window(self.window_path, self.lockup_path, self.owner, self.now())

    def park(self, msg: dict, peer: int, *, conn=None) -> dict:
        # Other callers are never passed a socket here; the operator's park is Sas-only, not a door role.
        sas_only = peer == self.operator_uid
        if set(msg) != {"v", "op", "actions", "args_sha256", "door", "summary"}:
            raise Bad("bad_shape", "park keys")
        acts, h, door, summary = msg["actions"], msg["args_sha256"], msg["door"], msg["summary"]
        if not isinstance(acts, list) or not 1 <= len(acts) <= 8 or \
                not all(isinstance(a, str) and av.ROW_RE.fullmatch(a) for a in acts) or not av._hex64(h) or \
                not isinstance(door, str) or not av.DOOR_RE.fullmatch(door) or \
                not isinstance(summary, list) or not 1 <= len(summary) <= av.SUMMARY_LINES:
            raise Bad("bad_shape", "park fields")
        doc = self._tiers()
        window = self._window()
        now = self.now()
        dec = tiers_decide.decide(acts, doc, window, now)
        if sas_only:
            rows = (tiersmod.row(doc, act) for act in dec.rows)
            if conn is not None and dec.reason == "touch" and \
                    all(r is not None and not r["fixed"] and
                        (r["tier"] != "window" or tiers_decide.window_is_open(window, now))
                        for r in rows) and sas_access.skip_touch(conn, operator_uid=self.operator_uid):
                self.ev("park_run", door=door, action=acts[0], tier="touch", reason="sas_on")
                return {"v": 1, "verdict": "run", "tier": "free"}  # effective decision on the door wire
            raise Bad("not_eligible", "this user may not park an action")

        # redacted before it is stored, listed or signed: the exact arguments stay bound by args_sha256
        summary = ["[redacted]" if secret_shaped(x) else printable(x, av.SUMMARY_CHARS) or "-" for x in summary]

        def tier_of(a: str) -> str:
            r = tiersmod.row(doc, a)
            return r["tier"] if r is not None else "touch"

        # linearized with a signed Deny before either releasing the call or queueing a new request
        with self.lock:
            if self._signed_denial(peer, door, h, acts):
                self.ev("park_denied", door=door, action=acts[0])
                return {"v": 1, "verdict": "refused", "reason": DENIED}
            if dec.verdict == "run":
                self.ev("park_run", door=door, action=acts[0], tier=dec.tier)
                return {"v": 1, "verdict": "run", "tier": dec.tier}
            if dec.tier == "touch" and door == "github" and acts in (["github-pr-merge"], ["github-write"]):
                # An exact HTTP retry finds its pending card or unspent grant, independent of its queue time.
                for rid, r in self.requests.items():
                    if (r["kind"] == "touch" and r["peer"] == peer and r["door"] == door
                            and r["args_sha256"] == h and r["actions"] == acts and r["tier"] == dec.tier
                            and now < r["not_after"] and r["state"] in ("sending", "done", "using", *LIVE)):
                        return {"v": 1, "verdict": "park", "request": rid, "tier": dec.tier,
                                "link": self.link(rid), "reason": dec.reason}
            row = next((a for a in dec.rows if tier_of(a) == dec.tier), acts[0])
            # every matched row is signed with it: a fixed or unknown one keeps the whole call out of a batch
            subj = {"action": row, "actions": list(dict.fromkeys(acts)), "args_sha256": h, "door": door,
                    "summary": summary}
            rid, r = self._new("touch", subj, summary[0], door=door, tier=dec.tier, args_sha256=h,
                               actions=list(acts), peer=peer)
        if r["peer"] != peer or r["subject"] != subj or r["actions"] != acts or r["tier"] != dec.tier:
            raise Bad("busy", "another request already has this id")
        link = self.link(rid)
        if dec.tier == "window":     # it waits on the window: the request to approve is the window-open one
            try:
                link = self.window_request("park").get("link", link)
            except Bad:
                pass                 # too many waiting: the card still shows; the operator opens the window
        return {"v": 1, "verdict": "park", "request": rid, "tier": dec.tier, "link": link, "reason": dec.reason}

    def _parked(self, rid, peer: int) -> dict:
        """Under the lock: the parked request of THIS door (a grant is bound to the door uid that parked it), still
        inside its life."""
        r = self.requests.get(rid) if isinstance(rid, str) else None
        if r is None or r["kind"] != "touch" or r["peer"] != peer:
            raise Bad("not_eligible", "no such parked action for this door")
        if r["state"] in LIVE and self.now() >= r["not_after"]:
            r["state"] = "expired"
            self.save()
        return r

    def park_status(self, msg: dict, peer: int) -> dict:
        if set(msg) != {"v", "op", "request"}:
            raise Bad("bad_shape", "status keys")
        with self.lock:
            r = self._parked(msg["request"], peer)
            st = r["state"]
            if (st in LIVE or st == "done") and self._signed_denial(peer, r["door"], r["args_sha256"], r["actions"]):
                return {"v": 1, "state": "refused"}
        if st == "done":
            if r["tier"] == "window":       # a Window item runs with the window, not with a grant of its own
                return {"v": 1, "state": "expired"}
            rid, now = msg["request"], self.now()
            g, at = self._grant(rid), self._lockup_at(now)
            live = g is not None and tiers_decide.grant_matches(g, rid, r["subject"]["action"], r["args_sha256"],
                                                                now) and (at is None or g["granted"] > at)
            return {"v": 1, "state": "granted" if live else "expired"}
        if st in LIVE and r["tier"] == "window" and self._window_runs(r):
            return {"v": 1, "state": "window"}
        return {"v": 1, "state": {"posted": "parked", "begun": "parked"}.get(st, st)}

    def _window_runs(self, r: dict) -> bool:
        """Decide again over EVERY row the call matched at park time, never the one row the record names."""
        return tiers_decide.decide(r["actions"], self._tiers(), self._window(), self.now()).verdict == "run"

    def park_use(self, msg: dict, peer: int) -> dict:
        if set(msg) != {"v", "op", "request", "args_sha256"} or not av._hex64(msg["args_sha256"]):
            raise Bad("bad_shape", "use keys")
        rid = msg["request"]
        with self.lock:      # check and claim in one step: two spends never both pass
            r = self._parked(rid, peer)
            if r["args_sha256"] != msg["args_sha256"]:
                raise Bad("grant_mismatch", "no such parked action for these arguments")
            if r["state"] in ("used", "using"):
                raise Bad("grant_used", "used already")
            before = r["state"]
            if before == "done" and r["tier"] == "window":
                raise Bad("not_eligible", "a Window item runs with the window")
            if before != "done" and not (before in LIVE and r["tier"] == "window"):
                raise Bad("not_eligible", f"request is {before}")
            if self._signed_denial(peer, r["door"], r["args_sha256"], r["actions"]):
                raise Bad("not_eligible", "the operator denied this call")
            r["state"] = "using"
            self.save()
        ok = False
        try:
            if before == "done":
                a = self.call({"v": 1, "verb": "grant_use", "request": rid, "args_sha256": msg["args_sha256"]})
                if a.outcome != "ok":
                    raise Bad(a.reason or "bad_shape", "the executor refused the grant")
            elif not self._window_runs(r):
                raise Bad("window_closed", "the window is closed")
            ok = True
        finally:
            with self.lock:
                r["state"] = "used" if ok else before
                self.save()
        self.ev("park_used", request=rid)
        return {"v": 1, "ok": True}

    def park_cancel(self, msg: dict, peer: int) -> dict:
        if set(msg) != {"v", "op", "request"}:
            raise Bad("bad_shape", "cancel keys")
        rid = msg["request"]
        with self.lock:
            try:
                r = self._parked(rid, peer)
            except Bad:
                return {"v": 1, "ok": False, "reason": "not_eligible"}
            if r["state"] not in ("posted", "begun", "done"):
                return {"v": 1, "ok": False, "reason": "not_eligible"}
            r["state"], r["result"] = "refused", "cancelled"
            self.save()
        self.ev("park_cancelled", request=rid)
        return {"v": 1, "ok": True}

    # -------------------------------------------------------------- the one socket

    def role(self, uid: int | None) -> str | None:
        if uid in self.door_uids:
            return "door"
        if uid in self.signer_uids:
            return "signer"
        if uid == self.operator_uid:
            return "operator"
        if uid is not None and uid == self.web_uid:
            return "web"
        return None

    def handle_line(self, line: bytes, uid: int | None, *, conn=None) -> dict:
        """One request from the peer `uid` (SO_PEERCRED); Sas also needs its connected socket. Never raises."""
        role = self.role(uid)
        try:
            if role is None:
                raise Bad("not_eligible", "this user may not use the approval socket")
            if len(line) > (LINE_MAX if role == "door" else REQUEST_LINE_MAX) or not line.endswith(b"\n"):
                raise Bad("too_big", "line")
            msg = canon.parse(line[:-1])
            if not isinstance(msg, dict) or type(msg.get("v")) is not int or msg["v"] != 1:
                raise Bad("bad_shape", "line")
            if role == "door":
                fn = {"park": self.park, "status": self.park_status, "use": self.park_use,
                      "cancel": self.park_cancel}.get(msg.get("op"))
                if fn is None:
                    raise Bad("bad_shape", "op")
                return fn(msg, uid)
            if role == "operator" and msg.get("op") == "park":
                if len(line) > LINE_MAX:
                    raise Bad("too_big", "line")
                return self.park(msg, uid, conn=conn)
            if set(msg) != {"v", "op", "body"} or not isinstance(msg["body"], dict):
                raise Bad("bad_shape", "line keys")
            op = msg["op"]
            if op in ("sas/begin", "sas/renew") and uid != self.operator_uid:
                raise Bad("not_eligible", "Sas transitions must be requested by the operator")
            if role == "web":
                if op not in WEB_OPS:
                    raise Bad("not_eligible", "op")
                if "desk" in msg["body"]:
                    raise Bad("desk_only", "the desk key approves through the touch service only")
            elif op not in OPERATOR_OPS + (SIGNER_OPS if role == "signer" else ()):
                raise Bad("not_eligible", "op")
            if op in ("sas/begin", "sas/renew"):
                return self.op_sas_begin(msg["body"], conn=conn, purpose="renew" if op == "sas/renew" else "on")
            return getattr(self, "op_" + op.replace("/", "_"))(msg["body"])
        except Bad as e:
            return {"v": 1, "ok": False, "reason": e.reason, "text": printable(e.text, 200), **e.details}
        except av.Refused as e:
            return {"v": 1, "ok": False, "reason": e.reason}
        except canon.CanonError:
            return {"v": 1, "ok": False, "reason": "bad_shape"}
        except Exception as e:  # noqa: BLE001 - fail closed
            self.ev("approve_error", err=type(e).__name__)
            return {"v": 1, "ok": False, "reason": "bad_shape"}

    # -------------------------------------------------------------- the YubiKey connector (signed, relayed)

    def op_connector_poll(self, body: dict) -> dict:
        return self.connector.poll(body)

    def op_connector_answer(self, body: dict) -> dict:
        return self.connector.answer_op(body)

    def op_connector_sync(self, body: dict) -> dict:
        """The touch service's side (signer role only, never the page)."""
        return self.connector.sync(body)

    # -------------------------------------------------------------- the touch circle (docs/approve.md, Desk touch)

    def _entry_text(self, r: dict, room: int = TEXT_MAX) -> str:
        """From the request's recorded facts only (the door's first summary line, already redacted, and its row)."""
        if r["kind"] == "touch":
            return printable(f"{r['title']} ({r['subject'].get('action', '?')})", room)
        return printable(r["title"], room)

    def op_desk_queue(self, body: dict) -> dict:
        """Every live request, oldest first, as the circle shows them. The closed window's waiting Window items fold
        into ONE entry "Open the N-hour window[: <first>][ (+k more)]" whose request is the live window-open request
        (or null: the touch service asks for one); with the window open they run by themselves and are left out.
        batch: whether one touch may approve the entry with the other batchable ones."""
        self._keys(body, set())
        now = self.now()
        window = self._window()
        window_open = window is not None
        try:
            tiers = self._tiers()
        except Bad:
            tiers = None
        entries, waiting_window, window_req = [], [], None
        with self.lock:
            for rid, r in self.requests.items():
                if r["state"] not in LIVE or r["not_after"] <= now:
                    continue
                if r["kind"] == "window-open":
                    if window_req is None or (r["sent_at"], rid) < (window_req[1]["sent_at"], window_req[0]):
                        window_req = (rid, r)
                    continue
                if r["kind"] == "touch" and r["tier"] == "window":
                    waiting_window.append((rid, r))
                    continue
                entry = {"request": rid, "kind": r["kind"], "text": self._entry_text(r), "since": r["sent_at"],
                         "batch": self.batchable(r, tiers, window_open)}
                if r["kind"] == "sas-on":
                    if sas_ceremony.enabled():
                        ticket = self.ex.sas_ceremony.find(rid)
                        if ticket is None:
                            continue
                        entry["sas_device"] = self._sas_device(ticket.choice)
                    elif "activation" in r["subject"]:
                        continue
                entries.append(entry)
        if not window_open and (waiting_window or window_req is not None):
            waiting_window.sort(key=lambda x: (x[1]["sent_at"], x[0]))
            text = f"Open the {self.acfg['window_s'] // 3600}-hour window"
            if waiting_window:
                suffix = f" (+{len(waiting_window) - 1} more)" if len(waiting_window) > 1 else ""
                text += ": " + self._entry_text(waiting_window[0][1], max(20, TEXT_MAX - len(text) - 2 - len(suffix))) \
                    + suffix
            since = min([r["sent_at"] for _k, r in waiting_window] + ([window_req[1]["sent_at"]] if window_req else []))
            entries.append({"request": window_req[0] if window_req else None, "kind": WINDOW_ENTRY,
                            "text": printable(text, TEXT_MAX), "since": since, "batch": True})
        entries.sort(key=lambda e: (e["since"], e["request"] or ""))
        waiting = sorted([e["request"] for e in entries if e["request"]] + [k for k, _r in waiting_window])
        return {"v": 1, "ok": True, "now": now, "entries": entries[:200], "waiting": waiting[:WAITING_MAX],
                "window_open": window_open, "window_until": window["not_after"] if window_open else None}

    def away_check(self) -> None:
        """One alert when the oldest entry has waited `away_reminder_s` with no touch (the operator is probably away
        from the desk): once per red spell, a link to the page, never the request's words. A failed send is tried
        again at the next tick."""
        after = self.acfg.get("away_reminder_s", 0)
        if not after or self.notify is None:
            return
        try:
            q = self.op_desk_queue({})
        except Exception as e:  # noqa: BLE001 - the reminder must never stop the loop
            self.ev("away_check_failed", err=type(e).__name__)
            return
        if not q["entries"]:
            self.nudged = False
            return
        oldest = q["entries"][0]
        if self.nudged or q["now"] - oldest["since"] < after:
            return
        try:
            a = self.notify({"kind": "approve-away", "request": oldest["request"], "since": oldest["since"],
                             "more": min(len(q["entries"]) - 1, 1000)})
            self.nudged = a.get("ok") is True
        except (OSError, ValueError):
            self.nudged = False
        self.ev("away_nudge" if self.nudged else "away_nudge_failed", request=oldest["request"] or "-")

    def tick(self) -> None:
        """Expire waiting requests past their life; forget ended ones a week later; the away reminder."""
        now = self.now()
        with self.lock:
            changed = self._expire_sas()
            for r in self.requests.values():
                if r["state"] in LIVE and now >= r["not_after"]:
                    r["state"], changed = "expired", True
            for k in [k for k, r in self.requests.items() if r["not_after"] + KEEP_S < now]:
                del self.requests[k]
                changed = True
            if changed:
                self.save()
        self.away_check()


def _peer_uid(conn) -> int | None:
    try:
        return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    except OSError:
        return None


def _read_line(conn, limit: int, deadline: float) -> bytes:
    """One line of at most `limit` bytes (more is returned as is, for handle_line to refuse), read before
    `deadline` (time.monotonic) in all: a slow sender never holds a worker longer than REQUEST_TIME_S."""
    buf = bytearray()
    while not buf.endswith(b"\n") and len(buf) <= limit:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        conn.settimeout(left)
        try:
            chunk = conn.recv(limit + 1 - len(buf))
        except OSError:            # socket.timeout included
            break
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


REQUEST_TIME_S = 10      # one request, read in full
WORKERS_MAX = 16         # connections served at once


class Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, gate: Gate):
        self.gate = gate
        self.slots = threading.BoundedSemaphore(WORKERS_MAX)

        class H(StreamRequestHandler):
            def handle(self):
                uid = _peer_uid(self.connection)
                line = _read_line(self.connection, REQUEST_LINE_MAX, time.monotonic() + REQUEST_TIME_S)
                ans = gate.handle_line(line, uid, conn=self.connection)
                try:
                    self.connection.settimeout(REQUEST_TIME_S)
                    self.wfile.write(canon.canonical(ans) + b"\n")
                except (OSError, canon.CanonError):
                    pass
        super().__init__(path, H)

    def verify_request(self, request, client_address) -> bool:
        """At accept, before a worker exists: a peer the gate gives no role is closed at once, and at most
        WORKERS_MAX connections are served together (a full server closes the new one)."""
        if self.gate.role(_peer_uid(request)) is None:
            return False
        return self.slots.acquire(blocking=False)

    def process_request(self, request, client_address):
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()     # no worker started: give its slot back
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def serve(gate: Gate, path: str) -> Server:
    """Bind the socket 0666 in its folder: the kernel-named peer uid decides, never the file mode."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    srv = Server(path, gate)
    os.chmod(path, 0o666)
    return srv


def _uid(name: str) -> int:
    return pwd.getpwnam(name).pw_uid


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="the approval service (docs/approve.md)")
    ap.add_argument("--socket", default=None, help="default: the site's APPROVE_SOCKET")
    a = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("approve: runs as root", file=sys.stderr)
        return 2
    os.umask(0o077)
    s = config.site()
    if not s.v("approve", "rp_id"):
        print("approve: site config [approve] rp_id is empty", file=sys.stderr)
        return 2
    log = Log("approve")
    ex = ax.Executor(ax.Paths.site(), ax.site_config(), log=log,
                     alert=lambda counts: log.event("approve_alert", **{"counts": json.dumps(counts)}))
    gate = Gate(ex, {k: s.v("approve", k) for k in ("rp_id", "window_s", "request_life_s", "max_pending",
                                                     "away_reminder_s")},
                state_path=paths.APPROVE_STATE + "/state.json",
                door_uids={_uid(n) for n in s.v("approve", "door_users")}, operator_uid=_uid(s.operator),
                signer_uids={_uid(n) for n in s.v("approve", "signer_users")},
                web_uid=_uid(s.v("approve", "web_user")) if s.v("approve", "web_user") else None, log=log,
                notify=alert_sender.send_alert, push_path=paths.APPROVE_PUSH_SUBS)
    srv = serve(gate, a.socket or paths.APPROVE_SOCKET)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log.event("approve_ready", socket=a.socket or paths.APPROVE_SOCKET, operator=s.operator, doors=len(gate.door_uids))
    while True:
        time.sleep(30)
        gate.tick()


if __name__ == "__main__":
    sys.exit(main())
