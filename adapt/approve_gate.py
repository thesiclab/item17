"""The approval service: requests, the window, cards and cancel on one root-owned Unix socket (docs/approve.md).

Root, on the machine where the agent runs, outside the agent's process. It keeps the waiting requests, makes the
record a key signs, relays each proof to the executor (adapt/approve_exec.py, in this process) and answers the doors.
Nothing here approves anything: every approval is a record signed by a touch (a YubiKey or a phone passkey) or the
recovery phrase, and the executor verifies it again before it writes a single gate file.

The socket (common/paths.py APPROVE_SOCKET, 0666 in a root 0755 folder) takes one JSON line and answers one. The
kernel names the caller (SO_PEERCRED); its user decides what it may ask:

  Only root (uid 0) can park a Touch of its own and spend it once: root/ask and root/use.
  The gate's service UID submits the matched row, verified caller and request digest to decide,
  optionally consuming the exact parked request. The operator and enrolled signers use the
  separate approval commands. Only the configured operator can request Sas activation or renewal.
  The page's service also relays the YubiKey connector's signed calls (adapt/approve_connector.py).
A peer with no role is closed at accept; at most WORKERS_MAX connections are served at once.

"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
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
from adapt.approve_gate_exec import parse_gate_state, read_gate_file  # noqa: E402
from common import approve_canon as canon  # noqa: E402
from common import approve_enroll as enroll  # noqa: E402
from common import approve_verify as av  # noqa: E402
from common import config, doors, paths, request_rules  # noqa: E402
from common import tiers as tiersmod  # noqa: E402
from common import tiers_decide  # noqa: E402
from common.log import Log  # noqa: E402
from sasmode import status as sas_status  # noqa: E402
from sasmode import lease as sas_lease, service as sas_service  # noqa: E402

REQUEST_RE = re.compile(r"^q[0-9]{14}-[0-9a-f]{8}$")
B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
STATES = ("posted", "begun", "sending", "done", "refused", "expired", "using", "used", "unknown")
LIVE = ("posted", "begun")
ENTRY_KEYS = frozenset(("kind", "subject", "target", "state", "sent_at", "not_after", "record", "title", "door",
                        "actions", "peer", "caller", "tier", "args_sha256", "result", "new_key"))
ENROLL_MAX = 20                    # key enrolments open at once (the page is reachable on the network)
ENROLL_TOKEN_LIFE_S = 600
PUSH_PREFIX = b"item17-approve-push/v1\n"   # what a phone's passkey signs to opt in to alerts
PUSH_OFF_PREFIX = b"item17-approve-push-off/v1\n"   # what a passkey signs to turn one phone's alerts off
PUSH_MAX = 8                       # phones that get alerts (the newest), and opt-ins and opt-outs open at once
ENDPOINT_RE = re.compile(r"^https://fcm\.googleapis\.com/(fcm/send|wp)/[A-Za-z0-9_:-]{16,1024}$")
CANCELLED = "operator_cancelled"   # the result of an operator cancel
DENIED = "operator_denied"         # the result of a signed Deny: it holds for the same call until the request's life ends
DENY_PREFIX = b"item17-deny/v1\n"  # a Deny signs SHA-256(DENY_PREFIX + canonical(record)): never an approval challenge
CANCEL_ALL_MAX = 200
KEEP_S = 7 * 86400                 # an ended request is forgotten a week after its life
STATE_MAX = 4 * 1024 * 1024
LINE_MAX = 16 * 1024
REQUEST_LINE_MAX = 64 * 1024       # an operator or signer line (a finish carries an assertion)
DOC_MAX = 256 * 1024               # the text of a root/ask, in UTF-8 bytes
ROOT_LINE_MAX = 1024 * 1024        # a line from uid 0: that text, JSON-escaped
SAS_FULL_AT = (1, 5, 20)

OPERATOR_OPS = ("reviews", "pending", "state", "status", "approvers", "tiers", "window/begin", "doors/list",
                "sas/begin", "sas/renew", "sas/off", "sas/status", "lock_up", "cancel", "cancel/all")
SIGNER_OPS = ("begin", "finish", "finish_batch", "desk_queue", "connector/sync")
WEB_OPS = ("reviews", "pending", "state", "status", "approvers", "tiers", "window/begin",
           "connector/poll", "connector/answer",
           "lock_up", "cancel", "cancel/all", "begin", "finish", "finish_batch", "deny", "key/add/start",
           "key/add/attest", "key/remove/begin", "push/state", "push/begin", "push/finish",
           "push/off/begin", "push/off/finish")
PUSH_OPS = ("push/poll", "push/off")      # the alert sender (adapt/approve_push.py): no operation that approves
TEXT_MAX = 120
CALLS_CHARS = 150                  # tool, method or GraphQL field names in a card's first line
WAITING_MAX = 50
WINDOW_ENTRY = "window"


def push_challenge(endpoint: str, token: str) -> bytes:
    return hashlib.sha256(PUSH_PREFIX + canon.canonical({"endpoint": endpoint, "token": token})).digest()


def push_off_challenge(sid: str, token: str) -> bytes:
    return hashlib.sha256(PUSH_OFF_PREFIX + canon.canonical({"id": sid, "token": token})).digest()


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


def call_text(calls: list) -> str:
    text = ", ".join(calls)
    return text if len(text) <= CALLS_CHARS else f"{text[:CALLS_CHARS]}... ({len(calls)} in all)"


def check_state(d) -> dict:
    """state.json, strictly (a lost "used" mark must never allow a second use)."""
    if not isinstance(d, dict) or set(d) not in ({"v", "requests"}, {"v", "requests", "sas_cards"}) or \
            type(d["v"]) is not int or d["v"] != 1 or not isinstance(d["requests"], dict):
        raise ValueError("state: keys")
    # The pre-Sas state file has no card counter. Retain all of its requests, including spent grants.
    cards = d.setdefault("sas_cards", {"asked": 0, "full": 0})
    # Old policy edits and vault activations no longer have an executor.
    for rid, r in tuple(d["requests"].items()):
        if isinstance(r, dict) and (r.get("kind") == "tier-change"
                or (r.get("kind") == "sas-on" and isinstance(r.get("subject"), dict)
                    and "activation" in r["subject"])):
            del d["requests"][rid]
    for r in d["requests"].values():
        if isinstance(r, dict):
            r.setdefault("new_key", None)
            r.setdefault("caller", None)
    if not isinstance(cards, dict) or set(cards) != {"asked", "full"} or \
            type(cards["asked"]) is not int or not 0 <= cards["asked"] < canon.INT_MAX or \
            type(cards["full"]) is not int or cards["full"] != sum(n <= cards["asked"] for n in SAS_FULL_AT):
        raise ValueError("state.sas_cards: counts")
    for rid, r in d["requests"].items():
        if not REQUEST_RE.fullmatch(rid) or not isinstance(r, dict) or set(r) - {"text"} != ENTRY_KEYS or \
                not isinstance(r.get("text", ""), str):       # text (base64url): only a waiting root/ask's document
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
                 clock=time.time, spawn=None, catalog=None, push_uid: int | None = None):
        self.ex = executor
        self.acfg = dict(acfg, origin="https://" + acfg["rp_id"])
        self.state_path = state_path
        self.door_uids, self.operator_uid = frozenset(door_uids), operator_uid
        self.signer_uids = frozenset(signer_uids) | {0}
        self.web_uid, self.push_uid = web_uid, push_uid
        if self.door_uids & (self.signer_uids | {operator_uid}):
            raise ValueError("a door user may not also be the operator, root or a signer")
        if operator_uid != 0 and operator_uid in self.signer_uids:
            raise ValueError("the operator may not also be a signer")
        if web_uid is not None and web_uid in self.door_uids | self.signer_uids | {operator_uid}:
            raise ValueError("the page's user may not also be a door, a signer, root or the operator")
        if push_uid is not None and push_uid in self.door_uids | self.signer_uids | {operator_uid, web_uid}:
            raise ValueError("the alert sender's user may not have another role")
        self.log = log or Log("approve")
        self.clock = clock
        self.spawn = spawn or (lambda fn, *a: threading.Thread(target=fn, args=a, daemon=True).start())
        self.enrolling: dict = {}      # key/add/start tokens -> {"at", "label"} (in memory: a restart asks again)
        self.push_pending: dict = {}   # push/begin tokens -> {"at", "endpoint"}, push/off/begin tokens -> {"at", "id"}
        self.push_path = os.path.join(os.path.dirname(state_path), "push-subscriptions.json")
        self.catalog = catalog or (lambda: doors.load_dir(paths.DOORS_DIR))
        self.lock = threading.RLock()
        self.data = self._load()
        p = executor.p
        self.owner = executor.owner
        self.window_path = os.path.join(p.gate_dir, "window.json")
        self.lockup_path = os.path.join(p.gate_dir, "lockup.json")
        self.connector = approve_connector.Relay(os.path.join(os.path.dirname(p.approvers), "connectors.json"),
                                                 owner_uid=lambda: self.owner, clock=self.now, ev=self.ev)
        self.push_key_path = os.path.join(os.path.dirname(p.approvers), "push.json")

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
        answer a door's status); when waiting ones alone do not fit, refuse (rate) and keep the old file.
        A request's text is kept only while it waits."""
        for r in self.requests.values():
            if r["state"] not in LIVE:
                r.pop("text", None)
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
        self._replace(self.state_path, data)

    @staticmethod
    def _replace(path: str, data: bytes) -> None:
        tmp = f"{path}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)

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

    def _new(self, kind: str, subject, title: str, *, sas_cards: dict | None = None,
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
                 "caller": None,
                 "new_key": None}
            r.update(extra)
            self.requests[rid] = r
            old_cards = self.data["sas_cards"]
            if sas_cards is not None:
                self.data["sas_cards"] = sas_cards
            try:
                self.save()
            except (Bad, OSError, canon.CanonError):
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
            who = r["caller"] or f"uid:{r['peer']}"
            operation = f"{r['subject']['action']}: {r['title']}"
        else:
            who, operation = "approval service", r["title"]
        return {"id": rid, "who": printable(who, 120), "operation": printable(operation, 620),
                "tier": r["tier"] or "touch"}

    def _waiting(self, now: int, until: int | None) -> list:
        """The requests that wait for the operator, by id. With the window open (until), Window items run by
        themselves and are left out."""
        opened = until is not None and until > now
        return [(rid, r) for rid, r in sorted(self.requests.items())
                if r["state"] in LIVE and r["not_after"] > now
                and not (opened and (r["kind"] == "window-open" or r["tier"] == "window"))]

    def op_reviews(self, body: dict) -> dict:
        """Every waiting request as a card."""
        self._keys(body, set())
        now = self.now()
        until = (self._window() or {}).get("not_after")
        with self.lock:
            out = [self._review(rid, r) for rid, r in self._waiting(now, until)]
        return {"v": 1, "ok": True, "at": now, "window_until": until, "reviews": out}

    def op_pending(self, body: dict) -> dict:
        """The waiting requests with what a signer needs: the batch a touch would cover now."""
        self._keys(body, set())
        now = self.now()
        until = (self._window() or {}).get("not_after")
        with self.lock:
            out = [{"request": rid, "kind": r["kind"], "title": r["title"], "not_after": r["not_after"],
                    "tier": r["tier"]} for rid, r in self._waiting(now, until)]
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

    def op_doors_list(self, body: dict) -> dict:
        self._keys(body, set())
        from pathlib import Path
        from cli.connections import list_doors
        return {"v": 1, "ok": True, **list_doors(Path("/"), paths.PREFIX)}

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
        return {"v": 1, "ok": True, "rows": out}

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

    def op_sas_begin(self, body: dict, *, purpose="on") -> dict:
        if body.keys() - {"minutes"}:
            raise Bad("bad_shape", "Sas request keys")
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
            old = self.data["sas_cards"]
            asked = old["asked"] + 1
            full = asked in SAS_FULL_AT
            card = "full" if full else "short"
            text = av.sas_card_text(card, terms)
            subject = {"action": "sas-on", "card": card, "text": text, "terms": terms.fields()}
            cards = {"asked": asked, "full": old["full"] + full}
            rid, _ = self._new("sas-on", subject, text, sas_cards=cards, tier="touch")
            return {"v": 1, "ok": True, "request": rid, "card": card, "text": text}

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
        return {"v": 1, "rows": sorted((r for d in self.catalog().values() for r in d.tier_rows()),
                                      key=lambda r: r["id"])}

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

    # -------------------------------------------------------------- phone alerts (docs/approve.md, Phone alerts)

    def _push_subs(self) -> list:
        try:
            with open(self.push_path, "rb") as f:
                return canon.parse_canonical(f.read())["subscriptions"]
        except FileNotFoundError:
            return []

    def _push_save(self, subs: list) -> None:
        self._replace(self.push_path, canon.canonical({"v": 1, "subscriptions": subs}))

    def op_push_state(self, body: dict) -> dict:
        self._keys(body, set())
        with self.lock:
            return {"v": 1, "ok": True, "subscriptions": [{k: s[k] for k in ("id", "label", "added")}
                                                          for s in self._push_subs()]}

    def _push_token(self, **what) -> dict:
        """A one-time token for one opt-in (endpoint) or one opt-out (id)."""
        now, tok = self.now(), canon.b64u_encode(os.urandom(16))
        with self.lock:
            self.push_pending = {k: e for k, e in self.push_pending.items() if e["at"] + ENROLL_TOKEN_LIFE_S > now}
            if len(self.push_pending) >= PUSH_MAX:
                raise Bad("rate", "too many phone alert changes are open; wait 10 minutes")
            self.push_pending[tok] = {"at": now, **what}
        return {"v": 1, "ok": True, "token": tok}

    def _push_signed(self, body: dict, field: str, challenge) -> tuple[str, av.Credential]:
        """What the token was made for (its endpoint or id) and the passkey that signed exactly that and the token."""
        self._keys(body, {"token", "assertion"})
        with self.lock:
            e = self.push_pending.pop(body["token"], None) if isinstance(body["token"], str) else None
        if e is None or field not in e or e["at"] + ENROLL_TOKEN_LIFE_S <= self.now():
            raise Bad("not_eligible", "the phone alert change is unknown or older than 10 minutes")
        cred = self.precheck(challenge(e[field], body["token"]), body["assertion"])
        if cred.kind == "desk":
            raise Bad("desk_only", "phone alerts are changed with a passkey on the page")
        return e[field], cred

    def _push_drop(self, sid: str) -> None:
        with self.lock:
            subs = self._push_subs()
            left = [s for s in subs if s["id"] != sid]
            if len(left) == len(subs):
                raise Bad("not_eligible", "no such phone")
            self._push_save(left)

    def op_push_begin(self, body: dict) -> dict:
        self._keys(body, {"endpoint"})
        if not isinstance(body["endpoint"], str) or not ENDPOINT_RE.fullmatch(body["endpoint"]):
            raise Bad("bad_shape", "phone alerts work with Chrome's push service only")
        if not os.path.exists(self.push_key_path):
            raise Bad("not_eligible", "phone alerts are not set up")
        return self._push_token(endpoint=body["endpoint"])

    def op_push_finish(self, body: dict) -> dict:
        """The phone's own passkey signs the endpoint and the one-time token; only then is the phone added."""
        endpoint, cred = self._push_signed(body, "endpoint", push_challenge)
        sid = hashlib.sha256(endpoint.encode()).hexdigest()[:8]
        with self.lock:
            subs = [s for s in self._push_subs() if s["id"] != sid]
            subs.append({"id": sid, "endpoint": endpoint, "label": cred.label, "added": self.now()})
            self._push_save(subs[-PUSH_MAX:])
        self.ev("push_on", id=sid, credential_label=cred.label)
        return {"v": 1, "ok": True, "id": sid, "label": cred.label}

    def op_push_off_begin(self, body: dict) -> dict:
        self._keys(body, {"id"})
        if body["id"] not in [s["id"] for s in self._push_subs()]:
            raise Bad("not_eligible", "no such phone")
        return self._push_token(id=body["id"])

    def op_push_off_finish(self, body: dict) -> dict:
        """An enrolled passkey signs the phone's id and the one-time token; only then is the phone dropped."""
        sid, cred = self._push_signed(body, "id", push_off_challenge)
        self._push_drop(sid)
        self.ev("push_off", id=sid, credential_label=cred.label)
        return {"v": 1, "ok": True}

    def op_push_off(self, body: dict) -> dict:
        """For the alert sender only: drop a phone the push service calls gone."""
        self._keys(body, {"id"})
        self._push_drop(body["id"])
        self.ev("push_off", id=body["id"])
        return {"v": 1, "ok": True}

    def op_push_poll(self, body: dict) -> dict:
        """For the alert sender: which requests wait (ids only) and where to ring."""
        self._keys(body, set())
        now = self.now()
        until = (self._window() or {}).get("not_after")
        with self.lock:
            return {"v": 1, "ok": True, "waiting": [rid for rid, _r in self._waiting(now, until)][:WAITING_MAX],
                    "subscriptions": [{k: s[k] for k in ("id", "endpoint")} for s in self._push_subs()]}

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
            rec = self.make_record(rid, r, now)
            r["record"], r["state"] = rec, "begun"
            self.save()
            text = {"text": canon.b64u_decode(r["text"]).decode()} if "text" in r else {}
        info = {"title": r["title"], "tier": r["tier"], "door": r["door"]}
        self.ev("gate_begin", request=rid)
        return {"v": 1, "ok": True, "record_b64u": canon.b64u_encode(canon.canonical(rec)), "gate": info, **text}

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
            rid, r = self._find(body, (("request", "assertion"), ("request", "desk")))
            rec = r["record"]
            if rec is None or r["state"] != "begun":
                raise Bad("not_eligible", f"request is {r['state']}")
            if now >= rec["not_after"] or now >= r["not_after"]:
                raise Bad("expired", "record or request expired")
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
        self.ev("gate_finish", request=rid, credential_label=cred.label)
        self.spawn(self.deliver, rid, envelope)
        return {"v": 1, "ok": True, "state": "sending"}

    def deliver(self, rid: str, envelope: bytes) -> None:
        a = self.call({"v": 1, "verb": "gate", "envelope_bytes": len(envelope)}, envelope)
        with self.lock:
            r = self.requests[rid]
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
        if r["kind"] != "touch" or r["tier"] == "window" or r["door"] == av.ROOT_DOOR or tiers is None:
            return False
        rows = [tiersmod.row(tiers, str(a)) for a in r["subject"]["actions"]]
        return all(row is not None and row["tier"] == "touch" and not row["fixed"] for row in rows)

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

    def decide(self, msg: dict, peer: int) -> dict:
        if set(msg) - {"calls", "shown"} != {"v", "op", "row", "tier", "caller", "args_sha256", "approval", "summary"}:
            raise Bad("bad_shape", "decision keys")
        action, tier, caller = msg["row"], msg["tier"], msg["caller"]
        digest, approval, summary = msg["args_sha256"], msg["approval"], msg["summary"]
        if (not isinstance(action, str) or not av.ROW_RE.fullmatch(action)
                or tier not in av.TIERS or not av._hex64(digest)
                or not isinstance(caller, str) or not 1 <= len(caller) <= 256 or not caller.isprintable()
                or (approval is not None and (not isinstance(approval, str) or not REQUEST_RE.fullmatch(approval)))
                or (summary is not None and not isinstance(summary, str))):
            raise Bad("bad_shape", "decision fields")
        match = next(((name, r) for name, d in self.catalog().items() for r in d.rows
                      if r.id == action and r.tier == tier), None)
        if match is None:
            raise Bad("not_eligible", "door row changed or is not installed")
        door, row = match
        calls, shown = msg.get("calls", []), msg.get("shown", [])
        # A name must be one the row lists, so a caller cannot put its own words in the first line.
        if calls and not (isinstance(calls, list) and all(isinstance(c, str) for c in calls)
                          and set(calls) <= request_rules.call_names(row.rules)):
            raise Bad("bad_shape", "calls")
        if shown and not (isinstance(shown, list) and len(shown) <= av.SUMMARY_LINES - 2
                          and (row.exact is None or request_rules.shows_lines(row.rules))
                          and all(av._printable(x, 1, av.SUMMARY_CHARS) and x.isascii() for x in shown)):
            raise Bad("bad_shape", "shown")
        actions = [action]
        allow = {"v": 1, "ok": True, "verdict": "allow"}
        with self.lock:
            if self._signed_denial(peer, door, digest, actions):
                raise Bad("not_eligible", "the operator denied this call")
            now = self.now()
            verdict = tiers_decide.decide(tier, self._window() if tier == "window" else None, now)
            if approval is not None:
                r = self.requests.get(approval)
                if (r is None or r["kind"] != "touch" or r["peer"] != peer or r["caller"] != caller
                        or r["door"] != door or r["tier"] != tier or r["actions"] != actions
                        or r["args_sha256"] != digest):
                    raise Bad("grant_mismatch", "approval does not cover this request")
                if r["state"] in ("used", "using"):
                    raise Bad("grant_used", "used already")
                if tier == "touch" and r["state"] == "done":
                    # The executor checks expiry and lock-up and claims the grant under its state lock.
                    answer = self.call({"v": 1, "verb": "grant_use", "request": approval, "args_sha256": digest})
                    if answer.outcome != "ok":
                        raise Bad(answer.reason or "busy", "the executor refused the grant")
                elif (tier != "window" or verdict != "allow" or r["state"] not in LIVE
                      or now >= r["not_after"]):
                    raise Bad("not_eligible", "approval is not ready")
                r["state"] = "used"
                self.save()
                self.ev("park_used", request=approval)
                return allow
            if verdict == "allow":
                return allow
            for rid, r in self.requests.items():
                if (r["kind"] == "touch" and r["peer"] == peer and r["caller"] == caller
                        and r["door"] == door and r["tier"] == tier and r["actions"] == actions
                        and r["args_sha256"] == digest
                        and ((r["state"] in (*LIVE, "sending") and now < r["not_after"])
                             or (r["state"] == "done" and self._touch_live(rid, r, now)))):
                    break
            else:
                # The title has the declared row path. The gate's lines have the request's own path, never its
                # query, and the fields the row shows.
                method = (summary or "").partition(" ")[0]
                methods = method if method in row.methods else ", ".join(row.methods)
                called = f": {call_text(calls)}" if calls else ""
                title = printable(f"{methods} {row.path}", av.SUMMARY_CHARS - len(called)) + called
                subject = {"action": action, "actions": actions, "args_sha256": digest, "door": door,
                           "summary": [title, printable(caller, av.SUMMARY_CHARS), *shown]}
                rid, r = self._new("touch", subject, title, door=door, tier=tier, args_sha256=digest,
                                   actions=actions, caller=caller, peer=peer)
                if r["subject"] != subject or r["peer"] != peer or r["caller"] != caller or r["tier"] != tier:
                    raise Bad("busy", "another request already has this id")
        link = self.link(rid)
        if tier == "window":
            try:
                link = self.window_request("park").get("link", link)
            except Bad:
                pass  # the operator can still open the Window directly
        return {"v": 1, "ok": True, "verdict": verdict, "request": rid, "link": link}

    def _touch_live(self, rid, r, now):
        g, at = self._grant(rid), self._lockup_at(now)
        return (g is not None and tiers_decide.grant_matches(g, rid, r["subject"]["action"], r["args_sha256"], now)
                and (at is None or g["granted"] > at))

    # -------------------------------------------------------------- a root service's own Touch (uid 0 only)

    @staticmethod
    def _check_text(text, digest) -> str:
        """The exact document behind a root/ask: what the page shows must be what the digest covers. Returned as
        base64url: canon.parse limits the brackets in a file, and a document full of them must not stop a restart."""
        if not isinstance(text, str) or not text:
            raise Bad("bad_shape", "text")
        raw = text.encode()
        if len(raw) > DOC_MAX:
            raise Bad("too_big", "text")
        if not text.replace("\n", "").replace("\t", "").isprintable():
            raise Bad("bad_shape", "text has hidden characters")
        if canon.sha256_hex(raw) != digest:
            raise Bad("bad_shape", "args_sha256 is not the SHA-256 of text")
        return canon.b64u_encode(raw)

    def root_ask(self, body: dict) -> dict:
        """Park one Touch for exactly this digest. The summary lines are signed; the first is the title. An optional
        text is the document the digest covers; the page shows it."""
        self._keys(body, {"action", "args_sha256", "summary"} | (body.keys() & {"text"}))
        action, digest = body["action"], body["args_sha256"]
        text = {"text": self._check_text(body["text"], digest)} if "text" in body else {}
        subject = {"action": action, "actions": [action], "args_sha256": digest, "door": av.ROOT_DOOR,
                   "summary": body["summary"]}
        av.check_subject("touch", subject, None)
        with self.lock:
            if self._signed_denial(0, av.ROOT_DOOR, digest, [action]):
                raise Bad("not_eligible", "the operator denied this call")
            rid, r = self._new("touch", subject, body["summary"][0], door=av.ROOT_DOOR, tier="touch",
                               args_sha256=digest, actions=[action], caller="root service", peer=0, **text)
            if r["subject"] != subject or r.get("text") != text.get("text"):
                raise Bad("busy", "another request already has this id")
        return {"v": 1, "ok": True, "request": rid, "link": self.link(rid)}

    def root_use(self, body: dict) -> dict:
        """Spend the approved request once. The executor checks digest, expiry and lock-up under its state lock."""
        with self.lock:
            rid, r = self._find(body, (("request", "args_sha256"),))
            if r["door"] != av.ROOT_DOOR or r["args_sha256"] != body["args_sha256"]:
                raise Bad("grant_mismatch", "approval does not cover this request")
            if self._signed_denial(0, av.ROOT_DOOR, r["args_sha256"], r["actions"]):
                raise Bad("not_eligible", "the operator denied this call")
            if r["state"] == "used":
                raise Bad("grant_used", "used already")
            if r["state"] != "done":
                raise Bad("not_eligible", "approval is not ready")
            a = self.call({"v": 1, "verb": "grant_use", "request": rid, "args_sha256": r["args_sha256"]})
            if a.outcome != "ok":
                raise Bad(a.reason or "busy", "the executor refused the grant")
            r["state"] = "used"
            self.save()
        self.ev("root_used", request=rid)
        return {"v": 1, "ok": True, "request": rid}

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
        if uid is not None and uid == self.push_uid:
            return "push"
        return None

    def handle_line(self, line: bytes, uid: int | None) -> dict:
        """One request from the peer `uid` (SO_PEERCRED). Never raises."""
        role = self.role(uid)
        try:
            if role is None:
                raise Bad("not_eligible", "this user may not use the approval socket")
            limit = LINE_MAX if role == "door" else ROOT_LINE_MAX if uid == 0 else REQUEST_LINE_MAX
            if len(line) > limit or not line.endswith(b"\n"):
                raise Bad("too_big", "line")
            msg = canon.parse(line[:-1])
            if not isinstance(msg, dict) or type(msg.get("v")) is not int or msg["v"] != 1:
                raise Bad("bad_shape", "line")
            if role == "door":
                if msg.get("op") != "decide":
                    raise Bad("bad_shape", "op")
                return self.decide(msg, uid)
            if set(msg) != {"v", "op", "body"} or not isinstance(msg["body"], dict):
                raise Bad("bad_shape", "line keys")
            op = msg["op"]
            if uid == 0 and op in ("root/ask", "root/use"):      # in no role's list: anyone else is refused below
                return (self.root_ask if op == "root/ask" else self.root_use)(msg["body"])
            if op in ("sas/begin", "sas/renew") and uid != self.operator_uid:
                raise Bad("not_eligible", "Sas transitions must be requested by the operator")
            if role == "web":
                if op not in WEB_OPS:
                    raise Bad("not_eligible", "op")
                if "desk" in msg["body"]:
                    raise Bad("desk_only", "the desk key approves through the touch service only")
            elif op not in (PUSH_OPS if role == "push" else
                            OPERATOR_OPS + (SIGNER_OPS if role == "signer" else ())):
                raise Bad("not_eligible", "op")
            if op in ("sas/begin", "sas/renew"):
                return self.op_sas_begin(msg["body"], purpose="renew" if op == "sas/renew" else "on")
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
        """The touch service's side: signers only, never the page."""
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

    def tick(self) -> None:
        """Expire waiting requests past their life; forget ended ones a week later."""
        now = self.now()
        with self.lock:
            changed = False
            for r in self.requests.values():
                if r["state"] in LIVE and now >= r["not_after"]:
                    r["state"], changed = "expired", True
            for k in [k for k, r in self.requests.items() if r["not_after"] + KEEP_S < now]:
                del self.requests[k]
                changed = True
            if changed:
                self.save()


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
                line = _read_line(self.connection, ROOT_LINE_MAX if uid == 0 else REQUEST_LINE_MAX,
                                  time.monotonic() + REQUEST_TIME_S)
                ans = gate.handle_line(line, uid)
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
    try:
        push_uid = _uid(f"{paths.PREFIX}-approve-push")
    except KeyError:               # phone alerts are not set up
        push_uid = None
    ex = ax.Executor(ax.Paths.site(), ax.site_config(), log=log,
                     alert=lambda counts: log.event("approve_alert", **{"counts": json.dumps(counts)}))
    gate = Gate(ex, {k: s.v("approve", k) for k in ("rp_id", "window_s", "request_life_s", "max_pending")},
                state_path=paths.APPROVE_STATE + "/state.json",
                door_uids={_uid(f"{paths.PREFIX}-gate")}, operator_uid=_uid(s.operator),
                signer_uids={_uid(n) for n in s.v("approve", "signer_users")},
                web_uid=_uid(s.v("approve", "web_user")) if s.v("approve", "web_user") else None, log=log,
                push_uid=push_uid)
    srv = serve(gate, a.socket or paths.APPROVE_SOCKET)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log.event("approve_ready", socket=a.socket or paths.APPROVE_SOCKET, operator=s.operator, doors=len(gate.door_uids))
    while True:
        time.sleep(30)
        gate.tick()


if __name__ == "__main__":
    sys.exit(main())
