# SPDX-License-Identifier: Apache-2.0
"""The YubiKey connector relay: the approval service's half of a touch on the operator's own computer
(docs/approve.md, The YubiKey connector).

The operator runs the agent on this host (Trailcam over SSH) and keeps the enrolled desk YubiKey plugged into the
computer in front of them. A tap-only connector there (connector/trailcam_connector.py, a systemd --user service)
lets that key sign. It shows nothing and decides nothing: Trailcam's Item 17 extension shows the request (read from
this approval service), and the key signs only the client data the touch service built for the request it offers.

The connector, through the approval page (web role, operator devices only), only:
  - polls (`connector/poll`): says whether a FIDO key is plugged in and gets the one job the touch service offers:
    the SHA-256 of the client data to sign, the enrolled credential ids, and an hmac-secret salt (null: desk proofs
    need presence only);
  - returns the key's raw assertion (`connector/answer`: credential id, authenticator data, signature, and the
    hmac-secret output when a salt was asked) for that job.
The touch service (adapt/approve_touch.py) holds the client data, checks the assertion itself, adds its own desk
signature and relays it exactly as for a touch on this host. The root executor sees the same desk proofs as before.

Each connector call is signed with the connector's own Ed25519 key, enrolled once (the handshake) in
/etc/<prefix>/approve/connectors.json (root 0644):
  {"v": 1, "connectors": [{"name": "<host name>", "spki": "<base64url DER SubjectPublicKeyInfo>", "added": int}]}
  body = {"connector": name, "t": unix seconds, "nonce": 22 base64url, "payload": {...}, "sig": 86 base64url}
  sig  = Ed25519 over b"item17-approve-connector/v1\\n" + op + b"\\n" + canonical({"connector","nonce","payload","t"})
  (op: "connector_poll" or "connector_answer")
t within SKEW_S of this clock; a nonce is refused a second time while it could still be fresh. The connector key
authenticates the relay only; it grants nothing. Its holder can lie about key presence or drop a touch, never approve.

The touch service talks to this module through the signer role only (op `connector/sync`):
  in:  {"offer": null | {"job", "client_data_hash", "credentials", "hmac_salt": null | b64u, "until"}}
  out: {"v": 1, "ok": true, "now", "key": null | connector name with a fresh key, "answer": null | {...}}
The answer belongs to the offer held before this sync and is handed over once. Memory only.

  python3 -I adapt/approve_connector.py --enrol trailcam-connector-v1 NAME KEY   (root; the line the connector prints)
  python3 -I adapt/approve_connector.py --remove NAME
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import threading
import time

if __name__ == "__main__":  # the enrolment entry point runs with python3 -I
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import approve_canon as canon  # noqa: E402
from common import approve_verify as av  # noqa: E402
from common import paths  # noqa: E402

ENROL_TAG = "trailcam-connector-v1"   # the line connector/trailcam_connector.py --public prints

CONNECTORS_MAX = 16 * 1024
SIG_PREFIX = b"item17-approve-connector/v1\n"
SKEW_S = 60
NONCE_KEEP_S = 2 * SKEW_S + 5
NONCE_MAX = 4096
FRESH_S = 15                # a key report older than this is no key (the connector polls every 2 s)
SYNC_STALE_S = 15           # an offer the touch service has not renewed for this long is dropped
CONNECTORS_MAX_N = 4
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
JOB_RE = re.compile(r"^[0-9a-f]{32}$")
B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
POLL_S = 2


class Refuse(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _b64u(x, lo: int, hi: int) -> bool:
    return isinstance(x, str) and lo <= len(x) <= hi and bool(B64U_RE.fullmatch(x)) and len(x) % 4 != 1


def signed_message(op: str, connector: str, t: int, nonce: str, payload) -> bytes:
    """What the connector signs (connector/trailcam_connector.py builds the same bytes; the tests compare)."""
    return SIG_PREFIX + op.encode("ascii") + b"\n" + canon.canonical(
        {"connector": connector, "nonce": nonce, "payload": payload, "t": t})


def load_connectors(raw: bytes) -> dict[str, bytes]:
    """name -> Ed25519 SPKI DER from connectors.json; refuses any other shape."""
    d = canon.parse(raw)
    if not isinstance(d, dict) or set(d) != {"v", "connectors"} or not _int(d["v"]) or d["v"] != 1 or \
            not isinstance(d["connectors"], list) or not 1 <= len(d["connectors"]) <= CONNECTORS_MAX_N:
        raise ValueError("connectors.json: shape")
    out = {}
    for c in d["connectors"]:
        if not isinstance(c, dict) or set(c) != {"name", "spki", "added"} or not isinstance(c["name"], str) or \
                not NAME_RE.fullmatch(c["name"]) or not _int(c["added"]) or c["name"] in out:
            raise ValueError("connectors.json: connector")
        try:
            der = canon.b64u_decode(c["spki"])
        except canon.CanonError:
            raise ValueError("connectors.json: spki") from None
        if not av.spki_matches_alg(der, av.ALG_EDDSA):
            raise ValueError("connectors.json: spki is not Ed25519")
        out[c["name"]] = der
    return out


def check_offer(o) -> dict | None:
    if o is None:
        return None
    if not isinstance(o, dict) or set(o) != {"job", "client_data_hash", "credentials", "hmac_salt", "until"} or \
            not isinstance(o["job"], str) or not JOB_RE.fullmatch(o["job"]) or \
            not _b64u(o["client_data_hash"], 43, 43) or not isinstance(o["credentials"], list) or \
            not 1 <= len(o["credentials"]) <= 8 or not all(_b64u(c, 16, 1023) for c in o["credentials"]) or \
            not (o["hmac_salt"] is None or _b64u(o["hmac_salt"], 43, 43)) or not _int(o["until"]):
        raise Refuse("bad_shape")
    return dict(o)


class Relay:
    """Key presence, the one offer and its answer, between the connector (web ops) and the touch service (desk op)."""

    def __init__(self, path: str, owner_uid=lambda: 0, clock=time.time, ev=lambda name, **f: None,
                 verify=av.verify_signature):
        self.path, self.owner_uid, self.clock, self.ev, self.verify = path, owner_uid, clock, ev, verify
        self.lock = threading.Lock()
        self.seen: dict | None = None       # {"connector", "key", "at"} of the last accepted poll
        self.offer: dict | None = None      # check_offer(...) + {"at"}
        self.answer: dict | None = None
        self.answered: str | None = None    # the job answered last: never handed out again (one touch per job)
        self.nonces: dict[str, int] = {}

    def now(self) -> int:
        return int(self.clock())

    def _connectors(self) -> dict[str, bytes]:
        try:
            raw = av.read_checked(self.path, self.owner_uid(), CONNECTORS_MAX)
        except av.FileCheck:
            raise Refuse("unknown_credential") from None
        try:
            return load_connectors(raw)
        except (ValueError, canon.CanonError):
            raise Refuse("bad_shape") from None

    def _authenticate(self, op: str, body) -> tuple[str, dict]:
        if not isinstance(body, dict) or set(body) != {"connector", "t", "nonce", "payload", "sig"} or \
                not isinstance(body["connector"], str) or not NAME_RE.fullmatch(body["connector"]) or \
                not _int(body["t"]) or not isinstance(body["nonce"], str) or \
                not NONCE_RE.fullmatch(body["nonce"]) or not _b64u(body["sig"], 86, 86) or \
                not isinstance(body["payload"], dict):
            raise Refuse("bad_shape")
        now = self.now()
        if abs(body["t"] - now) > SKEW_S:
            raise Refuse("expired")
        spki = self._connectors().get(body["connector"])
        if spki is None:
            raise Refuse("unknown_credential")
        try:
            msg = signed_message(op, body["connector"], body["t"], body["nonce"], body["payload"])
            self.verify(av.ALG_EDDSA, spki, msg, canon.b64u_decode(body["sig"]))
        except (av.Refused, canon.CanonError):
            raise Refuse("bad_signature") from None
        with self.lock:
            self.nonces = {k: v for k, v in self.nonces.items() if now - v <= NONCE_KEEP_S}
            if body["nonce"] in self.nonces:
                raise Refuse("replay")
            if len(self.nonces) >= NONCE_MAX:
                raise Refuse("rate")
            self.nonces[body["nonce"]] = now
        return body["connector"], body["payload"]

    def poll(self, body) -> dict:
        try:
            name, payload = self._authenticate("connector_poll", body)
            if set(payload) != {"key"} or not isinstance(payload["key"], bool):
                raise Refuse("bad_shape")
        except Refuse as e:
            self.ev("connector_refused", op="poll", reason=e.reason)
            return {"v": 1, "ok": False, "reason": e.reason}
        now = self.now()
        with self.lock:
            was = self.seen
            self.seen = {"connector": name, "key": payload["key"], "at": now}
            offer = self.offer if self.offer and self.offer["until"] > now and \
                now - self.offer["at"] <= SYNC_STALE_S and self.offer["job"] != self.answered else None
        if was is None or (was["connector"], was["key"]) != (name, payload["key"]) or now - was["at"] > FRESH_S:
            self.ev("connector_seen", connector=name, key=payload["key"])
        job = {k: offer[k] for k in ("job", "client_data_hash", "credentials", "hmac_salt", "until")} \
            if offer and payload["key"] else None
        return {"v": 1, "ok": True, "now": now, "job": job, "poll_s": POLL_S}

    def answer_op(self, body) -> dict:
        try:
            _name, p = self._authenticate("connector_answer", body)
            if set(p) != {"job", "credential_id", "authenticator_data", "signature", "hmac"} or \
                    not isinstance(p["job"], str) or not JOB_RE.fullmatch(p["job"]) or \
                    not _b64u(p["credential_id"], 16, 1023) or not _b64u(p["authenticator_data"], 50, 2048) or \
                    not _b64u(p["signature"], 2, 512) or not (p["hmac"] is None or _b64u(p["hmac"], 43, 43)):
                raise Refuse("bad_shape")
        except Refuse as e:
            self.ev("connector_refused", op="answer", reason=e.reason)
            return {"v": 1, "ok": False, "reason": e.reason}
        now = self.now()
        with self.lock:
            if self.offer is None or self.offer["job"] != p["job"] or self.offer["until"] <= now or \
                    p["job"] == self.answered:
                return {"v": 1, "ok": False, "reason": "record_replaced"}
            if (p["hmac"] is None) != (self.offer["hmac_salt"] is None):
                return {"v": 1, "ok": False, "reason": "bad_shape"}
            self.answer, self.answered = dict(p), p["job"]
        self.ev("connector_answer", job=p["job"][:8])
        return {"v": 1, "ok": True}

    def sync(self, body) -> dict:
        try:
            if not isinstance(body, dict) or set(body) != {"offer"}:
                raise Refuse("bad_shape")
            offer = check_offer(body["offer"])
        except Refuse as e:
            return {"v": 1, "ok": False, "reason": e.reason}
        now = self.now()
        with self.lock:
            ans = None
            if self.answer is not None and self.offer is not None and self.answer["job"] == self.offer["job"]:
                ans = self.answer
            self.answer = None
            self.offer = dict(offer, at=now) if offer else None
            s = self.seen
        key = s["connector"] if s and s["key"] and 0 <= now - s["at"] <= FRESH_S else None
        return {"v": 1, "ok": True, "now": now, "key": key, "answer": ans}


# ------------------------------------------------------------------ the one-time handshake (root, on this host)

def fingerprint(spki: bytes) -> str:
    """The same 16 hex digits the connector prints (connector/trailcam_connector.fingerprint)."""
    h = hashlib.sha256(spki).hexdigest()[:16]
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


def connectors_path() -> str:
    return paths.APPROVE_ETC + "/connectors.json"


def enrol(argv: list, *, path: str | None = None, confirm=input, now=time.time) -> int:
    """approve_connector.py --enrol <the connector's enrolment line, 3 words> | --remove <name>.
    Shows the fingerprint and asks; writes connectors.json (root 0644) by rename, the previous file kept beside it as
    the undo (connectors.json.before-<time>); --remove is the other undo."""
    path = path or connectors_path()
    if os.geteuid() != 0:
        print("run as root", file=sys.stderr)
        return 2
    try:
        doc = canon.parse(av.read_checked(path, 0, CONNECTORS_MAX))
        load_connectors(canon.canonical(doc))
        before = canon.canonical(doc)
    except av.FileCheck:
        if os.path.lexists(path):
            print(f"{path} is not a root-owned 0644 file; nothing changed", file=sys.stderr)
            return 2
        doc, before = {"v": 1, "connectors": []}, None
    rows = list(doc["connectors"])
    if len(argv) == 4 and argv[0] == "--enrol" and argv[1] == ENROL_TAG and NAME_RE.fullmatch(argv[2]):
        name = argv[2]
        try:
            spki = canon.b64u_decode(argv[3])
        except canon.CanonError:
            spki = b""
        if not av.spki_matches_alg(spki, av.ALG_EDDSA):
            print("not an Ed25519 connector key; nothing changed", file=sys.stderr)
            return 2
        rows = [c for c in rows if c["name"] != name] + [{"name": name, "spki": argv[3], "added": int(now())}]
        if len(rows) > CONNECTORS_MAX_N:
            print(f"at most {CONNECTORS_MAX_N} connectors; remove one first", file=sys.stderr)
            return 2
        print(f"Enrol the YubiKey connector on {name}, fingerprint {fingerprint(spki)}.")
        print("Compare it with the fingerprint the connector printed on that computer.")
        question = "Same fingerprint, go ahead? [y/N] "
    elif len(argv) == 2 and argv[0] == "--remove" and any(c["name"] == argv[1] for c in rows):
        rows = [c for c in rows if c["name"] != argv[1]]
        print(f"Remove the YubiKey connector {argv[1]}.")
        question = "Go ahead? [y/N] "
    else:
        print(f"usage: --enrol {ENROL_TAG} <name> <key> | --remove <enrolled name>", file=sys.stderr)
        return 2
    if confirm(question).strip().lower() != "y":
        print("Stopped. Nothing changed.")
        return 1
    if before is not None:
        keep = f"{path}.before-{int(now())}"
        with open(keep, "xb") as f:
            f.write(before)
        os.chmod(keep, 0o600)
        print("Undo copy:", keep)
    if rows:
        data = canon.canonical({"v": 1, "connectors": rows})
        load_connectors(data)
        tmp = os.path.join(os.path.dirname(path), f".connectors.json.{os.getpid()}")
        with open(tmp, "xb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    else:
        os.unlink(path)
    print("TEST:", "enrolled:" if rows else "no connectors left.",
          ", ".join(f"{c['name']} {fingerprint(canon.b64u_decode(c['spki']))}" for c in rows))
    return 0


if __name__ == "__main__":
    sys.exit(enrol(sys.argv[1:]))
