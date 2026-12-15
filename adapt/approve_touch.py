# SPDX-License-Identifier: Apache-2.0
"""The desk touch service: the touch circle's state and the desk YubiKey (docs/approve.md, Desk touch).

Runs as its own system user (`<prefix>-approve-touch`, the only user udev lets open the plugged-in key) and talks to the
root approval service over its one Unix socket as a signer. Once a second it:

  1. asks the service for the circle's queue (`desk_queue`). Every text in it is the service's own, composed from the
     request's recorded facts, never words from the session;
  2. writes the circle's state to `/srv/pub/<prefix>-approve/indicator.json` (0644, by rename) for a status light or a
     kiosk: {"v":1,"state":"red"|"green"|"grey","text","more","request","since","window_until","touch":"desk"|"page",
     "at","waiting":[request ids, at most 50]}. red: something waits for a touch (the oldest is shown); green: nothing
     waits; grey: the service does not answer. `at` is the heartbeat (rewritten at least every 10 s): a reader shows
     grey when it is older than 60 s, and never green on a missing or unreadable file;
  3. when red and an enrolled desk key is plugged in: when the oldest entry is batchable, ONE touch approves every
     batchable entry shown (at most approve_verify.BATCH_MAX): each record is begun, the key signs the batch
     challenge once (approve_desk.desk_proof_batch) and `finish_batch` relays the one proof; an item that arrives later
     waits for the next touch. Otherwise the oldest entry gets a touch of its own (`begin` + `finish`). An empty queue
     never arms the key. A key timeout asks again for the same record; a record is begun again only near its end, so
     a phone ceremony on the page is not cut short. `record_replaced` (the page took the record) leaves that request
     to the page for 120 s.

The circle is a display. What is signed is decided here and checked again by the root executor.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import time

if __name__ == "__main__":  # the installed entry point runs with python3 -I
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import approve_canon as canon  # noqa: E402
from common import approve_desk as desk  # noqa: E402
from common import approve_verify as av  # noqa: E402
from common import config, paths  # noqa: E402
from common.log import Log  # noqa: E402

REPLY_MAX = 1 << 20
PEER_CREDENTIALS = struct.Struct("3i")
REQUEST_RE = re.compile(r"^q[0-9]{14}-[0-9a-f]{8}$")
TEXT_MAX = 120
WAITING_MAX = 50
STEP_S = 1.0
HEARTBEAT_S = 10               # rewrite an unchanged indicator this often (a reader calls it quiet after 60 s)
KEY_TIMEOUT_S = 30             # one getAssertion waits this long for the touch
RECORD_MARGIN_S = 60           # begin again when the record has less than this left
REPLACED_BACKOFF_S = 120       # the page took the record: leave that request to the page this long
FAIL_BACKOFF_S = 10
CONNECTOR_POLL_S = 1.0        # while the connector's key is asked: how often to look for its answer
CONNECTOR_GRACE_S = 5         # the connector polls every 2 s; its own key wait is the same as ours


class Client:
    def __init__(self, path: str, *, owner: int = 0):
        self.path, self.owner = path, owner

    def call(self, op: str, **body) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(10)
            conn.connect(self.path)
            _, uid, _ = PEER_CREDENTIALS.unpack(
                conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size))
            if uid != self.owner:
                raise PermissionError("not the root approval service")
            conn.sendall(canon.canonical({"v": 1, "op": op, "body": body}) + b"\n")
            with conn.makefile("rb") as replies:
                line = replies.readline(REPLY_MAX + 1)
        if len(line) > REPLY_MAX or not line.endswith(b"\n"):
            raise ValueError("incomplete approval reply")
        reply = canon.parse_canonical(line[:-1])
        if not isinstance(reply, dict) or reply.get("v") != 1:
            raise ValueError("bad approval reply")
        return reply


<<<<<<< HEAD
def touch_once(client: Client, rp_id: str, key_path: str, log: Log, *, run=subprocess.run) -> None:
    queue = client.call("pending")
    if queue.get("ok") is not True:
        log.event("pending_refused", reason=queue.get("reason"))
        return
    # F4 orders this list by request id (UTC timestamp first). A parked Window action
    # cannot be signed: its separate window-open request is in the same queue.
    oldest = next((r for r in queue["pending"]
                   if (r["kind"], r["tier"]) != ("touch", "window")
                   and ("sas_device" not in r or r["sas_device"]["policy"] == "desk-touch")), None)
    if oldest is None:
        return
    if "sas_device" in oldest:
        sas_touch(client, oldest, rp_id, key_path, log, run)
        return
    keys = client.call("approvers")
    if keys.get("ok") is not True:
        return
    creds = [(k["id"], k["label"]) for k in keys["approvers"] if k["kind"] == "desk"]
    if not creds or not (devices := desk.list_devices(run)):
        return
=======
class Connector:
    """The enrolled desk YubiKey on the operator's own computer, reached through the tap-only connector there
    (adapt/approve_connector.py relays; connector/trailcam_connector.py runs the key). This service builds the client
    data and offers only its hash; the connector returns the key's raw assertion, which Touch checks against the
    enrolled credential before it co-signs."""
>>>>>>> origin/dev

    def __init__(self, client: Client, clock=time.time, sleep=time.sleep):
        self.client, self.clock, self.sleep = client, clock, sleep

    def _sync(self, offer) -> dict | None:
        try:
            a = self.client.call("connector/sync", offer=offer)
        except (OSError, ValueError, canon.CanonError):
            return None
        return a if isinstance(a, dict) and a.get("ok") is True else None

    def refresh(self) -> str | None:
        """The connector name whose key is plugged in now, or None. Clears any offer (call only between touches)."""
        key = (self._sync(None) or {}).get("key")
        return key if isinstance(key, str) else None

    def ask(self, rp_id: str, cdh: bytes, creds: list, timeout_s: int):
        """One touch on the connector's key for exactly this client data hash: (credential id, authenticator data,
        signature). DeskError timeout / no_device / bad_output otherwise. The offer lives CONNECTOR_GRACE_S longer
        than the key's own wait: the connector picks it up on its next poll."""
        job = secrets.token_hex(16)
        until = int(self.clock()) + timeout_s + CONNECTOR_GRACE_S
        offer = {"job": job, "client_data_hash": canon.b64u_encode(cdh), "credentials": [c for c, _raw in creds],
                 "hmac_salt": None, "until": until}
        try:
            while self.clock() < until:
                a = self._sync(offer)
                if a is None:
                    raise desk.DeskError("tool_failed")
                ans = a.get("answer")
                if isinstance(ans, dict) and ans.get("job") == job:
                    if ans.get("credential_id") not in offer["credentials"] or ans.get("hmac") is not None:
                        raise desk.DeskError("bad_output")
                    try:
                        return ans["credential_id"], canon.b64u_decode(ans["authenticator_data"]), \
                            canon.b64u_decode(ans["signature"])
                    except (canon.CanonError, KeyError, TypeError):
                        raise desk.DeskError("bad_output") from None
                if a.get("key") is None:          # the key was unplugged or the connector stopped
                    raise desk.DeskError("no_device")
                self.sleep(CONNECTOR_POLL_S)
            raise desk.DeskError("timeout")
        finally:
            self._sync(None)


def desk_keys(approvers_path: str, rp_id: str, owner: int = 0) -> dict:
    """{credential id: Credential} of every enrolled desk key (the approval service's own file, 0644). A missing or
    bad file: none."""
    try:
        appr = av.load_approvers(av.read_checked(approvers_path, owner, av.APPROVERS_MAX), rp_id)
    except (av.FileCheck, av.Refused, OSError):
        return {}
    return {c.id: c for c in appr.values() if c.kind == "desk"}


def printable(s, cap: int) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in str(s)).split())[:cap]


def hhmm(t: int) -> str:
    return time.strftime("%H:%M", time.localtime(t))


def batch_of(entries: list) -> list:
    """The entries one touch approves now: when the oldest is batchable, every batchable entry (oldest first, at most
    BATCH_MAX); otherwise none (the oldest gets a touch of its own)."""
    if not entries or entries[0].get("batch") is not True:
        return []
    return [e for e in entries if e.get("batch") is True][:av.BATCH_MAX]


def compose(queue: dict | None, touch: str, now: int) -> dict:
    """The indicator from one desk_queue answer (None: the service did not answer)."""
    base = {"v": 1, "more": 0, "request": None, "since": None, "window_until": None, "touch": touch, "at": now,
            "waiting": []}
    if not queue or queue.get("ok") is not True or not isinstance(queue.get("entries"), list):
        return dict(base, state="grey", text="approval service quiet: it does not answer")
    wu = queue.get("window_until") if queue.get("window_open") else None
    wu = wu if isinstance(wu, int) and not isinstance(wu, bool) else None
    entries = [e for e in queue["entries"] if isinstance(e, dict)]
    w = queue.get("waiting")
    base["waiting"] = sorted({x for x in w if isinstance(x, str) and REQUEST_RE.fullmatch(x)})[:WAITING_MAX] \
        if isinstance(w, list) else []
    if not entries:
        text = f"Window open until {hhmm(wu)}" if wu else "Window closed. Nothing waits for a touch."
        return dict(base, state="green", text=printable(text, TEXT_MAX), window_until=wu)
    first = entries[0]
    text = str(first.get("text", "?"))
    n = len(batch_of(entries))
    if n > 1:                  # the circle names the batch one touch approves now
        text = f"One touch approves {n}: {text}"
    return dict(base, state="red", text=printable(text, TEXT_MAX), more=len(entries) - 1,
                request=first.get("request") if isinstance(first.get("request"), str) else None,
                since=first.get("since") if isinstance(first.get("since"), int) else None, window_until=wu)


def write_indicator(path: str, doc: dict) -> None:
    """Atomic: temp file in the same folder, fsync, rename, fsync the folder. 0644 (the folder limits who reads)."""
    folder = os.path.dirname(path)
    tmp = os.path.join(folder, f".{os.path.basename(path)}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)
        os.write(fd, canon.canonical(doc) + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def record_end(record_b64u: str) -> int:
    try:
        na = canon.parse(canon.b64u_decode(record_b64u)).get("not_after")
        return na if isinstance(na, int) and not isinstance(na, bool) else 0
    except (canon.CanonError, AttributeError):
        return 0


class Touch:
    def __init__(self, client: Client, rp_id: str, key_path: str | None, log: Log, indicator: str, *,
                 clock=time.time, run=subprocess.run, connector: Connector | None = None,
                 approvers_path: str | None = None):
        self.client, self.rp_id, self.key_path, self.log = client, rp_id, key_path, log
        self.indicator, self.clock, self.run = indicator, clock, run
        self.connector, self.approvers_path = connector, approvers_path
        self.remote: dict | None = None          # the enrolled desk keys while the connector's key is the one to ask
        self.last_doc: dict | None = None
        self.last_write = 0
        self.records: dict[str, str] = {}       # request -> the record_b64u this service began (reused)
        self.hold: dict[str, int] = {}          # request -> do not begin before (the page has it)
        self.off_until = 0

    def now(self) -> int:
        return int(self.clock())

    def call(self, op: str, **body) -> dict | None:
        try:
            return self.client.call(op, **body)
        except (OSError, ValueError, canon.CanonError) as e:
            self.log.event("approval_socket_failed", op=op, error=type(e).__name__)
            return None

    def desk_ready(self) -> list:
        """The enrolled desk keys [(id, label)] when one is plugged in (here, or at the connector on the operator's
        computer, which goes first) and this service may ask it; else []."""
        self.remote = None
        if not self.key_path or self.now() < self.off_until:
            return []
        keys = self.call("approvers")
        if not keys or keys.get("ok") is not True:
            return []
        creds = sorted((k["id"], k["label"]) for k in keys["approvers"] if k.get("kind") == "desk")
        if not creds:
            return []
        if self.connector is not None and self.connector.refresh() is not None:
            self.remote = desk_keys(self.approvers_path, self.rp_id, self.client.owner) or None
            if self.remote is not None:
                return creds
        try:
            return creds if desk.list_devices(self.run) else []
        except desk.DeskError as e:
            self.log.event("device_list_failed", reason=e.reason)
            return []

    def show(self, doc: dict) -> bool:
        """True when the file on disk says exactly this doc (the key is armed only for what is shown)."""
        now = self.now()
        same = self.last_doc is not None and \
            {k: v for k, v in doc.items() if k != "at"} == {k: v for k, v in self.last_doc.items() if k != "at"}
        if same and now - self.last_write < HEARTBEAT_S:
            return True
        try:
            write_indicator(self.indicator, doc)
        except OSError as e:
            self.log.event("indicator_write_failed", error=type(e).__name__)
            return False
        if not same:
            self.log.event("indicator", state=doc["state"], request=doc["request"] or "-", more=doc["more"])
        self.last_doc, self.last_write = doc, now
        return True

    def step(self) -> None:
        q = self.call("desk_queue")
        creds = self.desk_ready() if q and q.get("ok") is True and q.get("entries") else []
        doc = compose(q, "desk" if creds else "page", self.now())
        if not self.show(doc) or doc["state"] != "red" or not creds:
            return
        entries = [e for e in q["entries"] if isinstance(e, dict)]
        batch = batch_of(entries)
        if len(batch) > 1:
            self.touch_batch(batch, creds)
        else:
            self.touch_one(entries[0], creds)

    def _request(self, entry: dict, now: int) -> str | None:
        """The request to sign for an entry; for the folded window entry without one, a window-open request."""
        rid = entry.get("request")
        if rid is None:
            a = self.call("window/begin")
            if not a or a.get("ok") is not True or not isinstance(a.get("request"), str):
                self.log.event("window_begin_failed", reason=(a or {}).get("reason", "no answer"))
                self.off_until = now + FAIL_BACKOFF_S
                return None
            rid = a["request"]
        if not isinstance(rid, str) or not REQUEST_RE.fullmatch(rid) or self.hold.get(rid, 0) > now:
            return None
        return rid

    def _record(self, rid: str, now: int) -> str | None:
        rec = self.records.get(rid)
        if rec is None or record_end(rec) - now < RECORD_MARGIN_S:
            b = self.call("begin", request=rid)
            if not b or not isinstance(b.get("record_b64u"), str):
                self.log.event("begin_failed", request=rid, reason=(b or {}).get("reason", "no answer"))
                self.off_until = now + FAIL_BACKOFF_S
                return None
            rec = self.records[rid] = b["record_b64u"]
        return rec

    def _signed(self, records: list, creds: list, *, batch: bool, request: str, n: int = 1):
        """A desk proof, or None: a timeout (nobody touched) asks again next step; any other failure backs off."""
        try:
            if self.remote is not None:
                return self.connector_proof(records, creds, batch=batch)
            if batch:
                return desk.desk_proof_batch(records, self.rp_id, "https://" + self.rp_id, creds, self.key_path,
                                             timeout_s=KEY_TIMEOUT_S, run=self.run)
            return desk.desk_proof(records[0], self.rp_id, "https://" + self.rp_id, creds, self.key_path,
                                   timeout_s=KEY_TIMEOUT_S, run=self.run)
        except (desk.DeskError, av.Refused) as e:
            if e.reason != "timeout":
                self.log.event("desk_touch_failed", request=request, reason=e.reason, n=n)
                self.off_until = self.now() + FAIL_BACKOFF_S
            return None

    def connector_proof(self, records: list, creds: list, *, batch: bool) -> dict:
        """The same proof as common/approve_desk (one record, or the batch challenge), signed by the connector's key.
        Its assertion must verify against the enrolled desk credential (rpIdHash, user presence, signature) before
        this service co-signs it."""
        enc = canon.b64u_encode
        chals = [desk._record_challenge(r) for r in records]
        if len(set(chals)) != len(chals):
            raise desk.DeskError("bad_output")
        cdj = desk.client_data(av.batch_challenge(chals) if batch else chals[0], "https://" + self.rp_id)
        cdh = hashlib.sha256(cdj).digest()
        cid, ad, sig = self.connector.ask(self.rp_id, cdh, [(c, canon.b64u_decode(c)) for c, _label in creds],
                                          KEY_TIMEOUT_S)
        cred = self.remote.get(cid)
        if cred is None:
            raise desk.DeskError("bad_output")
        av.check_authenticator_data(ad, self.rp_id, require_uv=False)
        av.verify_signature(cred.alg, cred.spki_der, ad + cdh, sig)
        desk_sig = desk.desk_sign(desk.desk_message(canon.b64u_decode(cid), ad, cdj), self.key_path, self.run)
        proof = {"kind": "desk", "assertion": {"credential_id": cid, "authenticator_data": enc(ad),
                 "client_data_json": enc(cdj), "signature": enc(sig), "user_handle": None}, "desk_sig": enc(desk_sig)}
        if batch:
            proof["batch"] = [enc(c) for c in chals]
        return proof

    def _finished(self, f: dict | None, rids: list) -> None:
        for rid in rids:
            self.records.pop(rid, None)
        if f and f.get("ok") is True:
            self.log.event("desk_touched", request=rids[0], n=len(rids))
            return
        reason = (f or {}).get("reason", "no answer")
        self.log.event("desk_finish_refused", request=rids[0], reason=str(reason)[:40], n=len(rids))
        if reason == "record_replaced":
            for rid in rids:
                self.hold[rid] = self.now() + REPLACED_BACKOFF_S
        else:
            self.off_until = self.now() + FAIL_BACKOFF_S

    def touch_batch(self, entries: list, creds: list) -> None:
        now = self.now()
        rids = []
        for e in entries:
            rid = self._request(e, now)
            if rid is not None and rid not in rids:
                rids.append(rid)
        recs = []
        for rid in rids:
            rec = self._record(rid, now)
            if rec is None:
                return
            recs.append(rec)
        if not recs:
            return
        proof = self._signed(recs, creds, batch=True, request=rids[0], n=len(rids))
        if proof is None:
            return
        batch = proof.pop("batch")
        # Cancellation or replacement while the key waited is decided by the service: never retry a finish.
        self._finished(self.call("finish_batch", requests=rids, batch=batch, desk=proof), rids)

    def touch_one(self, entry: dict, creds: list) -> None:
        now = self.now()
        rid = self._request(entry, now)
        if rid is None:
            return
        rec = self._record(rid, now)
        if rec is None:
            return
        if entry.get("kind") == "sas-on":
            self.log.event("asking", request=rid, reason="sas_on")
        proof = self._signed([rec], creds, batch=False, request=rid)
        if proof is None:
            return
        self._finished(self.call("finish", request=rid, desk=proof), [rid])

    def run_forever(self) -> None:
        while True:
            t0 = time.monotonic()
            try:
                self.step()
            except Exception as e:  # noqa: BLE001 - the circle must keep its heartbeat
                self.log.event("step_failed", error=type(e).__name__)
            now = self.now()
            self.hold = {k: v for k, v in self.hold.items() if v > now}
            time.sleep(max(0.0, STEP_S - (time.monotonic() - t0)))


def sas_touch(client: Client, row: dict, rp_id: str, key_path: str, log: Log, run) -> None:
    """A vault Sas On uses only its selected presence-only hmac-secret credential."""
    rid = row["request"]
    begun = client.call("begin", request=rid)
    if begun.get("ok") is not True or begun.get("device") != row["sas_device"]:
        return
    log.event("asking", request=rid, reason="sas_on")
    try:
        proof = desk.sas_proof(canon.b64u_decode(begun["challenge"]), rp_id, "https://" + rp_id,
                               begun["device"]["id"], key_path, run=run)
    except desk.DeskError as e:
        if e.reason in ("no_credential", "timeout"):
            return
        raise
    result = client.call("finish", request=rid, desk=proof)
    if result.get("ok") is not True:
        log.event("desk_finish_refused", request=rid, reason=result.get("reason"))


def main() -> int:
    site = config.site()
    rp_id = site.v("approve", "rp_id")
    if not rp_id:
        print("Desk touch requires [approve] rp_id", file=sys.stderr)
        return 2
    os.umask(0o022)
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    key_path = os.path.join(cred_dir, "desk_key") if cred_dir else None
    log = Log(f"{site.prefix}-approve-touch")
    if key_path is None or not os.path.exists(key_path):
        log.event("desk_key_missing")      # the circle still runs; the page approves
        key_path = None
    client = Client(paths.APPROVE_SOCKET)
    Touch(client, rp_id, key_path, log, paths.APPROVE_INDICATOR, connector=Connector(client),
          approvers_path=paths.APPROVE_ETC + "/approvers.json").run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
