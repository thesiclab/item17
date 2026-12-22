"""Root-side phone pairing and bounded relay mailbox. Only Gate dispatches commands."""

import hashlib
from pathlib import Path
import secrets
import time
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from common import approve_canon as canon, approve_enroll as enroll, approve_mobile as wire, approve_verify as av

RESULT_LIFE = 86400
COMMAND_LIMIT = 128


def _invalid():
    return av.Refused("bad_shape", "mobile relay message")


class Phone:
    def __init__(self, gate):
        self.gate = gate
        self.file = Path(gate.state_path).with_name("mobile.json")
        self.state = None
        try:
            raw = av.read_checked(str(self.file), gate.owner, av.STATE_FILE_MAX, private=True)
        except av.FileCheck as e:
            if not e.missing:
                raise
        else:
            self.state = canon.parse_canonical(raw)
            wire.relay_origin(self.state["relay"])
            self.set_key(serialization.load_der_private_key(canon.b64u_decode(self.state["key"]), password=None))
        self.attempt = None
        self.outstanding = None
        self.cards = {}
        self.poll_due = True

    def set_key(self, key):
        self.key = key
        pub = wire.public_bytes(key)
        self.spki = canon.b64u_encode(pub)
        self.host_id = hashlib.sha256(pub).hexdigest()
        self.base = f"/v1/hosts/{self.host_id}"

    def save(self):
        enroll.atomic_json(self.file, self.state, 0o600)

    def active(self):
        ex = self.gate.ex
        try:
            raw = av.read_checked(ex.p.approvers, ex.owner, av.APPROVERS_MAX)
        except av.FileCheck as error:
            if not error.missing:
                raise
            credentials = {}
        else:
            credentials = av.load_approvers(raw, ex.cfg["rp_id"])
        revoked = av.revoked_ids(ex.state)
        return {cid: key for cid, key in credentials.items() if cid not in revoked}

    def root(self, op, body):
        with self.gate.lock:
            if op == "mobile/start":
                return self.start(body)
            if op == "mobile/paired":
                self.gate._keys(body, set())
                return {"v": 1, "ok": True, "paired": bool(self.state and self.state.get("onboarded"))}
            self.gate._keys(body, {"pair_id", "fingerprint"} if op == "mobile/confirm" else {"pair_id"})
            pid = body["pair_id"]
            if not isinstance(pid, str) or not wire.UUID.fullmatch(pid):
                raise _invalid()
            attempt = self.attempt if self.attempt and self.attempt["offer"]["pair_id"] == pid else None
            pair = self.state["pairs"].get(pid) if self.state else None
            if op == "mobile/cancel":
                if attempt:
                    self.attempt = None
                return {"v": 1, "ok": True}
            if op == "mobile/confirm":
                return self.confirm(attempt, body["fingerprint"])
            if pair and not pair.get("failed") and pair["credential_id"] in self.active():
                return {"v": 1, "ok": True, "state": "paired" if pair["published"] else "confirming"}
            if not attempt or self.gate.now() >= attempt["expires"]:
                raise av.Refused("expired")
            return {"v": 1, "ok": True, "state": "claimed" if attempt["claim"] else "waiting",
                    "registered": attempt["registered"], "fingerprint": attempt["fingerprint"]}

    def start(self, body):
        self.gate._keys(body, {"label", "relay", "ensure"})
        label, relay, ensure = body["label"], body["relay"], body["ensure"]
        if not isinstance(label, str) or not av.LABEL_RE.fullmatch(label) or type(ensure) is not bool:
            raise _invalid()
        if relay is not None and not isinstance(relay, str):
            raise _invalid()
        origin = wire.relay_origin(relay or (self.state["relay"] if self.state else wire.DEFAULT_RELAY))
        active = self.active()
        if self.state:
            pairs = self.state["pairs"]
            if pairs and origin != self.state["relay"]:
                raise av.Refused("bad_origin", "this host already uses another relay origin")
            if ensure:
                for pid, pair in pairs.items():
                    if not pair.get("failed") and pair["credential_id"] in active:
                        return {"v": 1, "ok": True, "state": "paired" if pair["published"] else "confirming",
                                "pair_id": pid}
        # A new start replaces any unconfirmed attempt: a closed terminal never cancels its own. Claims carry the
        # pair ID, so a phone holding the old code cannot complete the new attempt.
        if label in {key.label for key in active.values()}:
            if not ensure:
                raise av.Refused("already_enrolled", "that label is taken")
            used = {key.label for key in active.values()}
            label = next(f"phone-{n}" for n in range(1, len(used) + 2) if f"phone-{n}" not in used)
        if not self.state:
            self.set_key(ec.generate_private_key(ec.SECP256R1()))
            private = self.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption())
            self.state = {"key": canon.b64u_encode(private), "relay": origin, "seq": 0, "pairs": {}, "commands": {}}
        self.state["relay"] = origin
        self.save()
        offer = wire.pairing_offer(origin, self.spki)
        self.attempt = {"offer": offer, "label": label, "expires": self.gate.now() + wire.PAIR_LIFE,
                        "registered": False, "fingerprint": None, "claim": None, "credential": None}
        return {"v": 1, "ok": True, "state": "waiting", "pair_id": offer["pair_id"], "offer": offer,
                "expires_at": self.attempt["expires"]}

    def accept_claim(self, claim):
        attempt = self.attempt
        if not attempt or attempt["claim"] or self.gate.now() >= attempt["expires"]:
            return
        try:
            new, fingerprint = wire.read_claim(attempt["offer"], claim)
        except (ValueError, av.Refused, TypeError):
            return
        attempt.update(claim=claim, fingerprint=fingerprint, credential=new)

    def confirm(self, attempt, fingerprint):
        if not attempt or self.gate.now() >= attempt["expires"]:
            raise av.Refused("expired")
        if (not isinstance(fingerprint, str) or not av.HEX64_RE.fullmatch(fingerprint)
                or not attempt["fingerprint"] or not secrets.compare_digest(fingerprint, attempt["fingerprint"])):
            raise av.Refused("key_mismatch", "the app fingerprint does not match")
        pid, claim, new = attempt["offer"]["pair_id"], attempt["claim"], attempt["credential"]
        executor = self.gate.ex
        with executor.state.locked():
            now = self.gate.now()
            if now >= attempt["expires"]:
                raise av.Refused("expired")
            active = self.active()
            if any(not pair.get("failed") and pair["credential_id"] in active and pair["device_id"] == claim["device_id"]
                   for pair in self.state["pairs"].values()):
                raise av.Refused("already_enrolled", "this phone is already paired")
            payload = dict(pair_id=pid, device_id=claim["device_id"], state="paired")
            event = self.event(payload, at=now)
            self.state["pairs"][pid] = dict(device_id=claim["device_id"], transport_spki=claim["transport_spki"],
                                            credential_id=new.id, event=event, published=False, revoked=False)
            self.save()  # persist routing and event first; it cannot be sent until the local key exists
            undo = None
            try:
                try:
                    before = av.read_checked(executor.p.approvers, executor.owner, av.APPROVERS_MAX)
                except av.FileCheck as error:
                    if not error.missing:
                        raise
                else:
                    undo = f"{executor.p.approvers}.before-{time.time_ns()}"
                    enroll.atomic_json(undo, canon.parse_canonical(before), 0o644)
                enroll.add_credential(executor.p.approvers, new, attempt["label"], now, enrolled_by="mobile")
            except (enroll.EnrollRefused, av.FileCheck, OSError):
                del self.state["pairs"][pid]
                self.save()
                raise
        self.attempt = None
        self.gate.ev("mobile_enrolled", credential_label=attempt["label"])
        return {"v": 1, "ok": True, "state": "confirming", "credential_id": new.id, "undo": undo}

    def revoke(self, pair, *, allow_last=False):
        executor = self.gate.ex
        cid = pair["credential_id"]
        with executor.state.locked() as lock:
            keys = self.active()
            if cid not in keys:
                raise av.Refused("revoked")
            if not allow_last and len(keys) == 1:
                raise av.Refused("last_credential")
            doc = executor.state.read("revoked.json")
            doc["revoked"].append({"credential_id": cid, "at": self.gate.now(), "by": "mobile", "record_nonce": None})
            executor.state.write(lock, "revoked.json", doc)
            enroll.remove_credential(executor.p.approvers, cid, allow_last=allow_last)
        self.gate.ev("mobile_revoked", credential_label=keys[cid].label)
        return {"v": 1, "ok": True, "state": "revoked"}

    def event(self, data, *, request=None, command_id=None, at=None):
        self.state["seq"] += 1
        return wire.sign_jws(self.key, dict(v=1, kind="event", host_id=self.host_id, request=request,
                                           command_id=command_id, seq=self.state["seq"],
                                           at=self.gate.now() if at is None else at, data=data))

    def task(self, identity, method, path, body=None):
        raw = b"" if body is None else canon.canonical(body)
        token = str(uuid4())
        self.outstanding = (token, identity)
        return {"v": 1, "ok": True, "task": dict(id=token, method=method, url=self.state["relay"] + path,
                authorization=wire.authorization(self.key, "host", self.host_id, method, path, raw, self.gate.now()),
                body_b64u=canon.b64u_encode(raw))}

    def next(self, body):
        self.gate._keys(body, set())
        with self.gate.lock:
            now = self.gate.now()
            attempt = self.attempt
            if attempt and now >= attempt["expires"]:
                self.attempt = attempt = None
            if not self.state or not (attempt or self.state["pairs"]):
                return {"v": 1, "ok": True, "task": None}
            if attempt and not attempt["registered"]:
                offer = attempt["offer"]
                pid = offer["pair_id"]
                return self.task(("register", pid), "POST", self.base + "/pairings",
                                 dict(pair_id=pid, code_hash=wire.b64hash(offer["code"].encode("ascii")),
                                      expires_at=attempt["expires"], spki=self.spki, label=self.gate.ex.cfg["host"]))
            active = self.active()
            have_phone = False
            for pid, pair in self.state["pairs"].items():
                cid = pair["credential_id"]
                if pair.get("failed"):
                    continue
                have_phone |= pair["published"] and cid in active
                if cid not in active and not pair["revoked"]:
                    pair["event"] = self.event(dict(pair_id=pid, device_id=pair["device_id"], state="revoked"))
                    pair.update(revoked=True, published=False)
                    self.save()
                if not pair["published"]:
                    return self.task(("pair", pid), "PUT", f"{self.base}/pairings/{pid}", {"host_jws": pair["event"]})
            if self.poll_due:
                self.poll_due = False
                return self.task(("inbox",), "GET", self.base + "/inbox")
            for cid, result in self.state["commands"].items():
                if not result["published"] and now - result["at"] <= RESULT_LIFE:
                    if result["event"] is None:  # a restart after reserve but before durable outcome
                        self.finish_command(cid, result, {"v": 1, "ok": False, "reason": "unknown"})
                    return self.task(("command", cid), "PUT", f"{self.base}/commands/{cid}",
                                     {"host_jws": result["event"]})
            if have_phone:
                for rid, request in self.gate.requests.items():
                    data = self.card(rid, request, now)
                    if data is None:
                        continue
                    digest = wire.b64hash(canon.canonical(data))
                    if self.cards.get(rid) == digest:
                        continue
                    token = self.event(data, request=rid)
                    self.save()  # never reuse an event sequence after a crash
                    return self.task(("card", rid, digest), "PUT", f"{self.base}/requests/{rid}", {"host_jws": token})
            self.cards = {rid: digest for rid, digest in self.cards.items() if rid in self.gate.requests}
            return self.task(("inbox",), "GET", self.base + "/inbox")

    def card(self, rid, request, now):
        state = request["state"]
        expires = request["not_after"]
        rec = request["record"]
        if request["kind"] == "touch" and request["tier"] == "window":
            return None  # the existing Window request is the signable card
        if expires + RESULT_LIFE < now or (expires <= now and rid not in self.cards):
            return None
        record = None
        if state in ("posted", "begun"):
            if expires <= now:
                state = "expired"
            else:
                state = "posted"
                if rec and rec["not_after"] > now:
                    record = canon.b64u_encode(canon.canonical(rec))
                    expires = min(expires, rec["not_after"])
        state = {"done": "ok", "using": "used"}.get(state, state)
        return dict(state=state, expires_at=expires, card=self.gate._review(rid, request), record_b64u=record,
                    reason=request["result"] if state == "refused" else None)

    def receive(self, body):
        self.gate._keys(body, {"id", "status", "response"})
        with self.gate.lock:
            if not self.outstanding or body["id"] != self.outstanding[0]:
                raise _invalid()
            _, (kind, *args) = self.outstanding
            self.outstanding = None
            response = body["response"]
            status = body["status"]
            ok = status == 200 and isinstance(response, dict)
            if kind == "register" and ok and self.attempt and response.get("pair_id") == args[0]:
                if self.attempt["offer"]["pair_id"] == args[0]:
                    self.attempt["registered"] = True
            elif kind == "inbox" and ok:
                claims, deliveries = response.get("claims"), response.get("deliveries")
                if isinstance(claims, list) and isinstance(deliveries, list):
                    for claim in claims:
                        self.accept_claim(claim)
                    for delivery in deliveries:
                        self.receive_command(delivery)
            elif kind == "pair":
                pair = self.state["pairs"][args[0]]
                if ok and response.get("ok") is True:
                    pair["published"] = True
                    if not pair["revoked"]:
                        self.state["onboarded"] = True
                    self.save()
                elif status in (404, 410):
                    if not pair["revoked"] and pair["credential_id"] in self.active():
                        self.revoke(pair, allow_last=True)  # the failed confirmation was never usable
                    pair["failed"] = True
                    self.save()
            elif kind == "command" and (status in (404, 410) or (ok and response.get("ok") is True)):
                self.state["commands"][args[0]]["published"] = True
                self.save()
            elif kind == "card" and ok and response.get("ok") is True:
                self.cards[args[0]] = args[1]
            if kind != "inbox":
                self.poll_due = True
            return {"v": 1, "ok": True}

    def receive_command(self, delivery):
        try:
            path = self.base + "/commands"
            if not isinstance(delivery, dict) or delivery.get("path") != path:
                return
            data = canon.b64u_decode(delivery["body_b64u"])
            if len(data) > 4096:
                return
            signed, message, signature = wire.command_jws(delivery["authorization"])
            if signed["path"] != path or signed["method"] != "POST" or signed["body_sha256"] != wire.b64hash(data):
                return
            command = canon.parse(data)
            if not isinstance(command, dict) or command.keys() != {"command_id", "op", "body"}:
                return
            cid, op, body = command["command_id"], command["op"], command["body"]
            if (not isinstance(cid, str) or not wire.UUID.fullmatch(cid)
                    or not isinstance(op, str) or not isinstance(body, dict)):
                return
        except (TypeError, KeyError, ValueError):
            return
        device = signed["actor_id"]
        commands = self.state["commands"]
        prior = commands.get(cid)
        now = self.gate.now()
        pairs = self.state["pairs"]
        if prior:
            if prior["device_id"] != device or prior["digest"] != signed["body_sha256"]:
                return
            pid = prior["pair_id"]
            pairing = pairs[pid]
        else:
            if not now - wire.AUTH_LIFE <= signed["iat"] <= now + wire.AUTH_LIFE:
                return
            active = self.active()
            eligible = next(((pid, pair) for pid, pair in pairs.items() if pair["device_id"] == device
                             and not pair.get("failed") and pair["published"] and pair["credential_id"] in active), None)
            if not eligible:
                return
            pid, pairing = eligible
        try:
            av.verify_signature(av.ALG_ES256, wire.spki(pairing["transport_spki"]), message, signature)
        except av.Refused:
            return
        if prior:
            if prior["event"] and prior["published"]:
                prior["published"] = False  # retransmit the same result, never redispatch
                self.save()
            return
        now = self.gate.now()
        if not now - wire.AUTH_LIFE <= signed["iat"] <= now + wire.AUTH_LIFE:
            return
        for old in [i for i, r in commands.items() if now - r["at"] > RESULT_LIFE or
                    (len(commands) >= COMMAND_LIMIT and r["published"] and now - r["at"] > 2 * wire.AUTH_LIFE)]:
            del commands[old]
        if len(commands) >= COMMAND_LIMIT:
            return
        request = body.get("request")
        request = request if isinstance(request, str) and av.REQUEST_RE.fullmatch(request) else None
        reserved = dict(device_id=device, pair_id=pid, digest=signed["body_sha256"], at=now, request=request,
                        event=None, published=False)
        commands[cid] = reserved
        try:
            self.save()  # reserve before handing power to the existing gate
        except (OSError, enroll.EnrollRefused):
            del commands[cid]
            raise
        result = self.gate.mobile_dispatch(pid, pairing, op, body)
        self.finish_command(cid, reserved, result)

    def finish_command(self, cid, reserved, result):
        request = reserved["request"] or result.get("request")
        reserved["event"] = self.event({"result": result}, request=request, command_id=cid)
        try:
            self.save()
        except (OSError, enroll.EnrollRefused):
            reserved["event"] = None  # do not acknowledge an outcome we could not persist
            raise
