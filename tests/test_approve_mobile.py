"""The relay only transports: real P-256 proofs, real host state and the existing gate/executor."""

import hashlib
import os
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from common import approve_canon as canon, approve_enroll as enroll, approve_mobile as wire
from tests import test_approve_gate as fixture

ORIGIN = "https://relay.example.invalid"


def key():
    return ec.generate_private_key(ec.SECP256R1())


def encoded(key):
    return canon.b64u_encode(key.public_key().public_bytes(serialization.Encoding.DER,
                                                            serialization.PublicFormat.SubjectPublicKeyInfo))


def digest(data):
    return hashlib.sha256(data).digest()


def sign(key, message):
    return canon.b64u_encode(key.sign(message, ec.ECDSA(hashes.SHA256())))


class Mobile(fixture.Base):
    mobile_uid = 20004

    def setUp(self):
        super().setUp()
        for path in (Path(self.w.root) / "etc", Path(self.w.ex.p.approvers).parents[1],
                     Path(self.w.root) / "var", Path(self.w.root) / "var/lib",
                     Path(self.w.ex.p.state).parent):
            path.chmod(0o755)
        self.enterContext(patch.multiple(enroll, OWNER_UID=os.geteuid(), OWNER_GID=os.getegid()))
        self.transport = key()
        self.approval = key()
        self.device_id = digest(canon.b64u_decode(encoded(self.transport))).hex()
        self.credential_id = canon.b64u_encode(digest(canon.b64u_decode(encoded(self.approval))))
        self.outbox = []

    def call(self, op, body=None, uid=None):
        return self.op(f"mobile/{op}", body, uid=self.mobile_uid if uid is None else uid)

    def offer(self, label="new-phone"):
        return self.ok(self.call("start", {"label": label, "relay": ORIGIN, "ensure": False}, uid=0))

    def task(self):
        return self.ok(self.call("next"))["task"]

    def receipt(self, task, response, status=200):
        self.ok(self.call("receive", {"id": task["id"], "status": status, "response": response}))

    def inbox(self, *, claims=(), deliveries=()):
        for _ in range(20):
            task = self.task()
            if task["method"] == "GET":
                self.receipt(task, {"claims": list(claims), "deliveries": list(deliveries)})
                return
            self.publish(task)
        self.fail("the relay did not poll the inbox")

    def publish(self, task):
        data = canon.parse(canon.b64u_decode(task["body_b64u"]))
        if task["method"] == "PUT":
            protected, payload, sig = data["host_jws"].split(".")
            rs = canon.b64u_decode(sig)
            pub = serialization.load_der_public_key(canon.b64u_decode(self.current["host_spki"]))
            pub.verify(utils.encode_dss_signature(int.from_bytes(rs[:32], "big"), int.from_bytes(rs[32:], "big")),
                       f"{protected}.{payload}".encode(), ec.ECDSA(hashes.SHA256()))
            event = canon.parse(canon.b64u_decode(payload))
            self.assertEqual(self.current["host_id"], event["host_id"])
            self.outbox.append((task["url"], event, data["host_jws"]))
            self.receipt(task, {"ok": True})
        else:
            self.receipt(task, {"pair_id": data["pair_id"]})

    def claim(self, offer, *, other_code=None):
        token = other_code or offer["code"]
        challenge = digest(b"item17-approve-enroll/v1\n" + token.encode("ascii"))
        return dict(pair_id=offer["pair_id"], device_id=self.device_id, transport_spki=encoded(self.transport),
                    approval_spki=encoded(self.approval), enrollment_signature=sign(self.approval, challenge))

    def paired(self):
        self.current = offer = self.offer()["offer"]
        self.inbox(claims=[self.claim(offer)])
        body = {"pair_id": offer["pair_id"]}
        status = self.ok(self.call("status", body, uid=0))
        self.assertEqual(status["state"], "claimed")
        self.assertFalse(self.ok(self.call("paired", uid=fixture.OPERATOR))["paired"])
        self.ok(self.call("confirm", {**body, "fingerprint": status["fingerprint"]}, uid=0))
        self.assertFalse(self.ok(self.call("paired", uid=fixture.OPERATOR))["paired"])
        self.inbox()
        self.assertTrue(self.ok(self.call("paired", uid=fixture.OPERATOR))["paired"])
        self.assertEqual(self.outbox[0][1]["data"], {**body, "state": "paired", "device_id": self.device_id})
        return offer

    def delivery(self, op, body, *, signer=None, at=None, host=None, command_id=None):
        raw = canon.canonical({"command_id": command_id or str(uuid4()), "op": op, "body": body})
        path = f"/v1/hosts/{self.current['host_id']}/commands"
        target = path if host is None else f"/v1/hosts/{host}/commands"
        auth = wire.authorization(signer or self.transport, "device", self.device_id, "POST", target, raw,
                                  self.w.now if at is None else at)
        return dict(path=path, delivery_id=str(uuid4()), authorization=auth, body_b64u=canon.b64u_encode(raw))

    def send(self, op, body):
        delivery = self.delivery(op, body)
        self.inbox(deliveries=[delivery])
        task = self.task()
        self.assertIn("/commands/", task["url"])
        self.publish(task)
        return self.outbox[-1][1]["data"]["result"], delivery

    def proof(self, record, *, deny=False, signer=None):
        prefix = b"item17-deny/v1\n" if deny else b"item17-approve/v2\n"
        return {"kind": "mobile", "credential_id": self.credential_id,
                "signature": sign(signer or self.approval, digest(prefix + canon.b64u_decode(record)))}

    def test_qr_matches_signup_but_code_is_never_sent_by_host(self):
        start = self.offer()
        offer = canon.parse(canon.canonical(start["offer"]))
        self.assertEqual((offer["v"], offer["kind"], offer["relay"]), (1, "item17-pair", ORIGIN))
        self.assertEqual(len(canon.b64u_decode(offer["code"])), 16)
        self.assertEqual(offer["host_id"], digest(canon.b64u_decode(offer["host_spki"])).hex())
        self.assertRegex(offer["pair_id"], wire.UUID)
        task = self.task()
        self.assertEqual(task["url"], f"{ORIGIN}/v1/hosts/{offer['host_id']}/pairings")
        posted = canon.parse(canon.b64u_decode(task["body_b64u"]))
        self.assertNotIn("code", posted)
        self.assertEqual(posted["code_hash"], canon.b64u_encode(digest(offer["code"].encode("ascii"))))
        self.assertEqual((posted["pair_id"], posted["spki"], posted["expires_at"]),
                         (offer["pair_id"], offer["host_spki"], self.w.now + 600))

    def test_unmatched_or_expired_claim_cannot_enroll_any_key(self):
        offer = self.offer()["offer"]
        args = {"pair_id": offer["pair_id"]}
        code = canon.b64u_decode(offer["code"])
        wrong_code = canon.b64u_encode(bytes([code[0] ^ 1]) + code[1:])
        self.inbox(claims=[self.claim(offer, other_code=wrong_code)])
        self.assertEqual(self.ok(self.call("status", args, uid=0))["state"], "waiting")
        self.inbox(claims=[self.claim(offer)])
        fingerprint = self.ok(self.call("status", args, uid=0))["fingerprint"]
        mismatched = ("1" if fingerprint[0] == "0" else "0") + fingerprint[1:]
        self.refused("key_mismatch", self.call("confirm", {**args, "fingerprint": mismatched}, uid=0))
        self.w.now += 600
        self.refused("expired", self.call("confirm", {**args, "fingerprint": fingerprint}, uid=0))
        self.assertNotIn(self.credential_id, self.w.ex._approvers())
        self.assertFalse(self.ok(self.call("paired", uid=fixture.OPERATOR))["paired"])

    def test_mobile_approves_touch_and_replay_cannot_dispatch_twice(self):
        self.paired()
        request = self.ok(self.door(fixture.decide_msg("reports-create")))["request"]
        self.inbox()
        posted = [event["data"] for _, event, _ in self.outbox if event["request"] == request]
        self.assertEqual(posted[0]["state"], "posted")
        self.assertIsNone(posted[0]["record_b64u"])
        begin, _ = self.send("begin", {"request": request})
        record = begin["record_b64u"]
        self.inbox()
        self.publish(self.task())
        posted = [event["data"] for _, event, _ in self.outbox if event["request"] == request and not event["command_id"]]
        self.assertEqual(posted[-1]["record_b64u"], record)
        self.assertEqual(posted[-1]["expires_at"], self.w.now + 300)
        decision = {"request": request, "proof": self.proof(record)}
        self.refused("not_eligible", self.op("finish", {"request": request, "mobile": decision["proof"]}, uid=0))
        result, delivery = self.send("approve", decision)
        self.assertEqual(result["state"], "sending")
        signed_result = self.outbox[-1][2]
        self.assertEqual(self.state(request), "done")
        self.assertEqual(self.g._grant(request)["proof"], "mobile")
        nonces = self.w.state("used_nonces.json")
        self.assertEqual(len(nonces["nonces"]), 1)
        self.assertNotIn(self.credential_id, self.w.state("counters.json")["credentials"])
        self.g = self.gate()  # durable deduplication survives a service restart
        self.w.now += 61
        self.inbox(deliveries=[delivery])
        self.publish(self.task())
        self.assertEqual(self.outbox[-1][2], signed_result)
        self.assertEqual(nonces, self.w.state("used_nonces.json"))

    def test_rejects_wrong_host_transport_expiry_and_altered_decision(self):
        self.paired()
        rid = self.ok(self.door(fixture.decide_msg("reports-create")))["request"]
        command = {"request": rid}
        self.inbox(deliveries=[self.delivery("begin", command, signer=key()),
                               self.delivery("begin", command, host="0" * 64),
                               self.delivery("begin", command, at=self.w.now - 61)])
        self.assertEqual(self.state(rid), "posted")
        begun, _ = self.send("begin", command)
        record = begun["record_b64u"]
        for proof in (self.proof(record), self.proof(record, deny=True, signer=key())):
            result, _ = self.send("deny", {**command, "proof": proof})
            self.refused("bad_signature", result)
            self.assertEqual(self.state(rid), "begun")
        self.w.now += 300
        result, _ = self.send("deny", {**command, "proof": self.proof(record, deny=True)})
        self.refused("expired", result)
        self.assertIsNone(self.g._grant(rid))
        refreshed, _ = self.send("begin", command)
        result, _ = self.send("deny", {**command, "proof": self.proof(refreshed["record_b64u"], deny=True)})
        self.assertEqual(result["state"], "refused")
        self.assertEqual(self.state(rid), "refused")
        self.assertIsNone(self.g._grant(rid))

    def test_first_phone_cannot_unpair_without_another_key(self):
        Path(self.w.ex.p.approvers).unlink()
        offer = self.paired()
        result, _ = self.send("unpair", {"pair_id": offer["pair_id"]})
        self.refused("last_credential", result)
        self.assertIn(self.credential_id, self.w.ex._approvers())

    def test_revocation_stops_phone_before_worker_acknowledges(self):
        offer = self.paired()
        rid = self.ok(self.door(fixture.decide_msg("reports-create")))["request"]
        command = {"request": rid}
        begun, _ = self.send("begin", command)
        self.inbox(deliveries=[self.delivery("unpair", {"pair_id": offer["pair_id"]}),
                               self.delivery("approve", {**command, "proof": self.proof(begun["record_b64u"])})])
        self.assertNotIn(self.credential_id, self.w.ex._approvers())
        self.assertIn(self.credential_id, {r["credential_id"] for r in self.w.state("revoked.json")["revoked"]})
        self.assertEqual(self.state(rid), "begun")
        self.assertIsNone(self.g._grant(rid))
        self.publish(self.task())
        self.assertEqual(self.outbox[-1][1]["data"]["state"], "revoked")
