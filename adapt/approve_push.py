# SPDX-License-Identifier: Apache-2.0
"""Phone alerts: one Web Push to each opted-in phone when something new waits (docs/approve.md, Phone alerts).

Runs as its own system user (`<prefix>-approve-push`). The approval service answers that user two operations only:
`push/poll` (the waiting request ids and the subscriptions) and `push/off` (drop a phone the push service calls gone).
It cannot begin, sign, finish or cancel anything.

A push has no body: nothing about a request reaches the push service. The phone's service worker asks the approval page
what waits. A burst gives one push, and a phone gets at most one every SLOT_S. A push that the service refused, or that
never left because the connection failed, is tried again after RETRY_S while the request still waits, and never holds up
the other phones. One that was sent but got no answer counts as told: it may have rung. What each phone was told is kept
in $RUNTIME_DIRECTORY, so a restart does not ring again.

Its one secret is the VAPID key (RFC 8292), $CREDENTIALS_DIRECTORY/vapid-key; neither it nor a token is ever logged.

  approve_push.py           the service
  approve_push.py --check   ask the approval service once, as this user; sends nothing
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import time
from urllib.parse import urlsplit

if __name__ == "__main__":  # the installed entry point runs with python3 -I
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import jwt  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

from adapt.approve_touch import Client  # noqa: E402
from common import approve_canon as canon  # noqa: E402
from common import paths  # noqa: E402
from common.log import Log  # noqa: E402

CONTACT = "mailto:approvals@example.invalid"
JWT_LIFE_S = 43200             # RFC 8292 allows up to 24 h
JWT_RENEW_S = 3600             # a new token this long before the old one ends
TTL_S = 7200                   # how long the push service keeps trying a phone that is offline
LOOP_S = 2.0
COALESCE_S = 3
SLOT_S = 20
RETRY_S = 60
SEND_TIMEOUT_S = 15
UNANSWERED = 0                 # Sender.push: sent, but no answer came back


class Sender:
    def __init__(self, client: Client, key_pem: bytes, state_path: str, log: Log, *, clock=time.time,
                 connect=http.client.HTTPSConnection):
        self.client, self.state_path, self.log, self.clock, self.connect = client, state_path, log, clock, connect
        self.key = serialization.load_pem_private_key(key_pem, None)
        self.public = canon.b64u_encode(self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
        self.token, self.token_end = "", 0
        self.seen: dict[str, float] = {}       # request -> when it was first seen waiting
        self.rest: dict[str, float] = {}       # subscription -> no push before
        try:
            with open(state_path, encoding="ascii") as f:
                self.told = {sid: set(rids) for sid, rids in json.load(f).items()}
        except FileNotFoundError:
            self.told = {}                     # subscription -> the waiting requests its phone was told about

    def authorization(self, audience: str) -> str:
        now = int(self.clock())
        if now >= self.token_end - JWT_RENEW_S:
            self.token_end = now + JWT_LIFE_S
            self.token = jwt.encode({"aud": audience, "exp": self.token_end, "sub": CONTACT}, self.key,
                                    algorithm="ES256")
        return f"vapid t={self.token}, k={self.public}"

    def push(self, endpoint: str) -> int | None:
        """The push service's status, UNANSWERED, or None when the connection failed before anything was sent."""
        url = urlsplit(endpoint)
        conn, status = self.connect(url.netloc, timeout=SEND_TIMEOUT_S), None
        try:
            conn.connect()
            status = UNANSWERED
            conn.request("POST", url.path, headers={
                "Authorization": self.authorization(f"https://{url.netloc}"), "TTL": str(TTL_S), "Urgency": "high",
                "Topic": "approval", "Content-Length": "0"})     # Topic: a newer push replaces an undelivered one
            return conn.getresponse().status
        except (OSError, http.client.HTTPException):
            return status
        finally:
            conn.close()

    def step(self) -> None:
        a = self.client.call("push/poll")
        if a.get("ok") is not True:
            raise ValueError("the approval service refused")
        now, waiting = self.clock(), set(a["waiting"])
        self.seen = {rid: self.seen.get(rid, now) for rid in waiting}
        told = {s["id"]: self.told.get(s["id"], set()) & waiting for s in a["subscriptions"]}
        gone = []
        for sub in a["subscriptions"]:
            sid, new = sub["id"], waiting - told[sub["id"]]
            if not new or now < self.rest.get(sid, 0) or now - min(self.seen[rid] for rid in new) < COALESCE_S:
                continue
            status = self.push(sub["endpoint"])
            if status in (200, 201, 202, UNANSWERED):
                told[sid], self.rest[sid] = waiting, now + SLOT_S
                self.log.event("pushed", subscription=sid, waiting=len(waiting), status=status or "no answer")
                continue
            self.rest[sid] = now + RETRY_S
            self.log.event("push_failed", subscription=sid, status=status or "no connection")
            if status in (404, 410):
                gone.append(sid)
        if told != self.told:
            self.told = told
            tmp = self.state_path + ".new"
            with open(tmp, "w", encoding="ascii") as f:
                json.dump({sid: sorted(rids) for sid, rids in told.items()}, f)
            os.replace(tmp, self.state_path)
        for sid in gone:                       # last: a failure here must not make another phone ring twice
            self.client.call("push/off", id=sid)


def main(argv: list[str]) -> int:
    log, client = Log(f"{paths.PREFIX}-approve-push"), Client(paths.APPROVE_SOCKET)
    if argv == ["--check"]:
        return 0 if client.call("push/poll").get("ok") is True else 1
    if argv:
        print("usage: approve_push.py [--check]", file=sys.stderr)
        return 2
    with open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "vapid-key"), "rb") as f:
        sender = Sender(client, f.read(), os.path.join(os.environ["RUNTIME_DIRECTORY"], "told.json"), log)
    log.event("start")
    while True:
        try:
            sender.step()
        except Exception as e:  # noqa: BLE001 - one bad turn must not end the alerts
            log.event("step_failed", error=type(e).__name__)
        time.sleep(LOOP_S)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
