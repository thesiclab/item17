# SPDX-License-Identifier: Apache-2.0
"""Sign one local approval at a time with a presence-only desk credential."""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import sys
import time

if __name__ == "__main__":  # the installed entry point runs with python3 -I
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import approve_canon as canon  # noqa: E402
from common import approve_desk as desk  # noqa: E402
from common import config, paths  # noqa: E402
from common.log import Log  # noqa: E402

REPLY_MAX = 1 << 20
PEER_CREDENTIALS = struct.Struct("3i")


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

    rid = oldest["request"]
    begun = client.call("begin", request=rid)
    if begun.get("ok") is not True:
        return
    if oldest["kind"] == "sas-on":
        log.event("asking", request=rid, reason="sas_on")
    for device in devices:
        try:
            proof = desk.desk_proof(begun["record_b64u"], rp_id, "https://" + rp_id, creds, key_path,
                                    device=device, run=run)
        except desk.DeskError as e:
            if e.reason == "no_credential":
                continue
            if e.reason != "timeout":
                raise
            return
        # Cancellation or replacement while fido2-assert is waiting is resolved by F4.
        # Never attach this proof to another request or retry the finish.
        result = client.call("finish", request=rid, desk=proof)
        if result.get("ok") is not True:
            log.event("desk_finish_refused", request=rid, reason=result.get("reason"))
        return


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
    key_path = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "desk_key")
    log = Log(f"{site.prefix}-approve-touch")
    client = Client(paths.APPROVE_SOCKET)
    while True:
        try:
            touch_once(client, rp_id, key_path, log)
        except desk.DeskError as e:
            log.event("desk_touch_failed", reason=e.reason)
        except (OSError, ValueError) as e:
            log.event("approval_socket_failed", error=type(e).__name__)
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main())
