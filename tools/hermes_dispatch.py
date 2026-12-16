"""Unprivileged Trailcam client for an Item 17 named Hermes role."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlencode

from websockets.asyncio.client import unix_connect
from websockets.exceptions import WebSocketException

MAX_RPC = 256 * 1024


def encode_call(method, serial, params):
    frame = json.dumps({"jsonrpc": "2.0", "id": serial, "method": method, "params": params},
                       ensure_ascii=False, separators=(",", ":"))
    if len(frame.encode("utf-8")) > MAX_RPC:
        raise ValueError("request exceeds the dispatch frame limit")
    return frame


async def dispatch(socket, role, args, emit):
    uri = "ws://localhost/api/ws?" + urlencode({"profile": role})
    async with unix_connect(socket, uri=uri, proxy=None, open_timeout=3, close_timeout=1,
                            max_size=2 * 1024 * 1024) as ws:
        serial = 0

        async def call(method, **params):
            nonlocal serial
            serial += 1
            await ws.send(encode_call(method, serial, params))
            while True:
                reply = json.loads(await ws.recv())
                if reply.get("id") == serial:
                    if "error" in reply:
                        raise ValueError(f"{method} refused ({reply['error'].get('code')})")
                    return reply["result"]

        async with asyncio.timeout(args.timeout):
            if args.create:
                sid = (await call("session.create", request_id=args.create))["session_id"]
            else:
                sid = args.session
                await call("session.resume", session_id=sid)
            emit({"phase": "session", "role": role, "session_id": sid})
            admission = args.admission
            if args.submission:
                receipt = await call("prompt.submit", session_id=sid, submission_id=args.submission, text=args.text)
                admission = receipt["admission_id"]
                emit({"phase": "admission", "session_id": sid, "submission_id": args.submission,
                      "admission_id": admission, "status": receipt["status"]})
                if not args.wait:
                    return 0
            if not admission:
                return 0
            while True:
                receipt = await call("prompt.receipt", session_id=sid, admission_id=admission)
                status = receipt["status"]
                if status not in ("queued", "started"):
                    emit({"phase": "settlement", "session_id": sid, "admission_id": admission,
                          "status": status, "outcome": receipt.get("outcome"),
                          **({"result": receipt["result"]} if "result" in receipt else {})})
                    return 0 if status == "terminal" and receipt.get("outcome") == "completed" else 1
                await asyncio.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", help="installed Item 17 site prefix")
    parser.add_argument("job_class")
    parser.add_argument("role", help="manifest's named Hermes profile")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--create", metavar="REQUEST_ID")
    target.add_argument("--session", metavar="SESSION_ID")
    turn = parser.add_mutually_exclusive_group()
    turn.add_argument("--submission", metavar="SUBMISSION_ID", help="read prompt text on stdin")
    turn.add_argument("--admission", metavar="ADMISSION_ID", help="wait for an existing admission")
    parser.add_argument("--wait", action="store_true", help="wait after submitting; otherwise exit after admission")
    parser.add_argument("--timeout", type=int, default=120, metavar="SECONDS")
    args = parser.parse_args()
    for name in (args.prefix, args.job_class, args.role):
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name):
            parser.error("prefix, class and role must be single names")
    if args.role == "default" or args.timeout < 1 or os.geteuid() == 0:
        parser.error("use a named role, positive timeout and unprivileged Unix identity")
    if (args.admission and not args.session) or (args.wait and not args.submission):
        parser.error("--admission needs --session; --wait needs --submission")
    if args.submission:
        args.text = sys.stdin.read(MAX_RPC + 1)
        if not args.text.strip() or len(args.text) > MAX_RPC:
            parser.error("prompt must be nonempty and fit within the dispatch frame limit")
    socket = Path(f"/run/{args.prefix}-job-{args.job_class}/dispatch.sock")
    try:
        return asyncio.run(dispatch(socket, args.role, args, lambda row: print(json.dumps(row), flush=True)))
    except TimeoutError:
        print("Hermes dispatch timed out; completion is unconfirmed. Retain your IDs.", file=sys.stderr)
    except (OSError, WebSocketException, KeyError, ValueError) as exc:
        print(f"Hermes dispatch failed ({type(exc).__name__}); completion is unconfirmed.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
