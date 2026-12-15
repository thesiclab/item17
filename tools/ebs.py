"""The operator's command for the AWS login adapter `aws-ebs` (adapt/aws_ebs.py): one fixed verb per call, through the
adapter's Unix socket (the adapter checks the caller's uid with SO_PEERCRED). It holds no credential and reads none.

  ebs volumes                     the listed volumes and hosts
  ebs describe <volume>           size, type, IOPS, throughput, state, attachments
  ebs status <volume>             modifications, the adapter's snapshots, windows, whether a grow is allowed now
  ebs snapshot <volume> --yes     one snapshot, tagged with the site config's tags
  ebs grow <volume> <GiB> --yes   size only, larger only, at most the volume's cap
  ebs df <host>                   the host's filesystem size, used and free bytes
  ebs resize <host> --yes         grow the host's filesystem to the device (after the modification is optimizing)
  ebs resize <host> --yes --adopt-modification <id>
                                  the same for a completed grow to the cap that the adapter has no record of (its
                                  record was lost): only on the operator's explicit decision; the id is the one
                                  `ebs status` shows; logged

Exit status: 0 done, 1 refused or failed (the adapter's reason is printed), 2 usage.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import config, paths  # noqa: E402

ROUTE = "aws-ebs"


def default_socket(s: config.Site) -> str:
    """The selected site's adapter door, or its explicit environment override."""
    return (os.environ.get(f"{s.env_prefix}_AWS_EBS_SOCKET") or os.environ.get("AWS_EBS_SOCKET")
            or paths.table(s)["AWS_EBS_SOCKET"])


WRITES = {"snapshot", "grow", "resize"}


# The adapter's longest answer: host_resize = AWS reads (a session up to 60 s, two calls up to 30 s each), df 60 s,
# resize2fs 1800 s, df 60 s. The command waits longer than that, so it never reports a write as failed while the
# adapter is still working on it.
CALL_TIMEOUT_S = 2400.0


def call(sock_path: str, verb: str, args: dict, timeout: float = CALL_TIMEOUT_S) -> tuple[int, dict]:
    body = json.dumps(args).encode()
    req = (f"POST /{ROUTE}/{verb} HTTP/1.1\r\nHost: adapter\r\nContent-Type: application/json\r\n"
           f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        try:
            s.sendall(req)
        except (BrokenPipeError, ConnectionResetError):
            pass   # the adapter answered and closed before reading (a refused uid): its answer is still queued
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except ConnectionResetError:
                if chunks:
                    break   # the adapter closed with our request unread: its answer came first
                raise
            if not b:
                break
            chunks.append(b)
    finally:
        s.close()
    raw = b"".join(chunks)
    head, _, payload = raw.partition(b"\r\n\r\n")
    try:
        status = int(head.split(b" ", 2)[1])
        out = json.loads(payload or b"{}")
    except (IndexError, ValueError):
        return 502, {"error": "the adapter's answer was not understood"}
    if not isinstance(out, dict):
        return 502, {"error": "the adapter's answer was not understood"}
    return status, out


def build(argv) -> tuple[str, dict, argparse.Namespace]:
    ap = argparse.ArgumentParser(prog="ebs", description="Fixed EBS verbs through the aws-ebs adapter.")
    ap.add_argument("--site", help="site.toml used for the default socket")
    ap.add_argument("--socket", help="adapter socket (default: <PREFIX>_AWS_EBS_SOCKET, then AWS_EBS_SOCKET, "
                                   "then the site's adapter door)")
    ap.add_argument("--json", action="store_true", help="print the adapter's answer as JSON only")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("volumes")
    for c in ("describe", "status"):
        sub.add_parser(c).add_argument("volume")
    p = sub.add_parser("snapshot")
    p.add_argument("volume")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("grow")
    p.add_argument("volume")
    p.add_argument("size_gib", type=int)
    p.add_argument("--yes", action="store_true")
    sub.add_parser("df").add_argument("host")
    p = sub.add_parser("resize")
    p.add_argument("host")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--adopt-modification", dest="adopt", default=None, metavar="ID",
                   help="resize after a completed grow to the cap that the adapter has no record of (see docs)")
    a = ap.parse_args(argv)
    if a.socket is None:
        try:
            a.socket = default_socket(config.load(a.site) if a.site else config.site())
        except config.SiteError as e:
            if not a.site and (legacy := os.environ.get("AWS_EBS_SOCKET")):
                a.socket = legacy
            else:
                ap.error(f"{e}; give --site or --socket")
    if a.cmd in WRITES and not a.yes:
        ap.error(f"{a.cmd} changes something: add --yes")
    verb, args = {
        "volumes": ("ebs_volumes", lambda: {}),
        "describe": ("ebs_describe", lambda: {"volume": a.volume}),
        "status": ("ebs_status", lambda: {"volume": a.volume}),
        "snapshot": ("ebs_snapshot", lambda: {"volume": a.volume}),
        "grow": ("ebs_grow", lambda: {"volume": a.volume, "size_gib": a.size_gib}),
        "df": ("host_df", lambda: {"host": a.host}),
        "resize": ("host_resize", lambda: {"host": a.host, **({"adopt_modification": a.adopt} if a.adopt else {})}),
    }[a.cmd]
    return verb, args(), a


def summary(verb: str, out: dict) -> str | None:
    if verb == "ebs_describe":
        return (f"{out.get('name')}: {out.get('volume_id')} {out.get('size_gib')} GiB {out.get('type')} "
                f"iops {out.get('iops')} throughput {out.get('throughput')} MiB/s, {out.get('state')}")
    if verb == "ebs_grow":
        return f"{out.get('name')}: {out.get('from_gib')} -> {out.get('to_gib')} GiB, {out.get('modification_state')}"
    if verb == "ebs_snapshot":
        return f"{out.get('name')}: snapshot {out.get('snapshot_id')} {out.get('state')}"
    if verb in ("host_df",):
        g = 1024 ** 3
        return (f"{out.get('host')}: {out.get('mount')} {out.get('size_bytes', 0) / g:.1f} GiB, "
                f"{out.get('avail_bytes', 0) / g:.1f} GiB free ({out.get('free_pct')}%), device "
                f"{out.get('device_bytes', 0) / g:.1f} GiB")
    if verb == "ebs_status":
        return ("grow allowed now" if out.get("grow_allowed_now") else
                "grow blocked: " + "; ".join(out.get("grow_blocked_by") or []))
    return None


def main(argv=None) -> int:
    verb, args, a = build(argv)
    try:
        status, out = call(a.socket, verb, args)
    except OSError as e:
        print(f"ebs: cannot reach the adapter at {a.socket}: {e.strerror or e}", file=sys.stderr)
        return 1
    if status != 200:
        print(f"ebs: {verb} refused ({status}): {out.get('error')}", file=sys.stderr)
        return 1
    if not a.json:
        line = summary(verb, out)
        if line:
            print(line)
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
