#!/usr/bin/env python3
"""A job's (or the operator's) door to the framework's alert path, <prefix>-alert (framework alert/sender.py).

<prefix>-alert is a root service with its own alert sender (the journal, or a sealed Telegram bot), listening on
/run/<prefix>-alert/alert.sock (0666; it records the sender's uid with SO_PEERCRED and shows it in every message). A
caller sends ONE JSON line and reads one JSON line back. The service keeps only these fields, each checked, and drops
everything else:

  kind       "job-failed" | "probe-failed" | "check" | "gateway"
  unit       a unit name ending in .service or .timer
  exit_code  an int
  counts     up to 10 {name: int} (names: lower case, digits, underscore)

No free text reaches the operator: the message is a fixed template ("[<host>] job-failed x.service exit=1
from=<user>(<uid>)"). Where it goes is the service's own config (/etc/<prefix>/alert.json), not the caller's.
The service rate-limits (3 per unit per 10 minutes, 20 overall) and drops an identical alert within 15 minutes.

  send(kind, unit=None, exit_code=None, counts=None) -> dict   the service's answer; raises Unavailable
  CLI: alert.py KIND [UNIT] [--exit N] [--count NAME=N ...]    exit 0 when sent or deliberately suppressed

Runs once, never retried. Standard library only.
"""
import json
import os
import re
import socket
import sys

if __package__ in (None, ""):   # run as a script: python3 -I <client>/item17_client/alert.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from item17_client import _stamp, env_name  # noqa: E402

SOCKET = os.environ.get(env_name("ALERT_SOCKET")) or f"/run/{_stamp.PREFIX}-alert/alert.sock"
KINDS = ("job-failed", "probe-failed", "check", "gateway")
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\\@-]{0,200}\.(service|timer)$")   # the service's own rule
COUNT_RE = re.compile(r"^[a-z][a-z0-9_]{0,30}$")


class Unavailable(Exception):
    """The alert socket is missing or did not answer. Nothing was sent."""


def message(kind, unit=None, exit_code=None, counts=None):
    """The JSON object for one alert, checked the way the service checks it (so a bad call fails here, loudly)."""
    if kind not in KINDS:
        raise ValueError(f"alert: unknown kind {kind!r}")
    msg = {"kind": kind}
    if unit is not None:
        if not isinstance(unit, str) or not UNIT_RE.fullmatch(unit):
            raise ValueError("alert: unit must be a unit name ending in .service or .timer")
        msg["unit"] = unit
    elif kind == "job-failed":
        raise ValueError("alert: job-failed needs a unit")
    if exit_code is not None:
        if not isinstance(exit_code, int) or isinstance(exit_code, bool) or not -1 <= exit_code <= 65535:
            raise ValueError("alert: exit_code must be an int from -1 to 65535")
        msg["exit_code"] = exit_code
    if counts:
        clean = {}
        for k, v in counts.items():
            if not (isinstance(k, str) and COUNT_RE.fullmatch(k)) or not isinstance(v, int) or isinstance(v, bool):
                raise ValueError(f"alert: bad count {k!r}")
            clean[k] = v
        if len(clean) > 10:
            raise ValueError("alert: at most 10 counts")
        msg["counts"] = clean
    return msg


def send(kind, unit=None, exit_code=None, counts=None, sock=None, timeout=10):
    """Send one alert and return the service's answer: {"ok": true, "sent": true, ...} when Telegram took it,
    {"ok": true, "sent": false, "reason": ...} when the service's rate limit or dedupe dropped it on purpose,
    {"ok": false, "error": ...} when it refused it or Telegram failed."""
    body = json.dumps(message(kind, unit, exit_code, counts)).encode() + b"\n"
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(timeout)
    try:
        try:
            c.connect(sock or SOCKET)
            c.sendall(body)
            line = c.makefile("rb").readline()
        except OSError as e:
            raise Unavailable(f"the alert service did not answer ({type(e).__name__})") from None
    finally:
        c.close()
    try:
        out = json.loads(line or b"{}")
    except ValueError:
        raise Unavailable("the alert service answered something that is not JSON") from None
    return out if isinstance(out, dict) else {}


def main(argv):
    a = list(argv)
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if a else 2
    kind, a = a[0], a[1:]
    unit = a.pop(0) if a and not a[0].startswith("--") else None
    exit_code, counts = None, {}
    while a:
        flag = a.pop(0)
        if flag == "--exit" and a:
            exit_code = int(a.pop(0))
        elif flag == "--count" and a and "=" in a[0]:
            k, v = a.pop(0).split("=", 1)
            counts[k] = int(v)
        else:
            print(f"alert: unknown argument {flag!r}", file=sys.stderr)
            return 2
    try:
        out = send(kind, unit, exit_code, counts or None)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    except Unavailable as e:
        print(f"alert: {e}; nothing was sent", file=sys.stderr)
        return 1
    print(json.dumps(out))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
