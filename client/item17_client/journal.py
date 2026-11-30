"""System journal reads through the framework's journal reader, <prefix>-jread.

<prefix>-jread (root-installed, `/run/<prefix>-jread/read.sock`, framework `jread/`) answers one JSON request per
connection with journalctl's output for the units the caller's policy entry lists (`/etc/<prefix>/jread.json`, from
the class manifests; the caller is named by the kernel, SO_PEERCRED). It replaces `sg systemd-journal -c
"journalctl ..."`: sg is a setgid helper that fails under NoNewPrivileges, and it ran a shell string. No job user is
in the systemd-journal group.

read() raises JournalError when the reader is missing or refuses; callers decide what that costs them.
Stdlib only. Nothing is written.
"""
import json
import os
import socket

from item17_client import _stamp, env_name

SOCKET = os.environ.get(env_name("JREAD_SOCKET")) or f"/run/{_stamp.PREFIX}-jread/read.sock"
MAX_UNITS = 16


class JournalError(Exception):
    pass


def _ask(req, sock_path=None, timeout=110):
    """Send one request, return the body after "OK", raise JournalError on "ERR ..." or no answer."""
    path = sock_path or SOCKET
    data = b""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall(json.dumps(req).encode() + b"\n")
            s.shutdown(socket.SHUT_WR)
            while True:
                chunk = s.recv(1 << 16)
                if not chunk:
                    break
                data += chunk
    except OSError as e:
        raise JournalError(f"journal reader not reachable ({type(e).__name__})") from None
    head, _, body = data.partition(b"\n")
    if head == b"OK":
        return body.decode("utf-8", "replace")
    raise JournalError(head.decode("utf-8", "replace")[:200] or "journal reader closed without an answer")


def lifecycle(who, since="-8d", sock_path=None, timeout=110):
    """The last result of each of `who`'s systemd USER units, summarized by the journal reader from the user
    manager's own journal lines: {unit: {"last": "ok"|"failed"|"started"|"stopped",
    "at": epoch seconds}}. Needs a "lifecycle:<who>" entry in the caller's jread policy (manifest io.unit_results)."""
    body = _ask({"lifecycle": who, "since": since}, sock_path, timeout)
    try:
        d = json.loads(body)
    except ValueError:
        raise JournalError("lifecycle answer is not JSON") from None
    units = d.get("units") if isinstance(d, dict) else None
    if not isinstance(units, dict):
        raise JournalError("lifecycle answer has no units")
    return units


def read(units, since, until=None, output="cat", lines=None, sock_path=None, timeout=110):
    """journalctl output (str) for `units` (exact names, at most 16) since `since`
    (`-24h`, `-10min`, `-7d` or `YYYY-MM-DD[ HH:MM[:SS]]`). output "cat" or "json"."""
    units = list(units)
    if not 1 <= len(units) <= MAX_UNITS:
        raise JournalError("1-16 units per read")
    req = {"units": units, "since": since, "output": output}
    if until:
        req["until"] = until
    if lines:
        req["lines"] = int(lines)
    path = sock_path or SOCKET
    data = b""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall(json.dumps(req).encode() + b"\n")
            s.shutdown(socket.SHUT_WR)
            while True:
                chunk = s.recv(1 << 16)
                if not chunk:
                    break
                data += chunk
    except OSError as e:
        raise JournalError(f"journal reader not reachable ({type(e).__name__})") from None
    head, _, body = data.partition(b"\n")
    if head == b"OK":
        return body.decode("utf-8", "replace")
    raise JournalError(head.decode("utf-8", "replace")[:200] or "journal reader closed without an answer")


def read_json(units, since, until=None, sock_path=None, timeout=110):
    """read(output="json") parsed: a list of dicts (lines that are not JSON objects are skipped).
    More than 16 units are read in several requests."""
    units = list(units)
    out = []
    for i in range(0, len(units), MAX_UNITS):
        text = read(units[i:i + MAX_UNITS], since, until, output="json", sock_path=sock_path, timeout=timeout)
        for line in text.splitlines():
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if isinstance(j, dict):
                out.append(j)
    return out
