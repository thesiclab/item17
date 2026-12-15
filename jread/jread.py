#!/usr/bin/python3 -I
"""i17-jread: journal reads filtered by unit, for callers named in a policy.

The design: "journal reads via a root reader filtered by unit, not the
journal group". Replaces `sg systemd-journal -c "journalctl ..."` in the operator's log-reading jobs: `sg` is a setgid
helper (it fails under NoNewPrivileges) and runs a shell string.

It runs per connection (`i17-jread.socket`, Accept=yes): fd 0 is the connected Unix socket. The service user
`i17-jread` is in group systemd-journal (it holds no root). The caller is named by the kernel (SO_PEERCRED uid ->
user name) and may read only the units its policy entry lists.

  request   one JSON line, at most 4096 bytes:
            {"units": ["an egress proxy.service"], "since": "-24h", "until": "...", "output": "cat"|"json", "lines": N}
  answer    "OK\\n" then journalctl's output, or "ERR <reason>\\n"
  policy    /etc/i17/jread.json, root-owned, not group or world writable:
            {"readers": {"operator": ["an egress proxy.service", "i17-job-*.service"]}}
            A leading ! denies a match even if an allow pattern also matched.
            Patterns are fnmatch on the full unit name. A requested unit may not hold a glob character.

  lifecycle: {"lifecycle": "operator", "since": "-8d"} answers ONE JSON object
            {"units": {"<user unit>": {"last": "ok"|"failed"|"started"|"stopped", "at": <epoch s>}}, "events": N}
            summarized here from that user's systemd manager lines only (_UID, _COMM=systemd, its user@.service,
            and the five lifecycle MESSAGE_IDs): unit names and results, never a job's own output. Allowed by the
            policy entry "lifecycle:<user>". Scopes and slices are left out.

Stdlib only; installed with the framework as <FW_LIB>/jread/jread.py. `jread.py ask ...` is a small client for
the installer's verify step and for tests.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import pwd
import re
import socket
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _prefix() -> str:
    from common import config
    return config.site().prefix


def policy_path() -> str:
    from common import config
    return f"{config.site().etc}/jread.json"


def socket_path() -> str:
    from common import paths
    return paths.JREAD_SOCKET


def __getattr__(name: str):
    if name == "POLICY":
        return policy_path()
    if name == "SOCKET":
        return socket_path()
    raise AttributeError(name)


JOURNALCTL = "/usr/bin/journalctl"
MAX_REQUEST = 4096
MAX_UNITS = 16
MAX_LINES = 200_000
MAX_BYTES = 64 * 1024 * 1024
JSON_FIELDS = "MESSAGE,MESSAGE_ID,UNIT,USER_UNIT,JOB_RESULT,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT"

UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,126}\.(service|timer|socket|path|scope)")
PATTERN_RE = re.compile(r"[A-Za-z0-9*][A-Za-z0-9@._:*-]{0,126}\.(service|timer|socket|path|scope)")
USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
# journalctl --since/--until: relative (-24h, -10min, -7d) or an absolute local time
TIME_RE = re.compile(r"-\d{1,5}(s|min|h|d)|\d{4}-\d\d-\d\d( \d\d:\d\d(:\d\d)?)?")
LIFECYCLE_PREFIX = "lifecycle:"
LIFECYCLE_MAX_DAYS = 35
# systemd's catalog ids (journalctl --list-catalog): what each says about the unit's last result
LIFECYCLE_IDS = {
    "39f53479d3a045ac8e11786248231fbf": "started",   # a start job finished successfully (oneshot: "Finished")
    "be02cf6855d2428ba40df7e9d022f03d": "failed",    # a start job failed
    "d9b373ed55a64feb8242e02dbe79a49c": "failed",    # unit failed (result exit-code, timeout, ...)
    "7ad2d189f7e94e70a38c781354912448": "ok",        # unit succeeded (deactivated successfully)
    "9d1aaa27d60140bd96365438aad20286": "stopped",   # a stop job finished
}
LIFECYCLE_FIELDS = "USER_UNIT,MESSAGE_ID,JOB_RESULT"


class Refused(Exception):
    pass


def load_policy(path: str | None = None, *, require_root: bool = True) -> dict[str, list[str]]:
    path = path or policy_path()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if require_root and st.st_uid != 0:
            raise Refused("policy not root-owned")
        if st.st_mode & 0o022:
            raise Refused("policy is group or world writable")
        data = json.loads(os.read(fd, 1 << 20).decode())
    finally:
        os.close(fd)
    return check_policy(data)


def check_policy(data: dict) -> dict[str, list[str]]:
    """Validate the policy before writing it or using it to authorize a request."""
    readers = data.get("readers") if isinstance(data, dict) else None
    if not isinstance(readers, dict):
        raise Refused("policy has no readers")
    out = {}
    for user, pats in readers.items():
        if not (isinstance(user, str) and USER_RE.fullmatch(user)) or not isinstance(pats, list):
            raise Refused("bad policy entry")
        for p in pats:
            if isinstance(p, str) and p.startswith(LIFECYCLE_PREFIX) and USER_RE.fullmatch(p[len(LIFECYCLE_PREFIX):]):
                continue
            if not (isinstance(p, str) and PATTERN_RE.fullmatch(p.removeprefix("!"))):
                raise Refused("bad policy pattern")
        out[user] = list(pats)
    return out


def parse_request(raw: bytes) -> dict:
    if len(raw) > MAX_REQUEST:
        raise Refused("request too large")
    try:
        req = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("request is not JSON")
    if isinstance(req, dict) and "lifecycle" in req:
        if set(req) - {"lifecycle", "since"}:
            raise Refused("a lifecycle request takes lifecycle and since only")
        who, since = req.get("lifecycle"), req.get("since")
        if not (isinstance(who, str) and USER_RE.fullmatch(who)):
            raise Refused("bad lifecycle user")
        m = re.fullmatch(r"-(\d{1,5})(s|min|h|d)", since) if isinstance(since, str) else None
        if not m or int(m.group(1)) * {"s": 1, "min": 60, "h": 3600, "d": 86400}[m.group(2)] > LIFECYCLE_MAX_DAYS * 86400:
            raise Refused(f"lifecycle since: -<n>s|min|h|d, at most {LIFECYCLE_MAX_DAYS} days")
        return {"lifecycle": who, "since": since}
    if not isinstance(req, dict) or set(req) - {"units", "since", "until", "output", "lines"}:
        raise Refused("unknown request keys")
    units = req.get("units")
    if not isinstance(units, list) or not 1 <= len(units) <= MAX_UNITS:
        raise Refused("units must be a list of 1-16 names")
    for u in units:
        if not (isinstance(u, str) and UNIT_RE.fullmatch(u)):
            raise Refused("bad unit name")
    since = req.get("since")
    if not (isinstance(since, str) and TIME_RE.fullmatch(since)):
        raise Refused("since is required: -<n>s|min|h|d or YYYY-MM-DD[ HH:MM[:SS]]")
    until = req.get("until")
    if until is not None and not (isinstance(until, str) and TIME_RE.fullmatch(until)):
        raise Refused("bad until")
    output = req.get("output", "cat")
    if output not in ("cat", "json"):
        raise Refused("output must be cat or json")
    lines = req.get("lines")
    if lines is not None and not (isinstance(lines, int) and not isinstance(lines, bool) and 1 <= lines <= MAX_LINES):
        raise Refused("bad lines")
    return {"units": units, "since": since, "until": until, "output": output, "lines": lines}


def allowed(user: str, units: list[str], policy: dict[str, list[str]]) -> bool:
    from heal import cases, names

    pats = policy.get(user, ())
    allows = [p for p in pats if not p.startswith(("!", LIFECYCLE_PREFIX))]
    denies = [p[1:] for p in pats if p.startswith("!")]
    if not allows or not all(any(fnmatch.fnmatchcase(u, p) for p in allows)
                             and not any(fnmatch.fnmatchcase(u, p) for p in denies) for u in units):
        return False
    if user == names.AGENT_USER:
        # Check live scope too: older policy files cannot override a new exclusion or a removed prefix.
        n = names.get()
        return all(cases.in_scope(u) or (u == f"{n.prefix}-heal.service" and not n.site_excluded(u)) for u in units)
    return True


def lifecycle_allowed(user: str, who: str, policy: dict[str, list[str]]) -> bool:
    return LIFECYCLE_PREFIX + who in (policy.get(user) or [])


def lifecycle_argv(uid: int, since: str, journalctl: str = JOURNALCTL) -> list[str]:
    """The user manager's own lifecycle lines: trusted journal fields (_UID, _COMM, _SYSTEMD_UNIT) plus the ids."""
    return [journalctl, "--no-pager", "--quiet", "--output=json", f"--output-fields={LIFECYCLE_FIELDS}",
            f"--since={since}", f"_UID={uid}", "_COMM=systemd", f"_SYSTEMD_UNIT=user@{uid}.service"] + \
        [f"MESSAGE_ID={i}" for i in sorted(LIFECYCLE_IDS)]


def summarize(lines) -> dict:
    """journalctl -o json lines (oldest first) -> {"units": {unit: {"last", "at"}}, "events": n}. A unit's state is
    its LAST lifecycle event: failed (start job failed / unit failed), ok (succeeded), started, stopped."""
    units: dict[str, dict] = {}
    n = 0
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        unit, kind = e.get("USER_UNIT"), LIFECYCLE_IDS.get(e.get("MESSAGE_ID"))
        if not (isinstance(unit, str) and UNIT_RE.fullmatch(unit)) or kind is None:
            continue
        n += 1
        try:
            at = int(e.get("__REALTIME_TIMESTAMP", "0")) // 1_000_000
        except (TypeError, ValueError):
            at = 0
        units[unit] = {"last": kind, "at": at}
    return {"units": dict(sorted(units.items())), "events": n}


def argv_for(req: dict, journalctl: str = JOURNALCTL) -> list[str]:
    a = [journalctl, "--no-pager", "--quiet", f"--output={req['output']}"]
    if req["output"] == "json":
        a.append(f"--output-fields={JSON_FIELDS}")
    a += [f"--unit={u}" for u in req["units"]]
    a.append(f"--since={req['since']}")
    if req["until"]:
        a.append(f"--until={req['until']}")
    if req["lines"]:
        a.append(f"--lines={req['lines']}")
    return a


def peer_uid(sock: socket.socket) -> int:
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def _log(**kv) -> None:
    try:
        sys.stderr.write(json.dumps({"svc": f"{_prefix()}-jread", **kv}) + "\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def _recv_line(sock: socket.socket) -> bytes:
    buf = b""
    while b"\n" not in buf and len(buf) <= MAX_REQUEST:
        chunk = sock.recv(MAX_REQUEST + 1)
        if not chunk:
            break
        buf += chunk
    return buf.split(b"\n", 1)[0]


def serve(sock: socket.socket, policy_path: str | None = None, journalctl: str = JOURNALCTL,
          require_root_policy: bool = True, max_bytes: int = MAX_BYTES) -> int:
    policy_path = policy_path or globals()["policy_path"]()
    uid = peer_uid(sock)
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = f"#{uid}"
    try:
        policy = load_policy(policy_path, require_root=require_root_policy)
        req = parse_request(_recv_line(sock))
        if "lifecycle" in req:
            if not lifecycle_allowed(user, req["lifecycle"], policy):
                raise Refused("lifecycle not allowed for this caller")
            try:
                who_uid = pwd.getpwnam(req["lifecycle"]).pw_uid
            except KeyError:
                raise Refused("no such user") from None
        elif not allowed(user, req["units"], policy):
            raise Refused("units not allowed for this caller")
    except (Refused, OSError, ValueError) as e:
        reason = str(e) if isinstance(e, Refused) else "policy unreadable"
        _log(ev="refuse", uid=uid, user=user, reason=reason)
        try:
            sock.sendall(f"ERR {reason}\n".encode())
        except OSError:
            pass
        return 1
    if "lifecycle" in req:
        _log(ev="lifecycle", uid=uid, user=user, of=req["lifecycle"], since=req["since"])
        return _serve_lifecycle(sock, lifecycle_argv(who_uid, req["since"], journalctl), max_bytes)
    _log(ev="read", uid=uid, user=user, units=req["units"], since=req["since"], output=req["output"])
    sock.sendall(b"OK\n")
    sent = 0
    p = subprocess.Popen(argv_for(req, journalctl), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                                        "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""})
    try:
        while True:
            chunk = p.stdout.read(65536)
            if not chunk:
                break
            if sent + len(chunk) > max_bytes:
                sock.sendall(chunk[:max_bytes - sent])
                _log(ev="truncated", uid=uid, user=user, bytes=max_bytes)
                break
            sock.sendall(chunk)
            sent += len(chunk)
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        if p.poll() is None:
            p.kill()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            pass
        p.stdout.close()
    return 0


def _serve_lifecycle(sock: socket.socket, argv: list[str], max_bytes: int) -> int:
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                         env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""})
    read = 0
    lines = []
    try:
        for raw in p.stdout:
            read += len(raw)
            if read > max_bytes:
                break
            lines.append(raw.decode("utf-8", "replace"))
    finally:
        if p.poll() is None:
            p.kill()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            pass
        p.stdout.close()
    out = summarize(lines)
    out["truncated"] = read > max_bytes
    try:
        sock.sendall(b"OK\n" + json.dumps(out, separators=(",", ":")).encode() + b"\n")
    except (BrokenPipeError, ConnectionResetError):
        pass
    return 0


def ask_lifecycle(who: str, since: str, sock_path: str | None = None, timeout: float = 120) -> tuple[bool, str]:
    sock_path = sock_path or socket_path()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall(json.dumps({"lifecycle": who, "since": since}).encode() + b"\n")
        s.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = s.recv(1 << 16)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\n")
    return (True, body.decode("utf-8", "replace")) if head == b"OK" else (False, head.decode("utf-8", "replace"))


def ask(units: list[str], since: str, until: str | None = None, output: str = "cat", lines: int | None = None,
        sock_path: str | None = None, timeout: float = 120) -> tuple[bool, str]:
    sock_path = sock_path or socket_path()
    req = {"units": units, "since": since, "output": output}
    if until:
        req["until"] = until
    if lines:
        req["lines"] = lines
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall(json.dumps(req).encode() + b"\n")
        s.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = s.recv(1 << 16)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\n")
    if head == b"OK":
        return True, body.decode("utf-8", "replace")
    return False, head.decode("utf-8", "replace")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="jread")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve", help="answer one connection on fd 0 (systemd Accept=yes)")
    sv.add_argument("--policy", default=None)
    ak = sub.add_parser("ask", help="client: print the answer, exit 0 on OK, 1 on ERR")
    ak.add_argument("--socket", default=None)
    ak.add_argument("--unit", action="append")
    ak.add_argument("--lifecycle", help="ask for USER's unit results instead of units")
    ak.add_argument("--since", required=True)
    ak.add_argument("--until")
    ak.add_argument("--output", default="cat")
    ak.add_argument("--lines", type=int)
    ak.add_argument("--quiet", action="store_true", help="print only OK/ERR and the byte count")
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        sock = socket.socket(fileno=0)
        try:
            return serve(sock, a.policy)
        finally:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    if a.lifecycle:
        ok, text = ask_lifecycle(a.lifecycle, a.since, a.socket)
    elif a.unit:
        ok, text = ask(a.unit, a.since, a.until, a.output, a.lines, a.socket)
    else:
        ap.error("ask needs --unit or --lifecycle")
    if a.quiet:
        print(f"OK {len(text.encode())} bytes" if ok else text)
    else:
        sys.stdout.write(text if ok else text + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
