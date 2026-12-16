"""Native GitHub wire adapters and approval via the existing door socket."""

from __future__ import annotations

import base64
import pwd
from dataclasses import replace

from common import door, paths, tiers
from common.httpmini import Request
from gate.verbs import Reject


API = "/github/api"
GIT = "/github/git"


def username(uid: int) -> str | None:
    if uid > 0:
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            pass
    return None


def git_peer_uid(conn) -> int:
    """Look up the connected client, not the listening or accepted socket."""
    from common.peer import _proc_addr

    client = _proc_addr(*conn.getpeername())
    server = _proc_addr(*conn.getsockname())
    with open("/proc/self/net/tcp", encoding="ascii") as table:
        next(table, None)
        for line in table:
            fields = line.split()
            if (len(fields) >= 10 and fields[1:3] == [client, server]
                    and fields[3] in ("01", "04", "05") and fields[9] != "0"):
                return int(fields[7])
    raise OSError("no live Git client socket")


def adapt(req: Request, transport: str) -> Request:
    if not req.target.startswith("/") or req.target.startswith("//"):
        raise Reject(400, "github: origin-form request target required")
    scheme, _, value = (req.header("authorization") or "").partition(" ")
    if transport == "gh":
        target = API + req.target
        token = value if scheme.lower() in ("bearer", "token") else ""
    else:
        if not req.path.startswith(GIT + "/"):
            raise Reject(404, "github: Git Smart HTTP path required")
        token = ""
        target = req.target
        if scheme.lower() == "basic":
            try:
                user, sep, secret = base64.b64decode(value, validate=True).decode("ascii").partition(":")
            except ValueError:
                pass
            else:
                if sep and user == paths.PREFIX:
                    token = secret
    headers = [(k, v) for k, v in req.headers if k not in ("authorization", paths.TOKEN_HEADER)]
    if token:
        headers.append((paths.TOKEN_HEADER, token))
    return replace(req, target=target, headers=headers)


def approve(row: str, tier: str, digest: str, summary: list[str]) -> None:
    """A call cannot run at a weaker tier than the one classified by the gate."""
    try:
        answer = door.park("github", [row], digest, summary)
        verdict = answer["verdict"]
        if verdict == "refused":
            raise Reject(403, f"github: {row} refused by approval service")
        actual = answer["tier"]
        if tiers.rank(actual) < tiers.rank(tier):
            raise Reject(403, f"github: {row} requires {tier}; approval row is too weak")
        if verdict == "run" and actual in ("free", "window"):
            return
        if verdict == "park":
            if actual == "touch":
                state = door.status(answer["request"])["state"]
                if state == "granted":
                    door.use(answer["request"], digest)
                    return
                if state in ("refused", "declined"):
                    raise Reject(403, f"github: {row} denied")
            raise Reject(423, f"github: {row} requires {actual}; {answer['link']}")
    except door.ParkUnavailable:
        raise Reject(403, f"github: {row} approval unavailable or already used") from None
    raise Reject(403, f"github: {row} approval required")
