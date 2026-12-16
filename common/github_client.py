"""GitHub lane clients only handle uid-bound passes, not GitHub credentials."""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import pwd
import re
import socket
import stat
import tempfile
import time
from pathlib import Path

from common import paths
from common.peer import _proc_addr


PASS_LIMIT = 16 * 1024
PASS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


class ClientError(ValueError):
    pass


def _checked(value) -> str:
    if not isinstance(value, str) or len(value) > PASS_LIMIT or not PASS.fullmatch(value):
        raise ClientError("invalid GitHub pass")
    return value


def _mint(request: dict) -> str:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(5)
            conn.connect(paths.REFRESH_SOCKET)
            conn.sendall(json.dumps(request).encode() + b"\n")
            with conn.makefile("rb") as reply:
                line = reply.readline(PASS_LIMIT + 256)
        if line.endswith(b"\n"):
            return _checked(json.loads(line)["token"])
    except (OSError, ValueError, TypeError, KeyError):
        pass
    raise ClientError("GitHub mint refused or unavailable")


def _claims(token: str) -> dict:
    payload = _checked(token).split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if (not isinstance(claims, dict) or type(claims.get("exp")) is not int
            or type(claims.get("uid")) is not int or claims["uid"] != os.getuid()):
        raise ClientError("GitHub unit pass has invalid expiry or uid")
    return claims


@contextlib.contextmanager
def _unit_cache(original: str):
    # Each original credential identifies one activation, even across reboots/restarts.
    directory = Path(tempfile.gettempdir()) / f"{paths.PREFIX}-github-{os.getuid()}"
    directory.mkdir(mode=0o700, exist_ok=True)
    flags = os.O_NOFOLLOW | os.O_CLOEXEC
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | flags)
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise ClientError("unsafe GitHub pass cache directory")
        name = hashlib.sha256(original.encode("ascii")).hexdigest()
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | flags, 0o600, dir_fd=dfd)
        with os.fdopen(fd, "r+", encoding="ascii") as stream:
            st = os.fstat(stream.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
                raise ClientError("unsafe GitHub pass cache file")
            # Serialize readers and refreshers so an older response cannot replace a newer pass.
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            yield stream
    finally:
        os.close(dfd)


def get_pass() -> str:
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    if not credentials:
        return _mint({"op": "issue-github"})
    try:
        with (Path(credentials) / "run-token").open(encoding="ascii") as file:
            original = _checked(file.read(PASS_LIMIT + 2).rstrip("\n"))
        initial = _claims(original)
        with _unit_cache(original) as cache:
            cached = cache.read(PASS_LIMIT + 2)
            token = _checked(cached) if cached else original
            claims = _claims(token)
            chain = ("uid", "txn", "rat", "sub", "req_wl")
            if any(claims.get(key) != initial.get(key) for key in chain):
                raise ClientError("GitHub cache belongs to another unit pass")
            now = time.time()
            if claims["exp"] <= now:
                raise ClientError("GitHub unit pass expired")
            if claims["exp"] <= now + 30:
                token = _mint({"op": "refresh", "token": token})
                refreshed = _claims(token)
                if (any(refreshed.get(key) != initial.get(key) for key in chain)
                        or refreshed["exp"] <= now):
                    raise ClientError("GitHub mint returned an invalid refresh")
                cache.seek(0)
                cache.write(token)
                cache.truncate()
                cache.flush()
                os.fsync(cache.fileno())
            return token
    except (OSError, UnicodeError, ValueError, KeyError, TypeError):
        raise ClientError("GitHub unit pass unavailable") from None


def _check_git_endpoint() -> None:
    """Authenticate all of this uid's live Git connections, not a separate probe.

    Git has already received the HTTP challenge when it invokes its helper. An
    established TCP connection cannot change peers after this check, unlike a
    listening port which could be rebound between a probe and credential use.
    """
    try:
        expected = pwd.getpwnam(f"{paths.PREFIX}-gate").pw_uid
        if expected <= 0:
            raise ClientError("GitHub Gate must have a non-root uid")
        endpoint = _proc_addr("127.0.0.1", paths.GITHUB_GIT_PORT)
        clients, peers = [], {}
        with open("/proc/self/net/tcp", encoding="ascii") as table:
            next(table, None)
            for line in table:
                row = line.split()
                if len(row) < 10:
                    raise ClientError("GitHub socket identity unavailable")
                local, remote, state = row[1:4]
                uid, inode = int(row[7]), int(row[9])
                if remote == endpoint and uid == os.getuid():
                    if state != "01" or inode <= 0:
                        raise ClientError("GitHub client connection is not live")
                    clients.append((remote, local))
                if local == endpoint and remote != "00000000:0000":
                    peers[(local, remote)] = (uid, state, inode)
        if not clients or any(peers.get(pair, (None, None, 0))[:2] != (expected, "01")
                              or peers[pair][2] <= 0 for pair in clients):
            raise ClientError("GitHub connection is not owned by Gate")
    except (OSError, UnicodeError, ValueError, KeyError):
        raise ClientError("GitHub Gate endpoint unavailable or untrusted") from None


def gh(args: list[str]) -> None:
    expected = f"http_unix_socket: {paths.GITHUB_GH_SOCKET}\n"
    conf = Path(paths.GITHUB_GH_CONFIG)
    try:
        if (conf / "config.yml").read_text(encoding="ascii") != expected:
            raise ClientError("GitHub CLI Unix socket configuration invalid")
    except (OSError, UnicodeError):
        raise ClientError("GitHub CLI Unix socket configuration unavailable") from None
    token = get_pass()
    env = os.environ.copy()
    for key in ("GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_DEBUG"):
        env.pop(key, None)
    env.update(GH_CONFIG_DIR=str(conf), GH_HOST="github.com", GH_TOKEN=token, GH_PROMPT_DISABLED="1")
    try:
        os.execve("/usr/bin/gh", ["/usr/bin/gh", *args], env)
    except OSError:
        raise ClientError("cannot run /usr/bin/gh") from None


def git_credential(args, source, sink, issue=get_pass) -> int:
    if args != ["get"]:
        return 0  # never retain the pass on store/erase
    fields = {}
    while True:
        line = source.readline(8193)
        if not line or line == "\n":
            break
        key, sep, value = line[:-1].partition("=")
        if not line.endswith("\n") or len(line) > 8192 or not sep or key in fields or len(fields) == 32:
            return 0
        fields[key] = value
    prefix = paths.PREFIX
    # A localhost URL may resolve to ::1, outside the IPv4 listener/firewall contract.
    if (fields.get("protocol") != "http" or fields.get("host") != f"127.0.0.1:{paths.GITHUB_GIT_PORT}"
            or not re.fullmatch(r"github/git/[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,104}/?", fields.get("path", ""))
            or fields.get("username", prefix) != prefix or "url" in fields):
        return 0
    try:
        _check_git_endpoint()
        token = _checked(issue())
    except ClientError:
        return 1
    sink.write(f"username={prefix}\npassword={token}\n\n")
    return 0
