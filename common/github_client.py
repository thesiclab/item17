"""GitHub lane clients only handle uid-bound passes, not GitHub credentials."""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import time
from pathlib import Path

from common import paths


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


def get_pass() -> str:
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    if not credentials:
        return _mint({"op": "issue-github"})
    try:
        with (Path(credentials) / "run-token").open(encoding="ascii") as file:
            token = _checked(file.read(PASS_LIMIT + 2).rstrip("\n"))
        payload = token.split(".")[1]
        expiry = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]
        if type(expiry) is not int:
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise ClientError("GitHub unit pass unavailable") from None
    if expiry <= time.time() + 30:
        return _mint({"op": "refresh", "token": token})
    return token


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
    hosts = (f"127.0.0.1:{paths.GITHUB_GIT_PORT}", f"localhost:{paths.GITHUB_GIT_PORT}")
    if (fields.get("protocol") != "http" or fields.get("host") not in hosts
            or not re.fullmatch(r"github/git/[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,104}/?", fields.get("path", ""))
            or fields.get("username", prefix) != prefix or "url" in fields):
        return 0
    try:
        token = _checked(issue())
    except ClientError:
        return 1
    sink.write(f"username={prefix}\npassword={token}\n\n")
    return 0
