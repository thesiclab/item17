"""Call an installed door through the job's bridge (or direct, UID-bound Unix gate)."""
from __future__ import annotations

from contextlib import closing
import http.client
import json
import os
import re
import socket
from pathlib import Path
from urllib.parse import urlsplit

from item17_client import env_name, header_name, prefix

ENV = env_name("GW")
GATE = env_name("GATE_SOCKET")
HOP_HEADER = header_name("Hop")
TOKEN_HEADER = header_name("Token")
MAX_BODY = 4 * 1024 * 1024
DOOR = re.compile(r"[a-z][a-z0-9-]{0,30}")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
HEADER_VALUE = re.compile(r"[ -~]*")
# Host, length and connection headers belong to the client.
OWN_HEADERS = frozenset({"connection", "content-length", "host", "keep-alive", "proxy-authenticate",
                         "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"})


class Refused(Exception):
    def __init__(self, status, error, hop=None):
        super().__init__(f"gateway refused ({status}): {error}")
        self.status, self.error, self.hop = status, error, hop


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


def active():
    return bool(os.environ.get(ENV) or os.environ.get(GATE))


def _conn(timeout, headers):
    bridge = os.environ.get(ENV)
    if bridge:
        if bridge.startswith("unix:/") and ".." not in bridge.split("/"):
            return UnixHTTPConnection(bridge[5:], timeout)
        url = urlsplit(bridge)
        if (url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost") and url.port and
                not (url.username or url.password or url.query or url.fragment) and url.path in ("", "/")):
            return http.client.HTTPConnection(url.hostname, url.port, timeout=timeout)
        raise Refused(0, f"{ENV} must name the job's local bridge")
    gate, credentials = os.environ.get(GATE), os.environ.get("CREDENTIALS_DIRECTORY")
    if not gate or not credentials:
        raise Refused(0, "not running in an Item 17 job")
    headers[TOKEN_HEADER] = (Path(credentials) / "run-token").read_text(encoding="ascii").strip()
    return UnixHTTPConnection(gate, timeout)


def check_headers(headers: dict[str, str], own: str = prefix()) -> None:
    """Raise ValueError for a header a caller may not set. The gate decides which of the others pass on."""
    for name, value in headers.items():
        if not HEADER_NAME.fullmatch(name):
            raise ValueError("a header name has a character that is not allowed")
        if name.lower() in OWN_HEADERS or name.lower().startswith(("x-item17-", f"x-{own}-")):
            raise ValueError(f"header {name} cannot be set by the caller")
        if not HEADER_VALUE.fullmatch(value):
            raise ValueError(f"the value of header {name} has a character that is not allowed")


def parse_headers(lines: list[str]) -> dict[str, str]:
    """The headers of repeated `--header 'Name: value'` options, with lower-case names."""
    headers = {}
    for line in lines:
        name, colon, value = line.partition(":")
        if not colon:
            raise ValueError("--header expects 'Name: value'")
        if name.lower() in headers:
            raise ValueError("the same --header name was given twice")
        headers[name.lower()] = value.strip(" \t")
    return headers


def request(door: str, method: str, path: str, *, body: bytes | None = None,
            headers: dict[str, str] | None = None, timeout: float = 30) -> tuple[int, dict[str, str], bytes]:
    """Return (upstream status, headers, bytes), or raise Refused for a local refusal. Never retries."""
    if not DOOR.fullmatch(door) or not path.startswith("/") or path.startswith("//") or "#" in path:
        raise ValueError("expected a door name and an absolute path with an optional query")
    outbound = dict(headers or {})
    check_headers(outbound)
    outbound["Connection"] = "close"
    with closing(_conn(timeout, outbound)) as conn:
        try:
            conn.request(method, f"/{door}{path}", body=body, headers=outbound)
            response = conn.getresponse()
            hop = response.getheader(HOP_HEADER)
            if hop is None:
                try:
                    error = json.loads(response.read(65536))
                except ValueError:
                    error = None
                text = error.get("error", "not forwarded") if isinstance(error, dict) else "not forwarded"
                raise Refused(response.status, str(text)[:200], error.get("hop") if isinstance(error, dict) else None)
            payload = response.read(MAX_BODY + 1)
            if len(payload) > MAX_BODY:
                raise Refused(0, "door response exceeds the client limit")
            return response.status, dict(response.getheaders()), payload
        except (OSError, http.client.HTTPException) as exc:
            raise Refused(0, "door transport failed") from exc
