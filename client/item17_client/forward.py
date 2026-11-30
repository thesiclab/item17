"""Connections through a class's forwarder: one fixed upstream reached over a Unix socket.

A class's manifest names forwarders ([sandbox.forward.<name>]); the generated unit sets $<PREFIX>_FORWARD_<NAME> to the
socket, which a systemd socket unit owns and systemd-socket-proxyd relays to exactly one host:port. The class itself
has no network. TLS stays end to end: the certificate is checked against the real host name (SNI = that name).

  conn = forward.https("telegram", "api.telegram.org")   # http.client.HTTPSConnection-like, over the socket
  conn = forward.http("media")                            # plain HTTP over the socket (a LAN service)
  forward.active("telegram")                              # is the forwarder configured for this process?
Standard library only.
"""
import http.client
import os
import re
import socket
import ssl

from item17_client import env_name

_NAME = re.compile(r"^[a-z][a-z0-9]{0,15}$")


def socket_path(name):
    if not _NAME.fullmatch(name or ""):
        raise ValueError(f"forward: bad name {name!r}")
    p = os.environ.get(env_name("FORWARD_" + name.upper())) or ""
    return p if p.startswith("/") and ".." not in p.split("/") else ""


def active(name):
    return bool(socket_path(name))


def _unix(path, timeout):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
    except BaseException:
        s.close()
        raise
    return s


class _HTTPS(http.client.HTTPSConnection):
    def __init__(self, path, host, timeout, context):
        super().__init__(host, timeout=timeout, context=context)
        self._path, self._ctx = path, context

    def connect(self):
        self.sock = self._ctx.wrap_socket(_unix(self._path, self.timeout), server_hostname=self.host)


class _HTTP(http.client.HTTPConnection):
    def __init__(self, path, host, timeout):
        super().__init__(host, timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = _unix(self._path, self.timeout)


def https(name, host, timeout=60, context=None):
    p = socket_path(name)
    if not p:
        raise OSError(f"forwarder {name} is not configured")
    return _HTTPS(p, host, timeout, context or ssl.create_default_context())


def http(name, host="localhost", timeout=30):
    p = socket_path(name)
    if not p:
        raise OSError(f"forwarder {name} is not configured")
    return _HTTP(p, host, timeout)
