# SPDX-License-Identifier: Apache-2.0
"""One local door request, one reply; never reconnect after a possibly spent request."""
import socket

from common import approve_canon as canon


class ProtocolError(Exception):
    pass


def exchange(path, header, payload=b'', *, timeout=40, reply_max=4*1024*1024, sink=None):
    line = canon.canonical(header) + b'\n'
    if len(line) > 16384:
        raise ProtocolError('request too large')
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(path)); conn.sendall(line)
            if payload:
                conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
            with conn.makefile('rb') as stream:
                line = stream.readline(16385)
                if len(line) > 16384 or not line.endswith(b'\n'):
                    raise ProtocolError('bad reply')
                reply = canon.parse(line[:-1]); n = reply.get('bytes',0) if isinstance(reply,dict) else None
                if not isinstance(reply,dict) or type(reply.get('ok')) is not bool or type(n) is not int or not 0 <= n <= reply_max or (n and not reply['ok']):
                    raise ProtocolError('bad reply')
                if sink is None:
                    data = stream.read(n)
                    left = n-len(data)
                else:
                    data = None
                    left = n
                    while left:
                        chunk = stream.read1(min(left,1024*1024))
                        if not chunk: break
                        sink.write(chunk)
                        left -= len(chunk)
                if left or stream.read(1):
                    raise ProtocolError('bad reply')
                return reply,data
    except (OSError,canon.CanonError):
        raise ProtocolError('door unavailable') from None
