# SPDX-License-Identifier: Apache-2.0
"""One local door request, one reply; never reconnect after a possibly spent request."""
import socket

from adapt import approve_operator_wire as wire
from common import approve_canon as canon, approve_verify as av, paths


class ProtocolError(Exception):
    pass


def decide(row: tuple[str, str], caller: str, request_digest: str, *,
           approval: str | None = None, summary: str | None = None,
           calls: list[str] | None = None, shown: list[str] | None = None) -> dict:
    """Authorize the gate's exact request or return its pending approval card. `calls` (the tool, method or GraphQL
    fields) and `shown` (lines of field values) are for the card, and are sent only when there are any."""
    row_id, tier = row
    if tier == 'free' and approval is None:
        return {'verdict': 'allow'}
    try:
        reply = wire.exchange(paths.APPROVE_SOCKET, {
            'v': 1, 'op': 'decide', 'row': row_id, 'tier': tier, 'caller': caller,
            'args_sha256': request_digest, 'approval': approval, 'summary': summary,
            **({'calls': calls} if calls else {}), **({'shown': shown} if shown else {}),
        }, timeout=10)
    except (OSError, ValueError, RecursionError) as error:
        raise ProtocolError('approval unavailable') from error
    if type(reply.get('v')) is int and reply.get('ok') is True and reply == {'v': 1, 'ok': True, 'verdict': 'allow'}:
        return {'verdict': 'allow'}
    if (reply.keys() == {'v', 'ok', 'verdict', 'request', 'link'} and type(reply['v']) is int
            and reply['v'] == 1 and reply['ok'] is True and approval is None
            and tier in ('window', 'touch') and reply['verdict'] == 'needs_' + tier
            and isinstance(reply['request'], str) and av.REQUEST_RE.fullmatch(reply['request'])
            and isinstance(reply['link'], str)):
        return {k: reply[k] for k in ('verdict', 'request', 'link')}
    raise ProtocolError('approval refused')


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
