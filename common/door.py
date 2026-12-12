"""Door-side protocol of the approval socket (docs/approve.md). The connecting process's uid identifies the door.

An ambiguous response never authorizes an action. In particular, a lost reply to
use() may mean the grant was spent: callers must not repeat the operation.
"""
from __future__ import annotations

import re
import socket

from common import approve_canon as canon
from common import paths

LINE_MAX = 16 * 1024
_REQUEST = re.compile(r'q[0-9]{14}-[0-9a-f]{8}')


class ParkUnavailable(Exception):
    """The adapter did not return a valid decision for this operation."""


class ParkRefused(ParkUnavailable):
    """A well-formed negative answer, not an ambiguous transport failure."""

    def __init__(self, reason: str):
        super().__init__("approval app did not authorize the operation")
        self.reason = reason


def args_sha256(door: str, verb: str, args: dict) -> str:
    return canon.sha256_hex(canon.canonical({'v': 1, 'door': door, 'verb': verb, 'args': args}))


def summary(lines: list[str], reason: str | None = None, *, caller: str = 'agent') -> list[str]:
    if caller != 'agent':
        raise ValueError('unknown summary caller')
    def line(s: str) -> str:
        return ''.join(c if c.isprintable() else ' ' for c in s)[:120]
    out = [line(s) for s in lines[:4 if reason is None else 3]]
    if reason is not None:
        out.append(line(f"Agent's reason: {reason}"))
    return out


def _valid(op: str, a: dict) -> bool:
    if not isinstance(a, dict) or type(a.get('v')) is not int or a['v'] != 1 \
            or a.get('ok') is False:
        return False
    if op == 'status':
        return a.keys() == {'v', 'state'} and a['state'] in (
            'parked', 'granted', 'window', 'used', 'expired', 'refused', 'declined', 'sending', 'using', 'unknown')
    if op != 'park':
        return a.keys() == {'v', 'ok'} and a['ok'] is True
    if a.get('verdict') == 'run':
        return a.keys() == {'v', 'tier', 'verdict'} and a['tier'] in ('free', 'window')
    if a.get('verdict') == 'refused':
        return (a.keys() in ({'v', 'verdict', 'reason'}, {'v', 'verdict', 'reason', 'text'})
                and isinstance(a['reason'], str) and bool(a['reason']) and isinstance(a.get('text', ''), str))
    return (a.keys() == {'v', 'verdict', 'tier', 'request', 'link', 'reason'}
            and a['verdict'] == 'park' and a['tier'] in ('touch', 'window')
            and isinstance(a.get('request'), str) and _REQUEST.fullmatch(a['request']) is not None
            and isinstance(a.get('link'), str) and isinstance(a.get('reason'), str))


def _call(op: str, **fields) -> dict:
    request = canon.canonical({'v': 1, 'op': op, **fields}) + b'\n'
    if len(request) > LINE_MAX:
        raise ParkUnavailable('park request too large')
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(10)
            conn.connect(paths.APPROVE_SOCKET)
            conn.sendall(request)
            with conn.makefile('rb') as reply:
                line = reply.readline(LINE_MAX + 1)
        if len(line) > LINE_MAX or not line.endswith(b'\n'):
            raise ParkUnavailable('invalid park response framing')
        answer = canon.parse_canonical(line[:-1])
    except (OSError, canon.CanonError) as e:
        raise ParkUnavailable('approval app unavailable') from e
    if not _valid(op, answer):
        if (isinstance(answer, dict) and type(answer.get('v')) is int and answer['v'] == 1
                and answer.keys() in ({'v', 'ok', 'reason'}, {'v', 'ok', 'reason', 'text'})
                and answer['ok'] is False and isinstance(answer.get('text', ''), str)
                and isinstance(answer['reason'], str) and re.fullmatch('[a-z][a-z0-9_]{0,63}', answer['reason'])):
            raise ParkRefused(answer['reason'])
        raise ParkUnavailable('approval app did not authorize the operation')
    return answer


def park(door: str, actions: list[str], args_sha256: str, summary: list[str]) -> dict:
    return _call('park', door=door, actions=actions, args_sha256=args_sha256, summary=summary)


def status(request: str) -> dict:
    return _call('status', request=request)


def use(request: str, args_sha256: str) -> dict:
    return _call('use', request=request, args_sha256=args_sha256)


def cancel(request: str) -> dict:
    return _call('cancel', request=request)
