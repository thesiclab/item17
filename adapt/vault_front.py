# SPDX-License-Identifier: Apache-2.0
"""`item17 vault`: the operator's client of the vault door and the Sas broker (docs/vault.md).

  item17 vault get --exec NAME <reason> <item> [field] [vault] [--exec NAME <item> [field] [vault] ...] -- <command> [args]
  item17 vault get [--request ID] ...        (a parked read, after its approval; same words as the first run)
  item17 vault list <vault> | put <reason> <title> [vault] (value on stdin) | status | keep-check
  item17 vault log --since <ISO time> | relogin pass

Unprivileged: never reads a vault, key, token file or provider credential itself. Authorization is at the sockets.
A value is Sas Mode only and goes only into a command (adapt/sas_exec.py), never to stdout.
The vault door authorizes named reads. If a Sas broker is configured, the client tells it about door values
so the end-of-lease sweep can look for them.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys

if __name__ == '__main__':  # the keep-check unit runs this file under python3 -I: find the framework, not adapt/
    sys.path[0] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from adapt import sas_exec  # noqa: E402
from adapt.door_wire import ProtocolError, exchange  # noqa: E402
from adapt.vault_policy import DEFAULT_FIELD, vaults  # noqa: E402
from common import config, paths  # noqa: E402
from common.nodump import no_core_dumps  # noqa: E402
from common.peer import peer_uid  # noqa: E402
from sasmode import access  # noqa: E402

USAGE = ('get --exec NAME <reason> <item> [field] [vault] [--exec NAME <item> [field] [vault] ...] -- <command> [args] '
         '(values: Sas Mode only) | list <vault> | put <reason> <title> [vault] (value on stdin) | status | keep-check '
         '| log --since <ISO time> | relogin pass')
TOOL = 'item17 vault get'


def _same_lease(a, b):
    return b is not None and (a.generation, a.boot_id) == (b.generation, b.boot_id)


def _vault(name):
    """-> (name, provider). Raises KeyError for an unknown or missing vault."""
    name = name or config.site().v('vault', 'default')
    return name, vaults()[name][0]


def _broker_configured():
    return bool(config.site().v('sas', 'vault_provider'))


def _sas_note(msg, value, lease):
    """A door read during the lease: the broker keeps its keyed hashes for the end-of-lease sweep."""
    from sasmode.read_wire import NOTED, encode_note_request

    packet = encode_note_request(msg['reason'], msg['item'], value)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
            conn.settimeout(10)
            conn.connect(paths.SAS_READ_SOCKET)
            if peer_uid(conn) != 0 or conn.send(packet) != len(packet):
                raise ProtocolError('Sas Mode broker unavailable')
            reply = conn.recv(64)
    except OSError:
        raise ProtocolError('Sas Mode broker unavailable') from None
    if reply != NOTED or not _same_lease(lease, access.local_status()):
        raise ProtocolError('Sas Mode broker did not take the value for the end-of-lease sweep; nothing was run')


def _take_request(words):
    """Remove one `--request <id>` from a group's words -> the id or None."""
    if '--request' not in words:
        return None
    i = words.index('--request')
    rid = words[i + 1]
    del words[i:i + 2]
    if not re.fullmatch(r'q\d{14}-[a-f0-9]{8}', rid):
        raise ValueError()
    return rid


def _refused(reply, group=None):
    if 'parked' in reply:
        rid = reply['parked']
        level = 'a touch' if reply['tier'] == 'touch' else 'the window'
        where = f' in the --exec {group} group' if group else ''
        print(f'parked {rid}: needs {level}; rerun with --request {rid}{where} after it is approved', file=sys.stderr)
        return 4
    word = reply.get('reason', 'refused')
    print(reply.get('text', word), file=sys.stderr)
    return 1 if word in ('not_in_vault', 'empty_value', 'provider_error', 'identity_missing', 'already_exists',
                         'create_unverified') else 3


def _get(argv, call, sock, launch):
    argv, run, more, command = sas_exec.split(argv)
    requests = [_take_request(argv), *map(_take_request, more)]
    # One reason, one value per --exec group: [item, field?, vault?]. A parked read is rerun with
    # --request <id> in its own group.
    if not 2 <= len(argv) <= 4:
        raise ValueError()
    groups = [argv[1:], *more]
    if not all(1 <= len(g) <= 3 for g in groups):
        raise ValueError()
    reads = []
    for g, rid in zip(groups, requests):
        name, provider = _vault(g[2] if len(g) > 2 else None)
        one = dict(v=1, op='read', reason=argv[0], item=g[0],
                   field=g[1] if len(g) > 1 else DEFAULT_FIELD[provider], vault=name)
        if rid:
            one['request'] = rid
        reads.append(one)
    live = access.local_status()
    # In Sas Mode a value goes only into a command in a Sas run scope (adapt/sas_exec.py), never to stdout.
    if live is not None and run is None:
        print(sas_exec.refusal(TOOL), file=sys.stderr)
        return 5
    if run is None:
        # Outside Sas Mode the door refuses every value read (sas_only) and says why.
        reply, _ = call(sock, reads[0])
        return _refused(reply)
    if live is None:
        print(f'{TOOL}: --exec runs only in Sas Mode, from the session', file=sys.stderr)
        return 5
    no_core_dumps()
    values = []
    for k, one in enumerate(reads):
        reply, out = call(sock, one)
        if reply['ok'] and not _same_lease(live, access.local_status()):
            raise ProtocolError('Sas Mode ended')
        if not reply['ok']:
            return _refused(reply, run[k] if len(run) > 1 else None)
        if _broker_configured():
            _sas_note(one, out, live)
        values.append(out)
    try:
        return launch(list(zip(run, values)), command, lease=live)  # replaces this process
    except (ValueError, OSError) as exc:
        print(f'{TOOL}: {exc}', file=sys.stderr)
        return 1


def main(argv, *, sock=None, call=exchange, launch=sas_exec.launch, stdin=None):
    argv = list(argv)
    sock = sock or paths.VAULT_SOCKET
    stdin = stdin or sys.stdin
    data = b''
    try:
        verb, *rest = argv
        if verb == 'get':
            return _get(rest, call, sock, launch)
        rid = _take_request(rest) if verb in ('list', 'put', 'relogin') else None
        if verb == 'list' and len(rest) == 1:
            msg = dict(op='list', vault=_vault(rest[0])[0], reason='item17 vault list')
        elif verb == 'put' and len(rest) in (2, 3):
            if stdin.isatty():
                print('item17 vault put: pipe the secret on stdin', file=sys.stderr)
                return 1
            data = stdin.buffer.read(65538)
            if data.endswith(b'\n'):
                data = data[:-1]
            if len(data) > 65536 or any(x in data for x in (b'\x00', b'\n', b'\r')) or len(data.decode()) < 16:
                print('item17 vault put: expected one line of at least 16 characters', file=sys.stderr)
                return 1
            msg = dict(op='put', reason=rest[0], title=rest[1], vault=_vault(rest[2] if len(rest) > 2 else None)[0],
                       bytes=len(data))
        elif verb in ('status', 'keep-check') and not rest:
            msg = dict(op=verb)
        elif verb == 'log' and len(rest) == 2 and rest[0] == '--since':
            msg = dict(op='log', since=rest[1])
        elif verb == 'relogin' and len(rest) == 1:
            msg = dict(op='relogin', provider=rest[0])
        else:
            raise ValueError()
        if rid:
            msg['request'] = rid
        reply, out = call(sock, dict(v=1, **msg), data)
        if not reply['ok']:
            return _refused(reply)
        if msg['op'] == 'status':
            print(json.dumps({k: v for k, v in reply.items() if k != 'ok'}, sort_keys=True))
        elif msg['op'] == 'keep-check':
            print(f"keep-check: {reply.get('missing', '?')} listed item(s) missing")
        else:
            sys.stdout.buffer.write(out)
        return 0
    except (KeyError, IndexError, ValueError):
        print(f'usage: item17 vault {USAGE}', file=sys.stderr)
        return 2
    except ProtocolError as exc:
        print(f'item17 vault: {exc}', file=sys.stderr)
        return 3


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
