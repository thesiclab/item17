# SPDX-License-Identifier: Apache-2.0
"""Ask the vault broker to run one command; the socket returns only status."""
import os
import socket
import sys

from common import paths
from common.peer import peer_uid
from sasmode import read_wire as wire


def run(reason, item, field, command, *, vault=None):
    command = list(command)
    if command[:1] == ['--']:
        command.pop(0)
    if not command:
        print('item17 vault get: --exec needs a command', file=sys.stderr)
        return 2
    # Resolve using the caller's PATH, not the privileged service's environment.
    if '/' not in command[0]:
        from shutil import which
        executable = which(command[0])
        if executable is None:
            print('item17 vault get: command not found', file=sys.stderr)
            return 127
        command[0] = executable
    command[0] = os.path.abspath(command[0])
    packet = wire.encode_exec_request(reason, item, field, command, vault=vault)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
            conn.connect(paths.SAS_READ_SOCKET)
            if peer_uid(conn) != 0:
                raise PermissionError('vault broker is not root')
            if conn.send(packet) != len(packet):
                raise OSError('incomplete vault request')
            reply = conn.recv(wire.EXEC_REPLY_LIMIT + 1)
    except OSError:
        reply = b''
    if len(reply) == 2 and reply[:1] == wire.EXIT_TAG:
        return reply[1]
    error = reply[1:].decode('ascii') if reply[:1] == wire.ERROR_TAG and reply[1:] in wire.ERRORS else 'refused'
    print(f'item17 vault get: {error}', file=sys.stderr)
    return 1
