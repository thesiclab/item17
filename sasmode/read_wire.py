# SPDX-License-Identifier: Apache-2.0
<<<<<<< HEAD
"""Vault exec request and status-only reply over the local broker socket."""
import json

TEXT_LIMIT = 256
VALUE_LIMIT = 65536
REQUEST_LIMIT = 8192
REPLY_LIMIT = 64
ERROR_TAG = b'\x01'
EXIT_TAG = b'\x02'
ERRORS = (b'bad_request', b'unknown_vault', b'not_in_vault', b'ambiguous_item',
          b'empty_value', b'audit_error', b'provider_error', b'exec_error')


def encode_exec_request(reason, item, field, command, *, vault=None):
    request = dict(v=3, op='exec', reason=reason, item=item, field=field, command=command)
    if vault is not None:
        request['vault'] = vault
    return json.dumps(request, separators=(',', ':')).encode('utf-8')
=======
"""One read over a trusted local broker socket, with a connector-private reply key.

Only the authenticated sender and the broker see the outgoing request. A duplicate
of the client endpoint can dequeue its reply but cannot read the sent request.
Generate the key after any fork; neither log it nor share it with other processes.
This does not protect against a connector that forwards its key or plaintext, or
against another process with access to its memory.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TEXT_LIMIT = 256       # reason, item selector, field and vault name
VALUE_LIMIT = 65536    # one vault value
_VALUE_TAG = b'\x02'
ERROR_TAG = b'\x01'    # followed by one reason word (ERRORS)
NOTED = b'\x03'  # reply to a note: the broker holds the value's keyed hashes for the end-of-lease sweep
ERRORS = (b'bad_request', b'unknown_vault', b'not_in_vault', b'ambiguous_item',
          b'empty_value', b'audit_error', b'provider_error')
_HEADER = struct.Struct('!cQ12s')  # tag, CLOCK_BOOTTIME deadline in ns, GCM nonce
REPLY_LIMIT = _HEADER.size + VALUE_LIMIT + 16
# A note carries one value (base64) to the broker; reads stay far below this.
REQUEST_LIMIT = 8192 + (VALUE_LIMIT + 2) // 3 * 4


def _boottime_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def encode_read_request(reason, item, field, *, vault=None):
    """Return (packet, reply_key) for a single request; never reuse the key.

    Accept at most REPLY_LIMIT bytes in one seqpacket and reject truncation.
    """
    key = AESGCM.generate_key(bit_length=256)
    request = dict(v=2, op='read', reason=reason, item=item, field=field, reply_key=key.hex())
    if vault is not None:
        request['vault'] = vault
    return json.dumps(request, separators=(',', ':')).encode('utf-8'), key


def encode_note_request(reason, item, value):
    """Tell the broker about a value the vault door served during the lease (`item17 vault get --exec`).

    The broker keeps only its keyed hashes, for the end-of-lease sweep, and replies NOTED.
    """
    return json.dumps(dict(v=2, op='note', reason=reason, item=item, value=base64.b64encode(value).decode('ascii')),
                      separators=(',', ':')).encode('ascii')


def seal_value(key, value, deadline):
    """The broker's success reply: the value under the client's one-use key, bound to the lease deadline."""
    nonce = os.urandom(12)
    header = _HEADER.pack(_VALUE_TAG, deadline, nonce)
    return header + AESGCM(key).encrypt(nonce, value, header)


def open_value(packet, key, *, clock=_boottime_ns):
    """Open a success packet from this boot, or raise ValueError; errors use ERROR_TAG."""
    if not _HEADER.size + 16 < len(packet) <= REPLY_LIMIT:
        raise ValueError('invalid Sas Mode value packet')
    tag, deadline, nonce = _HEADER.unpack_from(packet)
    if tag != _VALUE_TAG:
        raise ValueError('invalid Sas Mode value packet')
    if clock() >= deadline:
        raise ValueError('Sas Mode value expired')
    try:
        value = AESGCM(key).decrypt(nonce, packet[_HEADER.size:], packet[:_HEADER.size])
    except InvalidTag:
        raise ValueError('invalid Sas Mode value packet') from None
    if clock() >= deadline:
        raise ValueError('Sas Mode value expired')
    return value
>>>>>>> origin/dev
