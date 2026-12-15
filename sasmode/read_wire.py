# SPDX-License-Identifier: Apache-2.0
"""Vault exec status and door sweep notes over the local broker socket."""
from __future__ import annotations

import base64
import json

TEXT_LIMIT = 256       # reason, item selector, field and vault name
VALUE_LIMIT = 65536    # one vault value
EXIT_TAG = b'\x02'     # followed by one exit-status byte for a v3 exec
ERROR_TAG = b'\x01'    # followed by one reason word (ERRORS)
NOTED = b'\x03'  # reply to a note: the broker holds the value's keyed hashes for the end-of-lease sweep
ERRORS = (b'bad_request', b'unknown_vault', b'not_in_vault', b'ambiguous_item',
          b'empty_value', b'audit_error', b'provider_error', b'exec_error', b'not_exportable',
          b'not_listed', b'touch_required', b'bad_config')
# A note carries one base64 value to the broker for sweep fingerprinting.
REQUEST_LIMIT = 8192 + (VALUE_LIMIT + 2) // 3 * 4
EXEC_REQUEST_LIMIT = 8192
EXEC_REPLY_LIMIT = 64


def encode_exec_request(reason, item, field, command, *, vault=None):
    request = dict(v=3, op='exec', reason=reason, item=item, field=field, command=command)
    if vault is not None:
        request['vault'] = vault
    return json.dumps(request, separators=(',', ':')).encode('utf-8')


def encode_note_request(reason, item, value):
    """Tell the broker about a value the vault door served during the lease (`item17 vault get --exec`).

    The broker keeps only its keyed hashes, for the end-of-lease sweep, and replies NOTED.
    """
    return json.dumps(dict(v=2, op='note', reason=reason, item=item, value=base64.b64encode(value).decode('ascii')),
                      separators=(',', ':')).encode('ascii')
