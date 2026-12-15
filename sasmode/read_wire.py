# SPDX-License-Identifier: Apache-2.0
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
