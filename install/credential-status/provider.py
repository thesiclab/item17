# SPDX-License-Identifier: Apache-2.0
"""Report the laptop's Sas lease to the read-only credential indicator."""
import json
import os
from pathlib import Path
import stat
import time


LEASE_PATH = Path('@SAS_STATUS@')  # Resolved from the site when the native payload is staged.
BOOT_ID_PATH = Path('/proc/sys/kernel/random/boot_id')
FIELDS = {'schema_version', 'boot_id', 'generation', 'mode', 'deadline', 'heartbeat'}
NS_PER_SECOND = 1_000_000_000
NS_PER_MS = 1_000_000
MAX_RECORD_BYTES = 512
FRESH_NS = 30 * NS_PER_SECOND
MAX_LEASE_NS = 86400 * NS_PER_SECOND
MAX_REPLY_MS = 5000


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('duplicate lease field')
    return fields


def _read_lease(path):
    # Walk from the root: an untrusted parent could substitute a different record.
    if not path.is_absolute() or '..' in path.parts:
        return None
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return None
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o7022:
            return None
        data = source.read(MAX_RECORD_BYTES + 1)
    if len(data) <= MAX_RECORD_BYTES:
        return json.loads(data.decode('utf-8'), object_pairs_hook=_unique_fields)
    return None


def _active_observation(path):
    lease = _read_lease(path)
    if (not isinstance(lease, dict) or lease.keys() != FIELDS or lease['mode'] != 'sas'
            or any(type(lease[key]) is not int for key in ('schema_version', 'generation', 'heartbeat', 'deadline'))
            or lease['schema_version'] != 2 or not 0 <= lease['generation'] < 2**64):
        return None
    heartbeat, deadline = lease['heartbeat'], lease['deadline']
    if not (0 <= heartbeat < deadline < 2**63 and deadline - heartbeat <= MAX_LEASE_NS):
        return None
    if lease['boot_id'] != BOOT_ID_PATH.read_text(encoding='ascii').strip():
        return None
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if now < heartbeat:
        return None
    validity = min(deadline, heartbeat + FRESH_NS) - now
    valid_ms = min(MAX_REPLY_MS, validity // NS_PER_MS)
    if valid_ms <= 0:
        return None
    return {'mode': 'active', 'seconds_left': (deadline - now + NS_PER_SECOND - 1) // NS_PER_SECOND,
            'valid_for_ms': valid_ms}


def read_observation(path=LEASE_PATH):
    """Sas is off unless a fresh, root-published lease proves otherwise."""
    try:
        active = _active_observation(path)
    except (OSError, ValueError):
        active = None
    if active is not None:
        return active
    return {'mode': 'locked', 'seconds_left': None, 'valid_for_ms': MAX_REPLY_MS}
