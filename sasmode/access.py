# SPDX-License-Identifier: Apache-2.0
"""Sas authorization requires the configured operator, a session scope and a live lease."""
import os
import pwd

from common import config
from common.peer import PeerInspector
from common.session_scope import session_cgroup
from sasmode.peer import in_session
from sasmode.status import read_status


def site_operator_uid() -> int:
    return pwd.getpwnam(config.site().operator).pw_uid


def interactive_peer(conn, *, operator_uid=None, inspector=None):
    """Return a pinned session peer (caller owns the pidfd), or None."""
    inspector = inspector if inspector is not None else PeerInspector()
    try:
        uid = site_operator_uid() if operator_uid is None else operator_uid
        pid, actual, gid = inspector.credentials(conn)
        if actual != uid or uid == 0 or pid <= 0:
            return None
        ident = inspector.identify(conn)
    except (OSError, KeyError, ValueError):
        return None
    valid = False
    try:
        valid = (ident.pid, ident.uid, ident.gid) == (pid, actual, gid) and in_session(ident, inspector)
        return ident if valid else None
    finally:
        if not valid:
            inspector.close(ident.pidfd)


def skip_touch(conn, *, operator_uid=None) -> bool:
    if conn is None or (lease := read_status()) is None or lease.mode != "sas":
        return False
    inspector = PeerInspector()
    ident = interactive_peer(conn, operator_uid=operator_uid, inspector=inspector)
    if ident is None:
        return False
    inspector.close(ident.pidfd)
    return True


def local_status():
    """Hook entry point: check this process rather than a socket peer."""
    try:
        uid = os.getuid()
        if uid == 0 or uid != site_operator_uid() or not session_cgroup(PeerInspector().cgroup(os.getpid()), uid):
            return None
        lease = read_status()
        return lease if lease is not None and lease.mode == "sas" else None
    except (OSError, KeyError, ValueError):
        return None
