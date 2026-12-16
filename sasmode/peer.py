# SPDX-License-Identifier: Apache-2.0
"""Verify a peer's exact session scope without trusting a recyclable pid."""
from common.session_scope import session_cgroup


def in_session(ident, inspector) -> bool:
    if ident.pidfd is None or ident.pidfd_source != "SO_PEERPIDFD":
        return False
    try:
        return (session_cgroup(inspector.cgroup(ident.pid), ident.uid)
                and inspector.pidfd_pid(ident.pidfd) == ident.pid and inspector.alive(ident.pidfd))
    except OSError:
        return False


def foreground(pid: int) -> bool:
    """Refuse a background tty process group; a ttyless session has no job-control groups."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            # comm can contain spaces and parentheses. The last ')' ends it.
            tail = stream.read().rsplit(b")", 1)[1].split()
        group, tty, foreground_group = int(tail[2]), int(tail[4]), int(tail[5])
        return tty == 0 or group == foreground_group
    except (OSError, ValueError, IndexError):
        return False