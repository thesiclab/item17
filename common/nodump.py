# SPDX-License-Identifier: Apache-2.0
"""Keep secrets held in memory out of core files."""
from __future__ import annotations

import ctypes
import resource


def no_core_dumps() -> None:
    """No core file, and not dumpable (prctl PR_SET_DUMPABLE 0, which also keeps other processes of the same uid from
    ptrace and /proc/<pid>/mem). A child that execs becomes dumpable again but keeps the zero core size."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0:   # PR_SET_DUMPABLE
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0)")
