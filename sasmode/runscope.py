# SPDX-License-Identifier: Apache-2.0
"""The scopes Sas Mode values run in, and the root step that ends them with the lease.

`item17 vault get --exec` (adapt/sas_exec.py) runs its command in a transient scope of the operator's user
manager named <prefix>-sas-run-<uuid>.scope. Teardown kills every such scope's whole cgroup through
cgroup.kill, so no process holding a value outlives the lease. The operator's other scopes and processes
(its interactive session) are never touched.
"""
from __future__ import annotations

import os
import re

from common import paths

CGROUP_ROOT = '/sys/fs/cgroup'
_MAX_DIRS = 20000  # the user manager's tree is operator-writable; bound the walk
_UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'


def scope_prefix() -> str:
    return f'{paths.PREFIX}-sas-run-'


def scope_name(name: str) -> bool:
    return re.fullmatch(re.escape(scope_prefix()) + _UUID + r'\.scope', name) is not None


def user_manager(uid, root=CGROUP_ROOT):
    return f'{root}/user.slice/user-{uid}.slice/user@{uid}.service'


def kill_run_scopes(uid, root=CGROUP_ROOT):
    """SIGKILL every process in every run scope under the uid's user manager; return the scope count.

    A missing user manager (the operator is logged out) is zero scopes. Raises OSError when a scope
    could not be killed or the tree is too large to walk, so teardown can report it.
    """
    killed = 0
    failed = []
    seen = 0
    stack = [user_manager(uid, root)]
    while stack:
        path = stack.pop()
        try:
            entries = list(os.scandir(path))
        except FileNotFoundError:
            continue
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False):
                continue
            seen += 1
            if seen > _MAX_DIRS:
                raise OSError('user manager cgroup tree too large to walk')
            if scope_name(entry.name):
                try:
                    with open(os.path.join(entry.path, 'cgroup.kill'), 'wb', buffering=0) as kill:
                        kill.write(b'1')
                    killed += 1
                except FileNotFoundError:
                    pass  # the scope ended on its own
                except OSError:
                    failed.append(entry.name)
            else:
                stack.append(entry.path)
    if failed:
        raise OSError(f'{len(failed)} Sas run scope(s) could not be killed')
    return killed
