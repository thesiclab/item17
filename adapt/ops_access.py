"""Permission probing without opening file contents, as the subject's identity."""
from __future__ import annotations

import os
import stat
import sys

MODES = {'r': os.R_OK, 'w': os.W_OK, 'x': os.X_OK}
_DENIED = 66  # distinct from setpriv or interpreter failures


def normalized(path):
    return (path.startswith('/') and not path.startswith('//')
            and os.path.normpath(path) == path and '\x00' not in path)


def check(mode, path):
    if mode not in MODES or not normalized(path):
        return False
    flags = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open('/', flags | os.O_DIRECTORY)
    try:
        for name in path[1:].split('/') if path != '/' else ():
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            if stat.S_ISLNK(os.fstat(fd).st_mode):
                return False
        return os.access(f'/proc/self/fd/{fd}', MODES[mode], effective_ids=True)
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        return False
    finally:
        os.close(fd)


def under(path, root):
    return path == root or path.startswith(root.rstrip('/') + '/')


def private_roots(ctx):
    """Privacy boundaries shared by permission checks and structured metadata."""
    roots = {'/root', ctx.site.operator_home, *ctx.site.v('ops', 'private_roots')}
    roots.update(f'/home/{name}' for name in ctx.protected_users)
    return roots


def prepare(ctx, verb, argv, payload):
    from adapt.ops_base import Plan, Refusal
    from adapt.ops_free import demote
    from adapt.ops_settings import target
    from common import paths

    if payload or len(argv) != 3 or argv[1] not in MODES:
        raise Refusal('access-probe <eligible user> <r|w|x> <absolute data path>')
    name, mode, path = argv
    inaccessible = private_roots(ctx) | {'/proc', '/sys', '/dev', '/run/user'}
    if (not normalized(path) or any(under(path, root) for root in inaccessible)
            or not any(under(path, root) for root in ctx.site.v('ops', 'data_roots'))):
        raise Refusal('use a normalized path in a configured data root outside private paths', 77)
    uid, gid = target(ctx, name, services=True)
    site_paths = paths.table(ctx.site)
    child = f"{site_paths['FW_LIB']}/adapt/ops_access.py"

    def execute():
        if target(ctx, name, services=True) != (uid, gid):
            return 1, b'', b'account changed; ask again\n'
        cmd = [*demote(uid, gid, groups=True), site_paths['PY'], '-I', '-B', child, mode, path]
        code, _, _ = ctx.run(cmd, timeout=10)
        if code in (0, _DENIED):
            return 0, b'no\n' if code else b'yes\n', b''
        return 1, b'', b'access probe unavailable\n'

    return Plan(['root-act-as-other-users'], {'user': name, 'uid': uid, 'gid': gid, 'path': path, 'mode': mode},
                [f'Check {mode} permission as {name} on {path}'], execute)


if __name__ == '__main__':
    if os.geteuid() == 0 or len(sys.argv) != 3 or sys.argv[1] not in MODES or not normalized(sys.argv[2]):
        sys.exit(64)
    sys.exit(0 if check(*sys.argv[1:]) else _DENIED)
