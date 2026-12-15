"""Approved changes to configured data roots, with fresh operands at execution."""
from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import re
import stat
from contextlib import ExitStack, contextmanager
from tempfile import mkdtemp

from adapt.ops_base import DIRECTORY, Plan, Refusal
from adapt.ops_credentials import class_units, load_class
from adapt.ops_data import (_open_pin, _pin, checked_path, matches_path, need, node_identity,
                            oversight_paths, protected_homes, safe_execute, stale, under)
from common import config

MAX_TREE_NODES = 100_000
MAX_TREE_DEPTH = 128
SYSTEM_MOUNTS = frozenset({'/', '/var', '/var/lib', '/srv', '/srv/pub', '/home'})
SYSTEM_PATHS = ('/etc', '/root', '/usr', '/bin', '/sbin', '/lib', '/lib32', '/lib64', '/libx32',
                '/boot', '/proc', '/sys', '/dev', '/run', '/var/lib/systemd', '/var/lib/apt',
                '/var/lib/dpkg', '/var/lib/polkit-1', '/var/lib/sudo', '/var/log', '/var/spool')
_ACL_ENTRY = re.compile(r'([ug]):([a-z_][a-z0-9_-]{0,31}):([r-][w-][x-])')
_SYSTEMCTL = '/usr/bin/systemctl'
_MOUNT_ESCAPE = re.compile(rb'\\([0-7]{3})')


def _denied(path, pattern):
    # Neither moving a protected subtree nor changing one of its ancestors is safe.
    prefix = '/'.join(pattern.split('/')[:len(path.split('/'))])
    return matches_path(path, prefix)


def _data_root(ctx, path, *, min_depth):
    site = ctx.site
    roots = site.v('ops', 'data_roots')
    root = max((r for r in roots if under(path, r)), key=len, default=None)
    need(root is not None, 'the path is outside the configured data roots', 77, 'not_data')
    guards = (*SYSTEM_PATHS, site.operator_home, *protected_homes(ctx), *site.v('ops', 'private_roots'),
              *site.v('operator', 'job_code_dirs'), *oversight_paths(site), '/srv/queue')
    need(not any(_denied(path, guard) for guard in guards)
         and path not in site.v('operator', 'protected_parents'),
         'system, oversight and private paths are not data', 77, 'oversight')
    # When several nested roots are configured, no outer root authorizes removing a nested one.
    need(not any(r != root and under(r, path) for r in roots),
         'the path contains another configured data root', 77, 'not_data')
    rel = path.removeprefix(root).strip('/')
    need((len(rel.split('/')) if rel else 0) >= min_depth,
         f'the operand needs at least {min_depth} components below {root}')
    return root


def mount_points(ctx):
    root = os.fsencode(os.path.realpath(ctx.root)) if ctx.root else b''
    with open('/proc/self/mountinfo', 'rb') as mountinfo:
        for line in mountinfo:
            raw = _MOUNT_ESCAPE.sub(lambda m: bytes([int(m[1], 8)]), line.split(b' ', 5)[4])
            if not root or raw == root or raw.startswith(root + b'/'):
                yield os.fsdecode(raw[len(root):] or b'/')


def _refuse_mounts(ctx, root, path):
    for mount in mount_points(ctx):
        if under(mount, path) or (under(path, mount) and
                                  (mount not in SYSTEM_MOUNTS or under(mount, root))):
            raise Refusal('data operations cannot cross or contain a mount', 77, 'mount')


def _same(st, other):
    return (st.st_dev, st.st_ino, st.st_ctime_ns) == (other.st_dev, other.st_ino, other.st_ctime_ns)


def _tree(parent, leaf, *, directory_only):
    """Collect exact per-name identities for one removal; only the digest goes on the wire."""
    nodes = {}
    digest = hashlib.sha256()
    size, newest = 0, 0
    device = os.fstat(parent).st_dev

    def walk(pfd, name, rel, depth):
        nonlocal size, newest
        need(len(nodes) < MAX_TREE_NODES and depth <= MAX_TREE_DEPTH, 'data tree is too large to bind')
        with _pin(pfd, name) as (pin, st):
            need(st.st_dev == device, 'data operations cannot cross a mount', 77, 'mount')
            nodes[rel] = st
            digest.update(os.fsencode(rel) + b'\0' + ':'.join(node_identity(st)).encode() + b'\0')
            size += st.st_size if stat.S_ISREG(st.st_mode) else 0
            newest = max(newest, int(st.st_mtime))
            if not rel and directory_only:
                need(stat.S_ISDIR(st.st_mode), 'job-reset needs a directory in the job home')
            if stat.S_ISDIR(st.st_mode):
                fd = _open_pin(pin, os.O_DIRECTORY)
                try:
                    for child in sorted(os.listdir(fd)):
                        walk(fd, child, f'{rel}/{child}', depth + 1)
                finally:
                    os.close(fd)
            if not _same(st, os.fstat(pin)):
                stale('data tree')

    walk(parent, leaf, '', 0)
    return {'count': len(nodes) - 1, 'bytes': size, 'newest_mtime': newest, 'tree_sha256': digest.hexdigest()}, nodes


def _inactive(ctx, units):
    states = {}
    for unit in units:
        code, out, _ = ctx.run([_SYSTEMCTL, 'show', '--property=ActiveState', '--value', '--', unit], timeout=10)
        state = out.strip()
        need(not code and state in (b'inactive', b'failed'),
             f'cannot confirm {unit} is stopped; stop the class before job-reset', 77, 'active')
        states[unit] = state.decode()
    return states


def _restore(source, name, parent, leaf):
    # Recovery after a concurrent rename must not replace an entry at the original name.
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    if renameat2(source, name, parent, os.fsencode(leaf), 1) != 0:  # RENAME_NOREPLACE
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


@contextmanager
def _detach(parent, leaf, expected):
    """Rename into a private sibling, then act by FD. Never unlink an unverified top-level name."""
    path = mkdtemp(prefix=f'/proc/self/fd/{parent}/.ops-remove-')
    name = os.path.basename(path)
    moved = b'entry'
    fd = os.open(name, DIRECTORY, dir_fd=parent)
    info = os.fstat(fd)
    trusted = info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
    try:
        need(trusted, 'removal staging directory was replaced', 1, 'stale')
        pinned = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        if not _same(pinned, expected):
            stale('data operand')
        os.rename(leaf, moved, src_dir_fd=parent, dst_dir_fd=fd)
        try:
            observed = os.stat(moved, dir_fd=fd, follow_symlinks=False)
            if not os.path.samestat(pinned, observed):
                stale('data operand')
            yield fd, moved
        except BaseException:
            try:
                _restore(fd, moved, parent, leaf)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise Refusal(f'could not restore the operand; check {name}/entry', 1, 'partial') from exc
            raise
    finally:
        os.close(fd)
        if trusted:
            try:
                if os.path.samestat(info, os.stat(name, dir_fd=parent, follow_symlinks=False)):
                    os.rmdir(name, dir_fd=parent)
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ENOTEMPTY):
                    raise


def _remove(parent, leaf, nodes, rel, owner, links_removed):
    before = nodes.get(rel)
    with _pin(parent, leaf) as (fd, st):
        key = st.st_dev, st.st_ino
        sibling_links = links_removed.get(key, 0)
        need(before is not None and os.path.samestat(before, st)
             and (not rel or _same(before, st) or (sibling_links and st.st_nlink == before.st_nlink - sibling_links
                   and st.st_mtime_ns == before.st_mtime_ns and st.st_mode == before.st_mode
                   and st.st_uid == before.st_uid and st.st_gid == before.st_gid and st.st_size == before.st_size)),
             'data tree changed during removal; ask again', 1, 'stale')
        if stat.S_ISDIR(st.st_mode):
            directory = _open_pin(fd, os.O_DIRECTORY)
            try:
                # Freeze writable directories before checking and removing entries by name.
                if st.st_uid != owner:
                    os.fchown(directory, owner, -1)
                os.fchmod(directory, 0o700)
                for name in sorted(os.listdir(directory)):
                    _remove(directory, name, nodes, f'{rel}/{name}', owner, links_removed)
            finally:
                os.close(directory)
            os.rmdir(leaf, dir_fd=parent)
        else:
            os.unlink(leaf, dir_fd=parent)
            if st.st_nlink > 1:
                links_removed[key] = sibling_links + 1


def _remove_plan(ctx, verb, argv):
    if verb == 'job-reset':
        need(len(argv) == 2, 'job-reset <class> <relpath>')
        cls, rel = argv
        parts = rel.split('/')
        need(len(parts) <= 16 and all(0 < len(p) <= 64 and p not in ('.', '..') for p in parts),
             'job-reset needs a normalized relative path with at most 16 components')
        manifest, binding = load_class(ctx, cls)
        need(manifest.user not in ctx.protected_users, 'cannot reset a protected account', 77, 'oversight')
        with config.using(ctx.site):
            home, units = manifest.home_dir, class_units(manifest)
        path = checked_path(f'{home}/{rel}')
        root = _data_root(ctx, path, min_depth=1)
        states = _inactive(ctx, units)
        job = {'class': cls, 'manifest': binding, 'home': home, 'units': states}
    else:
        need(len(argv) == 1, 'rm-data <path>')
        path = checked_path(argv[0])
        root = _data_root(ctx, path, min_depth=2)
        job = {}
    _refuse_mounts(ctx, root, path)
    parent, leaf = path.rsplit('/', 1)
    pfd = ctx.open(parent, DIRECTORY)
    identity = node_identity(os.fstat(pfd))[:2]
    tree, _ = _tree(pfd, leaf, directory_only=bool(job))
    facts = {'path': path, 'root': root, 'parent': identity, **job, **tree}

    @safe_execute
    def execute():
        if job:
            m, current = load_class(ctx, cls)
            with config.using(ctx.site):
                current_home, current_units = m.home_dir, class_units(m)
            if current != binding or current_home != home or current_units != units or _inactive(ctx, units) != states:
                stale(path)
        _refuse_mounts(ctx, root, path)
        pfd = ctx.open(parent, DIRECTORY)
        if node_identity(os.fstat(pfd))[:2] != identity:
            stale(path)
        found, nodes = _tree(pfd, leaf, directory_only=bool(job))
        if found != tree:
            stale(path)
        with _detach(pfd, leaf, nodes['']) as (area, name):
            _remove(area, name, nodes, '', ctx.owner, {})
        return 0, f'{path}: removed\n'.encode(), b''

    return Plan(['root-delete-root-files'], facts,
                [f'{verb} {path}: {tree["count"]} entries, {tree["bytes"]} bytes'], execute, house_lock=True)


def _regular(st):
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def _shred_plan(ctx, argv):
    need(len(argv) == 1, 'shred <path>')
    path = checked_path(argv[0])
    root = _data_root(ctx, path, min_depth=2)
    parent, leaf = path.rsplit('/', 1)

    def inspect():
        _refuse_mounts(ctx, root, path)
        pfd = ctx.open(parent, DIRECTORY)
        with _pin(pfd, leaf) as (pin, st):
            need(_regular(st), 'shred needs a regular file with exactly one link')
            with os.fdopen(_open_pin(pin), 'rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            if not _same(os.fstat(pin), st):
                stale(path)
        facts = {'path': path, 'root': root, 'parent': node_identity(os.fstat(pfd))[:2],
                 'identity': node_identity(st), 'size': st.st_size, 'sha256': digest}
        return pfd, st, facts

    _, original, facts = inspect()

    @safe_execute
    def execute():
        pfd, st, current = inspect()
        if current != facts:
            stale(path)
        with _detach(pfd, leaf, st) as (area, name), _pin(area, name) as (pin, detached):
            need(_regular(detached), 'file link count changed; ask again', 1, 'stale')
            fd = _open_pin(pin, os.O_WRONLY)
            try:
                code, _, _ = ctx.run(['/usr/bin/shred', '-n', '1', '-z', f'/proc/self/fd/{fd}'],
                                     pass_fds=(fd,), timeout=120)
            finally:
                os.close(fd)
            need(code == 0, 'shred failed; the file has not been unlinked', code, 'shred')
            os.unlink(name, dir_fd=area)
        os.fsync(pfd)
        return 0, f'{path}: overwritten and unlinked\n'.encode(), b''

    return Plan(['root-secure-delete'], facts,
                [f'shred {path} ({original.st_size} bytes): one overwrite pass, zero, unlink'], execute, house_lock=True)


def _acl_target(ctx, kind, name, *, job_only=False):
    site = ctx.site
    job = name.startswith('job-') or kind == 'g' and name.startswith('q-')
    service = name.startswith(site.prefix + '-')
    need(name not in ctx.protected_users and (job or service and not job_only),
         'ACL targets must be eligible job or framework identities', 77, 'oversight_identity')
    if kind == 'u':
        entry = ctx.user(name)
        need(entry.pw_uid > 0 and (not job or site.uid_min <= entry.pw_uid <= site.uid_max),
             'the user is outside the job identity range', 77, 'not_eligible')
        identity = entry.pw_uid
    else:
        entry = ctx.group(name)
        need(entry.gr_gid > 0 and ctx.protected_users.isdisjoint(entry.gr_mem),
             'cannot grant a group with protected members', 77, 'oversight_identity')
        identity = entry.gr_gid
    for protected in ctx.protected_users:
        try:
            user = ctx.user(protected)
        except Refusal:
            continue
        need(identity != (user.pw_uid if kind == 'u' else user.pw_gid),
             'cannot grant an alias of a protected identity', 77, 'oversight_identity')
    return identity


def _acl_action(ctx, args):
    kind, *rest = args
    if kind == 'mode':
        need(len(rest) == 1 and re.fullmatch(r'0[0-7]{3}', rest[0]), 'acl mode needs a four-digit octal 0NNN')
        mode = rest[0]
        return {'mode': mode}, ['/usr/bin/chmod', mode]
    if kind == 'owner':
        need(len(rest) == 1 and rest[0].count(':') == 1, 'acl owner needs <job-user>:<job-group>')
        user, group = rest[0].split(':')
        need(config.USER_RE.fullmatch(user) and config.USER_RE.fullmatch(group), 'invalid ACL owner or group')
        uid, gid = _acl_target(ctx, 'u', user, job_only=True), _acl_target(ctx, 'g', group, job_only=True)
        return {'user': user, 'group': group, 'uid': uid, 'gid': gid}, ['/usr/bin/chown', f'+{uid}:+{gid}']
    m = _ACL_ENTRY.fullmatch(kind)
    need(m and len(set(rest)) == len(rest) and all(f in ('--default', '--remove') for f in rest),
         'use acl <path> <u|g>:<name>:<rwx> [--default] [--remove]')
    kind, name, perms = m.groups()
    identity = _acl_target(ctx, kind, name)
    default, remove = '--default' in rest, '--remove' in rest
    entry = f'{kind}:{identity}'
    command = ['/usr/bin/setfacl'] + (['-d'] if default else []) + (['-x', entry] if remove else ['-m', f'{entry}:{perms}'])
    return {'type': kind, 'name': name, 'id': identity, 'permissions': perms, 'default': default, 'remove': remove}, command


def _acl_plan(ctx, argv):
    need(2 <= len(argv) <= 4, 'acl <path> <entry|mode|owner> [options]')
    path = checked_path(argv[0])
    root = _data_root(ctx, path, min_depth=0)
    args = argv[1:]
    action, command = _acl_action(ctx, args)

    def inspect(stack):
        _refuse_mounts(ctx, root, path)
        pin = ctx.open(path, os.O_PATH)
        st = os.fstat(pin)
        directory = stat.S_ISDIR(st.st_mode)
        need(directory or _regular(st), 'acl needs a directory or regular file with one link')
        need(not action.get('default') or directory, '--default needs a directory')
        fd = _open_pin(pin)
        stack.callback(os.close, fd)
        need((directory or not st.st_mode & (stat.S_ISUID | stat.S_ISGID))
             and 'security.capability' not in os.listxattr(fd), 'privileged files are not data', 77, 'oversight')
        if not _same(os.fstat(fd), st):
            stale(path)
        return fd, {'path': path, 'root': root, 'identity': node_identity(st), 'action': action,
                    'mode': stat.S_IMODE(st.st_mode), 'uid': st.st_uid, 'gid': st.st_gid}

    with ExitStack() as stack:
        _, facts = inspect(stack)

    @safe_execute
    def execute():
        current, _ = _acl_action(ctx, args)
        with ExitStack() as stack:
            fd, fresh = inspect(stack)
            if current != action or fresh != facts:
                stale(path)
            code, _, _ = ctx.run([*command, f'/proc/self/fd/{fd}'], pass_fds=(fd,), timeout=15)
        return (code, b'', b'ACL operation failed\n') if code else (0, f'{path}: ACL updated\n'.encode(), b'')

    return Plan(['root-acl-perms'], facts, [f'acl {path}: {" ".join(args)}'], execute, house_lock=True)


def prepare(ctx, verb, argv, payload):
    need(not payload, f'{verb} takes no stdin')
    try:
        if verb in ('rm-data', 'job-reset'):
            return _remove_plan(ctx, verb, argv)
        if verb == 'shred':
            return _shred_plan(ctx, argv)
        if verb == 'acl':
            return _acl_plan(ctx, argv)
    except OSError as exc:
        raise Refusal(f'cannot inspect the data operand ({errno.errorcode.get(exc.errno, "OS error")})') from None
    raise Refusal('unknown data change verb')
