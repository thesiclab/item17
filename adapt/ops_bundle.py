"""Take a caller-readable copy of an Item 17 installer bundle for offline operator review."""
from __future__ import annotations

import fcntl
import hashlib
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt.ops_base import DIRECTORY, Plan, Refusal
from common import approve_canon as canon, paths

MAX_BYTES = 64 << 20
MAX_ENTRIES = 4096
MAX_MANIFEST = 2 << 20
_SNAPSHOT_CAP = MAX_BYTES + MAX_MANIFEST + 8
REQUIRED = {'run.sh', 'SHA256SUMS', 'files.list'}
_TOP_FILES = REQUIRED | {'undo.sh.in'}


def _plain(path):
    return (len(path) <= 1024 and all(c.isprintable() for c in path) and '\\' not in path
            and all(part not in ('', '.', '..') for part in path.split('/')))


def _payload_path(path):
    return path.startswith('payload/') and len(path.split('/')) <= 64 and _plain(path)


def _snapshot(source, fd):
    """The unprivileged reader writes file bytes, a canonical manifest, and its length."""
    items = []
    total = count = 0

    def walk(parent, prefix, out):
        nonlocal total, count
        with os.scandir(parent) as entries:
            for entry in entries:
                name = entry.name
                rel = prefix + name
                count += 1
                if count > MAX_ENTRIES or not (rel in _TOP_FILES or rel == 'payload' or _payload_path(rel)):
                    raise ValueError('unexpected bundle path')
                if rel == 'payload' or (_payload_path(rel) and entry.is_dir(follow_symlinks=False)):
                    child = os.open(name, DIRECTORY, dir_fd=parent)
                    try:
                        walk(child, rel + '/', out)
                    finally:
                        os.close(child)
                    continue
                # Pin and inspect the inode before opening it for I/O. No devices or pipes.
                operand = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    st = os.fstat(operand)
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or total + st.st_size > MAX_BYTES:
                        raise ValueError('bundle files must be regular, single-link and fit within the size limit')
                    if stat.S_IMODE(st.st_mode) & ~0o777:
                        raise ValueError('bundle files cannot have special mode bits')
                    with open(f'/proc/self/fd/{operand}', 'rb') as src:
                        remaining = st.st_size
                        while remaining:
                            data = src.read(min(remaining, 65536))
                            if not data:
                                raise ValueError('bundle changed while being read')
                            out.write(data)
                            remaining -= len(data)
                        if src.read(1):
                            raise ValueError('bundle changed while being read')
                finally:
                    os.close(operand)
                items.append({'path': rel, 'size': st.st_size, 'mode': stat.S_IMODE(st.st_mode)})
                total += st.st_size

    # Open every directory under the current (caller) identity and refuse symlinks in the entire source path.
    parent = os.open('/', DIRECTORY)
    try:
        parts = source.split('/')[1:]
        for index, part in enumerate(parts):
            flags = (os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW) if index + 1 < len(parts) else DIRECTORY
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        with os.fdopen(fd, 'wb', closefd=False) as out:
            walk(parent, '', out)
            raw = canon.canonical(items)
            if len(raw) > MAX_MANIFEST:
                raise ValueError('bundle manifest too large')
            out.write(raw)
        footer = total.to_bytes(4, 'big') + len(raw).to_bytes(4, 'big')
        if os.pwrite(fd, footer, _SNAPSHOT_CAP - len(footer)) != len(footer):
            raise OSError('short snapshot footer write')
    finally:
        os.close(parent)


def _collect(ctx, source, fd):
    user = ctx.user(ctx.caller)
    if not ctx.uid or user.pw_uid != ctx.uid or not user.pw_gid:
        raise Refusal('bundle submission requires the non-root caller account', 77, 'not_eligible')
    try:
        result = subprocess.run([ctx.site.python, '-IB', str(Path(__file__).resolve()), '--snapshot',
                                 source, str(fd)], cwd='/', env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'},
                                user=ctx.uid, group=user.pw_gid, extra_groups=os.getgrouplist(ctx.caller, user.pw_gid),
                                umask=0o077, pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30)
    except subprocess.TimeoutExpired:
        raise Refusal('timed out reading bundle as the caller', 124, 'bundle_unreadable') from None
    if result.returncode:
        raise Refusal('use a readable Item 17 bundle with no links, at most 64 MiB', 77, 'bundle_unreadable')


def _entries(fd):
    footer = os.pread(fd, 8, _SNAPSHOT_CAP - 8)
    total_size = int.from_bytes(footer[:4], 'big')
    manifest_size = int.from_bytes(footer[4:], 'big')
    if total_size > MAX_BYTES or not 1 <= manifest_size <= MAX_MANIFEST:
        raise ValueError('invalid bundle snapshot length')
    items = canon.parse_canonical(os.pread(fd, manifest_size, total_size))
    if not isinstance(items, list) or not len(REQUIRED) <= len(items) <= MAX_ENTRIES:
        raise ValueError('invalid bundle manifest')
    names = set()
    total = 0
    for item in items:
        if not isinstance(item, dict) or item.keys() != {'path', 'size', 'mode'}:
            raise ValueError('invalid bundle entry')
        rel, length, mode = item['path'], item['size'], item['mode']
        if (not isinstance(rel, str) or rel in names or not (rel in _TOP_FILES or _payload_path(rel))
                or type(length) is not int or length < 0
                or type(mode) is not int or not 0 <= mode <= 0o777):
            raise ValueError('invalid or duplicate bundle path, size or mode')
        names.add(rel)
        total += length
    if not REQUIRED <= names or total != total_size:
        raise ValueError('missing bundle files or incorrect bundle size')
    if any(parent in names for rel in names for parent in _parents(rel)):
        raise ValueError('bundle file conflicts with a directory')
    return items


def _parents(rel):
    while '/' in rel:
        rel = rel.rpartition('/')[0]
        yield rel


def _write_file(path, raw):
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fchmod(f.fileno(), 0o600)
        os.fsync(f.fileno())


def _place(fd, bundle, items):
    offset = 0
    for item in items:
        fp = bundle / item['path']
        fp.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        with fp.open('xb') as out:
            remaining = item['size']
            while remaining:
                data = os.pread(fd, min(remaining, 65536), offset)
                if not data:
                    raise ValueError('incomplete bundle file')
                digest.update(data)
                out.write(data)
                remaining -= len(data)
                offset += len(data)
            item['sha256'] = digest.hexdigest()
            out.flush()
            os.fchmod(out.fileno(), item['mode'])
            os.fsync(out.fileno())


def _check_payload(bundle, items):
    payload = [(e['path'][len('payload'):], e['sha256']) for e in items if _payload_path(e['path'])]
    listing = ''.join(f'{name}\n' for name, _ in payload).encode()
    checksums = ''.join(f'{digest}  {name}\n' for name, digest in payload).encode()
    for name, expected in (('files.list', listing), ('SHA256SUMS', checksums)):
        with (bundle / name).open('rb') as f:
            if f.read(len(expected) + 1) != expected:
                raise ValueError(f'{name} does not match the copied payload')


def _sync_dirs(stage):
    for directory, _, _ in os.walk(stage, topdown=False):
        fd = os.open(directory, DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _submit(ctx, path):
    folder = paths.table(ctx.site)['OPS_STATE'] + '/bundles'
    inbox = ctx.open(folder, DIRECTORY, trusted_parents=True)
    st = os.fstat(inbox)
    if st.st_uid != ctx.owner or stat.S_IMODE(st.st_mode) != 0o700:
        raise Refusal('the operator must provide a root-owned, private bundle inbox', 77, 'unsafe_parent')
    stage_name = '.incoming-' + uuid4().hex
    stage = Path(f'/proc/self/fd/{inbox}') / stage_name
    with os.fdopen(os.memfd_create('ops-bundle', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING), 'rb') as snapshot:
        fd = snapshot.fileno()
        os.ftruncate(fd, _SNAPSHOT_CAP)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW)
        _collect(ctx, ctx.path(path), fd)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL)
        os.mkdir(stage_name, 0o700, dir_fd=inbox)
        try:
            items = _entries(fd)
            bundle = stage / 'bundle'
            _place(fd, bundle, items)
            items.sort(key=lambda e: e['path'])
            _check_payload(bundle, items)
            manifest = canon.canonical({'v': 1, 'files': items})
            bid = canon.sha256_hex(manifest)
            _write_file(stage / 'manifest.json', manifest)
            _write_file(stage / 'submitter.json', canon.canonical({'v': 1, 'bundle': bid, 'by': ctx.caller,
                                                                 'uid': ctx.uid, 'at': ctx.now}))
            _sync_dirs(stage)
            fcntl.flock(inbox, fcntl.LOCK_EX)
            try:
                try:
                    os.stat(bid, dir_fd=inbox, follow_symlinks=False)
                except FileNotFoundError:
                    os.rename(stage_name, bid, src_dir_fd=inbox, dst_dir_fd=inbox)
                    os.fsync(inbox)
                else:
                    raise Refusal('this bundle digest is already submitted', 77, 'bundle_duplicate')
            finally:
                fcntl.flock(inbox, fcntl.LOCK_UN)
        except ValueError as exc:
            raise Refusal(f'invalid Item 17 bundle: {exc}') from None
        finally:
            if stage.exists():
                shutil.rmtree(stage)
    return 0, f'submitted {bid} for manual review; not approved or run\n'.encode(), b''


def prepare(ctx, verb, argv, payload):
    if (payload or len(argv) != 1 or not argv[0].startswith('/') or not _plain(argv[0][1:])):
        raise Refusal('use bundle-submit <absolute Item 17 bundle folder> with no stdin')
    path = argv[0]
    for private in (ctx.site.operator_home, *ctx.site.v('ops', 'private_roots')):
        if private == '/' or path == private or path.startswith(private + '/') or private.startswith(path + '/'):
            raise Refusal('stage the Item 17 bundle outside private directories', 77, 'unsafe_path')
    return Plan([], {}, ['Stage an Item 17 bundle for manual operator review; never run it'], lambda: _submit(ctx, path))


if __name__ == '__main__':
    # Executed with -I as the authenticated submitter. Do not load site configuration in this process.
    if len(sys.argv) != 4 or sys.argv[1] != '--snapshot':
        sys.exit(2)
    try:
        _snapshot(sys.argv[2], int(sys.argv[3]))
    except (OSError, ValueError):
        sys.exit(1)
