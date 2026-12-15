"""Job-deliverable systemd credentials; plaintext is accepted only as sealing input."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import os
import secrets
import stat
import struct
import time
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass

from adapt.ops_base import Plan, Refusal
from adapt.ops_cred_probe import NAME, decrypts
from adapt.ops_data import _open_pin, need, node_identity, safe_execute, stale
from common import config, paths
from manifest import newjob, schema

MAX_VALUE = 65536
_MAX_SEAL = 256 << 10
_MAX_MANIFEST = 1 << 20
CRED_REPLACE_ROW = 'root-cred-seal-replace'


def _trusted(st, owner, *, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    return (kind(st.st_mode) and st.st_uid == owner and not st.st_mode & 0o022
            and (directory or st.st_nlink == 1))


def load_class(ctx, cls):
    """Read exactly one installed, trusted manifest; return it and its checked identity."""
    need(schema.CLASS_RE.fullmatch(cls), 'use an installed job class name')
    directory = paths.table(ctx.site)['MANIFEST_DIR']
    candidates = []
    for path in (f'{directory}/{cls}.toml', f'{directory}/{cls}/job.toml'):
        try:
            fd = ctx.open(path, os.O_PATH, trusted_parents=True)
        except FileNotFoundError:
            continue
        candidates.append((path, fd))
    need(len(candidates) == 1, 'expected exactly one installed manifest for the class', 77, 'manifest')
    path, fd = candidates[0]
    before = os.fstat(fd)
    need(_trusted(before, ctx.owner), 'use a root-owned, non-writable manifest with one link', 77, 'manifest')
    with os.fdopen(_open_pin(fd), 'rb') as stream:
        raw = stream.read(_MAX_MANIFEST + 1)
    need(len(raw) <= _MAX_MANIFEST, 'installed manifest is too large', 77, 'manifest')
    if node_identity(os.fstat(fd)) != node_identity(before):
        stale(path)
    try:
        with config.using(ctx.site):
            m = schema.parse(tomllib.loads(raw.decode()), source=path)
    except (schema.ManifestError, UnicodeError, tomllib.TOMLDecodeError):
        raise Refusal('the installed job manifest is invalid', 77, 'manifest') from None
    need(m.job_class == cls, 'manifest class does not match its installed path', 77, 'manifest')
    return m, {'path': path, 'identity': node_identity(before), 'sha256': hashlib.sha256(raw).hexdigest()}


def load_manifest(ctx, cls):
    """Load an installed class using the public manifest schema."""
    return load_class(ctx, cls)[0]


def class_units(m) -> list[str]:
    """Use the same unit inventory as the installer, including generated extension units."""
    return newjob.class_units(m)


@dataclass
class _Credential:
    path: str
    directory: int | None
    pin: int | None
    facts: dict


def _well_formed(envelope):
    """Bounded offline check of the systemd encrypted credential envelope, not decryption."""
    try:
        raw = base64.b64decode(b''.join(envelope.split()), validate=True)
    except ValueError:
        return False
    if len(raw) < 32:
        return False
    # UUID followed by four little-endian uint32s: key, block, IV and tag sizes.
    key, block, iv, tag = struct.unpack_from('<IIII', raw, 16)
    return (any(raw[:16]) and 0 < key <= 64 and 0 < block <= 64 and 0 < iv <= 64 and 0 < tag <= 64
            and len(raw) > ((32 + iv + 7) & ~7) + tag)


def _inspect(ctx, cls, name, *, mutating=False):
    m, manifest = load_class(ctx, cls)
    need(m.user not in ctx.protected_users, 'credentials of protected accounts are operator-only', 77, 'oversight')
    need(name in m.raw_credentials, 'the manifest does not deliver this encrypted job credential', 77, 'credential')
    directory = f"{paths.table(ctx.site)['CREDSTORE']}/{m.user}"
    path = f'{directory}/{name}'
    facts = {'class': cls, 'name': name, 'path': path, 'manifest': manifest, 'store': None, 'seal': None}
    try:
        dfd = ctx.open(directory, os.O_RDONLY | os.O_DIRECTORY, trusted_parents=True)
    except FileNotFoundError:
        return _Credential(path, None, None, facts)
    folder = os.fstat(dfd)
    need(_trusted(folder, ctx.owner, directory=True), 'use a root-owned, non-writable credential store', 77, 'credential')
    facts['store'] = node_identity(folder)[:2]
    try:
        fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    except FileNotFoundError:
        return _Credential(path, dfd, None, facts)
    ctx.stack.callback(os.close, fd)
    before = os.fstat(fd)
    if not (_trusted(before, ctx.owner) and not before.st_mode & 0o077):
        need(not mutating, 'use a root-owned private seal with one link', 77, 'credential')
        facts['seal'] = {'identity': node_identity(before), 'status': 'unsafe'}
        return _Credential(path, dfd, fd, facts)
    with os.fdopen(_open_pin(fd), 'rb') as stream:
        envelope = stream.read(_MAX_SEAL + 1)
    if node_identity(os.fstat(fd)) != node_identity(before):
        stale(path)
    status = 'sealed' if len(envelope) <= _MAX_SEAL and _well_formed(envelope) else 'malformed'
    facts['seal'] = {'identity': node_identity(before), 'status': status,
                     'sha256': hashlib.sha256(envelope).hexdigest(), 'size': before.st_size}
    return _Credential(path, dfd, fd, facts)


def _status(cred):
    seal = cred.facts['seal']
    return seal['status'] if seal else 'missing'


def _check_leaf(cred, name):
    try:
        current = os.stat(name, dir_fd=cred.directory, follow_symlinks=False)
    except FileNotFoundError:
        current = None
    seal = cred.facts['seal']
    if (None if current is None else node_identity(current)) != (None if seal is None else seal['identity']):
        stale(cred.path)


@contextmanager
def _staging(dfd):
    name = '.seal-' + secrets.token_hex(12)
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        yield name, fd
    finally:
        os.close(fd)
        try:
            os.unlink(name, dir_fd=dfd)
        except FileNotFoundError:
            pass  # replacement consumes the staging name


def _keep(dfd, name, suffix, now):
    base = name + suffix + time.strftime('%Y%m%dT%H%M%S', time.gmtime(now))
    target = base
    sequence = 1
    while True:
        try:
            os.link(name, target, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            return target
        except FileExistsError:
            sequence += 1
            target = f'{base}-{sequence}'


def _seal(ctx, cred, name, payload, recheck):
    with _staging(cred.directory) as (temp, fd):
        code, ciphertext, _ = ctx.run([
            '/usr/bin/systemd-creds', 'encrypt', '--with-key=host+tpm2', f'--name={name}', '-', '-',
        ], stdin=payload, timeout=60)
        if code or len(ciphertext) > _MAX_SEAL or not _well_formed(ciphertext):
            return 1, b'', b'credential encryption failed\n'
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(ciphertext)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        if not decrypts(ctx, name, fd):
            return 1, b'', b'new seal could not be verified\n'
        recheck()
        if cred.pin is None:
            # Publish only if still absent. The finally block removes the private staging link.
            os.link(temp, name, src_dir_fd=cred.directory, dst_dir_fd=cred.directory, follow_symlinks=False)
        else:
            backup = _keep(cred.directory, name, '.before-', ctx.now)
            try:
                os.rename(temp, name, src_dir_fd=cred.directory, dst_dir_fd=cred.directory)
            except OSError:
                os.unlink(backup, dir_fd=cred.directory)
                raise
        digest = hashlib.sha256(ciphertext).hexdigest()
    os.fsync(cred.directory)
    return 0, f'ok {digest}\n'.encode(), b''


def prepare(ctx, verb, argv, payload) -> Plan:
    replace = verb == 'cred-seal' and len(argv) == 3 and argv[2] == '--replace'
    need(verb in ('cred-check', 'cred-decrypt', 'cred-seal', 'cred-unseal') and (len(argv) == 2 or replace),
         'use cred-check|cred-decrypt|cred-unseal <class> <name> or cred-seal <class> <name> [--replace]')
    cls, name = argv[:2]
    need(NAME.fullmatch(name), 'use a valid encrypted job credential name')
    sealing = verb == 'cred-seal'
    mutating = sealing or verb == 'cred-unseal'
    need(1 <= len(payload) <= MAX_VALUE if sealing else not payload,
         'cred-seal takes 1..65536 bytes on stdin' if sealing else f'{verb} takes no stdin')
    initial = _inspect(ctx, cls, name, mutating=mutating)
    status = _status(initial)
    if sealing:
        need(initial.directory is not None, 'the operator installs the credential store first', 77, 'credential')
        need(initial.pin is None or replace, 'this credential already exists; --replace requires Touch', 77, 'credential')
    elif verb == 'cred-unseal':
        need(initial.pin is not None, 'there is no sealed file to move', 77, 'credential')

    def recheck():
        current = _inspect(ctx, cls, name, mutating=mutating)
        if current.facts != initial.facts:
            stale(initial.path)
        return current

    @safe_execute
    def execute():
        if not mutating:
            current = recheck()
            if verb == 'cred-check':
                return 0, f'{status}\n'.encode(), b''
            ok = status == 'sealed' and decrypts(ctx, name, current.pin)
            return 0, b'decrypts: yes\n' if ok else b'decrypts: no\n', b''
        fcntl.flock(initial.directory, fcntl.LOCK_EX)
        try:
            current = recheck()
            return mutate(current)
        finally:
            fcntl.flock(initial.directory, fcntl.LOCK_UN)

    def mutate(current):
        _check_leaf(current, name)
        if sealing:
            return _seal(ctx, current, name, payload, recheck)
        backup = _keep(current.directory, name, '.removed-', ctx.now)
        try:
            os.unlink(name, dir_fd=current.directory)
        except OSError:
            os.unlink(backup, dir_fd=current.directory)
            raise
        os.fsync(current.directory)
        return 0, f'kept as {backup}\n'.encode(), b''

    row = CRED_REPLACE_ROW if replace else 'root-cred-seal' if mutating else 'root-' + verb
    summary = [f'{verb} {cls} {name}']
    if replace or verb == 'cred-unseal':
        summary.append('keep the previous encrypted file in the credential store')
    return Plan([row], initial.facts, summary, execute, house_lock=mutating)
