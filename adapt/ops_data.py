"""Bounded file inspection; only numeric stat fields can use the door's identity."""
from __future__ import annotations

import errno
import fnmatch
import hashlib
import json
import os
import re
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

if __name__ == '__main__':
    # The installed worker runs with -I, without the caller's Python environment.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt.ops_base import DIRECTORY, Plan, Refusal
from common import paths

READ_TIMEOUT = 60
MAX_OUTPUT = 1 << 20
MAX_NODES = 10_000
MAX_DEPTH = 6
READ_OPS = ('cat', 'ls', 'stat', 'sha256', 'grep', 'find', 'test')
PRIVATE_OPS = ('cat', 'ls', 'stat', 'sha256')
CONTENT_OPS = ('cat', 'sha256', 'grep')
PUBLIC_ROOTS = ('/etc', '/usr/local', '/var/lib', '/var/log', '/srv', '/run/systemd', '/opt')
_SECRET_COMPONENT = re.compile(
    r'(?i)(?:^|[._-])(?:credentials?|credstore|secrets?|tokens?|passwords?|passwd|shadow|private|keys?)'
    r'(?:$|[._-])|^\.(?:ssh|gnupg|aws|kube|netrc)$|\.(?:pem|key|p12|pfx)$'
)
_SECRET_VALUE = re.compile(
    rb'(?i)((?:token|secret|password|passwd|pass|key|bearer|authorization|cookie|private)'
    rb'[^=\r\n:]{0,20}[=:])[^\r\n]*'
)
_PEM = re.compile(rb'-----BEGIN [A-Z0-9 ][^-]*-----')


def need(ok, message, code=64, reason='bad_shape'):
    if not ok:
        raise Refusal(message, code, reason)


def checked_path(path: str) -> str:
    need(path.startswith('/') and path != '/' and not path.startswith('//') and os.path.normpath(path) == path
         and all(' ' <= c <= '~' for c in path), 'use a normalized absolute path without symlinks')
    return path


def under(path: str, directory: str) -> bool:
    return path == directory or path.startswith(directory.rstrip('/') + '/')


def matches_path(path: str, pattern: str) -> bool:
    """A protected glob denotes subtrees, without letting * cross a path separator."""
    candidate, parts = path.split('/'), pattern.split('/')
    return len(candidate) >= len(parts) and all(fnmatch.fnmatchcase(p, g) for p, g in zip(candidate, parts))


def oversight_paths(site) -> tuple[str, ...]:
    p = site.prefix
    t = paths.table(site)
    return (
        t['APPROVE_STATE'], t['MINT_KEY_DIR'], t['OPS_STATE'], t['OPS_RUNTIME'], t['OPS_LOG'], t['INSTALL_LOCK'],
        f'/var/lib/{p}-mint', f'/run/{p}-approve', f'/run/{p}-mint', f'/srv/pub/{p}-approve',
        f'/srv/pub/{p}-ops', f'/usr/local/lib/{p}-fw-install', t['APPROVE_ETC'], t['CREDSTORE'],
        '/etc/credstore', '/var/lib/systemd/credential.secret', t['SAS_COMMAND_LOG'],
        os.path.dirname(t['SAS_STATUS']),
        *site.v('operator', 'protected_paths'), *site.v('operator', 'secret_paths'),
    )


def protected_homes(ctx) -> tuple[str, ...]:
    homes = set()
    for user in sorted(ctx.protected_users - {'root', ctx.site.operator}):
        homes.add(f'/home/{user}')
        try:
            entry = ctx.user(user)
        except Refusal:
            continue
        home = os.path.normpath(getattr(entry, 'pw_dir', ''))
        if home.startswith('/') and home not in ('/', '/nonexistent', '/var/empty'):
            homes.add(home)
    return tuple(sorted(homes))


def caller_argv(ctx) -> list[str]:
    account = ctx.user(ctx.caller)
    need(account is not None and account.pw_uid == ctx.uid and ctx.uid > 0 and account.pw_gid > 0,
         'the caller account changed; reconnect', 77, 'not_eligible')
    return ['/usr/bin/setpriv', f'--reuid={ctx.uid}', f'--regid={account.pw_gid}',
            '--clear-groups', '--no-new-privs', '--']


def safe_execute(fn):
    def run():
        try:
            return fn()
        except Refusal as exc:
            return exc.code, b'', (exc.text + '\n').encode()
        except OSError as exc:
            return 1, b'', f'operation failed ({errno.errorcode.get(exc.errno, "OS error")})\n'.encode()
    return run


def stale(path):
    raise Refusal(f'{path} changed since it was checked; ask again', 1, 'stale')


def redact_bytes(data: bytes) -> bytes:
    """Filter before searching as well as before displaying content."""
    if not (_PEM.search(data) or _SECRET_VALUE.search(data)):
        return data
    clean = []
    pem = False
    for line in data.split(b'\n'):
        if pem:
            if b'-----END ' in line:
                pem = False
        elif _PEM.search(line):
            clean.append(b'<redacted pem>')
            pem = b'-----END ' not in line
        else:
            clean.append(_SECRET_VALUE.sub(rb'\1 <redacted>', line))
    return b'\n'.join(clean)


def _secret(path: str) -> bool:
    return any(_SECRET_COMPONENT.search(c) for c in path.split('/'))


def _read_policy(ctx, private):
    site = ctx.site
    private_roots = tuple(site.v('ops', 'private_roots'))
    reserved = ('/root', site.operator_home, *private_roots)
    denied = (*oversight_paths(site), *protected_homes(ctx))
    if private:
        return private_roots, denied
    return (*PUBLIC_ROOTS, *site.v('ops', 'data_roots')), (*denied, *reserved)


def _read_allowed(path, denied, private):
    return not (private and any(c.startswith('.') for c in path.split('/'))
                or any(matches_path(path, d) for d in denied))


def _parse_options(op, args):
    if op == 'test':
        need(len(args) == 1 and args[0] in ('-e', '-f', '-d', '-r', '-s'),
             'peek test needs one of -e, -f, -d, -r, -s')
        return {'test': args[0]}
    if op not in ('grep', 'find'):
        need(not args, f'peek {op} takes no options')
        return {}
    valued = ('--fixed', '--regex') if op == 'grep' else ('--maxdepth', '--name', '--type')
    bare = ('-i', '-r') if op == 'grep' else ()
    opts = {}
    args = iter(args)
    for arg in args:
        need(arg in (*valued, *bare) and arg not in opts, f'invalid or repeated {op} option: {arg!r}')
        if arg in bare:
            opts[arg] = True
        else:
            value = next(args, None)
            need(value is not None and not value.startswith('-') and all(' ' <= c <= '~' for c in value),
                 f'{arg} needs a printable value')
            opts[arg] = value
    if op == 'grep':
        need(('--fixed' in opts) != ('--regex' in opts), 'grep requires one of --fixed or --regex')
        pattern = opts.get('--fixed', opts.get('--regex'))
        need(len(pattern) <= 200, 'grep pattern is limited to 200 characters')
        if '--regex' in opts:
            try:
                re.compile(pattern.encode())
            except (re.error, OverflowError, RecursionError):
                raise Refusal('invalid grep regular expression') from None
    else:
        depth = opts.get('--maxdepth', str(MAX_DEPTH))
        need(depth in tuple(str(n) for n in range(MAX_DEPTH + 1)), f'--maxdepth must be 0..{MAX_DEPTH}')
        opts['--maxdepth'] = int(depth)
        need(len(opts.get('--name', '')) <= 255, '--name is limited to 255 characters')
        need(opts.get('--type', 'f') in ('f', 'd', 'l'), '--type must be f, d or l')
    return opts


def node_kind(st):
    mode = st.st_mode
    if stat.S_ISREG(mode):
        return 'f'
    if stat.S_ISDIR(mode):
        return 'd'
    return 'l' if stat.S_ISLNK(mode) else '?'


def node_identity(st):
    # Large file-system numbers are strings on the approval wire.
    return [str(st.st_dev), str(st.st_ino), str(st.st_ctime_ns)]


def _stat(ctx, path):
    def view(st):
        return (f'type={node_kind(st)} mode={st.st_mode & 0o7777:04o} uid={st.st_uid} gid={st.st_gid} '
                f'size={st.st_size} mtime={int(st.st_mtime)} nlink={st.st_nlink}\n').encode()

    try:
        before = os.fstat(ctx.open(path, os.O_PATH))
    except FileNotFoundError:
        raise Refusal('the stat operand is missing', 64, 'bad_path') from None

    @safe_execute
    def execute():
        current = os.fstat(ctx.open(path, os.O_PATH))
        if node_identity(current) != node_identity(before):
            stale(path)
        return 0, view(current), b''

    return {'identity': node_identity(before)}, execute


def prepare(ctx, verb, argv, payload) -> Plan:
    private = verb == 'peek-private'
    need(verb in ('peek', 'peek-private') and not payload and len(argv) >= 2,
         'use peek or peek-private with an operation and a path; no stdin')
    op, path = argv[0], checked_path(argv[1])
    need(op in (PRIVATE_OPS if private else READ_OPS), f'unknown {verb} operation')
    roots, denied = _read_policy(ctx, private)
    need(any(under(path, root) for root in roots) and _read_allowed(path, denied, private),
         'the path is outside the allowed read scope', 77, 'read_scope')
    need(op not in CONTENT_OPS or not _secret(path),
         'secret-shaped paths cannot be read; use stat or cred-check', 77, 'read_scope')
    opts = _parse_options(op, argv[2:])
    facts = {'op': op, 'path': path, 'options': opts, 'excluded_paths': list(denied)}
    if op == 'stat':
        meta, execute = _stat(ctx, path)
        facts.update(meta)
    else:
        identity = caller_argv(ctx)
        facts['uid'], facts['gid'] = ctx.uid, int(identity[2].split('=', 1)[1])
        script = f'{ctx.site.fw_lib}/adapt/ops_data.py'
        request = json.dumps([ctx.root, path, op, opts, denied, private]).encode()

        @safe_execute
        def execute():
            if _read_policy(ctx, private) != (roots, denied):
                stale('read scope')
            if caller_argv(ctx) != identity:
                stale('caller account')
            return ctx.run([*identity, ctx.site.python, '-I', script], stdin=request, timeout=READ_TIMEOUT)

    return Plan(['root-peek-private' if private else 'root-reads'], facts, [f'{verb} {op} {path}'], execute)


@contextmanager
def _open_parent(root, path):
    """Used in the worker, with no inherited directory descriptors."""
    *parents, leaf = path[1:].split('/')
    fd = os.open(root or '/', DIRECTORY)
    try:
        for component in parents:
            child = os.open(component, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, leaf
    finally:
        os.close(fd)


@contextmanager
def _pin(parent, leaf):
    fd = os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        yield fd, os.fstat(fd)
    finally:
        os.close(fd)


def _open_pin(pin, flags=os.O_RDONLY):
    return os.open(f'/proc/self/fd/{pin}', flags | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)


def _preview(fd):
    with os.fdopen(_open_pin(fd), 'rb') as stream:
        buf = stream.read(MAX_OUTPUT + 1)
    cut = len(buf) > MAX_OUTPUT
    if cut:
        # Do not expose an incomplete line whose remaining bytes might identify a secret.
        buf = buf[:buf.rfind(b'\n', 0, MAX_OUTPUT) + 1]
    data = redact_bytes(buf)
    if len(data) > MAX_OUTPUT:
        return data[:data.rfind(b'\n', 0, MAX_OUTPUT) + 1], True
    return data, cut


class _Output:
    def __init__(self):
        self.data = bytearray()
        self.cut = False

    def line(self, line):
        if len(self.data) + len(line) + 1 > MAX_OUTPUT:
            self.cut = True
        else:
            self.data.extend(line)
            self.data.append(10)


def _walk(fd, path, depth, denied, private, budget):
    if not depth:
        return
    for name in sorted(os.listdir(fd)):
        if budget[0] == 0:
            return
        budget[0] -= 1
        here = f'{path}/{name}'
        if not _read_allowed(here, denied, private):
            continue
        try:
            with _pin(fd, name) as (pin, st):
                yield name, here, pin, st
                if depth > 1 and stat.S_ISDIR(st.st_mode):
                    child = _open_pin(pin, os.O_DIRECTORY)
                    try:
                        yield from _walk(child, here, depth - 1, denied, private, budget)
                    finally:
                        os.close(child)
        except (FileNotFoundError, PermissionError):
            continue


def _test(parent, leaf, which):
    try:
        with _pin(parent, leaf) as (pin, st):
            kind = node_kind(st)
            if which == '-r':
                return kind != 'l' and os.access(f'/proc/self/fd/{pin}', os.R_OK)
            return (which == '-e' or which == '-f' and kind == 'f' or which == '-d' and kind == 'd'
                    or which == '-s' and st.st_size > 0)
    except FileNotFoundError:
        return False


def _render_worker(parent, leaf, path, op, opts, denied, private):
    if op == 'test':
        return (0 if _test(parent, leaf, opts['test']) else 1), b'', b''
    with _pin(parent, leaf) as (pin, st):
        kind = node_kind(st)
        single_file = kind == 'f' and st.st_nlink == 1
        if op in ('cat', 'sha256'):
            need(single_file, f'{op} needs a regular file with one link')
            if op == 'cat':
                data, cut = _preview(pin)
                return 0, data, b'output truncated\n' if cut else b''
            with os.fdopen(_open_pin(pin), 'rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            return 0, f'{digest}  {path}\n'.encode(), b''

        output = _Output()
        budget = [MAX_NODES]
        truncated = False
        if op == 'grep':
            need(single_file or kind == 'd' and opts.get('-r'),
                 'grep needs a regular file with one link, or -r for a directory')
            insensitive = opts.get('-i', False)
            if '--fixed' in opts:
                needle = opts['--fixed'].encode()
                if insensitive:
                    needle = needle.lower()
                matches = lambda line: needle in (line.lower() if insensitive else line)
            else:
                matches = re.compile(opts['--regex'].encode(), re.I if insensitive else 0).search

            def scan(file_pin):
                nonlocal truncated
                data, cut = _preview(file_pin)
                truncated |= cut
                for line in data.splitlines():
                    if matches(line):
                        output.line(line)
                        if output.cut:
                            break

            if single_file:
                scan(pin)
            else:
                directory = _open_pin(pin, os.O_DIRECTORY)
                try:
                    for _, here, child, entry in _walk(directory, path, MAX_DEPTH, denied, private, budget):
                        if stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1 and not _secret(here):
                            try:
                                scan(child)
                            except PermissionError:
                                continue
                        if output.cut:
                            break
                finally:
                    os.close(directory)
        else:
            need(kind == 'd', f'{op} needs a directory')
            depth = 1 if op == 'ls' else opts['--maxdepth']

            def show(name, here, entry):
                kind = node_kind(entry)
                if op == 'ls':
                    output.line(os.fsencode(name) + (b'/' if kind == 'd' else b''))
                elif opts.get('--type', kind) == kind and fnmatch.fnmatchcase(name, opts.get('--name', '*')):
                    output.line(os.fsencode(here))

            if op == 'find':
                show(leaf, path, st)
            directory = _open_pin(pin, os.O_DIRECTORY)
            try:
                for name, here, _, entry in _walk(directory, path, depth, denied, private, budget):
                    show(name, here, entry)
                    if output.cut:
                        break
            finally:
                os.close(directory)
        return 0, bytes(output.data), b'output truncated\n' if truncated or output.cut or not budget[0] else b''


def _worker():
    try:
        need(os.getuid() == os.geteuid() != 0, 'the read worker must run as an unprivileged caller', 77)
        root, path, op, opts, denied, private = json.loads(sys.stdin.buffer.read(65537))
        checked_path(path)
        need(op in READ_OPS and op != 'stat' and _read_allowed(path, denied, private)
             and (op not in CONTENT_OPS or not _secret(path)), 'not an allowed content read')
        try:
            with _open_parent(root, path) as (fd, leaf):
                code, out, err = _render_worker(fd, leaf, path, op, opts, denied, private)
        except FileNotFoundError:
            if op == 'test':
                return 1
            raise
        sys.stdout.buffer.write(out)
        sys.stderr.buffer.write(err)
        return code
    except (OSError, Refusal, ValueError):
        print('not readable as the caller', file=sys.stderr)
        return 77


if __name__ == '__main__':
    raise SystemExit(_worker())
