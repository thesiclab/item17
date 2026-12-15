"""Deterministic lint and snapshot checks for approve-to-run bundles.

Lint catches contract mistakes and obvious misuse; it does not interpret scripts
or replace the executor's sandbox, approval, and change-set checks.
"""
from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import stat
import subprocess
from dataclasses import dataclass, field

from common import approve_canon as canon, config, paths, registry
from gate.verbs import LONG_OPAQUE_RE, SECRET_RES

LINT_VERSION = 2
RULES = frozenset('''bundle_files bundle_json confirm_count contract_source decode delete dpkg_write eval
    forbidden_path generated_plan_file home_path input_exec kernel layout local_package namespace other_host
    parse pipe_to_shell plan_markers privilege protected_path read secret_prompt source_path test_props
    undo_plan_env unit_control wait_human yes_flag internal'''.split())
MAX_FILES = 200
MAX_TOTAL = 64 * 1024 * 1024
MAX_SCRIPT = 1024 * 1024
MAX_UNDO = 256 * 1024
MAX_BUNDLE_JSON = MAX_TEST_JSON = 64 * 1024
INPUT_SHOW_MAX = MAX_UNDO
MAX_DEPTH = 32
MAX_GENERATED = 20
GITBUNDLE = 'inputs/framework.gitbundle'
KINDS = ('install', 'update', 'config', 'check', 'fw-update')
FILE_MODES = ('0644', '0755')
INSTALL_MODES = FILE_MODES + ('0700', '0600')
BUNDLE_KEYS = frozenset('v name host kind prompts run_max_s wait_human_s files framework generated installs rerun_of author created'.split())
NAME_RE = re.compile(r'[A-Za-z0-9._/-]{1,200}')
BUNDLE_NAME_RE = re.compile(r'[a-z0-9][a-z0-9_.-]{0,63}')
HEX40_RE = re.compile(r'[a-f0-9]{40}')
RUN_RE = re.compile(r'r[0-9]{14}-[a-f0-9]{8}')
ABS_PATH_RE = re.compile(r'/[A-Za-z0-9._@+:/-]{1,4095}')
TEST_JSON_RE = re.compile(r'inputs/tests/[A-Za-z0-9._-]+\.json')
USER_RE = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
CREDENTIAL_RE = re.compile(r'[A-Za-z0-9_.-]{1,64}')
ENFORCED_ROOTS = ('/etc', '/usr', '/boot', '/opt', '/root', '/var/spool/cron', '/var/lib/dpkg/info',
                  '/var/lib/systemd/linger', '/bin', '/sbin', '/lib', '/lib64')
PSEUDO_ROOTS = ('/proc', '/sys', '/dev')
BASE_HIDDEN = ('/etc/credstore', '/etc/credstore.encrypted', '/var/lib/systemd/credential.secret',
               '/root/.ssh', '/root/.kube', '/etc/kubernetes/admin.conf', '/etc/kubernetes/super-admin.conf',
               '/var/lib/kubelet/pki', '/run/dbus', '/run/systemd', '/run/docker.sock', '/run/containerd',
               '/run/snapd.socket', '/run/snapd-snap.socket')
BASE_PROTECTED = ('/etc/sudoers', '/etc/sudoers.d', '/etc/ssh', '/etc/pam.d', '/etc/passwd', '/etc/shadow',
                  '/etc/group', '/etc/gshadow', '/etc/audit', '/etc/systemd/system/auditd.service',
                  '/etc/systemd/system/ssh.service', '/etc/systemd/system/sshd.service', '/var/lib/snapd')
FORBIDDEN_ROOTS = ('/proc/1', '/run/systemd', '/run/udev', '/run/dbus')
TEST_KEYS = frozenset('v unit user exec properties credential timeout_s'.split())
TEST_PROP_KEYS = frozenset(('Environment', 'PrivateNetwork', 'IPAddressAllow', 'IPAddressDeny',
                            'RuntimeMaxSec', 'ReadWritePaths', 'User', 'Group'))
strict_json = canon.parse


class LayoutError(ValueError):
    pass


class SnapshotError(ValueError):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Finding:
    rule: str
    where: str
    text: str

    def __post_init__(self):
        if self.rule not in RULES:
            raise ValueError(f'unknown lint rule: {self.rule}')


@dataclass
class LintReport:
    findings: list[Finding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def rules_failed(self) -> list[str]:
        return sorted({finding.rule for finding in self.findings})

    def attestation(self) -> dict:
        return {'version': LINT_VERSION, 'ok': self.ok, 'rules_failed': self.rules_failed}


def _excerpt(text: str, site: config.Site | None) -> str:
    if any(rx.search(text) for rx, _ in SECRET_RES):
        return '[withheld]'
    if site is not None and any(rx.search(text) for rx, _ in registry.secret_patterns(site, use='gate')):
        return '[withheld]'
    tokens = text.split()
    for part in tokens:
        token = part.strip('()[]{}<>"\'`.,;:')
        if (not token.startswith(('http://', 'https://')) and LONG_OPAQUE_RE.fullmatch(token)
                and any(c.isdigit() for c in token) and any(c.isalpha() for c in token)):
            return '[withheld]'
    return ' '.join(tokens)[:160]


def _rel_ok(p) -> bool:
    return (isinstance(p, str) and NAME_RE.fullmatch(p) is not None
            and not any(part in ('', '.', '..') for part in p.split('/')) and p.count('/') <= MAX_DEPTH)


def _abs_ok(p) -> bool:
    return (isinstance(p, str) and ABS_PATH_RE.fullmatch(p) is not None and not p.startswith('//')
            and posixpath.normpath(p) == p)


def _under(p: str, root: str) -> bool:
    return p == root or p.startswith(root.rstrip('/') + '/')


def _overlaps(p: str, root: str) -> bool:
    return _under(p, root) or _under(root, p)


def _int(x, lo, hi) -> bool:
    return type(x) is int and lo <= x <= hi


def contract_lib(site: config.Site | None = None) -> str:
    return (site or config.site()).fw_lib + '/lib/contract_v1.sh'


def home_roots(site: config.Site | None = None) -> tuple[str, ...]:
    s = site or config.site()
    return ('/home', '/srv/queue', s.operator_home)


def framework_roots(site: config.Site | None = None) -> tuple[str, ...]:
    s = site or config.site()
    return (s.fw_lib, paths.table(s)['RUN_INSTALL_DIR'])


def enforced_roots(site: config.Site | None = None) -> tuple[str, ...]:
    """The automatically audited roots; the executor expands the library glob on its host."""
    s = site or config.site()
    return (s.fw_lib, f'/usr/local/lib/{s.prefix}-*', s.etc, '/etc/systemd/system')


def hidden_paths(site: config.Site | None = None) -> tuple[str, ...]:
    s = site or config.site()
    names = paths.table(s)
    return (*BASE_HIDDEN, *home_roots(s), names['MINT_KEY_DIR'].rsplit('/', 1)[0], names['APPROVE_STATE'],
            names['RUN_STATE'], names['APPROVE_ETC'] + '/desk', names['SAS_APPROVAL_SOCKET'].rsplit('/', 1)[0],
            names['VAULT_ETC'], *s.v('classes', 'read_everything_hidden'), *s.v('operator', 'secret_paths'))


def protected_paths(site: config.Site | None = None) -> tuple[str, ...]:
    s = site or config.site()
    names = paths.table(s)
    units = ('approve*', 'run*', 'gate*', 'mint*', 'adapt*', 'alert*', 'sas*')
    return (*BASE_PROTECTED, *hidden_paths(s), *framework_roots(s), s.site_lib, names['APPROVE_ETC'],
            names['MANIFEST_DIR'], names['SAS_ROOT_COMMAND'], *s.v('operator', 'protected_paths'),
            f'/etc/sysusers.d/{s.prefix}-*', *(f'/etc/systemd/system/{s.prefix}-{unit}' for unit in units))


def _glob_hits(p: str, pattern: str) -> bool:
    return (fnmatch.fnmatchcase(p, pattern) or fnmatch.fnmatchcase(p, pattern + '/*')
            or (any(c in p for c in '*?[') and any(fnmatch.fnmatchcase(probe, p) for probe in
                (pattern.replace('*', 'x'), pattern.replace('*', 'x') + '/x'))))


def protected_hit(p: str, *, site: config.Site | None = None) -> str | None:
    return next((rule for rule in protected_paths(site) if _glob_hits(p, rule)), None)


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def _open_directory(path) -> int:
    path = os.fspath(path)
    if not path:
        raise LayoutError('empty snapshot path')
    base = '/' if path.startswith('/') else '.'
    fd = os.open(base, _DIR_FLAGS)
    try:
        for part in path.split('/'):
            if part in ('', '.'):
                continue
            if part == '..':
                raise LayoutError('parent traversal in snapshot path')
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_bundle(root, *, owner_uid: int | None = None) -> dict[str, bytes]:
    """Read one bounded snapshot without following links, even in parent components.

    With owner_uid, every member and the snapshot root must belong to that uid
    and may not be writable by group or others. Modes in the manifest describe
    the installed copy, not the incoming files' permission bits.
    """
    out = {}
    total = entries = 0

    def check_owner(st, label):
        if owner_uid is not None and (st.st_uid != owner_uid or st.st_mode & 0o022):
            raise LayoutError(f'wrong owner or write permissions: {label}')

    def visit(dfd, prefix='', depth=0):
        nonlocal total, entries
        before = os.fstat(dfd)
        check_owner(before, prefix or '.')
        # Bound enumeration of folders as well as bytes/files, including empty folders.
        with os.scandir(dfd) as entries_in_dir:
            names = []
            for entry in entries_in_dir:
                entries += 1
                if entries > MAX_FILES * (MAX_DEPTH + 1):
                    raise LayoutError('too many directory entries')
                names.append(entry.name)
        for name in sorted(names):
            rel = prefix + name
            if not _rel_ok(rel):
                raise LayoutError('invalid bundle path')
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                if depth >= MAX_DEPTH:
                    raise LayoutError('folders nested too deep')
                fd = os.open(name, _DIR_FLAGS, dir_fd=dfd)
                try:
                    if _stamp(st) != _stamp(os.fstat(fd)):
                        raise LayoutError(f'folder changed during read: {rel}')
                    visit(fd, rel + '/', depth + 1)
                finally:
                    os.close(fd)
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise LayoutError(f'not a regular single-link file: {rel}')
            if len(out) >= MAX_FILES or st.st_size > MAX_TOTAL - total:
                raise LayoutError('bundle exceeds file count or byte limit')
            fd = os.open(name, _FILE_FLAGS, dir_fd=dfd)
            with os.fdopen(fd, 'rb') as f:
                check_owner(st, rel)
                if _stamp(st) != _stamp(os.fstat(fd)):
                    raise LayoutError(f'file changed during read: {rel}')
                data = f.read(st.st_size + 1)
                if len(data) != st.st_size or _stamp(st) != _stamp(os.fstat(fd)):
                    raise LayoutError(f'file changed during read: {rel}')
            out[rel] = data
            total += len(data)
        if _stamp(before) != _stamp(os.fstat(dfd)):
            raise LayoutError(f'folder changed during read: {prefix or "."}')

    try:
        fd = _open_directory(root)
        try:
            visit(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise LayoutError(f'bundle not readable: {exc.strerror}') from None
    return out


def bind_snapshot(disk: dict[str, bytes], dest, *, file_mode=0o600, dir_mode=0o700) -> None:
    """Create a new private tree from previously captured bytes. Never overwrite."""
    if any(not _rel_ok(p) for p in disk):
        raise LayoutError('invalid snapshot path')
    os.mkdir(dest, 0o700)
    os.chmod(dest, 0o700)  # A default queue ACL can mask out owner traversal at mkdir.
    folders = {os.fspath(dest)}
    for rel in sorted(disk):
        parts = rel.split('/')
        parent = os.fspath(dest)
        for part in parts[:-1]:
            parent = os.path.join(parent, part)
            if parent not in folders:
                os.mkdir(parent, 0o700)
                os.chmod(parent, 0o700)
                folders.add(parent)
        fd = os.open(os.path.join(parent, parts[-1]), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(disk[rel])
            f.flush()
            os.fchmod(f.fileno(), file_mode)
            os.fsync(f.fileno())
    for folder in sorted(folders, key=len, reverse=True):
        fd = os.open(folder, _DIR_FLAGS)
        try:
            os.fchmod(fd, dir_mode)
            os.fsync(fd)
        finally:
            os.close(fd)


def check_bundle_json(b, *, site: config.Site | None = None, allow_undo: bool = False) -> list[str]:
    """Validate the parsed metadata; the caller chooses strict or canonical decoding."""
    s = site or config.site()
    if not isinstance(b, dict) or b.keys() != BUNDLE_KEYS:
        return ['bundle.json does not have the required object keys']
    errs = []
    for key, good, msg in (
        ('v', _int(b['v'], 1, 1), 'must be 1'),
        ('name', isinstance(b['name'], str) and BUNDLE_NAME_RE.fullmatch(b['name']), 'must be a bundle name'),
        ('host', b['host'] == s.name, 'must be the configured site name'),
        ('author', b['author'] == s.operator, 'must be the configured operator'),
        ('kind', b['kind'] in KINDS or (allow_undo and b['kind'] == 'undo'), 'is not allowed'),
        ('prompts', _int(b['prompts'], 1, 1), 'must be 1'),
        ('run_max_s', _int(b['run_max_s'], 60, s.v('scripts', 'max_run_s')), 'outside the site limit'),
        ('wait_human_s', _int(b['wait_human_s'], 0, s.v('scripts', 'wait_human_s')), 'outside the site limit'),
        ('created', _int(b['created'], 0, canon.INT_MAX - 1), 'must be Unix seconds'),
        ('rerun_of', b['rerun_of'] is None or (isinstance(b['rerun_of'], str) and RUN_RE.fullmatch(b['rerun_of'])),
         'must be null or a run id'),
    ):
        if not good:
            errs.append(f'{key} {msg}')
    fw = b['framework']
    if b['kind'] == 'fw-update':
        if not (isinstance(fw, dict) and fw.keys() == {'base', 'target'} and fw['base'] != fw['target']
                and all(isinstance(x, str) and HEX40_RE.fullmatch(x) for x in fw.values())):
            errs.append('framework needs distinct base and target 40-digit lowercase hashes')
    elif fw is not None:
        errs.append('framework must be null outside fw-update')
    files = b['files']
    file_paths = []
    total = 0
    if not isinstance(files, list) or len(files) >= MAX_FILES:
        errs.append('files is not a bounded list')
    else:
        for entry in files:
            if not isinstance(entry, dict) or entry.keys() != {'path', 'size', 'sha256', 'mode'}:
                errs.append('files entries require path, size, sha256 and mode')
                continue
            p = entry['path']
            if not _rel_ok(p) or p == 'bundle.json':
                errs.append('invalid files path')
            else:
                file_paths.append(p)
            if not isinstance(entry['sha256'], str) or not canon.HEX64_RE.fullmatch(entry['sha256']):
                errs.append('files sha256 must be 64 lowercase hex digits')
            if not _int(entry['size'], 0, MAX_TOTAL):
                errs.append('invalid files size')
            else:
                total += entry['size']
            if entry['mode'] not in FILE_MODES:
                errs.append('files mode must be 0644 or 0755')
        if file_paths != sorted(set(file_paths)):
            errs.append('files must be sorted by path without duplicates')
        if total > MAX_TOTAL:
            errs.append('manifest exceeds total byte limit')
    gen = b['generated']
    if not (isinstance(gen, list) and len(gen) <= MAX_GENERATED and all(_abs_ok(p) for p in gen)
            and gen == sorted(set(gen))):
        errs.append('generated must be a bounded sorted list of distinct normalized absolute paths')
    if not isinstance(b['installs'], list):
        errs.append('installs must be a list')
    else:
        seen = set()
        listed = set(file_paths)
        for entry in b['installs']:
            if not (isinstance(entry, dict) and entry.keys() == {'src', 'dst', 'mode'}
                    and isinstance(entry['src'], str) and entry['src'] in listed
                    and _abs_ok(entry['dst']) and entry['mode'] in INSTALL_MODES):
                errs.append('invalid installs entry')
                continue
            if entry['dst'] in seen:
                errs.append('installs dst appears twice')
            seen.add(entry['dst'])
    if b['kind'] == 'undo' and (b['generated'] or b['installs'] or b['wait_human_s'] != 0 or b['rerun_of'] is None):
        errs.append('undo requires an original run and cannot declare installs, generated files or a human wait')
    return errs


def _manifest_issues(b: dict, disk: dict[str, bytes]):
    listed = {f['path']: f for f in b['files']}
    for p in sorted((disk.keys() - {'bundle.json'}) ^ listed.keys()):
        yield 'digest', f'files differ from manifest: {p}'
    for p, f in listed.items():
        if p in disk and (len(disk[p]) != f['size'] or canon.sha256_hex(disk[p]) != f['sha256']):
            yield 'digest', f'hash or size differs: {p}'
    required = {'script.sh': MAX_UNDO if b['kind'] == 'undo' else MAX_SCRIPT}
    if b['kind'] not in ('check', 'undo') or 'undo.sh' in listed:
        required['undo.sh'] = MAX_UNDO
    for name, cap in required.items():
        entry = listed.get(name)
        if entry is None or entry['mode'] != '0755':
            yield 'bad_shape', f'{name} is required with mode 0755'
        elif entry['size'] > cap:
            yield 'too_big', f'{name} exceeds its byte limit'
    if (GITBUNDLE in listed) != (b['kind'] == 'fw-update'):
        yield 'bad_shape', f'{GITBUNDLE} is required only for fw-update'
    if b['kind'] == 'undo':
        if listed.keys() != {'script.sh', 'undo.env'} or listed['undo.env']['mode'] != '0644':
            yield 'bad_shape', 'undo snapshot must contain only script.sh and undo.env'
        elif 'undo.env' in disk:
            try:
                check_undo_env(disk['undo.env'])
            except ValueError as exc:
                yield 'bad_shape', str(exc)


def check_undo_env(data: bytes) -> None:
    if not data:
        return
    rows = data.split(b'\n')
    if rows[-1] or len(rows) > 65 or any(not re.fullmatch(rb'UNDO_[A-Z0-9_]{1,32}=[A-Za-z0-9._:/@+-]{0,256}', row)
                                         for row in rows[:-1]):
        raise ValueError('invalid undo.env')
    if len({row.partition(b'=')[0] for row in rows[:-1]}) != len(rows) - 1:
        raise ValueError('duplicate key in undo.env')


def check_snapshot(disk: dict[str, bytes], *, site: config.Site | None = None,
                   allow_undo: bool = False) -> tuple[dict, str]:
    """Validate canonical metadata and all covered bytes, then return metadata and its bundle id."""
    s = site or config.site()
    raw = disk.get('bundle.json')
    if raw is None:
        raise SnapshotError('bad_shape', 'bundle.json missing')
    if len(raw) > MAX_BUNDLE_JSON or sum(map(len, disk.values())) > MAX_TOTAL or len(disk) > MAX_FILES:
        raise SnapshotError('too_big', 'snapshot exceeds bundle limits')
    try:
        b = canon.parse_canonical(raw)
    except canon.CanonError as exc:
        raise SnapshotError('bad_shape', f'bundle.json: {_excerpt(str(exc), s)}') from None
    if isinstance(b, dict) and b.keys() == BUNDLE_KEYS:
        if not _int(b['v'], 1, 1):
            raise SnapshotError('bad_version', 'bundle.json v must be 1')
        if b['host'] != s.name:
            raise SnapshotError('host_not_allowed', 'bundle host is not the configured site')
        if b['kind'] not in KINDS and not (allow_undo and b['kind'] == 'undo'):
            raise SnapshotError('kind_not_allowed', 'bundle kind is not allowed')
    errs = check_bundle_json(b, site=s, allow_undo=allow_undo)
    if errs:
        raise SnapshotError('bad_shape', errs[0])
    for reason, detail in _manifest_issues(b, disk):
        raise SnapshotError(reason, _excerpt(detail, s))
    for p in [*b['generated'], *(e['dst'] for e in b['installs'])]:
        if any(_overlaps(p, root) for root in (*framework_roots(s), *home_roots(s))):
            raise SnapshotError('bad_shape', 'declared target touches the framework, home or queue')
    return b, canon.sha256_hex(raw)


def input_shown(data: bytes) -> bool:
    if len(data) > INPUT_SHOW_MAX:
        return False
    try:
        return not re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', data.decode('utf-8'))
    except UnicodeDecodeError:
        return False


def check_test_props(data: bytes, bundle: dict, files: set, *, site: config.Site | None = None) -> list[str]:
    """Check the reviewable shape and restriction floor; the watcher checks executable and credential identity."""
    s = site or config.site()
    if len(data) > MAX_TEST_JSON:
        return ['test file exceeds 64 KiB']
    try:
        t = strict_json(data)
    except ValueError:
        return ['test file is not strict JSON']
    if not isinstance(t, dict) or t.keys() != TEST_KEYS:
        return ['test file does not have the required keys']
    errors = []
    if not _int(t['v'], 1, 1):
        errors.append('v must be 1')
    if not isinstance(t['unit'], str) or t['unit'] != f"{bundle.get('name')}-test":
        errors.append('unit must be <bundle name>-test')
    if not isinstance(t['user'], str) or not USER_RE.fullmatch(t['user']):
        errors.append('invalid test user')
    argv = t['exec']
    if not (isinstance(argv, list) and argv and _abs_ok(argv[0])
            and all(isinstance(x, str) and not any(c in x for c in '\x00\n\r') for x in argv)):
        errors.append('exec must contain a normalized absolute executable followed by plain strings')
    timeout = t['timeout_s']
    if not _int(timeout, 1, 900):
        errors.append('timeout_s must be 1..900')
    cred = t['credential']
    if cred is not None:
        if not isinstance(cred, str) or not CREDENTIAL_RE.fullmatch(cred) or cred not in s.v('scripts', 'test_credentials'):
            errors.append('credential is not in the site allowlist')
        if t['user'] == 'root':
            errors.append('root test units cannot receive credentials')
    props = t['properties']
    if not isinstance(props, dict):
        return [*errors, 'properties must be an object']
    for key, value in props.items():
        if key not in TEST_PROP_KEYS:
            errors.append('test property not allowed')
            continue
        vals = value if isinstance(value, list) else [value]
        plain = bool(vals) and all(isinstance(x, str) and x and not re.search(r'[\x00-\x1f\x7f]', x) for x in vals)
        ok = True
        if key == 'PrivateNetwork':
            ok = value == 'yes'
        elif key == 'RuntimeMaxSec':
            ok = _int(timeout, 1, 900) and _int(value, 1, timeout)
        elif key in ('User', 'Group'):
            ok = isinstance(value, str) and USER_RE.fullmatch(value) and (key != 'User' or value == t['user'])
        elif key == 'Environment':
            ok = plain and all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', x) for x in vals)
        elif key in ('IPAddressAllow', 'IPAddressDeny'):
            ok = plain and all(not any(c.isspace() for c in x) for x in vals)
        elif key == 'ReadWritePaths':
            roots = (*ENFORCED_ROOTS, *PSEUDO_ROOTS, *protected_paths(s))
            ok = plain and all(_abs_ok(p) and not any(_glob_hits(p, r) or _under(r.split('*')[0].rstrip('/'), p)
                                                     for r in roots) for p in (x.removeprefix('-') for x in vals))
        if not ok:
            errors.append(f'invalid {key} test property')
    return errors


# Keep syntax and policy separate. This scanner preserves words, nested code and
# I/O boundaries; it never expands a word or runs any part of the bundle.
class _ParseError(ValueError):
    def __init__(self, line, message):
        super().__init__(message)
        self.line = line


@dataclass
class _Word:
    text: str
    line: int
    quoted: bool = False
    expansions: list[tuple[str, list]] = field(default_factory=list)


@dataclass
class _Redirect:
    op: str
    word: _Word
    body: str | None = None
    body_line: int = 0


@dataclass
class _Command:
    words: list[_Word]
    redirs: list[_Redirect]
    pipe: bool
    data: bool = False


_OPER = re.compile(r';;&|;;|;&|&&|\|\||\|&|[;&|()]')
_REDIR = re.compile(r'(?:[0-9]+|\{[A-Za-z_]\w*\})?(<<<|<<-|<<|<>|<&|>&|>>|>\||[<>])|(&>>?)')
_ASSIGN = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\+?=(.*)', re.S)
_IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_ANSI = re.compile(r'\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|c.|.)', re.S)
_ESC = dict(zip('abefnrtvE\\\'"?', '\a\b\x1b\f\n\r\t\v\x1b\\\'"?'))


def _decode_ansi(text):
    def decode(m):
        code = m[1]
        if code[0] in '01234567':
            return chr(int(code, 8) % 256)
        if len(code) > 1 and code[0] in 'xuU':
            value = int(code[1:], 16)
            return chr(value) if value <= 0x10ffff else '\ufffd'
        if len(code) == 2 and code[0] == 'c':
            return chr(ord(code[1]) & 31)
        return _ESC.get(code, m[0])
    return _ANSI.sub(decode, text)


class _Shell:
    def __init__(self, text, line=1):
        self.text = text
        self.i = 0
        self.line = line

    def _take(self, n=1):
        end = self.i + n
        text = self.text[self.i:end]
        self.i = end
        self.line += text.count('\n')
        return text

    def _starts(self, prefix):
        return self.text.startswith(prefix, self.i)

    def _char(self):
        return self.text[self.i:self.i + 1]

    def _end(self):
        return self.i >= len(self.text)

    def _literal(self, end, *, escaped=False):
        start = self.i
        while not self._end():
            if self._starts(end):
                text = self.text[start:self.i]
                self._take(len(end))
                return text
            self._take(2 if escaped and self._starts('\\') else 1)
        raise _ParseError(self.line, f'unterminated {end!r}')

    def _expansion(self, word, depth):
        for start, end in (('$((', '))'), ('${', '}'), ('$(', ')'), ('<(', ')'), ('>(', ')'), ('`', '`')):
            if not self._starts(start):
                continue
            if depth >= MAX_DEPTH:
                raise _ParseError(self.line, 'shell nesting exceeds limit')
            begin = self.i
            self._take(len(start))
            if start == '`':
                line = self.line
                code = self._literal(end, escaped=True)
                commands = _Shell(re.sub(r'\\([$`\\])', r'\1', code), line).commands(depth=depth + 1)
                word.expansions.append((start, commands))
            elif start in ('${', '$(('):
                parens = 0
                while not self._end():
                    if not parens and self._starts(end):
                        self._take(len(end))
                        break
                    if self._expansion(word, depth + 1) is not None:
                        continue
                    c = self._char()
                    if c == '\\':
                        self._take(2)
                    elif c in ('"', "'"):
                        self._quoted(word, depth + 1, c)
                    else:
                        if start == '$((':
                            parens += int(c == '(') - int(c == ')')
                        self._take()
                else:
                    raise _ParseError(self.line, f'unterminated {start}')
            else:
                word.expansions.append((start, self.commands(stop=True, depth=depth + 1)))
            return self.text[begin:self.i] if start in ('${', '$((') else '$()'
        return None

    def _quoted(self, word, depth, quote):
        self._take(len(quote))
        if quote == "'":
            return self._literal("'")
        if quote == "$'":
            return _decode_ansi(self._literal("'", escaped=True))
        pieces = []
        while not self._end():
            c = self._char()
            if c == '"':
                self._take()
                return ''.join(pieces)
            if c == '\\' and self.text[self.i + 1:self.i + 2] in ('$', '`', '"', '\\', '\n'):
                pieces.append(self._take(2)[1:].replace('\n', ''))
            elif not self._starts(('<(', '>(')) and (part := self._expansion(word, depth)) is not None:
                pieces.append(part)
            else:
                pieces.append(self._take())
        raise _ParseError(word.line, 'unterminated double quote')

    def _word(self, depth):
        word = _Word('', self.line)
        pieces = []
        while not self._end():
            c = self._char()
            if (part := self._expansion(word, depth)) is not None:
                pieces.append(part)
            elif c in " \t\n;&|()<>":
                break
            elif c == '\\':
                pair = self._take(2)
                if len(pair) != 2:
                    raise _ParseError(word.line, 'trailing backslash')
                pieces.append(pair[1:].replace('\n', ''))
            elif c in ('"', "'") or self._starts("$'"):
                word.quoted = True
                quote = "$'" if c == '$' else c
                pieces.append(self._quoted(word, depth, quote))
            else:
                pieces.append(self._take())
        word.text = ''.join(pieces)
        return word

    def _read_heredoc(self, redir):
        redir.body_line = self.line
        parts = []
        while not self._end():
            end = self.text.find('\n', self.i)
            line = self._take((len(self.text) if end == -1 else end + 1) - self.i)
            if redir.op == '<<-':
                line = line.lstrip('\t')
            if line.rstrip('\n') == redir.word.text:
                redir.body = ''.join(parts)
                return
            parts.append(line)
        raise _ParseError(redir.word.line, 'unterminated here-document')

    def commands(self, stop=False, depth=0):
        if depth > MAX_DEPTH:
            raise _ParseError(self.line, 'shell nesting exceeds limit')
        commands = []
        words, redirs, pending = [], [], []
        pipe = False
        reading_pattern = False
        case_depth = 0

        def emit(next_pipe=False, data=False):
            nonlocal words, redirs, pipe
            if words or redirs:
                commands.append(_Command(words, redirs, pipe, data))
                words, redirs = [], []
            pipe = next_pipe

        while not self._end():
            c = self._char()
            if self._starts('\\\n'):
                self._take(2)
                continue
            if c in (' ', '\t'):
                self._take()
                continue
            if c == '#':
                end = self.text.find('\n', self.i)
                self._take((len(self.text) if end == -1 else end) - self.i)
                continue
            if c == '\n':
                self._take()
                if not reading_pattern:
                    emit(next_pipe=pipe and not words and not redirs)
                for redirect in pending:
                    self._read_heredoc(redirect)
                pending.clear()
                continue
            process = self._starts(('<(', '>('))
            if not process and (m := _REDIR.match(self.text, self.i)):
                self._take(len(m[0]))
                while not self._end() and self._char() in (' ', '\t'):
                    self._take()
                start = self.i
                word = self._word(depth)
                if self.i == start:
                    raise _ParseError(self.line, 'redirection without a target')
                redirect = _Redirect(m[1] or m[2], word)
                redirs.append(redirect)
                if redirect.op in ('<<', '<<-'):
                    pending.append(redirect)
                continue
            if not process and (m := _OPER.match(self.text, self.i)):
                op = self._take(len(m[0]))
                if reading_pattern and op in ('(', '|', ')'):
                    if op == ')':
                        emit(data=True)
                        reading_pattern = False
                    continue
                if op in (';;', ';&', ';;&') and case_depth:
                    emit()
                    reading_pattern = True
                elif op == '(':
                    if words and _ASSIGN.fullmatch(words[-1].text) and words[-1].text.endswith('='):
                        # Arrays are values; preserve substitutions without treating values as commands.
                        array_word = words[-1]
                        while not self._end() and not self._starts(')'):
                            if self._char().isspace():
                                self._take()
                            elif self._starts('#'):
                                end = self.text.find('\n', self.i)
                                self._take((len(self.text) if end < 0 else end) - self.i)
                            else:
                                start = self.i
                                item = self._word(depth + 1)
                                if self.i == start:
                                    raise _ParseError(self.line, 'invalid array value')
                                array_word.expansions.extend(item.expansions)
                                array_word.text += ' ' + item.text
                        if self._take() != ')':
                            raise _ParseError(self.line, 'unterminated array')
                    elif self._starts(')') and len(words) == 1 and _IDENT.fullmatch(words[0].text):
                        self._take()
                        emit(data=True)  # function header
                    elif self._starts('('):
                        self._take()
                        word = _Word('', self.line)
                        while not self._end() and not self._starts('))'):
                            if self._expansion(word, depth) is None:
                                self._take()
                        if self._take(2) != '))':
                            raise _ParseError(self.line, 'unterminated arithmetic command')
                        words.append(word)
                        emit(data=True)
                    else:
                        emit()
                        commands.extend(self.commands(stop=True, depth=depth + 1))
                elif op == ')':
                    if not stop or pending or case_depth:
                        raise _ParseError(self.line, 'unexpected closing parenthesis')
                    emit()
                    return commands
                else:
                    emit(next_pipe=op in ('|', '|&'))
                continue
            word = self._word(depth)
            if word.text == '[[' and not word.quoted and all(w.text in _LEADING and not w.quoted for w in words):
                # Conditions have shell words and substitutions, but not commands or redirects.
                words.append(word)
                while not self._end() and not self._starts(']]'):
                    start = self.i
                    item = self._word(depth)
                    if self.i == start:
                        self._take()
                    else:
                        words.append(item)
                if self._take(2) != ']]':
                    raise _ParseError(self.line, 'unterminated conditional')
                emit(data=True)
                continue
            if not word.quoted and word.text == 'esac' and case_depth and not words:
                case_depth -= 1
                reading_pattern = False
                continue
            if not word.quoted and word.text == 'in' and words and words[0].text == 'case':
                emit(data=True)
                case_depth += 1
                reading_pattern = True
                continue
            words.append(word)
        if stop or pending or case_depth:
            raise _ParseError(self.line, 'unterminated shell block')
        emit()
        return commands


def _data_word(body, line):
    shell = _Shell(body, line)
    word = _Word(body, line)
    while not shell._end():
        if shell._starts('\\'):
            shell._take(2)
        elif shell._starts(('<(', '>(')) or shell._expansion(word, 0) is None:
            shell._take()
    return word


_RULE_COMMANDS = {
    **dict.fromkeys(('sudo', 'su', 'pkexec', 'doas', 'runuser'), 'privilege'),
    **dict.fromkeys(('systemctl', 'systemd-run', 'busctl', 'dbus-send', 'gdbus'), 'unit_control'),
    **dict.fromkeys(('nsenter', 'unshare', 'chroot', 'machinectl'), 'namespace'),
    **dict.fromkeys(('mount', 'umount', 'chattr', 'insmod', 'modprobe', 'rmmod'), 'kernel'),
    **dict.fromkeys(('stty', 'systemd-ask-password'), 'secret_prompt'),
    'eval': 'eval', 'read': 'read', 'shred': 'delete', 'gdebi': 'local_package', 'uudecode': 'decode',
}
_WRAPPERS = {
    'env': (0, '-u --unset -C --chdir -S --split-string'), 'exec': (0, '-a'),
    'timeout': (1, '-s --signal -k --kill-after'), 'nice': (0, '-n --adjustment'),
    'ionice': (0, '-c -n -p'), 'stdbuf': (0, '-i -o -e'), 'chrt': (1, ''), 'taskset': (1, ''),
    'flock': (1, '-w --timeout -E --conflict-exit-code'), 'watch': (0, '-n --interval'),
    'xargs': (0, '-a -d -E -I -L -n -P -s'), 'check': (1, ''), 'deferred': (1, ''),
    **dict.fromkeys(('command', 'builtin', 'nohup', 'time', 'setsid'), (0, '')),
}
_READ_COMMANDS = frozenset('''cat head tail grep egrep fgrep zgrep less wc stat ls test [ [[ sha256sum sha1sum
    sha512sum md5sum b2sum cmp diff file readlink realpath getent id dirname basename du lsattr getfacl namei
    echo printf say wait_human result plan_file plan_env plan_begin plan_end source . script-ctl install_undo
    find sed true false :'''.split())
_SHELLS = frozenset(('sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'busybox'))
_INTERPRETERS = _SHELLS | {'python', 'python3', 'perl', 'ruby', 'node', 'php'}
_LEADING = frozenset(('if', 'then', 'elif', 'else', 'fi', 'do', 'done', 'while', 'until', '{', '}', '!', 'coproc'))
_PATH_WORD = re.compile(r'(?<![A-Za-z0-9._@+*}\-/$])(/[A-Za-z0-9._@+*:/?\[\]-]+)')
_VARIABLE = re.compile(r'\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))')


def _base(text):
    return text.rsplit('/', 1)[-1]


def _command_positions(words, constants, start=0, end=None, depth=0):
    i = start
    if end is None:
        end = len(words)
    while i < end:
        name = _base(_expand(words[i].text, constants))
        if not name:
            break
        yield name, i
        if name == 'find':
            j = i + 1
            while j + 1 < end:
                if words[j].text in ('-exec', '-execdir', '-ok', '-okdir'):
                    start = j + 1
                    j = start
                    while j < end and words[j].text not in (';', '+'):
                        j += 1
                    if depth >= MAX_DEPTH:
                        raise _ParseError(words[start].line, 'nested commands exceed depth limit')
                    yield from _command_positions(words, constants, start, j, depth + 1)
                j += 1
            return
        if name not in _WRAPPERS:
            return
        count, option_args = _WRAPPERS[name]
        i += 1
        if name in ('check', 'deferred'):
            i += count
            continue
        while i < end:
            a = words[i].text
            if a == '--':
                i += 1
                break
            if name == 'command' and a in ('-v', '-V'):
                return
            if a.startswith('-'):
                i += 1 + (a in option_args.split())
            elif name == 'env' and _ASSIGN.fullmatch(a):
                i += 1
            else:
                break
        i += count


def _flag(args, ch, *long):
    return any(a in long or (a.startswith('-') and not a.startswith('--') and ch in a[1:]) for a in args)


def _rule(name, args):
    if name in _RULE_COMMANDS:
        return _RULE_COMMANDS[name]
    if ((name == 'base64' and _flag(args, 'd', '--decode', '-D')) or
            (name == 'xxd' and _flag(args, 'r', '-revert')) or
            (name == 'openssl' and args[:1] in (['enc'], ['base64']) and '-d' in args)):
        return 'decode'
    if ((name == 'rm' and (_flag(args, 'r', '--recursive') or _flag(args, 'R'))) or
            (name == 'find' and '-delete' in args) or (name == 'restic' and {'prune', 'forget'}.intersection(args)) or
            (name in ('zfs', 'zpool') and 'destroy' in args)):
        return 'delete'
    if name == 'dpkg' and (_flag(args, 'i', '--install', '--unpack', '--extract', '--vextract', '-X') or
                           _flag(args, 'x')):
        return 'local_package'
    if (name in ('apt', 'apt-get', 'aptitude') and {'install', 'reinstall'}.intersection(args)
            and any(a.endswith('.deb') or a.startswith(('./', '../', '/', '~')) for a in args)):
        return 'local_package'
    return None


def _reader(name, args):
    return (name in _READ_COMMANDS
            and not (name == 'sed' and (_flag(args, 'i', '--in-place') or any(a.startswith('--in-place=')
                     or re.search(r'(^|[^A-Za-z0-9_])[wW] *(/|-|$)', a) for a in args)))
            and not (name == 'find' and set(args).intersection(('-delete', '-exec', '-execdir', '-ok', '-okdir',
                                                              '-fprint', '-fprintf', '-fls'))))


def _expand(text, constants):
    return _VARIABLE.sub(lambda m: constants.get(m[1] or m[2]) or m[0], text)


def _literal_paths(text):
    for m in _PATH_WORD.finditer(text):
        if not (m[1].startswith('//') and m.start() and text[m.start() - 1] == ':'):
            yield posixpath.normpath('/' + m[1].lstrip('/'))


def lint_script(fname: str, src: str, bundle: dict, is_undo: bool, not_shown: set | None = None, *,
                site: config.Site | None = None) -> list[Finding]:
    s = site or config.site()
    out = []
    home = home_roots(s)
    protected = protected_paths(s)
    expected_lib = contract_lib(s)
    foreign = {s.v('operator', 'host_label'), s.v('backup', 'host')}
    host_patterns = [(h, re.compile(r'(?<![A-Za-z0-9_./-])' + re.escape(h) + r'(?![A-Za-z0-9_/-])'))
                     for h in sorted(foreign - {'', s.name})]
    hooks = {name: [] for name in ('plan_begin', 'plan_end', 'confirm', 'plan_env', 'plan_file', 'source')}

    def add(rule, line, detail):
        out.append(Finding(rule, f'{fname}:{line}', _excerpt(detail, s)))

    def text_rules(text, line, *, write=False):
        if '--yes' in text:
            add('yes_flag', line, '--yes is not allowed')
        if '=== PLAN v1' in text or '=== END PLAN' in text:
            add('plan_markers', line, 'use the plan helpers, not literal markers')
        if text.startswith('~') or re.match(r'\w+=~', text):
            add('home_path', line, 'home expansion is not allowed')
        if any(value in text for value in ('/dev/tty', 'getpass', 'systemd-ask-password')):
            add('secret_prompt', line, 'interactive secret entry is not allowed')
        for path in _literal_paths(text):
            logical = '/run/' + path[9:] if path.startswith('/var/run/') else path
            if any(_under(logical, root) for root in home):
                add('home_path', line, path)
            elif write and any(_glob_hits(logical, rule) for rule in protected):
                add('protected_path', line, path)
            if any(_under(logical, root) for root in FORBIDDEN_ROOTS):
                add('forbidden_path', line, path)
            if write and _under(path, '/var/lib/dpkg'):
                add('dpkg_write', line, path)
        for h, rx in host_patterns:
            if rx.search(text):
                add('other_host', line, h)

    def input_exec(value, line):
        match = re.search(r'(?:^|/)(inputs/.*)$', value)
        if match and (match[1] in not_shown or not _rel_ok(match[1])):
            add('input_exec', line, 'executable input is not shown in full')

    def visit(commands, depth=0, constants=None):
        if depth > MAX_DEPTH:
            raise _ParseError(1, 'shell nesting exceeds limit')
        known = {} if constants is None else constants.copy()
        fetch = False
        for number, cmd in enumerate(commands):
            words = cmd.words
            i = 0
            if not cmd.pipe:
                fetch = False
            while i < len(words) and not words[i].quoted and words[i].text in _LEADING:
                i += 1
            assign = i
            while i < len(words) and (m := _ASSIGN.fullmatch(words[i].text)):
                value = _expand(m[2], known)
                known[m[1]] = value if not any(c in value for c in '$`*?[') else None
                i += 1
            args0 = words[i:]
            positions = [] if cmd.data or (args0 and args0[0].text in ('for', 'select', 'function')) else list(
                _command_positions(args0, known))
            reading = bool(positions) and all(_reader(name, [w.text for w in args0[index + 1:]])
                                              for name, index in positions if name not in _WRAPPERS)
            invoked = {index + i for _, index in positions}
            stdin_code = False
            for name, index in positions:
                line = args0[index].line
                args = [_expand(w.text, known) for w in args0[index + 1:]]
                rule = _rule(name, args)
                if rule:
                    add(rule, line, name)
                if name == 'read' and _flag(args, 's'):
                    add('secret_prompt', line, 'read -s')
                if name in ('mapfile', 'readarray') and not cmd.pipe and not any(
                        r.op in ('<', '<<', '<<-', '<<<', '<>') for r in cmd.redirs):
                    add('read', line, 'reads the script stdin')
                if name in ('source', '.'):
                    if (depth == 0 and index == 0 and args0[index].text in ('source', '.')
                            and len(args) == 1 and args0[index + 1].text == expected_lib):
                        hooks['source'].append((number, line, args))
                    else:
                        add('source_path', line, 'only the installed contract may be sourced')
                elif name in hooks and depth == 0 and index == 0 and args0[index].text == name:
                    hooks[name].append((number, line, args))
                if name == 'wait_human' and not (args and re.fullmatch(r'[1-9][0-9]{0,3}', args[0])
                        and int(args[0]) <= bundle['wait_human_s'] and 0 < len(' '.join(args[1:])) <= 200):
                    add('wait_human', line, 'wait exceeds bundle budget, or seconds/message are invalid')
                if not_shown is not None:
                    input_exec(_expand(args0[index].text, known), line)
                    if name in _INTERPRETERS or name in ('source', '.'):
                        for candidate in args:
                            input_exec(candidate, line)
                        for r in cmd.redirs:
                            if r.op == '<':
                                input_exec(_expand(r.word.text, known), line)
                if name in _INTERPRETERS:
                    opts = 'c' if name in _SHELLS or name.startswith('python') else 'ceE'
                    on_stdin = True
                    for n, arg in enumerate(args):
                        if arg in ('-', '-s', '--'):
                            break
                        if any(_flag([arg], ch) for ch in opts):
                            on_stdin = False
                            if name in _SHELLS and n + 1 < len(args):
                                visit(_Shell(args[n + 1], line).commands(), depth + 1, known)
                            break
                        if not arg.startswith('-'):
                            on_stdin = False
                            break
                    stdin_code |= on_stdin
                    if fetch and on_stdin or any(any(re.search(r'\b(?:curl|wget)\b', w.text)
                            for sc in inner for w in sc.words) for word in args0[index + 1:]
                            for _, inner in word.expansions):
                        add('pipe_to_shell', line, 'download passed to an interpreter')
                if name in ('curl', 'wget'):
                    fetch = True
            for n, word in enumerate(words):
                write = n not in invoked and not reading and not cmd.data
                if n < assign:
                    write = False
                text_rules(_expand(word.text, known), word.line, write=write)
                for _, nested in word.expansions:
                    visit(nested, depth + 1, known)
            for redirect in cmd.redirs:
                w = redirect.word
                if redirect.op in ('<<', '<<-'):
                    text_rules(redirect.body or '', redirect.body_line)
                    if not w.quoted:
                        for _, nested in _data_word(redirect.body or '', redirect.body_line).expansions:
                            visit(nested, depth + 1, known)
                    if stdin_code and redirect.body:
                        visit(_Shell(redirect.body, redirect.body_line).commands(), depth + 1, known)
                else:
                    text_rules(_expand(w.text, known), w.line, write=redirect.op not in ('<', '<&', '<<<'))
                    for _, nested in w.expansions:
                        visit(nested, depth + 1, known)
                    if stdin_code and redirect.op == '<<<':
                        visit(_Shell(w.text, w.line).commands(), depth + 1, known)

    if '\x00' in src or '\r' in src:
        return [Finding('parse', f'{fname}:1', 'script contains NUL or CR')]
    # Bash validates grammar (including compound commands) without executing it.
    syntax = subprocess.run(('/bin/bash', '--noprofile', '--norc', '-n'), input=src.encode('utf-8'),
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env={'LC_ALL': 'C'}, timeout=3)
    if syntax.returncode:
        bad_line = re.search(rb'line ([0-9]+):', syntax.stderr)
        line = int(bad_line[1]) if bad_line else 1
        return [Finding('parse', f'{fname}:{line}', 'invalid Bash syntax')]
    try:
        visit(_Shell(src).commands())
    except (_ParseError, RecursionError) as exc:
        return [Finding('parse', f'{fname}:{getattr(exc, "line", 1)}', 'script cannot be parsed: ' + str(exc))]
    begins, ends = hooks['plan_begin'], hooks['plan_end']
    bounded = len(begins) == len(ends) == 1 and begins[0][0] < ends[0][0]
    if not bounded:
        add('plan_markers', 1, 'exactly one ordered plan_begin/plan_end pair is required')
    if len(hooks['confirm']) != 1 or bounded and hooks['confirm'][0][0] <= ends[0][0]:
        add('confirm_count', 1, 'confirm is required exactly once, after the plan')
    if len(hooks['source']) != 1 or bounded and hooks['source'][0][0] >= begins[0][0]:
        add('contract_source', 1, 'source the installed contract exactly once before the plan')

    def in_plan(number):
        return bounded and begins[0][0] < number < ends[0][0]

    if is_undo:
        if not any(in_plan(number) and not args for number, _, args in hooks['plan_env']):
            add('undo_plan_env', 1, 'undo plan must show its saved environment with plan_env')
    else:
        declared = set(bundle['generated'])
        shown = set()
        for number, line, args in hooks['plan_file']:
            path = args[0] if args else None
            if path not in declared or path in shown or not in_plan(number):
                add('generated_plan_file', line, 'plan_file must show one declared generated path inside the plan')
            else:
                shown.add(path)
        for path in sorted(declared - shown):
            add('generated_plan_file', 1, f'generated file missing in plan: {path}')
    return list(dict.fromkeys(out))


def lint_bundle(root, *, site: config.Site | None = None) -> LintReport:
    try:
        disk = read_bundle(root)
    except LayoutError as exc:
        return LintReport([Finding('layout', '-', _excerpt(str(exc), site))])
    except Exception as exc:  # A broken lint run must never attest success.
        return LintReport([Finding('internal', '-', type(exc).__name__)])
    return lint_snapshot(disk, site=site)


def lint_snapshot(disk: dict[str, bytes], *, site: config.Site | None = None) -> LintReport:
    """Lint the very same bytes the reviewer shows, without a second disk read."""
    report = LintReport()
    findings = report.findings
    try:
        s = site or config.site()
        if len(disk) > MAX_FILES or sum(map(len, disk.values())) > MAX_TOTAL or any(not _rel_ok(p) for p in disk):
            return LintReport([Finding('layout', '-', 'snapshot exceeds bundle path, size or count limits')])
        raw = disk.get('bundle.json')
        if raw is None or len(raw) > MAX_BUNDLE_JSON:
            findings.append(Finding('bundle_json', 'bundle.json', 'metadata missing or over 64 KiB'))
            return report
        try:
            meta = strict_json(raw)
        except ValueError as exc:
            findings.append(Finding('bundle_json', 'bundle.json', _excerpt(str(exc), s)))
            return report
        errors = check_bundle_json(meta, site=s)
        if errors:
            return LintReport([Finding('bundle_json', 'bundle.json', _excerpt(e, s)) for e in errors])
        findings.extend(Finding('bundle_files', 'bundle.json', _excerpt(detail, s))
                        for _, detail in _manifest_issues(meta, disk))
        home, protected = home_roots(s), protected_paths(s)
        for p in [*meta['generated'], *(entry['dst'] for entry in meta['installs'])]:
            if any(_overlaps(p, root) for root in home):
                findings.append(Finding('home_path', 'bundle.json', _excerpt(p, s)))
            elif any(_glob_hits(p, rule) or _under(rule.split('*')[0].rstrip('/'), p) for rule in protected):
                findings.append(Finding('protected_path', 'bundle.json', _excerpt(p, s)))
            if _overlaps(p, '/var/lib/dpkg'):
                findings.append(Finding('dpkg_write', 'bundle.json', _excerpt(p, s)))
        not_shown = {p for p, data in disk.items() if p.startswith('inputs/') and (p == GITBUNDLE or not input_shown(data))}
        for name, undo, cap in (('script.sh', False, MAX_SCRIPT), ('undo.sh', True, MAX_UNDO)):
            data = disk.get(name)
            if data is not None and len(data) <= cap:
                try:
                    src = data.decode('utf-8')
                except UnicodeDecodeError:
                    findings.append(Finding('parse', name, 'not UTF-8'))
                    continue
                findings.extend(lint_script(name, src, meta, undo, not_shown, site=s))
        files = set(disk)
        for p in sorted(files):
            if p.startswith('inputs/tests/'):
                errs = (check_test_props(disk[p], meta, files, site=s) if TEST_JSON_RE.fullmatch(p)
                        else ['only inputs/tests/<name>.json belongs here'])
                findings.extend(Finding('test_props', _excerpt(p, s), _excerpt(e, s)) for e in errs)
    except Exception as exc:  # A broken lint run must never attest success.
        findings.append(Finding('internal', '-', type(exc).__name__))
    return report
