"""Inventory and judgement of the public script run's enforced filesystem roots."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field

from common.script_lint import ENFORCED_ROOTS

_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_PYC = re.compile(r'/__pycache__/[^/]+\.pyc\Z')
_UNIT_LINK = re.compile(r'/etc/systemd/system/[^/]+\.(?:wants|requires)/([^/]+)\Z')
_DPKG = '/var/lib/dpkg'
_PKG = re.compile(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?\Z')


class ChangesetError(ValueError):
    pass


def under(path, roots):
    return any(path == root or path.startswith(root.rstrip('/') + '/') for root in roots)


def clean_root(path):
    return (isinstance(path, str) and path.startswith('/') and '\0' not in path
            and all(part not in ('', '.', '..') for part in path[1:].split('/')))


def _parent(base, path):
    if not clean_root(path):
        raise ChangesetError('invalid inventory path')
    parts = path[1:].split('/')
    fd = os.open(base or '/', _DIR)
    try:
        for part in parts[:-1]:
            child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd, parts[-1]


@dataclass(frozen=True)
class Entry:
    kind: str
    mode: int
    uid: int
    gid: int
    dev: int
    ino: int
    size: int
    mtime: int
    ctime: int
    target: str | None

    @classmethod
    def of(cls, st, target=None):
        kind = {stat.S_IFREG: 'file', stat.S_IFDIR: 'dir', stat.S_IFLNK: 'link'}.get(stat.S_IFMT(st.st_mode), 'special')
        metrics = (0, 0, 0) if kind == 'dir' else (st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        return cls(kind, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_dev, st.st_ino, *metrics, target)

    def identity(self):
        return self.kind, self.mode, self.uid, self.gid, self.target


def inspect(base='', roots=ENFORCED_ROOTS, exclude=()):
    """Read entries without following symlinks, including those in a root's parents."""
    entries, errors = {}, []

    def visit(parent, name, path):
        if under(path, exclude):
            return
        try:
            st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            target = os.readlink(name, dir_fd=parent) if stat.S_ISLNK(st.st_mode) else None
            ent = entries[path] = Entry.of(st, target)
            if ent.kind == 'dir':
                fd = os.open(name, _DIR, dir_fd=parent)
                try:
                    if Entry.of(os.fstat(fd)) != ent:
                        raise ChangesetError('directory changed during inventory')
                    for item in os.listdir(fd):
                        visit(fd, item, path + '/' + item)
                finally:
                    os.close(fd)
        except (OSError, ChangesetError) as exc:
            errors.append((path, str(exc)))

    for root in dict.fromkeys(roots):
        if root in entries or under(root, exclude):
            continue
        try:
            fd, name = _parent(base, root)
        except FileNotFoundError:
            continue
        except (OSError, ChangesetError) as exc:
            errors.append((root, str(exc)))
            continue
        try:
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append((root, str(exc)))
                continue
            visit(fd, name, root)
        finally:
            os.close(fd)
    return entries, errors


def _content(base, path, expected, *, md5=False):
    parent, name = _parent(base, path)
    try:
        fd = os.open(name, _FILE, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'rb') as file:
        if expected.kind != 'file' or Entry.of(os.fstat(fd)) != expected:
            raise ChangesetError('file changed during inventory')
        digest = hashlib.sha256()
        weak = hashlib.md5(usedforsecurity=False) if md5 else None
        for block in iter(lambda: file.read(256 * 1024), b''):
            digest.update(block)
            if weak is not None:
                weak.update(block)
        if Entry.of(os.fstat(fd)) != expected:
            raise ChangesetError('file changed while hashing')
        return digest.hexdigest(), weak.hexdigest() if weak is not None else None


def declared_before(paths, entries, base=''):
    return {p: _content(base, p, entries[p])[0] for p in paths if p in entries and entries[p].kind == 'file'}


def latch(base, roots, exclude=()):
    entries, errors = inspect(base, roots, exclude)
    if errors:
        raise ChangesetError('could not inventory protected paths')
    return {p: [*e.identity(), _content(base, p, e)[0] if e.kind == 'file' else None] for p, e in entries.items()}


@dataclass
class Inventory:
    roots: tuple
    excluded: tuple
    entries: dict
    errors: list
    packages: dict


def capture(base='', roots=ENFORCED_ROOTS, exclude=()):
    entries, errors = inspect(base, roots, exclude)
    packages = _packages(base) if under(_DPKG + '/info', roots) else {}
    return Inventory(tuple(roots), tuple(exclude), entries, errors, packages)


def write_inventory(path, inv):
    # One row per entry; JSON escapes even non-UTF-8 filesystem names.
    with open(path, 'x', encoding='ascii') as fh:
        def emit(value):
            fh.write(json.dumps(value, separators=(',', ':')) + '\n')
        emit([1, inv.roots, inv.excluded, inv.errors, inv.packages])
        for p, e in inv.entries.items():
            emit([p, *vars(e).values()])
        emit(len(inv.entries))
        fh.flush()
        os.fsync(fh.fileno())


def read_inventory(path):
    with open(path, encoding='ascii') as fh:
        v, roots, exclude, errors, packages = json.loads(fh.readline())
        if v != 1 or not all(map(clean_root, (*roots, *exclude))):
            raise ChangesetError('invalid inventory header')
        entries = {}
        for line in fh:
            row = json.loads(line)
            if type(row) is int:
                if row != len(entries) or fh.read(1):
                    raise ChangesetError('invalid inventory trailer')
                return Inventory(tuple(roots), tuple(exclude), entries, errors, packages)
            p, *fields = row
            if not clean_root(p) or p in entries or not under(p, roots) or under(p, exclude):
                raise ChangesetError('invalid inventory entry')
            entries[p] = Entry(*fields)
        raise ChangesetError('incomplete inventory')


def _text(base, path, cap):
    parent, name = _parent(base, path)
    try:
        fd = os.open(name, _FILE, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'rb') as fh:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > cap:
            raise ChangesetError('invalid package metadata file')
        raw = fh.read(cap + 1)
    if len(raw) > cap:
        raise ChangesetError('oversized package metadata file')
    return raw.decode('utf-8', 'replace')


def _packages(base):
    try:
        raw = _text(base, _DPKG + '/status', 32 << 20)
    except FileNotFoundError:
        return {}
    out = {}
    for section in raw.split('\n\n'):
        fields = {}
        current = None
        for line in section.splitlines():
            if line.startswith(' ') and current:
                fields[current] += '\n' + line[1:]
            else:
                current, sep, value = line.partition(': ')
                if sep:
                    fields[current] = value
        name = fields.get('Package', '')
        if fields.get('Multi-Arch') == 'same':
            name += ':' + fields.get('Architecture', '')
        if _PKG.fullmatch(name) and fields.get('Status', '').split()[-1:] == ['installed']:
            out[name] = [fields.get('Version'), {f[0]: f[1] for line in fields.get('Conffiles', '').splitlines()
                                                  if len(f := line.split()) >= 2 and clean_root(f[0])}]
    return out


def apt_offers(name, version):
    if not version or not _PKG.fullmatch(name):
        return False
    p = subprocess.run(['/usr/bin/apt-cache', 'policy', '--', name], capture_output=True, check=False,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=15, text=True)
    if p.returncode:
        return False
    at_version = False
    for line in p.stdout.splitlines():
        header = re.fullmatch(r'\s*(?:\*\*\* )?(\S+)\s+\d+\s*', line)
        if header:
            at_version = header[1] == version
        elif at_version and re.match(r'\s+\d+\s+\S', line) and not line.strip().endswith('/var/lib/dpkg/status'):
            return True
    return False


@dataclass
class Context:
    installs: dict = field(default_factory=dict)   # path -> (sha256, mode)
    generated: dict = field(default_factory=dict)  # path -> bytes
    undo_before: Inventory | None = None
    undo_after: Inventory | None = None
    undo_hashes: dict = field(default_factory=dict)
    enabled: set = field(default_factory=set)
    disabled: set = field(default_factory=set)
    offers: object = None
    owner: int = 0


@dataclass
class Report:
    findings: dict = field(default_factory=dict)   # changed path -> rule, or None
    pyc: dict = field(default_factory=dict)        # changed cache path -> captured Entry
    errors: list = field(default_factory=list)

    @property
    def unreviewed(self):
        return [path for path, rule in self.findings.items() if rule is None]

    @property
    def ok(self):
        return not self.errors and not self.unreviewed


def _package_rules(ctx, base, before, after):
    """Only repository-offered versions may explain dpkg's own files and listed bytes."""
    rules, lists, known = {}, {}, set()
    for pkg in before.packages.keys() | after.packages.keys():
        if before.packages.get(pkg) == after.packages.get(pkg):
            continue
        record = after.packages.get(pkg)
        version = (record or before.packages[pkg])[0]
        if ctx.offers is None or not ctx.offers(pkg, version):
            continue
        prefix = f'{_DPKG}/info/{pkg}.'
        known.add(pkg)
        if record is None:
            continue
        try:
            paths = {x for x in _text(base, prefix + 'list', 8 << 20).splitlines() if clean_root(x)}
            rows = _text(base, prefix + 'md5sums', 8 << 20).splitlines()
        except FileNotFoundError:
            continue
        for line in rows:
            fields = line.split(None, 1)
            if len(fields) == 2 and re.fullmatch(r'[a-f0-9]{32}', fields[0]):
                p = '/' + fields[1]
                if p in paths:
                    rules.setdefault(p, set()).add(fields[0])
        for p, digest in record[1].items():
            if p in paths:
                rules.setdefault(p, set()).add(digest)
        lists.update(dict.fromkeys(paths, pkg))
    return rules, lists, known


def check(before, ctx, base='', after_out=None):
    if not isinstance(before, Inventory):
        before = read_inventory(before)
    after = capture(base, before.roots, before.excluded)
    if after_out is not None:
        write_inventory(after_out, after)
    rep = Report(errors=[*before.errors, *after.errors])
    package_hashes, package_paths, packages = _package_rules(ctx, base, before, after)
    folders = []
    for p in sorted(before.entries.keys() | after.entries.keys()):
        old, new = before.entries.get(p), after.entries.get(p)
        if old == new:
            continue
        rule = None
        original = ctx.undo_before.entries.get(p) if ctx.undo_before else None
        last = ctx.undo_after.entries.get(p) if ctx.undo_after else None
        observed = new or old
        try:
            if observed.kind == 'file' and _PYC.search(p) and (old is None or old.kind == 'file'):
                if new:
                    rep.pyc[p] = new
                rule = 'pyc'
            elif new is None and last and original is None:
                rule = 'undo'
            elif new and original and new.identity() == original.identity() and (
                    new.kind in ('link', 'dir') or new.kind == 'file' and p in ctx.undo_hashes
                    and _content(base, p, new)[0] == ctx.undo_hashes[p]):
                rule = 'undo'
            elif old and new and old.kind != new.kind:
                pass
            elif (m := _UNIT_LINK.fullmatch(p)) and observed.kind == 'link':
                unit = m[1]
                if new is None and unit in ctx.disabled:
                    rule = 'unit'
                elif new and new.uid == ctx.owner and unit in ctx.enabled:
                    names = {unit}
                    if '@' in unit:
                        stem, ext = unit.rsplit('.', 1)
                        names.add(stem.partition('@')[0] + '@.' + ext)
                    target = new.target
                    if target in {f'{root}/{name}' for root in ('/etc/systemd/system', '/usr/lib/systemd/system') for name in names}:
                        target_entry = after.entries.get(target)
                        if target_entry and target_entry.kind == 'file':
                            rule = 'unit'
            elif new and new.kind == 'dir' and old is None and new.uid == ctx.owner and new.mode == 0o755:
                folders.append(p)
            elif observed.kind == 'file':
                if under(p, [_DPKG + '/info']) and any(p.startswith(f'{_DPKG}/info/{pkg}.') for pkg in packages):
                    rule = 'dpkg'
                elif new and new.uid == ctx.owner and not new.mode & 0o7000:
                    expected = ctx.installs.get(p)
                    if expected is None and p in ctx.generated:
                        expected = (hashlib.sha256(ctx.generated[p]).hexdigest(), 0o644)
                    if expected is not None and new.mode == expected[1] and _content(base, p, new)[0] == expected[0]:
                        rule = 'reviewed'
                    elif p in package_hashes and _content(base, p, new, md5=True)[1] in package_hashes[p]:
                        rule = 'dpkg'
                    elif packages and (p in ('/etc/ld.so.cache', '/usr/share/info/dir') or p in package_paths
                                       and under(p, ('/usr/share/doc', '/usr/share/man'))):
                        rule = 'derived'
        except (OSError, ChangesetError) as exc:
            rep.errors.append((p, str(exc)))
        rep.findings[p] = rule
    for path in folders:
        if any(rule not in (None, 'pyc') and p not in before.entries and p.startswith(path + '/')
               for p, rule in rep.findings.items()):
            rep.findings[path] = 'folder'
    return rep


def remove_pyc(paths, base=''):
    for path, expected in paths.items():
        fd, name = _parent(base, path)
        try:
            if not _PYC.search(path) or expected.kind != 'file' or Entry.of(os.stat(name, dir_fd=fd, follow_symlinks=False)) != expected:
                raise ChangesetError('cache entry changed before cleanup')
            os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)
    return len(paths)
