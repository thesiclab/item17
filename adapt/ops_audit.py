"""Root-only, checkpointed operations audit. Journal heads attest to it independently."""
from __future__ import annotations

import fcntl
import os
import re
import stat
import time
from collections import deque
from contextlib import contextmanager

from common import approve_canon as canon

ACTIVE = 'audit.jsonl'
KEEP = 400 * 86400
MAX_LINE = 128 << 10
MAX_SIZE = 32 << 20
FIELDS = frozenset(('at caller uid pid unit verb argv stdin_len stdin_sha256 rows tier verdict reason '
                    'request args_sha256 window_request code out_bytes out_sha256 ms').split())
_ENTRY_FIELDS = FIELDS | {'v', 'prev'}
_PRIVATE = {'os_error', 'dropin_change'}
_ZERO = '0' * 64
_SEGMENT = re.compile(r'audit-[0-9]{12}\.jsonl')
_MONTH = re.compile(r'[0-9]{4}-(?:0[1-9]|1[0-2])')
_CHECKPOINT = {'head', 'anchor', 'size', 'next', 'month'}
_MAX_CHECKPOINT = 65536
_MAX_DROP = 2000   # keep an interrupted prune below the checkpoint bound


def _digest(value):
    return isinstance(value, str) and canon.HEX64_RE.fullmatch(value) is not None


def _month(at):
    if type(at) is not int:
        raise ValueError('invalid audit timestamp')
    try:
        t = time.gmtime(at)
    except (OverflowError, OSError) as exc:
        raise ValueError('invalid audit timestamp') from exc
    if not 1 <= t.tm_year <= 9999:
        raise ValueError('invalid audit timestamp')
    return f'{t.tm_year:04d}-{t.tm_mon:02d}'


def _segment(number):
    return f'audit-{number:012d}.jsonl'


def _tail_matches(fd, size, head):
    if not size:
        return False
    for cap in (4096, MAX_LINE + 1):
        end = os.pread(fd, min(size, cap), max(0, size - cap))
        start = end.rfind(b'\n', 0, len(end) - 1) + 1
        if start or size <= cap:
            return len(end) - start <= MAX_LINE and end.endswith(b'\n') and canon.sha256_hex(end[start:]) == head
    return False


def _decode(raw):
    if len(raw) > MAX_LINE or not raw.endswith(b'\n'):
        raise ValueError('invalid audit line length')
    entry = canon.parse_canonical(raw[:-1])
    if (not isinstance(entry, dict) or not _ENTRY_FIELDS <= entry.keys() <= _ENTRY_FIELDS | _PRIVATE
            or type(entry['v']) is not int or entry['v'] != 1 or type(entry['at']) is not int):
        raise ValueError('invalid audit entry')
    return entry


class Audit:
    def __init__(self, folder, owner=0):
        self.folder = os.fspath(folder)
        self.owner = owner

    @contextmanager
    def _file(self, d, name, flags):
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=d)
        try:
            st = os.fstat(fd)
            if st.st_uid != self.owner or st.st_nlink != 1 or st.st_mode != (stat.S_IFREG | 0o600):
                raise ValueError(f'{name}: invalid audit file ownership, links or permissions')
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def _locked(self):
        d = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(d)
            if st.st_uid != self.owner or stat.S_IMODE(st.st_mode) != 0o700:
                raise ValueError('invalid audit directory ownership or permissions')
            with self._file(d, 'audit.lock', os.O_RDWR | os.O_CREAT) as fd:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield d
        finally:
            os.close(d)

    def _save(self, d, cp):
        tmp = '.checkpoint-' + os.urandom(12).hex()
        raw = canon.canonical(cp)
        if len(raw) > _MAX_CHECKPOINT:
            raise ValueError('audit checkpoint is too large')
        with self._file(d, tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as fd:
            try:
                if os.write(fd, raw) != len(raw):
                    raise OSError('short audit checkpoint write')
                os.fsync(fd)
                os.replace(tmp, 'checkpoint', src_dir_fd=d, dst_dir_fd=d)
            except OSError:
                os.unlink(tmp, dir_fd=d)
                raise
        os.fsync(d)

    def _checkpoint(self, d):
        try:
            with self._file(d, 'checkpoint', os.O_RDONLY) as fd:
                raw = os.read(fd, _MAX_CHECKPOINT + 1)
                if len(raw) > _MAX_CHECKPOINT:
                    raise ValueError('audit checkpoint is too large')
                cp = canon.parse_canonical(raw)
        except FileNotFoundError:
            if any(name == ACTIVE or _SEGMENT.fullmatch(name) for name in os.listdir(d)):
                raise ValueError('audit checkpoint missing') from None
            return dict(head=_ZERO, anchor=_ZERO, size=0, next=1, month=None), False
        if (not isinstance(cp, dict) or not _CHECKPOINT <= cp.keys() <= _CHECKPOINT | {'drop'}
                or not _digest(cp['head']) or not _digest(cp['anchor'])
                or type(cp['size']) is not int or cp['size'] < 0
                or type(cp['next']) is not int or not 1 <= cp['next'] < 10**12
                or not (cp['month'] is None and cp['head'] == _ZERO
                        or isinstance(cp['month'], str) and _MONTH.fullmatch(cp['month']))
                or not isinstance(cp.get('drop', []), list)
                or any(not isinstance(name, str) or not _SEGMENT.fullmatch(name) or name >= _segment(cp['next'])
                       for name in cp.get('drop', []))):
            raise ValueError('invalid audit checkpoint')
        self._recover(d, cp)
        return cp, True

    def _recover(self, d, cp):
        # A pending prune is already committed: the discarded prefix ends at the new anchor.
        changed = 'drop' in cp
        for name in cp.pop('drop', []):
            try:
                os.unlink(name, dir_fd=d)
            except FileNotFoundError:
                pass

        rotated = _segment(cp['next'])
        try:
            with self._file(d, rotated, os.O_RDONLY) as fd:
                size = os.fstat(fd).st_size
                if size != cp['size'] or not _tail_matches(fd, size, cp['head']):
                    raise ValueError('interrupted audit rotation differs from checkpoint')
        except FileNotFoundError:
            pass
        else:
            cp.update(size=0, next=cp['next'] + 1)
            changed = True

        try:
            with self._file(d, ACTIVE, os.O_RDONLY) as fd:
                size = os.fstat(fd).st_size
                extra = size - cp['size']
                if (not 0 <= extra <= MAX_LINE
                        or cp['size'] and not _tail_matches(fd, cp['size'], cp['head'])):
                    raise ValueError('audit tail differs from checkpoint (edited or cut)')
                if extra:
                    raw = os.pread(fd, extra, cp['size'])
                    try:
                        entry = _decode(raw)
                        if entry['prev'] != cp['head']:
                            raise ValueError('broken recovery link')
                        month = _month(entry['at'])
                    except ValueError:
                        raise ValueError('audit tail differs from checkpoint (incomplete or edited)') from None
                    cp.update(head=canon.sha256_hex(raw), size=size, month=month)
                    changed = True
        except FileNotFoundError:
            if cp['size']:
                raise ValueError('audit tail is missing') from None
        if changed:
            self._save(d, cp)

    def append(self, fields):
        """Append one call and return the digest to log to the journal after it is durable."""
        if not FIELDS <= fields.keys() <= FIELDS | _PRIVATE:
            raise ValueError('unexpected audit fields')
        month = _month(fields['at'])
        with self._locked() as d:
            cp, exists = self._checkpoint(d)
            raw = canon.canonical(dict(fields, v=1, prev=cp['head'])) + b'\n'
            if len(raw) > MAX_LINE:
                raise ValueError('audit line too large')
            if not exists:
                # Make even the first line recoverable after a crash without allowing a lost checkpoint.
                self._save(d, cp)
            elif cp['size'] and (cp['size'] >= MAX_SIZE or cp['month'] != month):
                name = _segment(cp['next'])
                os.rename(ACTIVE, name, src_dir_fd=d, dst_dir_fd=d)
                os.utime(name, (fields['at'], fields['at']), dir_fd=d, follow_symlinks=False)
                cp.update(size=0, next=cp['next'] + 1)
                self._save(d, cp)
            with self._file(d, ACTIVE, os.O_WRONLY | os.O_CREAT | os.O_APPEND) as fd:
                if os.write(fd, raw) != len(raw):
                    raise OSError('short audit line write')
                os.fsync(fd)
            cp.update(head=canon.sha256_hex(raw), month=month, size=cp['size'] + len(raw))
            self._save(d, cp)
            return cp['head']

    def _scan(self, d, cp, *, uid=None, n=0, prune_before=None, missing=None):
        retained = sorted(name for name in os.listdir(d) if _SEGMENT.fullmatch(name))
        if cp['size']:
            retained.append(ACTIVE)
        lines = deque(maxlen=n)
        drop = []
        prev = anchor = cp['anchor']
        if missing is not None:
            missing.discard(anchor)   # the digest at the retention boundary is still known
        for idx, name in enumerate(retained):
            with self._file(d, name, os.O_RDONLY) as fd, os.fdopen(fd, 'rb', closefd=False) as stream:
                if not os.fstat(fd).st_size:
                    raise ValueError(f'{name}: empty audit segment')
                for line, raw in enumerate(iter(lambda: stream.readline(MAX_LINE + 1), b''), 1):
                    try:
                        entry = _decode(raw)
                    except ValueError:
                        raise ValueError(f'{name} line {line}: invalid audit entry') from None
                    if entry['prev'] != prev:
                        where = f'line {line - 1}' if line > 1 else 'previous file or checkpoint anchor'
                        raise ValueError(f'{name} line {line}: broken audit link to {where}')
                    prev = canon.sha256_hex(raw)
                    if missing is not None:
                        missing.discard(prev)
                    if n and (uid is None or entry['uid'] == uid):
                        if uid is not None and _PRIVATE.intersection(entry):
                            for field in _PRIVATE:
                                entry.pop(field, None)
                            raw = canon.canonical(entry) + b'\n'
                        lines.append(raw)
                if (name != ACTIVE and prune_before is not None and idx == len(drop) < _MAX_DROP
                        and os.fstat(fd).st_mtime < prune_before):
                    drop.append(name)
                    anchor = prev
        if prev != cp['head']:
            raise ValueError('audit tail differs from checkpoint (edited or cut)')
        if drop:
            cp.update(anchor=anchor, drop=drop)
            self._save(d, cp)
            self._recover(d, cp)
        return list(lines)

    def read(self, uid=None, n=0, prune_before=None):
        """Check the chain and return the last n matching lines, oldest first."""
        with self._locked() as d:
            cp, _ = self._checkpoint(d)
            return self._scan(d, cp, uid=uid, n=n, prune_before=prune_before)

    def verify(self, journal_heads):
        """Refuse a broken chain, missing external heads, or a nonempty chain with no external head."""
        missing = {journal_heads} if isinstance(journal_heads, str) else set(journal_heads or ())
        if any(not _digest(head) or head == _ZERO for head in missing):
            raise ValueError('invalid journal audit head')
        anchored = bool(missing)
        with self._locked() as d:
            cp, _ = self._checkpoint(d)
            self._scan(d, cp, missing=missing)
            if missing:
                raise ValueError(f'{len(missing)} journal audit head(s) no longer in the chain '
                                 '(log and checkpoint deleted or rolled back together)')
            if not anchored and cp['head'] != _ZERO:
                raise ValueError('the journal names no audit line: the chain has no outside anchor')
