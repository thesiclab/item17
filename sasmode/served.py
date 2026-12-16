# SPDX-License-Identifier: Apache-2.0
"""Root-private, per-lease sweep input: keyed hashes, never the served bytes."""
from __future__ import annotations

import hmac
import json
import os
import re
import stat
import time

from sasmode.audit import open_root_directory
from sasmode.read_wire import VALUE_LIMIT

FILENAME = "served"
SERVED_MAX = 4 * 1024 * 1024
MIN_VALUE = 8
MIN_ANCHOR = 6
_DELIMITERS = b' \t\r\n\v\f"\'`=:,;()[]{}<>|&\\'
_DELIMITER_BYTES = frozenset(_DELIMITERS)
_WORD = re.compile(b"[^" + re.escape(_DELIMITERS) + b"]+")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_LINE_MAX = 512


def delivered(value: bytes) -> bytes:
    """Match the bytes passed to the exec client (trailing newlines removed)."""
    return value.rstrip(b"\n")


def _hash(key: bytes, data) -> str:
    return hmac.digest(key, data, "sha256").hex()


def _anchor(value: bytes):
    # The first longest word is stable, and avoids hashing at every file offset.
    best = max(_WORD.finditer(value), key=lambda m: m.end() - m.start(), default=None)
    return best if best and best.end() - best.start() >= MIN_ANCHOR else None


class Served:
    """One writer (the serialized read handler), with a fixed capacity per lease."""

    def __init__(self, directory, *, since_ns=None):
        self._key = os.urandom(32)
        self._size = 0
        self._seen = set()
        self._fd = None
        root = open_root_directory(directory)
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(FILENAME, flags, 0o600, dir_fd=root)
            self._fd = fd
            try:
                self._append({"v": 1, "since": time.time_ns() if since_ns is None else since_ns,
                              "key": self._key.hex()})
            except BaseException:
                self.close()
                os.unlink(FILENAME, dir_fd=root)
                raise
        finally:
            os.close(root)

    def _append(self, record):
        line = (json.dumps(record, separators=(",", ":")) + "\n").encode("ascii")
        if self._fd is None or self._size + len(line) > SERVED_MAX:
            raise OSError("served hashes are closed or full")
        if os.write(self._fd, line) != len(line):
            os.ftruncate(self._fd, self._size)
            raise OSError("incomplete served hash write")
        self._size += len(line)

    def add(self, value: bytes) -> None:
        if self._fd is None:
            raise OSError("served hashes are closed")
        plain = delivered(value)
        digest = _hash(self._key, plain)
        if digest in self._seen:
            return
        record = {"n": len(plain), "h": digest}
        anchor = _anchor(plain) if len(plain) >= MIN_VALUE else None
        if anchor is not None:
            record.update(ao=anchor.start(), al=anchor.end() - anchor.start(),
                          ah=_hash(self._key, memoryview(plain)[anchor.start():anchor.end()]))
        self._append(record)
        self._seen.add(digest)

    def close(self) -> None:
        if self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)


def bounded_size(fd: int) -> int:
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= SERVED_MAX):
        raise OSError("served hashes are unsafe or exceed capacity")
    return info.st_size


def _is_digest(value) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _record(line):
    if len(line) > _LINE_MAX or not line.endswith(b"\n"):
        raise ValueError("incomplete served hash record")
    record = json.loads(line)
    if not isinstance(record, dict):
        raise ValueError("invalid served hash record")
    return record


def load(fd: int):
    """Read a closed writer's root-private file without taking ownership of fd."""
    bounded_size(fd)
    with open(fd, "rb", closefd=False) as source:
        header = _record(source.readline(_LINE_MAX + 1))
        if (header.keys() != {"v", "since", "key"} or type(header["v"]) is not int or header["v"] != 1
                or type(header["since"]) is not int or header["since"] < 0 or not _is_digest(header["key"])):
            raise ValueError("invalid served hash header")
        matcher = Matcher(bytes.fromhex(header["key"]))
        while line := source.readline(_LINE_MAX + 1):
            matcher.add(_record(line))
    return header["since"], matcher


class Matcher:
    def __init__(self, key: bytes):
        self._key = key
        self._anchors = {}
        self.values = 0
        self.unchecked = 0

    def add(self, record):
        size, digest = record.get("n"), record.get("h")
        if type(size) is not int or not 0 <= size <= VALUE_LIMIT or not _is_digest(digest):
            raise ValueError("invalid served hash record")
        if record.keys() == {"n", "h"}:
            self.unchecked += 1
        else:
            offset, length, anchor = record.get("ao"), record.get("al"), record.get("ah")
            if (record.keys() != {"n", "h", "ao", "al", "ah"} or type(offset) is not int
                    or type(length) is not int or offset < 0 or length < MIN_ANCHOR or size < MIN_VALUE
                    or offset + length > size or not _is_digest(anchor)):
                raise ValueError("invalid served hash anchor")
            self._anchors.setdefault(length, {}).setdefault(anchor, []).append((offset, size, digest))
        self.values += 1

    def found(self, data: bytes) -> bool:
        """Find an exact value at delimiter boundaries, not substrings of other words."""
        if not self._anchors:
            return False
        view = memoryview(data)
        for word in _WORD.finditer(data):
            group = self._anchors.get(word.end() - word.start())
            if not group:
                continue
            for offset, size, digest in group.get(_hash(self._key, view[word.start():word.end()]), ()):
                start = word.start() - offset
                end = start + size
                if (0 <= start and end <= len(data) and (not start or data[start - 1] in _DELIMITER_BYTES)
                        and (end == len(data) or data[end] in _DELIMITER_BYTES)
                        and _hash(self._key, view[start:end]) == digest):
                    return True
        return False
