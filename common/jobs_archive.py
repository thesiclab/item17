"""Validate the jobs repository's Git release archive, and take the release job's handoff into root staging."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zlib
from pathlib import Path

from common import jobs_tree

ARCHIVE_LIMIT = 64 << 20
CHECKSUM_LIMIT = 512
TAR_LIMIT = jobs_tree.MAX_TOTAL + (16 << 20)
CHUNK = 65536
COMMIT = re.compile(r"[0-9a-f]{40}")
_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/([A-Za-z0-9_][A-Za-z0-9_.-]{0,99})")
_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_BLOCK = tarfile.BLOCKSIZE
_END = bytes(_BLOCK)
_PAX_LIMIT = 8192
READY = "ready.json"                     # the release job's handoff marker, written last
_READY_LIMIT = 512
_FILES = (("checksum", CHECKSUM_LIMIT), ("archive", ARCHIVE_LIMIT))
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class ReleaseError(ValueError):
    """Refuse a release without logging remote content or untrusted paths."""


def json_object(raw):
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ReleaseError("invalid release metadata JSON") from None
    if not isinstance(value, dict):
        raise ReleaseError("invalid release metadata object")
    return value


def sync_dir(path):
    fd = os.open(path, _DIR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def repository_name(repository):
    match = _REPOSITORY.fullmatch(repository)
    if not match or match[1].endswith((".", ".git")):
        raise ReleaseError("invalid release repository")
    return match[1]


def check_tag(tag, tag_pattern):
    if not (isinstance(tag, str) and _TAG.fullmatch(tag) and ".." not in tag
            and not tag.endswith((".", ".lock")) and re.fullmatch(tag_pattern, tag)):
        raise ReleaseError("invalid release tag")


def check_commit(tag, commit):
    if not (isinstance(commit, str) and COMMIT.fullmatch(commit) and tag.endswith(commit[:7])):
        raise ReleaseError("release tag and commit disagree")


def asset_name(repository, commit):
    return f"{repository_name(repository)}-{commit[:7]}.tar.gz"


def _checksum(name, raw):
    pattern = rb"([0-9a-f]{64}) [ *]" + re.escape(name.encode("ascii")) + rb"\n?"
    match = re.fullmatch(pattern, raw)
    if match is None:
        raise ReleaseError("invalid release checksum asset")
    return match[1].decode("ascii")


def copy_bounded(source, target, limit):
    """Copy at most limit bytes, refusing a stream that has more."""
    count = 0
    while data := source.read(min(CHUNK, limit - count + 1)):
        count += len(data)
        if count > limit:
            raise ReleaseError("release file exceeds limit")
        target.write(data)
    return count


class _Tar:
    def __init__(self, source):
        self.source = source
        self.remaining = TAR_LIMIT

    def read(self, size):
        data = self.source.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ReleaseError("expanded archive exceeds limit")
        return data

    def exact(self, size):
        data = self.read(size)
        if len(data) != size:
            raise ReleaseError("truncated tar record")
        return data

    def padding(self, size):
        if any(self.exact(-size % _BLOCK)):
            raise ReleaseError("nonzero tar padding")

    def header(self):
        block = self.exact(_BLOCK)
        if block == _END:
            return None
        # TarInfo normalizes trailing slashes; reject noncanonical directory names first.
        if block[:100].split(b"\0", 1)[0].endswith(b"//"):
            raise ReleaseError("invalid archive directory name")
        return tarfile.TarInfo.frombuf(block, "utf-8", "strict")

    def pax_value(self, entry, key):
        # Git uses one global comment record and local path records for long names.
        # Do not let a PAX record override sizes, types, link targets, or ownership.
        if not 0 < entry.size <= _PAX_LIMIT:
            raise ReleaseError("invalid Git archive PAX header")
        data = self.exact(entry.size)
        self.padding(entry.size)
        record, sep, value = data.partition(b" " + key + b"=")
        if not (sep and record == str(len(data)).encode("ascii") and value.endswith(b"\n")):
            raise ReleaseError("invalid Git archive PAX header")
        return value[:-1].decode("utf-8")

    def member(self):
        entry = self.header()
        if entry is None:
            return None, ""
        if entry.type != tarfile.XHDTYPE:
            return entry, entry.name
        path = self.pax_value(entry, b"path")
        entry = self.header()
        if entry is None:
            raise ReleaseError("Git archive PAX header has no entry")
        return entry, path

    def end(self):
        if self.exact(_BLOCK) != _END:
            raise ReleaseError("invalid tar terminator")
        while data := self.read(CHUNK):
            if len(data) % _BLOCK or any(data):
                raise ReleaseError("invalid data after tar terminator")


def _extract_file(tar, dest, size, mode):
    digest = hashlib.sha256()
    remaining = size
    with dest.open("xb") as out:
        while remaining:
            data = tar.exact(min(CHUNK, remaining))
            remaining -= len(data)
            out.write(data)
            digest.update(data)
        out.flush()
        os.fchmod(out.fileno(), mode)
        os.fsync(out.fileno())
    return ("100755" if mode == 0o755 else "100644"), digest.hexdigest(), size


def _members(tar, repo, commit, dest):
    global_header = tar.header()
    if (global_header is None or global_header.type != tarfile.XGLTYPE
            or tar.pax_value(global_header, b"comment") != commit):
        raise ReleaseError("Git archive commit mismatch")
    root, root_name = tar.member()
    root_name = root_name.removesuffix("/")
    if (root is None or root.type != tarfile.DIRTYPE or root.size or not 0 <= root.mode <= 0o777
            or root_name not in {repo, f"{repo}-{commit[:7]}", f"{repo}-{commit}"}):
        raise ReleaseError("invalid Git archive root")

    paths = {}  # component tuple -> is directory, including implied parent directories
    explicit = set()
    files = {}
    count = total = 0
    while (member := tar.member())[0] is not None:
        entry, path = member
        directory = entry.type == tarfile.DIRTYPE
        if (entry.type not in (tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.AREGTYPE)
                or not 0 <= entry.mode <= 0o777 or entry.size < 0 or (directory and entry.size)):
            raise ReleaseError("unsafe archive entry type or mode")
        if directory:
            path = path.removesuffix("/")
        prefix, _, path = path.partition("/")
        parts = tuple(path.split("/"))
        if prefix != root_name or len(parts) > jobs_tree.MAX_DEPTH + (not directory) or parts in explicit:
            raise ReleaseError("invalid or duplicate archive path")
        for i, name in enumerate(parts):
            try:
                jobs_tree.entry_name(name.encode("utf-8"), top_level=i == 0)
            except jobs_tree.TreeRefused:
                raise ReleaseError("unsafe archive path") from None
        if parts in paths and not directory:
            raise ReleaseError("archive replaces a directory with a file")
        explicit.add(parts)
        for i in range(1, len(parts) + 1):
            key = parts[:i]
            is_dir = i < len(parts) or directory
            if key in paths:
                if not paths[key]:
                    raise ReleaseError("archive path traverses a file")
                continue
            paths[key] = is_dir
            if len(paths) > jobs_tree.MAX_ENTRIES:
                raise ReleaseError("archive contains too many entries")
            if dest is not None and is_dir:
                dest.joinpath(*key).mkdir(mode=0o700)
        if directory:
            continue
        count += 1
        total += entry.size
        if count > jobs_tree.MAX_FILES or total > jobs_tree.MAX_TOTAL or entry.size > jobs_tree.MAX_BLOB:
            raise ReleaseError("archive file contents exceed limit")
        if dest is None:
            remaining = entry.size
            while remaining:
                remaining -= len(tar.exact(min(CHUNK, remaining)))
        else:
            mode = 0o755 if entry.mode & 0o111 else 0o644
            files[path] = _extract_file(tar, dest.joinpath(*parts), entry.size, mode)
        tar.padding(entry.size)
    if not count:
        raise ReleaseError("archive contains no files")
    tar.end()
    return files


def verify_archive(archive, sums, repository, tag, commit, dest: Path | None = None):
    """Check a pinned archive; if dest is supplied, emit its code and metadata there.

    dest must already be empty and private to this caller. A failed extraction is not a release.
    """
    check_commit(tag, commit)
    repo = repository_name(repository)
    want = _checksum(asset_name(repository, commit), sums)
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > ARCHIVE_LIMIT:
            raise ReleaseError("archive exceeds limit")
        digest = hashlib.sha256()
        remaining = ARCHIVE_LIMIT
        while chunk := stream.read(min(CHUNK, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ReleaseError("archive exceeds limit")
            digest.update(chunk)
        if digest.hexdigest() != want:
            raise ReleaseError("archive SHA-256 mismatch")
        stream.seek(0)
        try:
            with gzip.GzipFile(fileobj=stream) as source:
                files = _members(_Tar(source), repo, commit, dest)
        except (gzip.BadGzipFile, tarfile.TarError, EOFError, UnicodeError, zlib.error):
            raise ReleaseError("invalid Git archive") from None
    if dest is None:
        return None
    empty_dirs = set()
    for path, dirs, names in os.walk(dest, topdown=False):
        if path == os.fspath(dest):
            continue
        if not dirs and not names:
            empty_dirs.add(os.path.relpath(path, dest))
        _seal_directory(path)
    digest = jobs_tree.write_metadata(dest, commit, tag, files)
    _seal_directory(dest)
    return jobs_tree.Release(commit, digest, files, 0, frozenset(empty_dirs))


def _seal_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fchmod(fd, 0o755)
        os.fsync(fd)
    finally:
        os.close(fd)


def _copy_handoff(at, name, limit, uid, destination):
    fd = os.open(name, _FILE, dir_fd=at)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
                or not 0 < info.st_size <= limit or info.st_mode & 0o022):
            raise ReleaseError("unsafe release handoff file")
        with os.fdopen(fd, "rb", closefd=False) as source, destination.open("xb") as target:
            size = copy_bounded(source, target, limit)
        after = os.fstat(fd)
        if size != info.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
                info.st_size, info.st_mtime_ns, info.st_ctime_ns):
            raise ReleaseError("release handoff changed while reading")
    finally:
        os.close(fd)
    return info


def snapshot(spool, destination, uid, repository, tag_pattern):
    """Copy each job-owned handoff file once, then verify/extract only the private copy.

    The destination must not exist and must be under root-controlled staging. No
    release is published here. Return (commit, jobs_tree.Release), or None if
    the job has not published a ready marker.
    """
    try:
        at = os.open(spool, _DIR)
    except FileNotFoundError:
        return None
    except OSError:
        raise ReleaseError("unsafe release handoff directory") from None
    destination = Path(destination)
    try:
        info = os.fstat(at)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ReleaseError("unsafe release handoff directory")
        staging = destination.parent.lstat()
        if (not stat.S_ISDIR(staging.st_mode) or staging.st_uid != os.geteuid() or staging.st_mode & 0o022):
            raise ReleaseError("unsafe release staging directory")
        with tempfile.TemporaryDirectory(prefix=".snapshot-", dir=destination.parent) as scratch:
            work = Path(scratch)
            try:
                marker = _copy_handoff(at, READY, _READY_LIMIT, uid, work / READY)
            except FileNotFoundError:
                return None
            for name, limit in _FILES:
                _copy_handoff(at, name, limit, uid, work / name)
            now = os.stat(READY, dir_fd=at, follow_symlinks=False)
            if (now.st_dev, now.st_ino, now.st_ctime_ns) != (marker.st_dev, marker.st_ino, marker.st_ctime_ns):
                raise ReleaseError("release handoff changed while reading")
            data = json_object((work / READY).read_bytes())
            if set(data) != {"tag", "commit"}:
                raise ReleaseError("invalid release handoff metadata")
            tag, commit = data["tag"], data["commit"]
            check_tag(tag, tag_pattern)
            destination.mkdir(mode=0o700)
            try:
                release = verify_archive(work / "archive", (work / "checksum").read_bytes(), repository,
                                         tag, commit, destination)
                sync_dir(destination.parent)
            except BaseException:
                shutil.rmtree(destination)
                raise
            return commit, release
    except OSError:
        raise ReleaseError("release handoff could not be read or staged") from None
    finally:
        os.close(at)

