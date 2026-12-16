"""Verify queued Git objects without running Git, and seal and recheck job releases."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

MAX_BATCH_BYTES = 64 << 20
MAX_OBJECTS = 20000
MAX_COMMITS = 2000
MAX_DEPTH = 16
MAX_FILES = 5000
MAX_ENTRIES = 20000
MAX_BLOB = 8 << 20
MAX_TOTAL = 64 << 20
META_NAMES = (".installed-commit", ".installed-run", "SHA256SUMS", "TREE_SHA256")
REASONS = frozenset({
    "objects_bad", "objects_extra", "not_descendant", "nothing_new", "too_far", "bad_mode",
    "bad_name", "too_big", "too_small", "dest_exists", "file_unsafe", "release_bad",
})

_OID = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()
_HEADER = re.compile(rb"([0-9a-f]{40}) (commit|tree|blob) (0|[1-9][0-9]{0,11})\n")
_TREE_HEADER = re.compile(rb"tree ([0-9a-f]{40})")
_PARENT_HEADER = re.compile(rb"parent ([0-9a-f]{40})")
_GRAPH_KEY = re.compile(rb"(tree|parent)(?:[ \t]|$)")
_RUN_ID = re.compile(r"[A-Za-z0-9._:@+-]{1,128}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_POINTER = _DIR & ~os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_GIT_MODES = ("100644", "100755")


class TreeRefused(Exception):
    def __init__(self, reason: str, detail: str = ""):
        if reason not in REASONS:
            raise ValueError(f"unknown refusal reason: {reason!r}")
        self.reason = reason
        self.detail = "".join(c if c.isprintable() else "?" for c in str(detail)[:300])
        super().__init__(f"{reason}: {self.detail}" if self.detail else reason)


@dataclass(frozen=True)
class Release:
    commit: str
    tree_sha256: str
    files: dict[str, tuple[str, str, int]]  # path -> (Git mode, SHA-256, size)
    parents_walked: int
    empty_dirs: frozenset[str] = frozenset()


@contextmanager
def _fd(path, flags, *, at=None):
    fd = os.open(path, flags, dir_fd=at)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _read_file(path, *, at=None):
    fd = os.open(path, _FILE, dir_fd=at)
    try:
        stream = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with stream:
        yield stream, os.fstat(fd)


def _single_regular(st):
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def _is_oid(value):
    return isinstance(value, str) and _OID.fullmatch(value) is not None


def load_objects(path, *, max_bytes: int = MAX_BATCH_BYTES, max_objects: int = MAX_OBJECTS) -> dict:
    """Read bounded cat-file --batch output, authenticating every object's name."""
    try:
        with _read_file(path) as (stream, st):
            if not _single_regular(st):
                raise TreeRefused("file_unsafe", "objects file must be regular and have one link")
            if st.st_size > max_bytes:
                raise TreeRefused("too_big", "objects file exceeds the byte limit")
            return _batch(stream, max_bytes, max_objects)
    except OSError as e:
        raise TreeRefused("file_unsafe", f"objects file not readable ({e.strerror})") from None


def _batch(stream, max_bytes, max_objects):
    objects = {}
    remaining = max_bytes
    while True:
        header = stream.readline(min(128, remaining + 1))
        if not header:
            break
        remaining -= len(header)
        if remaining < 0:
            raise TreeRefused("too_big", "objects file exceeds the byte limit")
        match = _HEADER.fullmatch(header)
        if not match:
            raise TreeRefused("objects_bad", "malformed object header")
        oid, kind, length = match.groups()
        name = oid.decode("ascii")
        if name in objects:
            raise TreeRefused("objects_bad", f"duplicate object {name[:12]}")
        size = int(length)
        if size >= remaining or len(objects) >= max_objects:
            raise TreeRefused("too_big", "objects file exceeds the byte or object limit")
        data = stream.read(size)
        if len(data) != size or stream.read(1) != b"\n":
            raise TreeRefused("objects_bad", f"incomplete object framing: {name[:12]}")
        digest = hashlib.sha1(kind + b" " + length + b"\x00", usedforsecurity=False)
        digest.update(data)
        if digest.hexdigest() != name:
            raise TreeRefused("objects_bad", f"object does not hash to its name: {name[:12]}")
        objects[name] = kind.decode("ascii"), data
        remaining -= size + 1
    if not objects:
        raise TreeRefused("objects_bad", "objects file is empty")
    return objects


def _object(objects, oid, kind):
    item = objects.get(oid)
    if item is None or item[0] != kind:
        raise TreeRefused("objects_bad", f"expected {kind} {oid[:12]}")
    return item[1]


def _commit(objects, oid):
    data = _object(objects, oid, "commit")
    end = data.find(b"\n", 0, 46)
    match = _TREE_HEADER.fullmatch(data, 0, end) if end >= 0 else None
    if not match:
        raise TreeRefused("objects_bad", f"no valid tree header in commit {oid[:12]}")
    return match[1].decode("ascii"), _parents(data, end + 1, oid)


def _parents(data, start, oid):
    parent_section = True
    while start < len(data) and data[start] != 10:
        end = data.find(b"\n", start)
        if end < 0:
            end = len(data)
        key = _GRAPH_KEY.match(data, start, end)
        if key and key[1] == b"tree":
            raise TreeRefused("objects_bad", f"multiple tree headers in commit {oid[:12]}")
        if key:
            match = _PARENT_HEADER.fullmatch(data, start, end)
            if not parent_section or not match:
                raise TreeRefused("objects_bad", f"invalid parent header in commit {oid[:12]}")
            yield match[1].decode("ascii")
        else:
            parent_section = False
        start = end + 1


@dataclass
class _CommitWalk:
    oid: str
    parents: Iterator[str]
    descends: bool = False


def _ancestry(objects, commit, installed, parents):
    commits = {oid for oid, (kind, _) in objects.items() if kind == "commit"}
    if installed is None:
        if len(commits) != 1:
            raise TreeRefused("objects_extra", "first release stages only the selected commit")
        for _ in parents:
            pass
        return 0
    if installed == commit:
        raise TreeRefused("nothing_new", commit[:12])
    if installed in objects:
        _, installed_parents = _commit(objects, installed)
        for _ in installed_parents:
            pass

    # Postorder traversal records whether each staged commit reaches the installed one.
    # Missing side branches are allowed; supplied commits off the ancestry path are not.
    pending = [_CommitWalk(commit, parents)]
    active = {commit}
    complete = {}
    while pending:
        frame = pending[-1]
        parent = next(frame.parents, None)
        if parent is None:
            pending.pop()
            active.remove(frame.oid)
            complete[frame.oid] = frame.descends
            if pending and frame.descends:
                pending[-1].descends = True
        elif parent == installed or complete.get(parent):
            frame.descends = True
        elif parent in active:
            raise TreeRefused("objects_bad", "cycle in commit ancestry")
        elif parent in objects and parent not in complete:
            if len(active) + len(complete) >= MAX_COMMITS:
                raise TreeRefused("too_far", f"more than {MAX_COMMITS} commits in ancestry")
            _, parent_links = _commit(objects, parent)
            active.add(parent)
            pending.append(_CommitWalk(parent, parent_links))
    if not complete[commit]:
        raise TreeRefused("not_descendant", f"{installed[:12]} is not an ancestor of {commit[:12]}")
    if any(oid != installed and not complete.get(oid) for oid in commits):
        raise TreeRefused("objects_extra", "commit objects outside the ancestry path")
    return len(complete)


def entry_name(raw: bytes, *, top_level: bool = False) -> str:
    """Decode and validate a single release path component, shared with archive intake."""
    if not raw or len(raw) > 255 or raw in (b".", b"..", b".git") or b"/" in raw:
        raise TreeRefused("bad_name", "invalid path component")
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise TreeRefused("bad_name", "path component is not UTF-8") from None
    if _CONTROL.search(name) or top_level and name in META_NAMES:
        raise TreeRefused("bad_name", "control character or reserved metadata name")
    return name


def _plan(objects, root_oid):
    root = {}
    files = {}
    empty_dirs = []
    used = set()
    digests = {}
    total = entries = 0
    stack = [(root_oid, root, "", 0)]
    while stack:
        oid, node, prefix, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise TreeRefused("too_big", f"more than {MAX_DEPTH} levels: {prefix}")
        data = _object(objects, oid, "tree")
        used.add(oid)
        if not data and prefix:
            empty_dirs.append(prefix[:-1])
        start = 0
        while start < len(data):
            # The longest valid mode has six bytes. Do not scan the entire object for a separator.
            space = data.find(b" ", start, start + 7)
            if space < 0:
                raise TreeRefused("bad_mode", f"invalid tree mode under {prefix or '/'}")
            mode = data[start:space]
            if mode not in (b"40000", b"100644", b"100755"):
                raise TreeRefused("bad_mode", f"invalid tree mode under {prefix or '/'}")
            end = data.find(b"\x00", space + 1, space + 257)
            if end < 0:
                if len(data) >= space + 257:
                    raise TreeRefused("bad_name", f"entry name too long under {prefix or '/'}")
                raise TreeRefused("objects_bad", f"malformed tree {oid[:12]}")
            if end + 21 > len(data):
                raise TreeRefused("objects_bad", f"truncated tree {oid[:12]}")
            child_oid = data[end + 1:end + 21].hex()
            name = entry_name(data[space + 1:end], top_level=not prefix)
            if name in node:
                raise TreeRefused("bad_name", f"duplicate entry {prefix}{name}")
            start = end + 21
            entries += 1
            if entries > MAX_ENTRIES:
                raise TreeRefused("too_big", f"more than {MAX_ENTRIES} expanded entries")
            path = prefix + name
            if mode == b"40000":
                child = {}
                node[name] = child
                stack.append((child_oid, child, path + "/", depth + 1))
                continue
            blob = _object(objects, child_oid, "blob")
            size = len(blob)
            total += size
            if size > MAX_BLOB or total > MAX_TOTAL or len(files) >= MAX_FILES:
                raise TreeRefused("too_big", f"file or expanded content limit exceeded at {path}")
            digest = digests.get(child_oid)
            if digest is None:
                digest = digests[child_oid] = hashlib.sha256(blob).hexdigest()
                used.add(child_oid)
            mode_text = _GIT_MODES[mode == b"100755"]
            node[name] = blob, mode_text
            files[path] = mode_text, digest, size
    if any(kind != "commit" and oid not in used for oid, (kind, _) in objects.items()):
        raise TreeRefused("objects_extra", "unreachable tree or blob objects")
    if not files:
        raise TreeRefused("too_small", "release contains no files")
    return root, files, empty_dirs


def tree_sha256(files: dict, *, empty_dirs=()) -> str:
    """Hash the sorted UTF-8 records of the files and any empty directories.

    Nonempty directories are already bound by their descendants' paths. Empty
    ones use Git mode 40000 and the SHA-256 of zero bytes.
    """
    # UTF-8 preserves scalar sort order; each tuple has the same fixed separators.
    digest = hashlib.sha256()
    for path, (mode, sha, _) in sorted(files.items(), key=lambda item: (item[1][0], item[1][1], item[0])):
        digest.update(f"{mode} {sha} {path}\n".encode("utf-8"))
    for path in sorted(empty_dirs):
        digest.update(f"40000 {_EMPTY_DIGEST} {path}\n".encode("utf-8"))
    return digest.hexdigest()


def _file_modes(private):
    return (0o640, 0o750) if private else (0o644, 0o755)


def _validate_writer(run_id, group):
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        raise ValueError("invalid run ID")
    if group is not None and (type(group) is not int or group < 0):
        raise ValueError("group must be a nonnegative gid")


def _write(at, name, parts, mode, group):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=at)
    with os.fdopen(fd, "wb") as out:
        for part in parts:
            out.write(part)
        out.flush()
        _seal(out.fileno(), mode, group)


def _seal(fd, mode, group):
    if group is not None:
        os.fchown(fd, -1, group)
    os.fchmod(fd, mode)
    os.fsync(fd)


def _emit(at, node, modes, group):
    for name, item in node.items():
        raw = name.encode("utf-8")
        if isinstance(item, dict):
            os.mkdir(raw, 0o700, dir_fd=at)
            with _fd(raw, _DIR, at=at) as child:
                _emit(child, item, modes, group)
                _seal(child, modes[1], group)
        else:
            blob, mode = item
            _write(at, raw, (blob,), modes[mode == "100755"], group)


def _sum_line(path, digest):
    return f"{digest}  {path}\n".encode("utf-8")


def _write_metadata(at, commit, run_id, files, digest, mode, group):
    for name, text in ((".installed-commit", commit), (".installed-run", run_id), ("TREE_SHA256", digest)):
        _write(at, name, ((text + "\n").encode("ascii"),), mode, group)
    _write(at, "SHA256SUMS", (_sum_line(path, files[path][1]) for path in sorted(files)), mode, group)
    os.fsync(at)


def write_metadata(path, commit, run_id, files, *, private=False, group=None) -> str:
    """Write release metadata exclusively in an existing, owner-private staging directory."""
    _validate_writer(run_id, group)
    if not _is_oid(commit):
        raise TreeRefused("objects_bad", "invalid commit ID")
    try:
        with _fd(path, _DIR) as at:
            st = os.fstat(at)
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
                raise TreeRefused("file_unsafe", "metadata staging directory must be owner-private")
            for name in META_NAMES:
                try:
                    os.stat(name, dir_fd=at, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise TreeRefused("file_unsafe", f"metadata already exists: {name}")
            modes = _file_modes(private)
            remaining = set(files)

            def directory(st, rel):
                if rel and (not _owned(st, os.geteuid(), group) or stat.S_IMODE(st.st_mode) != modes[1]):
                    raise _bad(f"unsafe staging directory: {rel}")

            def file(parent, name, rel):
                if rel not in remaining:
                    raise _bad(f"unexpected staging file: {rel}")
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                mode, _, size = files[rel]
                _checked(st, rel, os.geteuid(), group, (modes[mode == '100755'],))
                if size != st.st_size:
                    raise _bad(f"staging file size changed: {rel}")
                remaining.remove(rel)

            empty_dirs = _scan_tree(at, directory, file)
            if remaining or not files:
                raise _bad("staged files do not match the metadata")
            digest = tree_sha256(files, empty_dirs=empty_dirs)
            _write_metadata(at, commit, run_id, files, digest, modes[0], group)
    except OSError as e:
        raise TreeRefused("file_unsafe", f"metadata write failed ({e.strerror})") from None
    return digest


def build_tree(objects, commit, installed, dest, *, run_id, private=False, group=None) -> Release:
    """Check the selected tree and ancestry before creating a new release directory."""
    _validate_writer(run_id, group)
    if not _is_oid(commit) or (installed is not None and not _is_oid(installed)):
        raise TreeRefused("objects_bad", "invalid commit ID")
    oid, parents = _commit(objects, commit)
    walked = _ancestry(objects, commit, installed, parents)
    node, files, empty_dirs = _plan(objects, oid)
    digest = tree_sha256(files, empty_dirs=empty_dirs)
    modes = _file_modes(private)
    dest = os.path.abspath(dest)
    parent, name = os.path.split(dest)
    try:
        with _fd(parent, _DIR) as at:
            st = os.fstat(at)
            if st.st_uid != os.geteuid() or st.st_mode & 0o022:
                raise TreeRefused("file_unsafe", "release parent is not owner-controlled")
            try:
                os.mkdir(name, 0o700, dir_fd=at)
            except FileExistsError:
                raise TreeRefused("dest_exists", name) from None
            try:
                with _fd(name, _DIR, at=at) as release:
                    _emit(release, node, modes, group)
                    _write_metadata(release, commit, run_id, files, digest, modes[0], group)
                    _seal(release, modes[1], group)
                os.fsync(at)
            except BaseException:
                shutil.rmtree(dest, ignore_errors=True)
                raise
    except OSError as e:
        raise TreeRefused("file_unsafe", f"release write failed ({e.strerror})") from None
    return Release(commit, digest, files, walked, frozenset(empty_dirs))


def _bad(detail):
    return TreeRefused("release_bad", detail)


def _owned(st, uid, gid):
    return st.st_uid == uid and (gid is None or st.st_gid == gid)


def _checked(st, path, uid, gid, modes):
    mode = stat.S_IMODE(st.st_mode)
    if not _single_regular(st) or not _owned(st, uid, gid) or mode not in modes:
        raise _bad(f"unsafe file: {path}")
    return mode


def _hash_file(stream, st, path, budget):
    if st.st_size > budget:
        raise _bad(f"file or expanded content limit exceeded at {path}")
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(min(128 << 10, budget + 1 - size)):
        size += len(chunk)
        if size > budget:
            raise _bad(f"file or expanded content limit exceeded at {path}")
        digest.update(chunk)
    return digest.hexdigest(), size


def _line_value(stream, name, limit, valid):
    data = stream.read(limit + 2)
    value = data[:-1].decode("ascii", "replace")
    if not data.endswith(b"\n") or not valid(value):
        raise _bad(f"malformed {name}")
    return value


def _check_sums(stream, files):
    limit = (MAX_DEPTH + 1) * 256 + 67
    for path in sorted(files):
        expected = _sum_line(path, files[path][1])
        got = stream.readline(limit)
        if got != expected:
            listed_path = got[66:-1].decode("utf-8", "replace")
            raise _bad(f"SHA256SUMS disagrees with release: expected {path}, got {listed_path or '<missing>'}")
    if tail := stream.readline(limit):
        raise _bad(f"unexpected SHA256SUMS entry: {tail[66:-1].decode('utf-8', 'replace')}")


def _scan_tree(root, directory, file):
    """Inspect release-relative entries with descriptors for only the current path."""
    entries = 0
    empty_dirs = []

    def visit(at, prefix, depth):
        nonlocal entries
        if depth > MAX_DEPTH:
            raise _bad(f"directory nesting exceeds {MAX_DEPTH}: {prefix}")
        directory(os.fstat(at), prefix)
        has_child = False
        with os.scandir(at) as listing:
            for entry in listing:
                name = entry.name
                if not prefix and name in META_NAMES:
                    continue  # Metadata does not count against code limits.
                has_child = True
                entries += 1
                if entries > MAX_ENTRIES:
                    raise _bad(f"more than {MAX_ENTRIES} expanded entries")
                try:
                    name_text = entry_name(os.fsencode(name), top_level=not prefix)
                except TreeRefused:
                    raise _bad(f"invalid entry name under {prefix or '/'}") from None
                rel = prefix + name_text
                if entry.is_dir(follow_symlinks=False):
                    with _fd(name, _DIR, at=at) as child:
                        visit(child, rel + "/", depth + 1)
                else:
                    file(at, name, rel)
        if not has_child and prefix:
            empty_dirs.append(prefix[:-1])

    visit(root, "", 0)
    return empty_dirs


def verify_release(path, *, owner_uid=0, private=False, group=None) -> Release:
    """Re-read all files, permissions, ownership, and metadata from disk.

    The supplied path can be the current pointer. Nothing inside it may be a link.
    """
    modes = _file_modes(private)
    files = {}
    total = 0

    def directory(st, prefix):
        if not _owned(st, owner_uid, group) or stat.S_IMODE(st.st_mode) != modes[1]:
            raise _bad(f"unsafe directory: {prefix or '/'}")

    def file(at, name, rel):
        nonlocal total
        if len(files) >= MAX_FILES:
            raise _bad(f"more than {MAX_FILES} files")
        with _read_file(name, at=at) as (stream, st):
            mode = _checked(st, rel, owner_uid, group, modes)
            sha, size = _hash_file(stream, st, rel, min(MAX_BLOB, MAX_TOTAL - total))
        total += size
        files[rel] = _GIT_MODES[mode == modes[1]], sha, size

    def read_metadata(at, name, limit, valid):
        with _read_file(name, at=at) as (stream, st):
            _checked(st, name, owner_uid, group, modes[:1])
            return _line_value(stream, name, limit, valid)

    try:
        with _fd(path, _POINTER) as at:
            empty_dirs = _scan_tree(at, directory, file)
            if not files:
                raise _bad("release contains no files")
            commit = read_metadata(at, ".installed-commit", 40, _is_oid)
            read_metadata(at, ".installed-run", 128, _RUN_ID.fullmatch)
            expected = read_metadata(at, "TREE_SHA256", 64, _SHA256.fullmatch)
            with _read_file("SHA256SUMS", at=at) as (stream, st):
                _checked(st, "SHA256SUMS", owner_uid, group, modes[:1])
                _check_sums(stream, files)
            digest = tree_sha256(files, empty_dirs=empty_dirs)
            if digest != expected:
                raise _bad("TREE_SHA256 does not match the files and modes")
    except OSError as e:
        raise _bad(f"release read failed ({e.strerror})") from None
    return Release(commit, digest, files, 0, frozenset(empty_dirs))


def read_installed_commit(path) -> str:
    """Read just the installed commit marker; use verify_release to validate a release."""
    try:
        with _fd(path, _POINTER) as at, _read_file(".installed-commit", at=at) as (stream, st):
            if not _single_regular(st):
                raise _bad("unsafe .installed-commit")
            return _line_value(stream, ".installed-commit", 40, _is_oid)
    except OSError as e:
        raise _bad(f"installed commit not readable ({e.strerror})") from None


def concrete_release(store, commit, *, owner_uid=0, group=None) -> str:
    """Return an owned, concrete release path without following store-internal links."""
    if not _is_oid(commit):
        raise _bad("invalid release commit")

    def check(fd, gid=None):
        st = os.fstat(fd)
        if not _owned(st, owner_uid, gid) or st.st_mode & 0o022:
            raise _bad("unsafe release directory owner, group, or mode")

    store = os.path.normpath(store)
    try:
        with _fd(store, _DIR) as root:
            check(root)
            with _fd("releases", _DIR, at=root) as releases:
                check(releases)
                with _fd(commit, _DIR, at=releases) as release:
                    check(release, group)
    except OSError as e:
        raise _bad(f"concrete release not openable ({e.strerror})") from None
    return os.path.join(store, "releases", commit)
