"""Read and replace files below real, root-controlled directories on Linux."""

from __future__ import annotations

from contextlib import contextmanager
import os
import secrets
import stat

_DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW


def _check_owner(st, path: str) -> None:
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise PermissionError(f"{path}: must be root-owned and not group- or other-writable")


@contextmanager
def parent(path: str, *, create: bool = False):
    """Yield the checked parent descriptor and basename; optionally create missing private directories."""
    parts = path.split("/")
    if parts[0] or len(parts) < 2 or any(p in ("", ".", "..") for p in parts[1:]):
        raise PermissionError(f"{path}: expected a normalized absolute file path")
    fd = os.open("/", _DIR)
    try:
        _check_owner(os.fstat(fd), "/")
        for i, name in enumerate(parts[1:-1], 1):
            try:
                child = os.open(name, _DIR, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass  # another initializer; check the entry before using it
                child = os.open(name, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            _check_owner(os.fstat(fd), "/".join(parts[:i + 1]))
        yield fd, parts[-1]
    finally:
        os.close(fd)


@contextmanager
def open_file(directory: int, name: str):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{name}: must be a regular file")
        _check_owner(st, name)
        with os.fdopen(fd, "rb", closefd=False) as f:
            yield f
    finally:
        os.close(fd)


@contextmanager
def replace_file(directory: int, name: str, *, mode: int, group: int | None = None):
    """Publish a fresh file only after the writer succeeds; never open the destination for writing."""
    stage = f".item17-{secrets.token_hex(16)}"
    fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            yield f
            f.flush()
            if group is not None and os.fstat(fd).st_gid != group:
                os.fchown(fd, -1, group)
            os.fchmod(fd, mode)
        os.replace(stage, name, src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        os.unlink(stage, dir_fd=directory)
        raise
