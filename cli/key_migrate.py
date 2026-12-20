"""Move a literal from an operator-owned file into a reviewed, credentialed door."""

import base64
from contextlib import contextmanager
import fcntl
import io
import json
import os
from pathlib import Path
import re
import stat
import uuid

from cli import install_host, key_scan
from cli.installer import ask, confirm, display, sweep
from common import doors

MAX_SOURCE = 8 << 20
MAX_UNDO_LINE = 64 << 10


@contextmanager
def source_file(home, path):
    """Pin the parent; neither migration nor undo traverses symlinks or changes shared files."""
    parts = path.relative_to(home).parts
    if not parts or ".." in parts:
        raise ValueError("Select a credential file inside your home directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root = os.open(home, flags)
    try:
        for part in parts[:-1]:
            sub = os.open(part, flags, dir_fd=root)
            os.close(root)
            root = sub
        fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
        source = key_scan.open_regular(parts[-1], root)
        if source is None:
            raise ValueError("The selected file is no longer a regular file")
        with source:
            info = os.fstat(source.fileno())
            if info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size > MAX_SOURCE:
                raise ValueError("Migration needs a private, operator-owned file no larger than 8 MiB")
            data = source.read(MAX_SOURCE + 1)
            if len(data) > MAX_SOURCE:
                raise ValueError("The selected file exceeds the migration size limit")
            yield root, parts[-1], info, io.BytesIO(data).readlines()
    finally:
        os.close(root)


def rewrite(fd, name, before, lines):
    tmp = ".item17-" + uuid.uuid4().hex
    out = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        with os.fdopen(out, "wb") as stream:
            if os.fstat(stream.fileno()).st_gid != before.st_gid:
                os.fchown(stream.fileno(), -1, before.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(before.st_mode))
            stream.writelines(lines)
            stream.flush()
            os.fsync(stream.fileno())
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (current.st_dev, current.st_ino, current.st_ctime_ns) != (before.st_dev, before.st_ino, before.st_ctime_ns):
            raise ValueError("The source changed during the operation; it was not overwritten")
        os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        try:
            os.unlink(tmp, dir_fd=fd)
        except FileNotFoundError:
            pass


def read_door(path):
    with open(path, "rb") as stream:
        proposal = stream.read(doors.FILE_MAX + 1)
    try:
        door = doors.loads(proposal, "selected door")
    except (ValueError, TypeError):
        raise ValueError("Invalid reviewed door definition") from None
    if not door.auth.credential:
        raise ValueError("Select an authenticated door with a new seal")
    return proposal, door


def migrate(home, finding, definition):
    proposal, door = read_door(definition)
    with source_file(home, finding.path) as (fd, name, st, lines):
        if not 1 <= finding.line <= len(lines):
            raise ValueError("The selected source changed; re-run the scan")
        index = finding.line - 1
        original = lines[index]
        value = key_scan.literal(original)
        if not value or len(original) > MAX_UNDO_LINE or any(c in value for c in (b"\0", b"\r", b"\n")):
            raise ValueError("This assignment is not a supported literal; left it in place")
        ending = b"\r\n" if original.endswith(b"\r\n") else b"\n" if original.endswith(b"\n") else b""
        tool = f"{install_host.NATIVE_LIB}/tools/item17-door {door.name}"
        replacement = (f"# Item 17: moved this credential; use {tool} METHOD PATH".encode() + ending)
        tag = uuid.uuid4().hex
        backup = json.dumps({"path": str(finding.path), "line": finding.line,
                             "before": base64.b64encode(original).decode(),
                             "after": base64.b64encode(replacement).decode()}).encode()
        print(f"Move {display(finding)}. Replace the assignment with a reference to {tool}.")
        print("The old app will no longer receive this environment value. Reconfigure it to call the reviewed door.", flush=True)
        rc, _ = install_host.secret_stage("secure", tag, payload=(proposal, backup, value))
        if rc:
            return rc
        print(f"Encrypted undo saved: item17 secure --undo {tag}", flush=True)
        lines[index] = replacement
        rewrite(fd, name, st, lines)
    return 0


def secure(home, found):
    moved = False
    while found:
        eligible = [f for f in found if f.type == "environment" and f.line is not None]
        if not eligible:
            print("No supported assignments to move. Other findings still need manual migration.")
            return 0
        for i, finding in enumerate(eligible, 1):
            print(f"{i}. {display(finding)}")
        choice = ask("Select a location to move (Enter to stop): ")
        if not choice:
            return 0 if moved else 3
        if not choice.isascii() or not choice.isdecimal() or not 1 <= int(choice) <= len(eligible):
            raise ValueError("Select a listed location number")
        path = ask("Reviewed authenticated door JSON (Enter to stop): ")
        if not path:
            return 0 if moved else 3
        rc = migrate(home, eligible[int(choice) - 1], Path(path).expanduser())
        if rc:
            return 0 if rc == 3 and moved else rc
        moved = True
        found = sweep(home)
    return 0


def undo(home, tag):
    if not re.fullmatch(r"[a-f0-9]{32}", tag):
        raise ValueError("Invalid Item 17 undo ID")
    print("Restore the original source assignment from the encrypted migration undo. The door stays installed.", flush=True)
    if not confirm():
        return 3
    rc, data = install_host.secret_stage("undo-read", tag, capture=True)
    if rc:
        return rc
    try:
        record = json.loads(data)
        path, number = Path(record["path"]), record["line"]
        original, replacement = (base64.b64decode(record[key], validate=True) for key in ("before", "after"))
    except (ValueError, TypeError, KeyError):
        raise ValueError("Invalid encrypted migration undo") from None
    with source_file(home, path) as (fd, name, st, lines):
        if not 1 <= number <= len(lines) or lines[number - 1] != replacement:
            raise ValueError("The migration reference moved or changed; undo did not overwrite the source")
        lines[number - 1] = original
        rewrite(fd, name, st, lines)
    sweep(home)
    return 0
