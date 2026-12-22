"""Move a literal from an operator-owned file into a reviewed, credentialed door."""

import base64
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import uuid

from cli import install_host, key_scan, layout
from cli.installer import ask, confirm, display, sweep
from common import doors

MAX_SOURCE = 8 << 20
MAX_UNDO_LINE = 64 << 10


@contextmanager
def source_line(home, path, number):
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
        file_fd = os.open(parts[-1], os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
        with os.fdopen(file_fd, "r+b") as source:
            fcntl.flock(file_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(file_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size > MAX_SOURCE:
                raise ValueError("Migration needs a private, operator-owned regular file no larger than 8 MiB")
            limit = MAX_SOURCE + 1
            offset = 0
            for index in range(1, number + 1):
                line = source.readline(limit - offset)
                if not line or offset + len(line) >= limit:
                    raise ValueError("The selected source changed; re-run the scan")
                if index == number:
                    yield root, parts[-1], file_fd, info, offset, line
                    return
                offset += len(line)
            raise ValueError("Invalid credential line number")
    finally:
        os.close(root)


def rewrite(parent, name, source, before, offset, line):
    # The span is exactly the original line's length: no other bytes move and
    # no second plaintext file exists. Undo was sealed before the first pwrite.
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (current.st_dev, current.st_ino, current.st_ctime_ns) != (before.st_dev, before.st_ino, before.st_ctime_ns):
        raise ValueError("The source changed during the operation; it was not overwritten")
    todo = memoryview(line)
    while todo:
        size = os.pwrite(source, todo, offset)
        if not size:
            raise OSError("Incomplete credential source write")
        todo = todo[size:]
        offset += size
    os.fsync(source)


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


def migrate(home, finding, definition, *, profile):
    proposal, door = read_door(definition)
    with source_line(home, finding.path, finding.line) as (parent, name, source, st, offset, original):
        value = key_scan.literal(original)
        if not value or len(original) > MAX_UNDO_LINE or any(c in value for c in (b"\0", b"\r", b"\n")):
            raise ValueError("This assignment is not a supported literal; left it in place")
        ending = b"\r\n" if original.endswith(b"\r\n") else b"\n" if original.endswith(b"\n") else b""
        tool = f"{layout.LIB_ROOT}/{profile}-fw/tools/item17-door {door.name}"
        width = len(original) - len(ending)
        references = (f"# {tool} METHOD PATH", f"# item17-door {door.name}", "# i17")
        replacement = next(text.encode().ljust(width) + ending for text in references if len(text) <= width)
        tag = uuid.uuid4().hex
        backup = json.dumps({"path": str(finding.path), "line": finding.line,
                             "before": base64.b64encode(original).decode(),
                             "after": base64.b64encode(replacement).decode()}).encode()
        print(f"Move {display(finding)}. Replace the assignment with a reference to {tool}.")
        print("The old app will no longer receive this environment value. Reconfigure it to call the reviewed door.", flush=True)
        rc, _ = install_host.secret_stage("secure", [tag], profile=profile, payload=(proposal, backup, value))
        if rc:
            return rc
        print(f"Encrypted undo saved: item17 secure --undo {tag}", flush=True)
        rewrite(parent, name, source, st, offset, replacement)
    return 0


def secure(home, found, *, profile):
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
        rc = migrate(home, eligible[int(choice) - 1], Path(path).expanduser(), profile=profile)
        if rc:
            return 0 if rc == 3 and moved else rc
        moved = True
        found = sweep(home)
    return 0


def undo(home, tag, *, profile):
    if not re.fullmatch(r"[a-f0-9]{32}", tag):
        raise ValueError("Invalid Item 17 undo ID")
    print("Restore the original source assignment from the encrypted migration undo. The door stays installed.", flush=True)
    if not confirm():
        return 3
    rc, data = install_host.secret_stage("undo-read", [tag], profile=profile, capture=True)
    if rc:
        return rc
    try:
        record = json.loads(data)
        path, number = Path(record["path"]), record["line"]
        original, replacement = (base64.b64decode(record[key], validate=True) for key in ("before", "after"))
    except (ValueError, TypeError, KeyError):
        raise ValueError("Invalid encrypted migration undo") from None
    with source_line(home, path, number) as (parent, name, source, st, offset, line):
        # Recognize a partial overwrite from a failed pwrite too, but do not
        # overwrite a line independently edited by the operator.
        prefix = 0
        while prefix < len(line) and prefix < len(replacement) and line[prefix] == replacement[prefix]:
            prefix += 1
        if len(line) != len(original) or line[prefix:] != original[prefix:]:
            raise ValueError("The migration reference moved or changed; undo did not overwrite the source")
        rewrite(parent, name, source, st, offset, original)
    sweep(home)
    return 0
