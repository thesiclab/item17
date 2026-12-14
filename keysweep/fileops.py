#!/usr/bin/python3 -I
"""Key sweep, the file steps of the sweep with the user (keysweep/sweep.py). Runs AS the operator: the sweep starts
it with the operator's uid, gid and groups, so it can change only what the operator could change by hand.

  fileops.py --config CFG redact PATH FP [FP ...]   copy PATH to a private backup, replace every copy of each key
                                                    (named by its fingerprint) with REDACTED, scan PATH again; clean:
                                                    shred the backup; not clean: put the original back, shred the copy
  fileops.py --config CFG delete PATH               remove PATH
  fileops.py --config CFG extract PATH FP           the key's value on stdout, a pipe to the sweep (root) that seals
                                                    it behind a door; nothing else ever reads it

PATH must be a regular file the operator owns (no symlink). Every output but extract's is one JSON line with paths and
counts, never a value. The keys are found again with the same gitleaks run as the scan (keysweep/scan.py).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from keysweep import scan  # noqa: E402

MARK = b"REDACTED"
BACKUP_DIR = ".local/state/item17-sweep/backup"


class Refused(Exception):
    pass


def own_file(path: str) -> os.stat_result:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise Refused("not a regular file")
    if st.st_uid != os.getuid():
        raise Refused("owned by another user")
    return st


def secrets(c: dict, path: str, fps: set[str]) -> list[str]:
    """The values in PATH whose fingerprint is one of fps (gitleaks, the scan's rules and excludes)."""
    report, err = scan.gitleaks(c, "dir", path)
    if err:
        raise Refused(err)
    found = {r.get("Secret") or r.get("Match") or "" for r in report}
    return sorted((v for v in found if v and scan.fingerprint(v) in fps), key=len, reverse=True)


def shred(path: str) -> None:
    subprocess.run(["/usr/bin/shred", "-u", "-z", "--", path], check=True, env={"PATH": "/usr/bin:/bin"})


def redact(c: dict, path: str, fps: set[str]) -> dict:
    st = own_file(path)
    values = secrets(c, path, fps)
    if not values:
        return {"ok": False, "why": "the key is no longer in the file"}
    with open(path, "rb") as f:
        data = f.read()
    # Longest first, so a key inside a longer one does not leave a piece behind.
    new = data
    for v in values:
        new = new.replace(v.encode("utf-8", "surrogateescape"), MARK)
    if new == data:
        return {"ok": False, "why": "the key is not stored as plain text in the file"}
    backups = os.path.join(c["home"], BACKUP_DIR)
    os.makedirs(backups, mode=0o700, exist_ok=True)
    backup = os.path.join(backups, f"{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}-{os.path.basename(path)}")
    shutil.copy2(path, backup, follow_symlinks=False)
    os.chmod(backup, 0o600)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".item17-sweep-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(new)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    left = secrets(c, path, fps)
    if left:
        shutil.copy2(backup, path)
        shred(backup)
        return {"ok": False, "why": "a scan after the edit still found the key; the original is back"}
    shred(backup)
    return {"ok": True, "replaced": len(values)}


def delete(path: str) -> dict:
    own_file(path)
    os.unlink(path)
    return {"ok": True}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Key sweep file steps (run as the operator)")
    ap.add_argument("--config", default=scan.CONFIG)
    ap.add_argument("action", choices=("redact", "delete", "extract"))
    ap.add_argument("path")
    ap.add_argument("fp", nargs="*")
    a = ap.parse_args(argv)
    try:
        c = scan.load_config(a.config)
        if a.action == "extract":
            if len(a.fp) != 1:
                raise Refused("extract takes one fingerprint")
            own_file(a.path)
            values = secrets(c, a.path, set(a.fp))
            if not values:
                raise Refused("the key is no longer in the file")
            sys.stdout.buffer.write(values[0].encode("utf-8", "surrogateescape"))
            return 0
        res = redact(c, a.path, set(a.fp)) if a.action == "redact" else delete(a.path)
    except (Refused, OSError, scan.ConfigError, subprocess.SubprocessError) as e:
        res = {"ok": False, "why": e.strerror if isinstance(e, OSError) and e.strerror else str(e)}
    print(json.dumps(res))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
