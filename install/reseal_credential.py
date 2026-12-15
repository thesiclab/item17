"""Root stop hook for a rotating raw credential. Only sealed bytes go to disk."""

from __future__ import annotations

import argparse
import errno
import fcntl
import json
import os
import pwd
import re
import resource
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

from common import config, paths  # noqa: E402

CREDS = "/usr/bin/systemd-creds"
MAX_VALUE = 1024 * 1024  # systemd's plaintext credential limit
OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class Refused(Exception):
    pass


class SealError(Exception):
    pass


def _open(path, flags, parent):
    try:
        return os.open(path, flags, dir_fd=parent)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused from None
        raise


@contextmanager
def _private_dir(path, uid, *, parent=None):
    fd = _open(path, OPEN_DIR, parent)
    try:
        st = os.fstat(fd)
        if st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
            raise Refused
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _regular_file(parent, name, uid, *, private=False):
    fd = _open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, parent)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1 or st.st_mode & 0o022
                or (private and st.st_mode & 0o077)):
            raise Refused
        with os.fdopen(fd, "rb", closefd=False) as f:
            yield f
    finally:
        os.close(fd)


def _read_value(parent, name, uid):
    with _regular_file(parent, name, uid) as f:
        data = f.read(MAX_VALUE + 1)
    if not 0 < len(data) <= MAX_VALUE:
        raise Refused
    return data


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise Refused
    return fields


def _validate_session(data):
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise Refused from None
    required = {"userKeyPassword", "session"}
    if not isinstance(doc, dict) or not required <= doc.keys() <= required | {"cachePassword"}:
        raise Refused
    for key in doc.keys() - {"session"}:
        if not isinstance(doc[key], str) or not doc[key].isprintable() or not doc[key].strip():
            raise Refused
    session = doc["session"]
    if not isinstance(session, dict) or session.keys() != {"uid", "accessToken", "refreshToken"}:
        raise Refused
    if any(not isinstance(v, str) or not v or not v.isprintable() or any(c.isspace() for c in v)
           for v in session.values()):
        raise Refused


def _systemd_creds(*args, **kwargs):
    return subprocess.run([CREDS, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=30, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C"}, **kwargs)


def _decrypt(name, file):
    result = _systemd_creds("decrypt", f"--name={name}", "-", "-", stdin=file)
    if result.returncode:
        raise SealError
    return result.stdout


def _replace_seal(store, name, value, loaded):
    uid = os.geteuid()
    with _private_dir(store, uid) as directory:
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            with _regular_file(directory, name, uid, private=True) as f:
                current = _decrypt(name, f)
        except FileNotFoundError:
            current = None
        if current == value:
            return "unchanged"
        if loaded is not None and current is not None and current != loaded:
            raise Refused

        tpm = _systemd_creds("has-tpm2", stdin=subprocess.DEVNULL).returncode == 0
        key = "host+tpm2" if tpm else "host"
        result = _systemd_creds("encrypt", f"--with-key={key}", f"--name={name}", "-", "-", input=value)
        if result.returncode or not result.stdout:
            raise SealError

        temporary = tempfile.NamedTemporaryFile(dir=store, prefix=".reseal-", delete=False)
        tmp_name = os.path.basename(temporary.name)
        try:
            with temporary as f:
                f.write(result.stdout)
                f.flush()
                f.seek(0)
                if _decrypt(name, f) != value:
                    raise SealError
                os.fsync(f.fileno())
            os.replace(tmp_name, name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            try:
                os.unlink(tmp_name, dir_fd=directory)
            except FileNotFoundError:
                pass
        return "resealed"


def _reseal(runtime, store, name, uid):
    try:
        with _private_dir(runtime, uid) as directory, _private_dir("session", uid, parent=directory) as session:
            value = _read_value(session, "auth-session.json", uid)
            _validate_session(value)
            try:
                loaded = _read_value(directory, "loaded", uid)
            except FileNotFoundError:
                loaded = None
            if value == loaded:
                event = "unchanged"
            else:
                event = _replace_seal(store, name, value, loaded)
            os.unlink("auth-session.json", dir_fd=session)
            return event
    except FileNotFoundError as e:
        if e.filename in (runtime, "session", "auth-session.json"):
            return "absent"
        raise


def _run(args):
    if os.geteuid() != 0:
        raise Refused
    # Ignore environment overrides in the privileged hook. The framework install wrote this pointer.
    site_file = config.pointer_path()
    if site_file is None:
        raise Refused
    site = config.load(site_file)
    if site.v("credentials", "rotating").get(args.name) != args.job_class:
        raise Refused
    layout = paths.table(site)
    base = f"{layout['ROTATING_RUNTIME']}-{args.job_class}"
    suffix = args.dir.removeprefix(base)
    if not args.dir.startswith(base) or (suffix and not re.fullmatch(r"-[a-z][a-z0-9-]{0,20}", suffix)):
        raise Refused
    uid = pwd.getpwnam(f"job-{args.job_class}").pw_uid
    if uid == 0:
        raise Refused
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return _reseal(args.dir, f"{layout['CREDSTORE']}/job-{args.job_class}", args.name, uid)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--class", required=True, dest="job_class")
    parser.add_argument("--name", required=True)
    parser.add_argument("--dir", required=True)
    args = parser.parse_args(argv)
    try:
        event = _run(args)
    except (Refused, KeyError, config.SiteError):
        event = "refused"
    except (OSError, SealError, subprocess.TimeoutExpired):
        event = "error"
    # No values, paths, tool output or exceptions from parsing untrusted data go to the journal.
    print(json.dumps({"svc": "reseal", "ev": event}), file=sys.stderr)
    return int(event in ("refused", "error"))


if __name__ == "__main__":
    sys.exit(main())
