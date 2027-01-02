"""Root stop hook for a rotating raw credential. Only sealed bytes go to disk."""

from __future__ import annotations

import argparse
import base64
import errno
import fcntl
import hashlib
import json
import os
import pwd
import re
import resource
import stat
import struct
import subprocess
import sys
import tempfile
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

from common import config, paths  # noqa: E402

CREDS = "/usr/bin/systemd-creds"
MAX_VALUE = config.UNIT_CREDENTIAL_BYTES
OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# Base64 (with line breaks) for the fixed headers and systemd's bounded TPM blob and policy hash.
POLICY_PREFIX = 48 << 10
# systemd 255 fixed-policy envelope IDs. Unknown and signed-policy formats are not rewritten.
KEY_MODES = {
    bytes.fromhex("5a1c6a86df9d4096b1d5a65e0862f19a"): "host",
    bytes.fromhex("0c7cc07b117645919c4b0bea08bc20fe"): "tpm2",
    bytes.fromhex("93a894094874449090caf2fc93cab553"): "host+tpm2",
}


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
    if not isinstance(doc, dict) or not required <= doc.keys() <= required | {"cachePassword", "telemetryEnabled"}:
        raise Refused
    if not isinstance(doc.get("telemetryEnabled", False), bool):
        raise Refused
    for key in doc.keys() - {"session", "telemetryEnabled"}:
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


def _seal_policy(envelope):
    # The caller authenticates the envelope through systemd-creds before using this header.
    try:
        encoded = b"".join(envelope[:POLICY_PREFIX].split())
        raw = base64.b64decode(encoded[:len(encoded) & ~3], validate=True)
        key = KEY_MODES[raw[:16]]
        key_size, block, iv, tag = struct.unpack_from("<IIII", raw, 16)
        if (key_size, block, iv, tag) != (32, 1, 12, 16):
            raise ValueError
        if key == "host":
            return key, None
        offset = (32 + iv + 7) & ~7
        mask, bank, _, blob_size, hash_size = struct.unpack_from("<QHHII", raw, offset)
        if mask >= 1 << 24 or bank not in (4, 11, 12, 13) or blob_size > 16 << 10 or not 0 < hash_size <= 64:
            raise ValueError
        start = offset + 20 + blob_size
        policy_hash = raw[start:start + hash_size]
        if len(policy_hash) != hash_size:
            raise ValueError
        return key, (mask, bank, policy_hash)
    except (KeyError, ValueError, struct.error):
        raise Refused from None


def _capture(store, name, uid, credentials, state, leaf, invocation):
    # These bytes come from the manager's read-only credential mount, before job code runs.
    folder = _open(credentials, OPEN_DIR, None)
    try:
        # systemd may grant access via ACLs or by setting the job as the file owner.
        st = os.stat(name, dir_fd=folder, follow_symlinks=False)
        if st.st_uid not in (0, uid) or st.st_mode & 0o222:
            raise Refused
        loaded = _read_value(folder, name, st.st_uid)
    finally:
        os.close(folder)
    owner = os.geteuid()
    with _private_dir(store, owner) as directory:
        fcntl.flock(directory, fcntl.LOCK_SH)
        with _regular_file(directory, name, owner, private=True) as f:
            if _decrypt(name, f) != loaded:
                raise Refused
            f.seek(0)
            seal_digest = hashlib.file_digest(f, "sha256").digest()
    os.makedirs(state, mode=0o700, exist_ok=True)
    with _private_dir(state, owner) as directory:
        try:
            os.unlink(leaf, dir_fd=directory)
        except FileNotFoundError:
            pass
        fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as f:
            f.write(invocation + hashlib.sha256(loaded).digest() + seal_digest)
    return "captured"


def _take_baseline(state, leaf, invocation, owner):
    try:
        with _private_dir(state, owner) as directory:
            with _regular_file(directory, leaf, owner, private=True) as f:
                data = f.read(81)
            if len(data) == 80 and data[:16] == invocation:
                os.unlink(leaf, dir_fd=directory)
                return data[16:48], data[48:]
    except FileNotFoundError:
        pass
    return None


def _replace_seal(store, name, value, baseline, others=()):
    uid = os.geteuid()
    with _private_dir(store, uid) as directory:
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            with _regular_file(directory, name, uid, private=True) as f:
                if hashlib.file_digest(f, "sha256").digest() != baseline:
                    raise Refused
                f.seek(0)
                current = _decrypt(name, f)
                f.seek(0)
                key, pcr_policy = _seal_policy(f.read(POLICY_PREFIX))
        except FileNotFoundError:
            raise Refused from None
        if current == value:
            return "unchanged"

        remaining = config.UNIT_CREDENTIAL_BYTES - config.RUN_TOKEN_BYTES - len(value)
        if remaining < 0:
            raise Refused
        for other in dict.fromkeys(others):
            with _regular_file(directory, other, uid, private=True) as f:
                remaining -= len(_decrypt(other, f))
            if remaining < 0:
                raise Refused

        pcr_args = []
        if pcr_policy is not None:
            mask = pcr_policy[0]
            pcr_args.append("--tpm2-pcrs=" + "+".join(str(i) for i in range(24) if mask & (1 << i)))
        result = _systemd_creds("encrypt", f"--with-key={key}", *pcr_args, f"--name={name}", "-", "-", input=value)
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
                if _seal_policy(result.stdout) != (key, pcr_policy):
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


def _reseal(runtime, store, name, uid, baseline, others):
    try:
        with _private_dir(runtime, uid) as directory, _private_dir("session", uid, parent=directory) as session:
            value = _read_value(session, "auth-session.json", uid)
            _validate_session(value)
            if baseline is None:
                raise Refused
            loaded, ciphertext = baseline
            if hashlib.sha256(value).digest() == loaded:
                event = "unchanged"
            else:
                event = _replace_seal(store, name, value, ciphertext, others)
            os.unlink("auth-session.json", dir_fd=session)
            return event
    except FileNotFoundError as e:
        if e.filename in (runtime, "session", "auth-session.json"):
            return "absent"
        raise


def _run(args):
    owner = os.geteuid()
    if owner != 0:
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
    if not re.fullmatch(r"[0-9a-f]{32}", args.invocation):
        raise Refused
    invocation = bytes.fromhex(args.invocation)
    store = f"{layout['CREDSTORE']}/job-{args.job_class}"
    state = layout["ROTATING_STATE"]
    leaf = os.path.basename(args.dir)
    if args.capture is not None:
        expected = f"/run/credentials/{site.prefix}-job-{args.job_class}{suffix}.service"
        if args.capture != expected:
            raise Refused
        return _capture(store, args.name, uid, args.capture, state, leaf, invocation)
    if any(c in (".", "..", args.name) or c not in site.v("credentials", "raw") for c in args.other):
        raise Refused
    baseline = _take_baseline(state, leaf, invocation, owner)
    return _reseal(args.dir, store, args.name, uid, baseline, args.other)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--class", required=True, dest="job_class")
    parser.add_argument("--name", required=True)
    parser.add_argument("--dir", required=True)
    parser.add_argument("--invocation", required=True)
    parser.add_argument("--capture", metavar="CREDENTIALS_DIRECTORY")
    parser.add_argument("--other", nargs="+", default=[])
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
