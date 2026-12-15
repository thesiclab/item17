# SPDX-License-Identifier: Apache-2.0
"""A private lease runtime and a deadline-gated, pinned CLI transport."""
from contextlib import ExitStack
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from sasmode.audit import open_root_directory
from sasmode.read_wire import TEXT_LIMIT, VALUE_LIMIT
from sasmode.status import boottime_ns

LIST_LIMIT = 4 * 1024 * 1024
AUTH_LIMIT = 8192
_COMMAND_NS = 30 * 10**9
_ID = re.compile(r"[a-zA-Z0-9_+=.-]{1,256}")
_MFD_EXEC = getattr(os, "MFD_EXEC", 0x0010)  # Linux >= 6.3

# The parent registers this blocked child before it can do provider work. Check
# again in the child in case the host suspended after the parent's permit.
_LAUNCH = r"""
import os, sys, time
image, deadline = map(int, sys.argv[1:3])
if os.read(0, 1) != b'\x01':
    os._exit(1)
null = os.open('/dev/null', os.O_RDONLY)
os.dup2(null, 0)
os.close(null)
# A shebang interpreter must be able to open the sealed script by descriptor.
# Native executables need no inherited descriptor.
os.set_inheritable(image, os.pread(image, 2, 0) == b'#!')
if time.clock_gettime_ns(time.CLOCK_BOOTTIME) >= deadline:
    os._exit(1)
os.execve(image, sys.argv[3:], os.environb)
"""


class ProviderFailure(Exception):
    """An outcome word and optional fixed diagnostic, never provider output."""

    def __init__(self, code="provider_error", detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail


class CleanupFailure(Exception):
    """The private runtime could not be discarded; stop further activation."""


@dataclass(frozen=True)
class Item:
    share_id: str
    item_id: str
    title: str


def id_ok(value):
    return isinstance(value, str) and value not in (".", "..") and _ID.fullmatch(value) is not None


def text_ok(value):
    return isinstance(value, str) and 0 < len(value) <= TEXT_LIMIT and value.isprintable()


def _verified_runtime(root):
    fd = open_root_directory(root, private=True)
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
            mount = next((line.split()[1] for line in info if line.startswith("mnt_id:")), None)
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
            for line in mounts:
                left, right = line.split(" - ", 1)
                if left.split(maxsplit=1)[0] != mount:
                    continue
                filesystem, _, options = right.split()
                if filesystem == "tmpfs" and "noswap" in options.split(","):
                    return
                break
        raise OSError("provider runtime requires a noswap tmpfs")
    finally:
        os.close(fd)


def _pinned_executable(path, expected_sha256):
    parent, name = os.path.split(path)
    directory = open_root_directory(parent)
    try:
        source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(source, "rb") as infile:
        meta = os.fstat(source)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o6022
                or not meta.st_mode & stat.S_IXUSR):
            raise OSError("provider executable is not root-controlled")
        header = infile.peek(256)[:256]
        if not (header.startswith(b"\x7fELF") or
                (header.startswith(b"#!") and header[2:].lstrip(b" \t").startswith(b"/"))):
            raise OSError("provider executable needs an ELF image or an absolute shebang")
        image = os.memfd_create("sas-provider", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _MFD_EXEC)
        try:
            digest = hashlib.sha256()
            with os.fdopen(image, "wb", closefd=False) as outfile:
                while chunk := infile.read(1024 * 1024):
                    digest.update(chunk)
                    outfile.write(chunk)
            if digest.hexdigest() != expected_sha256:
                raise OSError("provider executable does not match its SHA-256 pin")
            os.fchmod(image, 0o500)
            fcntl.fcntl(image, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                        | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            return image
        except BaseException:
            os.close(image)
            raise


def _kill_child(proc):
    # The unreaped leader pins the process-group ID until the gate retires it.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _read_child(gate, proc, limit, deadline):
    data = bytearray()
    with selectors.DefaultSelector() as poller:
        poller.register(proc.stdout, selectors.EVENT_READ)
        while True:
            gate.checkpoint()
            left = deadline - boottime_ns()
            if left <= 0:
                raise ProviderFailure(detail="provider output timed out")
            if not poller.select(min(left / 10**9, 0.05)):
                continue
            chunk = os.read(proc.stdout.fileno(), min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > limit:
                raise ProviderFailure(detail="provider output exceeded its limit")
    while True:
        gate.checkpoint()
        if boottime_ns() >= deadline:
            raise ProviderFailure(detail="provider exit timed out")
        result = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is not None:
            if result.si_code != os.CLD_EXITED or result.si_status:
                raise ProviderFailure(detail="provider command failed")
            return bytes(data)
        time.sleep(0.01)


def _run(gate, argv, env, cwd, limit, *, executable_fd):
    deadline = boottime_ns() + _COMMAND_NS
    launcher = (sys.executable, "-I", "-S", "-c", _LAUNCH, str(executable_fd),
                str(min(gate.deadline, deadline)), *argv)
    try:
        proc = gate.dispatch(lambda: subprocess.Popen(
            launcher, executable="/proc/self/exe", env=env, cwd=cwd, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
            pass_fds=(executable_fd,), bufsize=0), _kill_child)
        try:
            with proc.stdin as permit:
                gate.checkpoint()
                permit.write(b"\x01")
            return _read_child(gate, proc, limit, deadline)
        finally:
            try:
                gate.retire_child(proc)
            finally:
                proc.stdout.close()
                proc.wait()
    except OSError:
        raise ProviderFailure(detail="provider transport failed") from None


def _remove_runtime(runtime):
    try:
        shutil.rmtree(runtime)
    except OSError:
        raise CleanupFailure() from None


class PinnedCLI:
    """Verify the runtime and executable before loading a credential."""

    def __init__(self, vault_ids, runtime_root, *, executable, sha256):
        self._vaults = frozenset(vault_ids)
        self._runtime_root = runtime_root
        self._executable = os.fspath(executable)
        self._sha256 = sha256
        if not self._vaults or not all(map(id_ok, self._vaults)):
            raise ValueError("invalid provider vault IDs")
        if not os.path.isabs(self._executable):
            raise ValueError("provider executable must have an absolute path")
        if not isinstance(sha256, str) or re.fullmatch(r"[0-9a-f]{64}", sha256) is None:
            raise ValueError("provider executable needs a SHA-256 pin")

    def check_executable(self):
        os.close(_pinned_executable(self._executable, self._sha256))

    def open(self, gate, load_credential):
        _verified_runtime(self._runtime_root)
        with ExitStack() as rollback:
            image = _pinned_executable(self._executable, self._sha256)
            rollback.callback(os.close, image)
            gate.checkpoint()
            root = tempfile.mkdtemp(prefix="lease-", dir=self._runtime_root)
            rollback.callback(_remove_runtime, root)
            session = self.session_type(self._executable, image, root, self._vaults)
            rollback.callback(session.revoke)
            gate.checkpoint()
            credential = load_credential()
            try:
                if (not isinstance(credential, bytes) or not 0 < len(credential) <= VALUE_LIMIT
                        or any(not 33 <= byte <= 126 for byte in credential)):
                    raise ProviderFailure(detail="invalid provider credential")
                session.authenticate(gate, credential)
            finally:
                del credential
            session.check_vaults(gate)
            rollback.pop_all()
            return session


class CLISession:
    def __init__(self, executable, image, root, vaults):
        self._executable = executable
        self._image = image
        self._root = root
        self._vaults = vaults
        self._secret = None
        self._env = {key: os.environ[key] for key in ("HTTP_PROXY", "HTTPS_PROXY") if key in os.environ}
        self._env["LANG"] = "C.UTF-8"
        for name, directory in (
            ("HOME", "home"), ("XDG_CONFIG_HOME", "config"), ("XDG_CACHE_HOME", "cache"),
            ("XDG_DATA_HOME", "data"), ("XDG_STATE_HOME", "state"), ("XDG_RUNTIME_DIR", "run"),
            ("TMPDIR", "tmp"),
        ):
            target = Path(root, directory)
            target.mkdir(mode=0o700)
            self._env[name] = str(target)
        self._env["TMP"] = self._env["TEMP"] = self._env["TMPDIR"]

    def _credential(self):
        secret = self._secret
        if secret is None:
            raise ProviderFailure(detail="provider session revoked")
        return secret

    def _execute(self, gate, args, limit, env):
        env.update(self._env)
        try:
            return _run(gate, (self._executable, *args), env, self._root, limit, executable_fd=self._image)
        finally:
            env.clear()

    def _check_vault_ids(self, rows, key):
        seen = set()
        for row in rows:
            vault_id = row.get(key)
            if not id_ok(vault_id) or vault_id in seen:
                raise ProviderFailure(detail="invalid provider vault list")
            seen.add(vault_id)
        if not self._vaults <= seen:
            raise ProviderFailure(detail="configured vault not visible to the credential")

    def resolve(self, gate, vault_id, selector):
        if vault_id not in self._vaults:
            raise ProviderFailure("unknown_vault")
        folded = selector.casefold()
        seen = set()
        match = None
        ambiguous = False
        for uid, title, share in self._list_items(gate, vault_id):
            if not id_ok(uid) or uid in seen or not text_ok(title) or share != vault_id:
                raise ProviderFailure(detail="invalid provider item list")
            seen.add(uid)
            if uid == selector or title.casefold() == folded:
                ambiguous = match is not None
                match = (uid, title)
        if ambiguous:
            raise ProviderFailure("ambiguous_item")
        if match is None:
            raise ProviderFailure("not_in_vault")
        return Item(vault_id, *match)

    @staticmethod
    def _rows(raw, key=None):
        try:
            rows = json.loads(raw)
            if key is not None and isinstance(rows, dict):
                rows = rows[key]
            if isinstance(rows, list) and all(isinstance(row, dict) for row in rows):
                return rows
        except (KeyError, ValueError, RecursionError):
            pass
        raise ProviderFailure(detail="invalid provider list response") from None

    def revoke(self):
        self._secret = None

    def close(self):
        self.revoke()
        try:
            os.close(self._image)
        finally:
            _remove_runtime(self._root)
