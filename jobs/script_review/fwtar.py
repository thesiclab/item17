"""Verify a local Git bundle against the deployed framework and build its review artifacts."""

from __future__ import annotations

import hashlib
import io
import os
import re
import selectors
import signal
import stat
import subprocess
import tarfile
import time
from dataclasses import dataclass

from common import approve_canon as canon

TAR_MAX = 64 * 1024 * 1024
DIFF_MAX = 1024 * 1024
BUNDLE_MAX = 64 * 1024 * 1024
MAX_FILES = 16_384
HEADER_MAX = 64 * 1024
GIT_TIMEOUT = 60
OID = re.compile(r"[0-9a-f]{40}")
PATH = re.compile(r"[A-Za-z0-9._@+/-]{1,255}")
REF = re.compile(r"refs/[A-Za-z0-9._/-]+")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC

# This trust boundary cannot be changed by a bundle which it authorizes. Also protect the
# generated settings and the code which the public installer uses to establish that boundary.
_APPROVAL_FILES = frozenset({
    "adapt/upgrade.py", "adapt/scripts.py", "adapt/approve_web.py", "adapt/approve_exec.py",
    "adapt/approve_gate.py", "adapt/approve_gate_exec.py", "adapt/approve_operator_wire.py",
    "adapt/approve_touch.py", "adapt/approve_connector.py", "adapt/door_wire.py", "alert/sender.py",
    "gate/verbs.py", "common/approve_canon.py", "common/approve_verify.py", "common/approve_desk.py",
    "common/approve_desk_tool.py", "common/approve_enroll.py", "common/door.py", "common/tiers.py",
    "common/tiers_decide.py", "common/script_lint.py", "common/upgrade_verbs.py", "common/log.py",
    "common/peer.py", "common/config.py", "common/paths.py", "lib/contract_v1.sh", "cli/core.py",
    "cli/native.py", "tools/script-ctl", "tools/approve-enroll", "tools/approve-cert", "tools/approve-master-set",
    "tools/approve-push-key", "adapt/run_exec.py", "adapt/run_wire.py", "adapt/run_local.py",
    "adapt/run_changeset.py", "client/item17_client/claude.py", "client/item17_client/__init__.py",
    "install/client_stamp.py", "install/claude_settings.py", "install/render.py",
    "install/claude/job-settings.json", "install/claude/job-settings-edit.json",
    "install/claude/job-settings-agent.json", "client/item17_client/_stamp.py", "client/item17_client/site_gw.py",
})
_APPROVAL_DIRS = ("adapt/static/", "jobs/script_review/", "examples/classes/script-review/", "templates/run/",
                  "templates/approve/", "templates/upgrade/", "templates/sas/", "bridge/", "mint/",
                  "agentgateway/", "manifest/")
_APPROVAL_UNIT = re.compile(
    r"(?:@PREFIX@-)?(?:approve(?:-[^/]+)?|upgrade|run(?:-[^/]+)?|scripts|sas(?:-[^/]+)?)"
    r"(?:@)?\.(?:service|socket|path|timer|conf)(?:\.d/.+)?"
)


class FwTarError(ValueError):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason, self.detail = reason, detail


@dataclass(frozen=True)
class FwTarResult:
    base: str
    target: str
    tar: bytes
    tar_sha256: str
    files: list[list[str]]
    base_sha256: str
    diff: bytes
    diff_sha256: str
    changed: list[str]


def approval_path_hits(paths) -> list[str]:
    def protected(path):
        if path in _APPROVAL_FILES or path.startswith(_APPROVAL_DIRS):
            return True
        if path.startswith("install/jobs/"):
            return path.startswith("install/jobs/script-review") and path.endswith(".toml.in")
        if not path.startswith("templates/install/"):
            return False
        folder, _, rel = path.removeprefix("templates/install/").partition("/")
        # the approval units and accounts that establish the trust boundary
        return folder in ("units", "sysusers", "polkit") and (
            bool(_APPROVAL_UNIT.fullmatch(rel)) or "-approve-" in rel)

    return sorted({p for p in paths if protected(p)})


def _path_ok(path: str) -> bool:
    return (bool(PATH.fullmatch(path)) and all(p not in ("", ".", "..", ".git", "__pycache__")
                                              for p in path.split("/"))
            and path.split("/", 1)[0] not in {"vendor", "build", "out", ".installed-commit"}
            and not path.endswith(".pyc"))


def _head_ok(ref: str) -> bool:
    return (ref == "HEAD" or bool(REF.fullmatch(ref)) and ".." not in ref
            and all(p and not p.startswith(".") and not p.endswith((".", ".lock")) for p in ref.split("/")))


def parse_bundle_header(data: bytes) -> tuple[list[str], list[tuple[str, str]]]:
    # Only inspect/copy the bounded textual header, never the body of a caller's buffer.
    header, sep, pack = data[:HEADER_MAX + 6].partition(b"\n\n")
    bad = FwTarError("bad_shape", "invalid Git bundle header")
    if not sep or len(header) > HEADER_MAX or not pack.startswith(b"PACK"):
        raise bad
    version, _, rest = header.partition(b"\n")
    if version not in (b"# v2 git bundle", b"# v3 git bundle"):
        raise bad
    try:
        lines = rest.decode("utf-8").split("\n")
    except UnicodeError:
        raise bad from None
    if version == b"# v3 git bundle" and lines[0] == "@object-format=sha1":
        lines.pop(0)
    prereqs, heads, refs = [], [], set()
    for line in lines:
        if line.startswith("-"):
            oid = line[1:].partition(" ")[0]
            if heads or not OID.fullmatch(oid):
                raise bad
            prereqs.append(oid)
        else:
            oid, _, ref = line.partition(" ")
            if not OID.fullmatch(oid) or not _head_ok(ref) or ref in refs:
                raise bad
            heads.append((oid, ref))
            refs.add(ref)
    if not heads:
        raise bad
    return prereqs, heads


def _git(mirror: str, *args: str, stdin: bytes = b"", cap: int = 4 * 1024 * 1024,
         pass_fds=(), reason: str = "not_eligible") -> bytes:
    argv = ["/usr/bin/git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null",
            "-c", "core.attributesFile=/dev/null", "-c", "protocol.allow=never", "-c", "gc.auto=0",
            "-c", "maintenance.auto=false", "-c", "pack.threads=1", f"--git-dir={mirror}", *args]
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    # Write requests and drain output together: cat-file can answer before stdin is filled.
    with subprocess.Popen(argv, env=env, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, pass_fds=pass_fds,
                          start_new_session=True) as proc, selectors.DefaultSelector() as sel:
        deadline = time.monotonic() + GIT_TIMEOUT
        out = bytearray()
        pending = memoryview(stdin)
        sel.register(proc.stdout, selectors.EVENT_READ)
        if pending:
            os.set_blocking(proc.stdin.fileno(), False)
            sel.register(proc.stdin, selectors.EVENT_WRITE)
        else:
            proc.stdin.close()
        try:
            while sel.get_map():
                events = sel.select(max(0, deadline - time.monotonic()))
                if not events:
                    raise FwTarError("not_eligible", "Git operation timed out")
                for key, mask in events:
                    if mask == selectors.EVENT_READ:
                        chunk = os.read(key.fd, min(65536, cap + 1 - len(out)))
                        if not chunk:
                            sel.unregister(key.fileobj)
                        else:
                            out.extend(chunk)
                            if len(out) > cap:
                                raise FwTarError("too_big", "Git output exceeds the review limit")
                    else:
                        try:
                            pending = pending[os.write(key.fd, pending[:65536]):]
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            pending = pending[len(pending):]
                        if not pending:
                            sel.unregister(key.fileobj)
                            proc.stdin.close()
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
        if rc:
            raise FwTarError(reason, f"Git {args[0]} did not accept the framework input")
    return bytes(out)


def init_mirror(mirror: str) -> None:
    if not os.path.isabs(mirror):
        raise FwTarError("bad_shape", "Git mirror path must be absolute")
    if not os.path.lexists(mirror):
        _git(mirror, "init", "--quiet", "--bare", "--template=", "--object-format=sha1", mirror)
        os.mkdir(os.path.join(mirror, "hooks"), 0o700)
    if not stat.S_ISDIR(os.lstat(mirror).st_mode):
        raise FwTarError("bad_shape", "Git mirror must be a directory")
    if _git(mirror, "rev-parse", "--is-bare-repository") != b"true\n":
        raise FwTarError("bad_shape", "Git mirror must be a bare repository")


def import_bundle(mirror: str, bundle: str, target: str) -> None:
    if not os.path.isabs(bundle) or not OID.fullmatch(target):
        raise FwTarError("bad_shape", "invalid Git bundle path or target")
    try:
        fd = os.open(bundle, FILE_FLAGS)
    except OSError:
        raise FwTarError("bad_shape", "cannot open Git bundle") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise FwTarError("bad_shape", "Git bundle is not a single regular file")
        if st.st_size > BUNDLE_MAX:
            raise FwTarError("too_big", "Git bundle exceeds the size limit")
        _, heads = parse_bundle_header(os.pread(fd, HEADER_MAX + 6, 0))
        if not any(oid == target for oid, _ in heads):
            raise FwTarError("bad_shape", "target is not a Git bundle head")
        _git(mirror, "bundle", "unbundle", f"/proc/self/fd/{fd}", pass_fds=(fd,))
    finally:
        os.close(fd)
    if _git(mirror, "cat-file", "-t", target) != b"commit\n":
        raise FwTarError("not_eligible", "target is not a Git commit")


def tree_entries(mirror: str, commit: str) -> list[tuple[str, str, str]]:
    raw = _git(mirror, "ls-tree", "-rz", "--full-tree", commit)
    rows = []
    for row in raw.split(b"\0")[:-1]:
        head, name = row.split(b"\t", 1)
        mode, kind, oid = head.decode("ascii").split(" ")
        path = name.decode("utf-8")
        if (not _path_ok(path) or path == "SITE" or kind != "blob" or mode not in ("100644", "100755")
                or not OID.fullmatch(oid)):
            raise FwTarError("not_eligible", "Git tree has an unsupported path or file mode")
        rows.append((path, mode, oid))
    if len(rows) > MAX_FILES:
        raise FwTarError("too_big", "Git tree has too many files")
    rows.sort()
    if len({p for p, _, _ in rows}) != len(rows):
        raise FwTarError("digest", "duplicate Git tree path")
    return rows


def read_blobs(mirror: str, oids) -> dict[str, bytes]:
    # Count references rather than just unique blobs; a single object can fill the tar many times.
    oids = list(oids)
    counts = {}
    for oid in oids:
        counts[oid] = counts.get(oid, 0) + 1
    if not counts:
        return {}
    request = ("\n".join(counts) + "\n").encode("ascii")
    headers = _git(mirror, "cat-file", "--batch-check", stdin=request).splitlines()
    sizes = {}
    for oid, row in zip(counts, headers, strict=True):
        name, kind, size = row.split(b" ")
        if name != oid.encode("ascii") or kind != b"blob" or not size.isdigit():
            raise FwTarError("digest", "invalid Git blob metadata")
        sizes[oid] = int(size)
    if sum(counts[oid] * (512 + ((n + 511) // 512) * 512) for oid, n in sizes.items()) + 10240 > TAR_MAX:
        raise FwTarError("too_big", "framework file content exceeds the size limit")
    body = _git(mirror, "cat-file", "--batch", stdin=request, cap=sum(sizes.values()) + 128 * len(sizes))
    out, offset = {}, 0
    for oid, size in sizes.items():
        header = f"{oid} blob {size}\n".encode("ascii")
        end = offset + len(header) + size
        if not body.startswith(header, offset) or body[end:end + 1] != b"\n":
            raise FwTarError("digest", "invalid Git blob data")
        out[oid] = body[offset + len(header):end]
        offset = end + 1
    if offset != len(body):
        raise FwTarError("digest", "unexpected Git blob data")
    return out


def _text(data: bytes) -> bool:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ord(c) >= 32 and ord(c) != 127 or c in "\t\r\n" for c in text)


def check_diff_covers(diff: bytes, changed: list[str]) -> None:
    got = []
    for row in diff.split(b"\n"):
        if row == b"GIT binary patch" or row.startswith(b"Binary files "):
            raise FwTarError("not_eligible", "a binary change cannot be reviewed in full")
        if row.startswith(b"diff --git "):
            header = row[len(b"diff --git "):]
            left, _, right = header.partition(b" b/")
            if not left.startswith(b"a/") or left[2:] != right:
                raise FwTarError("digest", "framework diff has an unexpected path")
            got.append(right.decode("ascii"))
    if got != sorted(changed):
        raise FwTarError("digest", "framework diff does not exactly cover the tree changes")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def manifest_sha256(manifest: list[list[str]]) -> str:
    if not isinstance(manifest, list) or len(manifest) > MAX_FILES:
        raise FwTarError("digest", "invalid framework file manifest")
    last = ""
    for row in manifest:
        if (not isinstance(row, list) or len(row) != 2 or not all(isinstance(x, str) for x in row)
                or not _path_ok(row[0]) or row[0] <= last or not canon.HEX64_RE.fullmatch(row[1])):
            raise FwTarError("digest", "invalid framework file manifest row")
        last = row[0]
    return _digest(canon.canonical(manifest))


def _site_files(site) -> dict[str, bytes]:
    if site is None:
        return {}
    from install import claude_settings, client_stamp

    return {
        "SITE": (site.source + "\n").encode(),
        "client/item17_client/_stamp.py": client_stamp.render(site).encode(),
        "client/item17_client/site_gw.py": client_stamp.site_gw(site).encode(),
        "install/claude/job-settings.json": claude_settings.render(site).encode(),
        "install/claude/job-settings-edit.json": claude_settings.render(site, edit=True).encode(),
        "install/claude/job-settings-agent.json": claude_settings.render(site, agent=True).encode(),
    }


def _installed(root: str, base: str, overlays: dict[str, bytes], require_commit=False) -> tuple[list[list[str]], dict[str, str]]:
    rows, modes, seen = [], {}, set()
    commit_seen = False
    total = 0

    def walk(fd, prefix):
        nonlocal total, commit_seen
        if os.fstat(fd).st_mode & 0o022:
            raise OSError("installed directory is writable by group or others")
        for name in os.listdir(fd):
            path = prefix + name
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if name == "__pycache__" and stat.S_ISDIR(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode) and _path_ok(path):
                child = os.open(name, DIR_FLAGS, dir_fd=fd)
                try:
                    walk(child, path + "/")
                finally:
                    os.close(child)
                continue
            f = os.open(name, FILE_FLAGS, dir_fd=fd)
            try:
                st = os.fstat(f)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o7022:
                    raise OSError("unexpected installed file type or permissions")
                if path == ".installed-commit":
                    if os.read(f, 42) != (base + "\n").encode():
                        raise OSError("installed commit differs")
                    commit_seen = True
                    continue
                if stat.S_IMODE(st.st_mode) not in (0o644, 0o755):
                    raise OSError("installed framework file mode is not 0644 or 0755")
                if not _path_ok(path) or len(rows) >= MAX_FILES:
                    raise OSError("unexpected installed path")
                total += st.st_size
                if total > TAR_MAX:
                    raise OSError("installed framework exceeds the review limit")
                digest = hashlib.sha256()
                remaining = st.st_size
                while remaining and (chunk := os.read(f, min(65536, remaining))):
                    digest.update(chunk)
                    remaining -= len(chunk)
                after = os.fstat(f)
                if remaining or (st.st_mtime_ns, st.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns):
                    raise OSError("installed framework file changed while hashing")
                h = digest.hexdigest()
                if path in overlays:
                    if h != _digest(overlays[path]):
                        raise OSError("site deployment file differs from configured bytes")
                    seen.add(path)
                rows.append([path, h])
                modes[path] = "100755" if st.st_mode & stat.S_IXUSR else "100644"
            finally:
                os.close(f)

    try:
        fd = os.open(root, DIR_FLAGS)
        try:
            walk(fd, "")
        finally:
            os.close(fd)
        if seen != overlays.keys():
            raise OSError("site deployment files are missing")
        if require_commit and not commit_seen:
            raise OSError("installed commit marker is missing")
    except OSError:
        raise FwTarError("fw_base_moved", "installed framework is not a checked tree for this base") from None
    return sorted(rows), modes


def installed_manifest(root: str, commit: str, *, site=None, require_commit=False) -> list[list[str]]:
    return _installed(root, commit, _site_files(site), require_commit)[0]


def _tar(entries, blobs, overlays) -> bytes:
    buf = io.BytesIO()
    pairs = {path: (int(mode[-3:], 8), blobs[oid]) for path, mode, oid in entries}
    pairs.update((path, (0o644, data)) for path, data in overlays.items())
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for path, (mode, data) in sorted(pairs.items()):
            header = tarfile.TarInfo(path)
            header.mode, header.size = mode, len(data)
            tf.addfile(header, io.BytesIO(data))
    if buf.tell() > TAR_MAX:
        raise FwTarError("too_big", "framework tar exceeds the size limit")
    return buf.getvalue()


def tar_manifest(raw: bytes) -> list[list[str]]:
    # Read the raw headers: tarfile iteration can silently hide PAX and GNU extension members.
    if not raw or len(raw) > TAR_MAX or len(raw) % tarfile.RECORDSIZE:
        raise FwTarError("digest", "invalid framework tar length")
    offset, last, rows, file_paths = 0, "", [], set()
    try:
        while offset < len(raw):
            header = raw[offset:offset + 512]
            if header == b"\0" * 512:
                if len(raw) - offset >= 1024 and not any(memoryview(raw)[offset:]):
                    return rows
                break
            info = tarfile.TarInfo.frombuf(header, "ascii", "strict")
            name = info.name
            if (len(rows) >= MAX_FILES or not _path_ok(name) or name <= last
                    or info.type != tarfile.REGTYPE or info.mode not in (0o644, 0o755) or info.size < 0):
                break
            # Our USTAR format has a single canonical encoding of both the header and its padding.
            expected = tarfile.TarInfo(name)
            expected.mode, expected.size = info.mode, info.size
            if header != expected.tobuf(tarfile.USTAR_FORMAT, "ascii", "strict"):
                break
            start = offset + 512
            end = start + info.size
            offset = (end + 511) & ~511
            if offset > len(raw) or any(memoryview(raw)[end:offset]):
                break
            # Regular paths cannot be ancestors of other paths; sorted byte-order means the file is earlier.
            if any(parent in file_paths for parent in _parents(name)):
                break
            rows.append([name, _digest(memoryview(raw)[start:end])])
            file_paths.add(name)
            last = name
    except (tarfile.TarError, UnicodeError, ValueError):
        pass
    raise FwTarError("digest", "invalid framework tar member or end marker")


def _parents(path):
    while "/" in path:
        path = path.rsplit("/", 1)[0]
        yield path


def build(mirror: str, bundle: str, base: str, target: str, installed: str, *, site=None) -> FwTarResult:
    if not all(isinstance(x, str) and OID.fullmatch(x) for x in (base, target)):
        raise FwTarError("bad_shape", "invalid framework commit id")
    if base == target:
        raise FwTarError("not_eligible", "base and target are the same commit")
    try:
        init_mirror(mirror)
        import_bundle(mirror, bundle, target)
        if _git(mirror, "cat-file", "-t", base) != b"commit\n":
            raise FwTarError("not_eligible", "base is not a Git commit")
        _git(mirror, "merge-base", "--is-ancestor", base, target)
        before, after = tree_entries(mirror, base), tree_entries(mirror, target)
        ltree = {path: (mode, oid) for path, mode, oid in before}
        rtree = {path: (mode, oid) for path, mode, oid in after}
        changed = sorted(p for p in ltree.keys() | rtree.keys() if ltree.get(p) != rtree.get(p))
        hits = approval_path_hits(changed)
        if hits:
            raise FwTarError("approval_path", "framework change touches approval path " + hits[0])
        overlays = _site_files(site)
        installed_rows, installed_modes = _installed(installed, base, overlays,
                                                     require_commit=os.path.basename(installed).startswith("reviewed-"))
        blobs_before = read_blobs(mirror, [r[2] for r in before])
        expected = {path: (_digest(blobs_before[oid]), mode) for path, mode, oid in before}
        expected.update((p, (_digest(data), "100644")) for p, data in overlays.items())
        if expected != {p: (h, installed_modes[p]) for p, h in installed_rows}:
            raise FwTarError("fw_base_moved", "installed framework content or modes differ from the base")
        blobs_after = read_blobs(mirror, [r[2] for r in after])
        for tree, blobs in ((ltree, blobs_before), (rtree, blobs_after)):
            if any(p in tree and not _text(blobs[tree[p][1]]) for p in changed):
                raise FwTarError("not_eligible", "a binary framework change cannot be reviewed in full")
        diff = _git(mirror, "diff", "--text", "--no-ext-diff", "--no-textconv", "--no-renames", "--full-index",
                    "--no-color", "--src-prefix=a/", "--dst-prefix=b/", base, target, "--", cap=DIFF_MAX)
        if not _text(diff):
            raise FwTarError("not_eligible", "framework diff is not text")
        check_diff_covers(diff, changed)
        tar = _tar(after, blobs_after, overlays)
        return FwTarResult(base, target, tar, _digest(tar), tar_manifest(tar), manifest_sha256(installed_rows),
                           diff, _digest(diff), changed)
    except FwTarError:
        raise
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError):
        raise FwTarError("digest", "framework artifacts could not be verified") from None
