# SPDX-License-Identifier: Apache-2.0
"""Scan recently changed operator files after Sas Mode. Report paths and rules, never contents."""
from __future__ import annotations

import json
import multiprocessing
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import config, paths  # noqa: E402
from gate.verbs import secret_shaped  # noqa: E402
from sasmode import served  # noqa: E402
from sasmode.audit import open_root_directory  # noqa: E402

SERVED_RULE = "served-value"
FILE_CAP = 8 * 1024 * 1024
TOTAL_CAP = 1024 * 1024 * 1024
SCAN_SECONDS = 45
WORKERS = 8
MAX_HITS = 50
_SLACK_NS = 2 * 10**9
_SNIFF = 8192
_SKIP_DIRS = {"node_modules", "__pycache__"}
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_PENDING = re.compile(r"pending-[0-9]{19}-[0-9a-f]{16}")


def _operator():
    return pwd.getpwnam(config.site().operator)


def _open_scan_directory(path):
    """Open each component with NOFOLLOW, including under operator-writable parents."""
    path = Path(path)
    if path.anchor != "/" or ".." in path.parts:
        raise ValueError("expected an absolute scan directory")
    fd = os.open("/", _DIR)
    try:
        for part in path.parts[1:]:
            child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _shape_rule(data):
    # Invoke the gate itself to include site patterns, flags, and the opaque-token rule.
    shape = secret_shaped(data.decode("utf-8", errors="replace"))
    if shape is None:
        return None
    return re.sub(r"[^a-z0-9]+", "-", re.sub(r"^an? ", "", shape.lower())).strip("-") or "secret-shape"


def _cache_tag(fd):
    try:
        return stat.S_ISREG(os.stat("CACHEDIR.TAG", dir_fd=fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _same_file(before, after):
    return (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)


class _Scanner:
    def __init__(self, matchers, uid, since, deadline, budget, home):
        self.matchers = matchers
        self.uid = uid
        self.since = since - _SLACK_NS
        self.deadline = deadline
        self.budget = budget
        self.home = home

    def _reserve(self, size):
        with self.budget.get_lock():
            if self.budget.value < size:
                raise _ScanStopped
            self.budget.value -= size

    def _file(self, directory, name, previous):
        try:
            fd = os.open(name, _READ | getattr(os, "O_NOATIME", 0), dir_fd=directory)
        except OSError:
            return 0, False, ()
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not _same_file(previous, info) or info.st_uid != self.uid:
                return 0, False, ()
            size = info.st_size
            if not size:
                return 0, False, ()
            checked = min(FILE_CAP, size)
            sniff = min(_SNIFF, size)
            self._reserve(sniff)
            prefix = os.pread(fd, sniff, 0)
            if b"\0" in prefix:
                return 0, False, ()
            tail = size > checked
            if size > sniff:
                self._reserve(checked)
                data = os.pread(fd, checked, size - checked)
            else:
                data = prefix
        except OSError:
            return 0, False, ()
        finally:
            os.close(fd)
        rules = []
        if any(matcher.found(data) for matcher in self.matchers):
            rules.append(SERVED_RULE)
        shape = _shape_rule(data)
        if shape:
            rules.append(shape)
        return len(data), tail, rules

    def _display(self, path):
        # Do not echo credentials accidentally pasted into path components either.
        if self.home != "/" and path.startswith(self.home + "/"):
            path = "~" + path[len(self.home):]
        return "/".join(self._display_part(part) for part in path.split("/"))[:240]

    def _display_part(self, part):
        encoded = os.fsencode(part)
        if _shape_rule(encoded) or any(matcher.found(encoded) for matcher in self.matchers):
            return "[redacted]"
        return "".join(char if char.isascii() and char.isprintable() else "?" for char in part)

    def scan(self, place):
        path, recursive, respect_tag = place
        result = _ScanResult()
        try:
            directory = _open_scan_directory(path)
        except OSError:
            return result
        try:
            device = os.fstat(directory).st_dev
            self._walk(directory, path, device, recursive, respect_tag, result)
        except _ScanStopped:
            result.complete = False
        finally:
            os.close(directory)
        return result

    def _walk(self, directory, path, device, recursive, respect_tag, result, depth=0):
        if time.monotonic() >= self.deadline:
            raise _ScanStopped
        if respect_tag and _cache_tag(directory):
            return
        with os.scandir(directory) as entries:
            for entry in entries:
                if time.monotonic() >= self.deadline:
                    raise _ScanStopped
                try:
                    info = entry.stat(follow_symlinks=False)
                    if info.st_dev != device:
                        continue
                    name = entry.name
                    if stat.S_ISDIR(info.st_mode):
                        if (recursive and name not in _SKIP_DIRS
                                and not (name == "objects" and Path(path).name == ".git")):
                            if depth >= 64:
                                result.complete = False
                                continue
                            child = os.open(name, _DIR, dir_fd=directory)
                            try:
                                if _same_file(info, os.fstat(child)):
                                    self._walk(child, os.path.join(path, name), device, True, True, result, depth + 1)
                            finally:
                                os.close(child)
                    elif (stat.S_ISREG(info.st_mode) and info.st_uid == self.uid
                          and max(info.st_mtime_ns, info.st_ctime_ns) >= self.since):
                        checked, tail, rules = self._file(directory, name, info)
                        result.files += checked > 0
                        result.tail_only += tail
                        if rules:
                            display = self._display(os.path.join(path, name))
                            for rule in rules:
                                result.hit(display, rule)
                except OSError:
                    # The operator may remove or replace a file during the walk.
                    continue


class _ScanStopped(Exception):
    pass


class _ScanResult:
    def __init__(self):
        self.files = 0
        self.tail_only = 0
        self.complete = True
        self.count = 0
        self.hits = []

    def hit(self, path, rule):
        self.count += 1
        entry = (rule != SERVED_RULE, path, rule)
        if len(self.hits) < MAX_HITS or entry < self.hits[-1]:
            self.hits.append(entry)
            self.hits.sort()
            del self.hits[MAX_HITS:]

    def merge(self, other):
        self.files += other.files
        self.tail_only += other.tail_only
        self.complete &= other.complete
        self.count += other.count
        self.hits = sorted(self.hits + other.hits)[:MAX_HITS]


_worker = None


def _init_worker(*args):
    global _worker
    _worker = _Scanner(*args)


def _scan_place(place):
    return _worker.scan(place)


def _subdirs(path, deadline):
    try:
        directory = _open_scan_directory(path)
    except OSError:
        return []
    try:
        if _cache_tag(directory):
            return []
        dev = os.fstat(directory).st_dev
        result = []
        with os.scandir(directory) as entries:
            for entry in entries:
                if time.monotonic() >= deadline:
                    break
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode) and info.st_dev == dev and entry.name not in _SKIP_DIRS:
                        result.append(os.path.join(path, entry.name))
                except OSError:
                    continue
        return sorted(result)
    finally:
        os.close(directory)


def _places(uid, home, deadline):
    for path in (f"/run/user/{uid}", "/dev/shm", "/tmp", "/var/tmp"):
        if os.path.commonpath((path, home)) != home:
            yield path, True, False
    yield home, False, False
    for directory in _subdirs(home, deadline):
        yield directory, True, True


def sweep(matchers, since_ns, account, *, home=None, workers=WORKERS, seconds=SCAN_SECONDS,
          total_cap=TOTAL_CAP, unit_list=None):
    """Inspect recent files and return bounded metadata without writing a report."""
    start = time.monotonic()
    deadline = start + seconds
    home = os.path.abspath(account.pw_dir if home is None else home)
    work = list(_places(account.pw_uid, home, deadline)) if unit_list is None else unit_list
    ctx = multiprocessing.get_context("fork")
    budget = ctx.Value("q", total_cap)
    result = _ScanResult()
    if work:
        args = (matchers, account.pw_uid, since_ns, deadline, budget, home)
        with ctx.Pool(min(workers, len(work)), initializer=_init_worker, initargs=args) as pool:
            results = pool.imap_unordered(_scan_place, work)
            for _ in work:
                try:
                    result.merge(results.next(timeout=max(0, deadline + 1 - time.monotonic())))
                except multiprocessing.TimeoutError:
                    result.complete = False
                    break
    return {"v": 1, "state": "hits" if result.count else "clean", "since": since_ns // 10**9,
            "files": result.files, "tail_only": result.tail_only, "complete": result.complete,
            "seconds": round(time.monotonic() - start), "values": sum(m.values for m in matchers),
            "unchecked_values": sum(m.unchecked for m in matchers),
            "hits": [{"path": path, "rule": rule} for _, path, rule in result.hits],
            "more": result.count - len(result.hits)}


def _start_sweep(action="start"):
    try:
        subprocess.run(["/usr/bin/systemctl", action, "--no-block", paths.SAS_SWEEP_UNIT],
                       check=True, timeout=5)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise OSError("could not queue Sas sweep") from exc


def handoff(directory) -> bool:
    """Transfer a closed lease's hashes and queue a sweep; False if no hashes exist."""
    try:
        try:
            runtime = open_root_directory(directory)
        except FileNotFoundError:
            return False
        try:
            try:
                source = os.open(served.FILENAME, _READ, dir_fd=runtime)
            except FileNotFoundError:
                return False
            try:
                _publish_pending(source)
            finally:
                os.close(source)
            os.unlink(served.FILENAME, dir_fd=runtime)
        finally:
            os.close(runtime)
        _start_sweep()
    except OSError:
        report_failed("hand-off")
        raise
    return True


def _publish_pending(source):
    # systemd can bind-mount the broker runtime, so renaming from it may fail EXDEV.
    size = served.bounded_size(source)
    directory = open_root_directory(paths.SAS_SWEEP_DIR, private=True)
    try:
        label = f"{time.time_ns():019d}-{secrets.token_hex(8)}"
        stage = ".stage-" + label
        target = os.open(stage, _CREATE, 0o600, dir_fd=directory)
        try:
            try:
                while size:
                    count = os.sendfile(target, source, None, size)
                    if not count:
                        raise OSError("incomplete Sas sweep hand-off")
                    size -= count
            finally:
                os.close(target)
            os.rename(stage, "pending-" + label, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(stage, dir_fd=directory)
            raise
    finally:
        os.close(directory)


def take_pending():
    """Consume complete hand-offs and return (earliest start, matchers), or None."""
    try:
        directory = open_root_directory(paths.SAS_SWEEP_DIR, private=True)
    except FileNotFoundError:
        return None
    earliest, matchers = None, []
    try:
        for name in sorted(os.listdir(directory)):
            if not _PENDING.fullmatch(name):
                continue
            # An open fd remains valid after unlink. Check the original link count first.
            fd = os.open(name, _READ, dir_fd=directory)
            try:
                try:
                    start, matcher = served.load(fd)
                finally:
                    os.unlink(name, dir_fd=directory)
            finally:
                os.close(fd)
            earliest = start if earliest is None else min(earliest, start)
            matchers.append(matcher)
    finally:
        os.close(directory)
    return (earliest, matchers) if matchers else None


def write_report(report, *, account=None):
    account = _operator() if account is None else account
    path = Path(paths.SAS_SWEEP_REPORT)
    data = (json.dumps(dict(report, at=int(time.time())), separators=(",", ":")) + "\n").encode("ascii")
    directory = open_root_directory(path.parent)
    try:
        staging = ".report-" + secrets.token_hex(8)
        fd = os.open(staging, _CREATE, 0o600, dir_fd=directory)
        try:
            try:
                os.fchown(fd, -1, account.pw_gid)
                os.fchmod(fd, 0o640)
                if os.write(fd, data) != len(data):
                    raise OSError("incomplete Sas sweep report")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(staging, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(staging, dir_fd=directory)
            raise
        os.fsync(directory)
    finally:
        os.close(directory)


def run():
    pending = take_pending()
    if pending is not None:
        since, matchers = pending
        account = _operator()
        report = sweep(matchers, since, account, home=config.site().operator_home)
        write_report(report, account=account)
    return 0


def report_failed(result):
    """Report a failed run without including an exception or file contents."""
    reason = re.sub(r"[^a-z-]", "", result or "")[:32] or "unknown"
    try:
        write_report({"v": 1, "state": "failed", "result": reason})
    except (OSError, KeyError, ValueError):
        print("Sas sweep failed; the report could not be written", file=sys.stderr)
        return False
    return True


def _finish(result):
    if result != "success" and not report_failed(result):
        return 1
    # A hand-off during an active oneshot cannot start a second copy. Queue
    # a restart if work arrived after that invocation took its snapshot.
    try:
        directory = open_root_directory(paths.SAS_SWEEP_DIR, private=True)
    except FileNotFoundError:
        return 0
    try:
        pending = any(_PENDING.fullmatch(name) for name in os.listdir(directory))
    finally:
        os.close(directory)
    if pending:
        try:
            _start_sweep("restart")
        except OSError:
            report_failed("hand-off")
            return 1
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if os.geteuid() != 0:
        print("Sas sweep is root-only", file=sys.stderr)
        return 2
    if argv == ["run"]:
        try:
            return run()
        except (OSError, ValueError, KeyError):
            print("Sas sweep failed", file=sys.stderr)
            return 1
    if argv == ["finish"]:
        result = os.environ.get("SERVICE_RESULT")
        return _finish(result)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
