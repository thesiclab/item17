"""Release paths, change facts and systemd checks for the jobs-install door."""
from __future__ import annotations

import difflib
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from common import config, jobs_tree, paths
from manifest import schema

COMMIT = re.compile(r"[0-9a-f]{40}")
TARGET = re.compile(r"releases/([0-9a-f]{40})")
POINTERS = ("current", "previous", "candidate")
MOUNT = re.compile(r"/releases/([0-9a-f]{40})(?:/|$)")
INVOCATION = re.compile(r"[0-9a-f]{32}")
ACTIVE = {"active", "activating", "deactivating", "reloading", "refreshing"}
POLL = 10
DIFF_INPUT = 8 << 20
DIFF_OUTPUT = 2 << 20


class Refusal(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Layout:
    def __init__(self, root=""):
        self.site = config.site()
        t = paths.table(self.site)
        self.root = Path(root or "/")

        def at(path):
            return self.root / path.lstrip("/")

        self.store = at(t["JOBS_STORE"])
        self.private_store = at(t["JOBS_PRIVATE_STORE"])
        self.run = t["JOBS_RUN"]
        self.current = t["JOBS_CURRENT"]
        self.candidate = t["JOBS_CANDIDATE"]
        self.queue = at(t["JOBS_INSTALL_QUEUE"])
        self.state = at(t["JOBS_INSTALL_STATE"])
        self.review_in = at(t["JOBS_REVIEW_IN"])
        self.review_out = at(t["JOBS_REVIEW_OUT"])
        self.review_private_out = at(t["JOBS_REVIEW_PRIVATE_OUT"])
        self.spool = at(t["JOBS_RELEASE_SPOOL"])
        self.lock = at(t["INSTALL_LOCK"])
        self.manifests = at(paths.MANIFEST_DIR)
        self.proc = at("/proc")
        self.settings = self.site.data["jobs_store"]

    def part_store(self, part):
        return self.private_store / part if part else self.store


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, *, mode=0o600, group=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".write-", delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            if group is not None:
                os.fchown(out.fileno(), -1, group)
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            os.replace(tmp, path)
            sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def json_bytes(data):
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def read_json(path, limit, owner=None):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        st = os.fstat(file.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit or
                (owner is not None and (st.st_uid != owner or st.st_mode & 0o022))):
            raise ValueError("unsafe JSON file")
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("JSON file exceeds limit")
    doc = json.loads(data)
    if not isinstance(doc, dict):
        raise ValueError("expected JSON object")
    return doc


def checked_dir(path, owner, mode, group=None):
    try:
        st = path.lstat()
    except FileNotFoundError:
        raise Refusal("no_store") from None
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or stat.S_IMODE(st.st_mode) != mode or
            (group is not None and st.st_gid != group)):
        raise Refusal("unsafe_directory")


def pointer(store, name):
    try:
        target = os.readlink(store / name)
    except FileNotFoundError:
        return None
    except OSError:
        raise Refusal("release_bad") from None
    match = TARGET.fullmatch(target)
    if match is None:
        raise Refusal("release_bad")
    return match[1]


def pointers(store):
    return {name: pointer(store, name) for name in POINTERS}


def set_pointer(store, name, commit):
    dest = store / name
    if commit is None:
        dest.unlink(missing_ok=True)
    else:
        # Only the locked installer writes the store. Replacing the symlink is one rename:
        # a starting unit always sees a whole release, never a missing current.
        tmp = store / (name + ".new")
        tmp.unlink(missing_ok=True)
        tmp.symlink_to("releases/" + commit)
        os.replace(tmp, dest)
    sync_dir(store)


@contextmanager
def lock(path, owner, *, wait, clock=time.monotonic, sleep=time.sleep):
    try:
        checked_dir(path.parent, owner, 0o755)
        fd = os.open(path, os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o600)
    except (OSError, Refusal):
        raise Refusal("install_lock_unsafe") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o022:
            raise Refusal("install_lock_unsafe")
        end = clock() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if clock() >= end:
                    raise Refusal("busy") from None
                sleep(min(POLL, max(0, end - clock())))
        yield
    finally:
        os.close(fd)


def mounted_releases(proc):
    out = {}
    try:
        pids = proc.iterdir()
        for p in pids:
            if not p.name.isdecimal():
                continue
            try:
                with (p / "mountinfo").open(errors="replace") as file:
                    matches = {m[1] for line in file for word in line.split()[3:5] if (m := MOUNT.search(word))}
            except OSError:
                continue
            if not matches:
                continue
            unit = "pid " + p.name
            try:
                for line in (p / "cgroup").read_text(errors="replace").splitlines():
                    if re.search(r"/[A-Za-z0-9@._-]+\.service$", line):
                        unit = line.rsplit("/", 1)[1]
                        break
            except OSError:
                pass
            for commit in matches:
                out.setdefault(commit, set()).add(unit)
    except OSError:
        pass
    return out


def release(layout, part, commit, owner, group=None):
    if commit is None:
        return None, None
    path = Path(jobs_tree.concrete_release(layout.part_store(part), commit, owner_uid=owner, group=group))
    got = jobs_tree.verify_release(path, owner_uid=owner, private=bool(part), group=group)
    if got.commit != commit:
        raise Refusal("release_bad")
    return path, got


def manifests(layout):
    try:
        return schema.load_dir(str(layout.manifests))
    except (ValueError, OSError, schema.ManifestError):
        raise Refusal("manifests_bad") from None


def below(path, root):
    return path == root or path.startswith(root + "/")


def env_paths(layout, manifest):
    return [v[len(layout.current) + 1:] for v in manifest.environment.values()
            if v.startswith(layout.current + "/")]


def facts(layout, old, new, part, classes, old_path, new_path, *, with_diff):
    left, right = (old.files if old else {}), new.files
    changes = {"added": [], "changed": [], "removed": []}
    empty_old = old.empty_dirs if old else frozenset()
    empty_changes = empty_old ^ new.empty_dirs
    for path in sorted(left.keys() | right.keys() | empty_changes):
        if left.get(path) != right.get(path) or path in empty_changes:
            existed = path in left or path in empty_old
            exists = path in right or path in new.empty_dirs
            changes["added" if not existed else "removed" if not exists else "changed"].append(path)
    changed = sorted(p for group in changes.values() for p in group)
    if sum(entry[2] for path in changed for files in (left, right) if (entry := files.get(path))) > DIFF_INPUT:
        raise Refusal("too_big")
    affected, watched = [], set()
    for name, m in sorted(classes.items()):
        roots = list(m.code_roots)
        if part:
            if m.private_code != part:
                continue
            roots = [r.removeprefix(part + "/") if r != part else "" for r in roots if below(r, part)]
        else:
            roots += env_paths(layout, m)
        if any(not r or below(p, r) or below(r, p) for r in roots for p in changed):
            affected.append(name)
            if name in layout.settings["watch_classes"]:
                watched.add(name)
    if not part:
        # Shared library changes affect every class that runs code from this store.
        if any(below(p, "lib") for p in changed):
            affected = sorted(set(affected) | {name for name, m in classes.items() if m.code_roots})
            watched.add("shared code")
        if "backup/excludes.txt" in changed:
            watched.add("backup exclusions")
    if part and part in layout.settings["watch_classes"] and changed:
        watched.add(part)
    if any("test" not in classes[name].helpers for name in affected):
        raise Refusal("test_missing")
    opaque, chunks = [], []
    length = 0
    for path in changed:
        previous, current = left.get(path), right.get(path)
        if path in empty_changes and with_diff:
            line = f"{'Removed' if path in empty_old else 'Added'} empty directory {path}\n"
            length += len(line.encode())
            if length > DIFF_OUTPUT:
                raise Refusal("too_big")
            chunks.append(line)
        if not previous and not current:
            continue
        try:
            a = ((old_path / path).read_bytes() if previous else b"")
            b = ((new_path / path).read_bytes() if current else b"")
            if b"\x00" in a or b"\x00" in b:
                raise UnicodeError
            before, after = a.decode("utf-8"), b.decode("utf-8")
        except UnicodeError:
            opaque.append({"path": path, "mode": (current or previous)[0]})
            text = [f"Opaque file {path}: {previous!r} -> {current!r}\n"]
        else:
            if not with_diff:
                continue
            text = [f"diff -- {path}\n"]
            if (previous and previous[0]) != (current and current[0]):
                if previous:
                    text.append(f"old mode {previous[0]}\n")
                if current:
                    text.append(f"new mode {current[0]}\n")
            if before.count("\n") + after.count("\n") > 200_000:
                raise Refusal("too_big")
            # SequenceMatcher is quadratic in the worst case. Large changes get a full
            # deletion/addition rather than an unbounded attempt at minimal hunks.
            def lines(text):
                parts = text.split("\n")
                return [x + "\n" for x in parts[:-1]] + ([parts[-1]] if parts[-1] else [])

            al, bl = lines(before), lines(after)
            if len(al) * len(bl) > 1_000_000:
                from itertools import chain
                diff = chain((f"--- a/{path}\n", f"+++ b/{path}\n", f"@@ -1,{len(al)} +1,{len(bl)} @@\n"),
                             ("-" + line for line in al), ("+" + line for line in bl))
            else:
                diff = difflib.unified_diff(al, bl, "a/" + path, "b/" + path)
            for line in diff:
                text.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
        if with_diff:
            for line in text:
                length += len(line.encode())
                if length > DIFF_OUTPUT:
                    raise Refusal("too_big")
            chunks.extend(text)
    return {"counts": {k: len(v) for k, v in changes.items()}, "paths": changes, "classes": affected,
            "long_running": [n for n in affected if classes[n].long_running], "watch": bool(watched),
            "watch_why": sorted(watched), "opaque": len(opaque)}, "".join(chunks), opaque


def row(kind, ff):
    if ff["watch"] or ff["opaque"]:
        return "jobs-install-watch"
    return "jobs-rollback" if kind == "rollback" else "jobs-install"


def check_entry_points(layout, classes, candidates):
    """Resolve every affected class's declared roots and entry points against its candidate binds."""
    public = candidates[""]
    for m in classes:
        def resolve(rel):
            if m.private_code and below(rel, m.private_code):
                private = candidates.get(m.private_code)
                if private is None or not (public / m.private_code).is_dir():
                    raise Refusal("code_roots_missing")
                return private / rel[len(m.private_code):].lstrip("/")
            return public / rel

        for root in m.code_roots:
            if not resolve(root).exists():
                raise Refusal("code_roots_missing")
        words = [*m.command, *m.stop_post, *(word for argv in m.helpers.values() for word in argv)]
        words.extend(m.environment.values())
        if m.agent and "brief" in m.agent:
            words.append(m.agent["brief"])
        for word in words:
            if word.startswith(layout.run + "/") and not resolve(word[len(layout.run) + 1:]).is_file():
                raise Refusal("code_roots_missing")
        if any(not (public / p).is_file() for p in env_paths(layout, m)):
            raise Refusal("code_roots_missing")


class System:
    """Inspect systemd and its mount evidence; diagnostics contain no journal text."""

    def __init__(self, *, proc=Path("/proc"), clock=time.monotonic, sleep=time.sleep):
        self.proc = proc
        self.clock = clock
        self.sleep = sleep

    def call(self, *args, timeout=30):
        return subprocess.run(("/usr/bin/systemctl", "--no-pager", *args), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False)

    def show(self, unit):
        try:
            proc = self.call("show", unit, "-p", "ActiveState,Result,ExecMainStatus,InvocationID,MainPID,LoadState")
        except (OSError, subprocess.SubprocessError):
            raise Refusal("systemd_unavailable") from None
        if proc.returncode:
            raise Refusal("systemd_unavailable")
        return dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)

    def bind_pairs(self, unit):
        # Read the typed D-Bus property. `systemctl show` does not render every array type.
        component = re.sub(r"[^A-Za-z0-9]", lambda m: f"_{ord(m[0]):02x}", unit)
        result = subprocess.run(("/usr/bin/busctl", "--json=short", "get-property", "org.freedesktop.systemd1",
                                 "/org/freedesktop/systemd1/unit/" + component,
                                 "org.freedesktop.systemd1.Service", "BindReadOnlyPaths"),
                                capture_output=True, check=True, timeout=30)
        return {(source, target) for source, target, ignore_missing, _flags in json.loads(result.stdout)["data"]
                if not ignore_missing}

    def check_bindings(self, classes, layout):
        for m in classes:
            for unit in m.units:
                test = unit == m.test_unit
                pointer_name = "candidate" if test else "current"
                # Also load inactive helpers, which systemd may have garbage-collected.
                if self.show(unit).get("LoadState") != "loaded":
                    raise Refusal("unit_bindings_bad")
                expected = {(layout.candidate if test else layout.current, layout.run)}
                if m.private_code:
                    private = str(layout.part_store(m.private_code) / pointer_name)
                    expected.add((private, layout.run + "/" + m.private_code))
                try:
                    pairs = self.bind_pairs(unit)
                except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
                    raise Refusal("unit_bindings_bad") from None
                if not expected <= pairs or any((layout.run == dest or dest.startswith(layout.run + "/")) and
                                                (src, dest) not in expected for src, dest in pairs):
                    raise Refusal("unit_bindings_bad")

    def idle(self, units, timeout):
        end = self.clock() + timeout
        while any(self.show(u).get("ActiveState") in ACTIVE for u in units):
            if self.clock() >= end:
                raise Refusal("busy")
            self.sleep(POLL)

    @staticmethod
    def diag(unit, data, result=None):
        value = result or data.get("Result", "unknown")
        inv = data.get("InvocationID", "")
        code = data.get("ExecMainStatus", "")
        return {"unit": unit, "result": value if re.fullmatch(r"[a-z][a-z_-]{0,31}", value) else "unknown",
                "exit_status": int(code) if re.fullmatch(r"[0-9]{1,5}", code) else None,
                "invocation": inv if INVOCATION.fullmatch(inv) else None}

    def test(self, unit, timeout):
        old = self.show(unit)
        if old.get("ActiveState") in ACTIVE:
            raise Refusal("busy")
        observed = set()
        end = self.clock() + timeout
        with subprocess.Popen(("/usr/bin/systemctl", "--no-pager", "start", "--wait", unit),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                while True:
                    code = proc.poll()
                    recent = self.show(unit)
                    inv = recent.get("InvocationID", "")
                    if inv == "0" * 32:
                        inv = ""
                    if INVOCATION.fullmatch(inv) and inv != old.get("InvocationID"):
                        observed.add(inv)
                    if code is not None:
                        found = len(observed) == 1 and (not inv or recent.get("LoadState") == "not-found" or
                                (inv in observed and recent.get("Result") == "success"))
                        if code == 0 and found:
                            return None
                        return self.diag(unit, recent, "no_evidence" if code == 0 else None)
                    if self.clock() >= end:
                        break
                    self.sleep(0.05 if end - self.clock() > timeout - 1 else 0.5)
            finally:
                if proc.poll() is None:
                    proc.kill()
        try:
            self.call("stop", unit, timeout=120)
        except subprocess.TimeoutExpired:
            pass
        return self.diag(unit, self.show(unit), "timeout")

    def restart(self, unit, expected):
        before = self.show(unit).get("InvocationID")
        try:
            res = self.call("restart", unit, timeout=60)
            if not res.returncode:
                end = self.clock() + 60
                while True:
                    data = self.show(unit)
                    pid, inv = data.get("MainPID", ""), data.get("InvocationID", "")
                    if (data.get("ActiveState") == "active" and INVOCATION.fullmatch(inv) and inv != before and
                            inv != "0" * 32 and re.fullmatch(r"[1-9][0-9]*", pid) and self.mounted(pid, expected)):
                        again = self.show(unit)
                        if (again.get("ActiveState"), again.get("MainPID"), again.get("InvocationID")) != ("active", pid, inv):
                            break
                        return None
                    if self.clock() >= end:
                        break
                    self.sleep(0.5)
        except (OSError, subprocess.SubprocessError):
            pass
        return self.diag(unit, self.show(unit), "restart_failed")

    def mounted(self, pid, expected):
        pending = set(expected)
        try:
            with (self.proc / pid / "mountinfo").open(encoding="ascii", errors="replace") as mounts:
                for line in mounts:
                    fields = line.split()
                    if len(fields) >= 5:
                        root, point = fields[3:5]
                        if point in pending and root.endswith("/releases/" + expected[point]):
                            pending.remove(point)
                            if not pending:
                                return True
        except OSError:
            pass
        return False
