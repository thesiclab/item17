"""Root-owned request files; bodies and one-shot results are never durable."""
import contextlib
import fcntl
import os
import re
import stat
import tempfile
from pathlib import Path

from adapt.ops_base import Refusal
from common import approve_canon as canon, paths

RID = re.compile(r"q[0-9]{14}-[0-9a-f]{8}")
RETENTION = 14 * 86400


def atomic(path, data):
    fd, tmp = tempfile.mkstemp(prefix=".writing-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


class Store:
    def __init__(self, site, root="", owner=0):
        self.root, self.owner, self.names = os.fspath(root), owner, paths.table(site)
        self.state = self.path("OPS_STATE")
        self.runtime = self.path("OPS_RUNTIME")
        self.payloads = self.runtime / "payload"
        self.secrets = self.runtime / "secret-results"

    def path(self, name):
        return Path(self.root + self.names[name])

    def directory(self, path, mode=0o700):
        st = path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.owner or stat.S_IMODE(st.st_mode) != mode:
            raise Refusal("the operator checks the installed ops directories", 77, "bad_storage")
        return path

    @contextlib.contextmanager
    def lock(self, kind="state"):
        if kind == "install":
            path = self.path("INSTALL_LOCK")
            self.directory(path.parent, 0o755)
        else:
            path = self.directory(self.state) / ("lock" if kind == "state" else "runner.lock")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            self._file_stat(fd)
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if kind == "state" else fcntl.LOCK_NB))
            yield
        finally:
            os.close(fd)

    def _file_stat(self, fd):
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != self.owner or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            raise Refusal("the operator checks the installed ops files", 77, "bad_storage")
        return st

    def file(self, kind, rid):
        if not isinstance(rid, str) or not RID.fullmatch(rid):
            raise Refusal("no eligible request", 77, "not_eligible")
        names = {"request": (self.state / "requests", ".json"),
                 "result": (self.state / "results", ".json"),
                 "stdout": (self.state / "results", ".out"),
                 "stderr": (self.state / "results", ".err"),
                 "payload": (self.payloads, ""), "secret": (self.secrets, "")}
        folder, suffix = names[kind]
        return self.directory(folder) / (rid + suffix)

    def read(self, kind, rid, limit):
        fd = os.open(self.file(kind, rid), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as source:
            if self._file_stat(fd).st_size > limit:
                raise Refusal("oversize request storage", 77, "bad_storage")
            data = source.read(limit + 1)
        if len(data) > limit:
            raise Refusal("oversize request storage", 77, "bad_storage")
        return data

    def request(self, rid):
        return canon.parse_canonical(self.read("request", rid, 64 << 10))

    def save(self, record):
        atomic(self.file("request", record["request"]), canon.canonical(record))

    def requests(self):
        self.directory(self.state)
        records = (self.request(p.stem) for p in self.directory(self.state / "requests").glob("q*.json"))
        return sorted(records, key=lambda r: (r["parked_at"], r["order"], r["request"]))

    def owned(self, ctx, rid):
        try:
            r = self.request(rid)
            if (r["uid"], r["caller"]) == (ctx.uid, ctx.caller):
                return r
        except FileNotFoundError:
            pass
        raise Refusal("no eligible request", 77, "not_eligible")

    def finish(self, record, state, note, now):
        record.update(state=state, note=note, finished_at=now)
        self.save(record)
        self.file("payload", record["request"]).unlink(missing_ok=True)

    def payload_bytes(self):
        return sum(p.lstat().st_size for p in self.directory(self.payloads).iterdir())

    def clean_runtime(self, records, now):
        active = {r["request"] for r in records if r["state"] in ("parked", "running")}
        for path in self.directory(self.payloads).iterdir():
            if path.name not in active:
                path.unlink()
        for r in records:
            if now - r.get("finished_at", now) >= 3600:
                self.file("secret", r["request"]).unlink(missing_ok=True)
            if now - r.get("finished_at", now) >= RETENTION:
                for kind in ("stdout", "stderr", "result", "request"):
                    self.file(kind, r["request"]).unlink(missing_ok=True)

    def save_result(self, rid, code, out, err, *, secret):
        if secret:
            atomic(self.file("secret", rid), out + err)
        else:
            atomic(self.file("stdout", rid), out)
            atomic(self.file("stderr", rid), err)
        atomic(self.file("result", rid), canon.canonical({"code": code, "stdout": len(out), "secret": secret}))

    def result(self, record, limit, now):
        rid = record["request"]
        meta = canon.parse_canonical(self.read("result", rid, 1024))
        if not meta["secret"]:
            out = self.read("stdout", rid, limit)
            return meta["code"], out, self.read("stderr", rid, limit - len(out))
        path = self.file("secret", rid)
        if now - record["finished_at"] >= 3600:
            path.unlink(missing_ok=True)
        try:
            data = self.read("secret", rid, limit)
        except FileNotFoundError:
            raise Refusal("the one-shot result is gone", 77, "gone") from None
        path.unlink()
        return meta["code"], data[:meta["stdout"]], data[meta["stdout"]:]
