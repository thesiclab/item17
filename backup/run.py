#!/usr/bin/python3 -I
"""The nightly backup as job class `backup`. Root-owned code, run by
i17-job-backup.service as user job-backup with CAP_DAC_READ_SEARCH only (read, never write, everything it
backs up), no network but the restic server, its own sealed restic credential. Replaces the operator's user unit
backup.service (the operator's job tree/backup/backup.py), which stays disabled for 14 days as the undo path.

  run.py              back up, weekly `restic check` on Sundays, result to the Telegram topic through the gate
  run.py --dry-run    TEST mode (helper unit i17-job-backup-test): coverage check + `restic backup --dry-run`,
                      compared with the newest snapshot; writes <state>/test-result.json; sends nothing
  run.py --check      coverage check (backup/coverage.py) plus the operator's skip list read as the job reads it

Inputs (the generated unit sets them): $CREDENTIALS_DIRECTORY/restic (line 1 repository password, line 2
rest-server password; never logged), $CREDENTIALS_DIRECTORY/run-token (the mint's token, refreshed in memory),
$I17_GATE_SOCKET, $I17_BACKUP_EXCLUDES (the operator's home skip list; only subtracts), working directory =
/var/lib/backup/state (restic cache, merged excludes, result files).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pwd
import stat
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backup import coverage  # noqa: E402
from common import config, paths  # noqa: E402
from common.log import Log  # noqa: E402


def _b(key: str) -> str:
    """A [backup] value of site.toml (read when used, never at import)."""
    s = config.site()
    v = s.v("backup", key)
    if key == "host":
        return v or s.v("operator", "host_label") or s.name
    if key == "excludes_owner":
        return v or s.v("operator", "user")
    return v


EXCLUDES_MAX = 256 * 1024
MIN_RATIO = 0.97      # TEST mode: the dry run must see at least 97% of the newest snapshot's files


class Fail(Exception):
    pass


def read_restic_credential(cred_dir: str | None) -> tuple[str, str]:
    if not cred_dir:
        raise Fail("no $CREDENTIALS_DIRECTORY (run from the unit)")
    try:
        with open(os.path.join(cred_dir, "restic")) as f:
            lines = f.read().split("\n")
    except OSError as e:
        raise Fail(f"restic credential unreadable ({type(e).__name__})") from None
    while lines and lines[-1] == "":
        lines.pop()
    if len(lines) != 2 or not all(lines):
        raise Fail("restic credential must hold exactly two non-empty lines (repository password, server password)")
    return lines[0], lines[1]


def load_excludes(path: str | None, owner_uid: int | None = None) -> list[str]:
    """the operator's skip list, opened without following a symlink; must be a regular file owned by its owner ([backup] excludes_owner), not group
    or world writable, under 256 KiB, text without control characters. Any problem fails the run (a skip list
    that silently vanished would put caches back into every snapshot)."""
    if not path:
        return []
    if owner_uid is None:
        owner_uid = pwd.getpwnam(_b("excludes_owner")).pw_uid
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        raise Fail(f"excludes {path}: cannot open without following links ({type(e).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Fail(f"excludes {path}: not a regular file")
        if st.st_uid != owner_uid:
            raise Fail(f"excludes {path}: owned by uid {st.st_uid}, not {_b('excludes_owner')}")
        if st.st_mode & 0o022:
            raise Fail(f"excludes {path}: group or world writable")
        if st.st_size > EXCLUDES_MAX:
            raise Fail(f"excludes {path}: over {EXCLUDES_MAX} bytes")
        data = os.read(fd, EXCLUDES_MAX + 1)
    finally:
        os.close(fd)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Fail(f"excludes {path}: not UTF-8") from None
    if any((ord(c) < 0x20 and c not in "\n\t") or ord(c) == 0x7f for c in text):
        raise Fail(f"excludes {path}: control characters")
    return [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def write_excludes(state: str, operator_lines: list[str]) -> str:
    p = os.path.join(state, "excludes.merged")
    tmp = p + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("# fixed (backup/coverage.py FIXED_EXCLUDES)\n")
        f.write("\n".join(coverage.FIXED_EXCLUDES) + "\n")
        f.write(f"# {_b('excludes_owner')}'s skip list ({len(operator_lines)} lines)\n")
        f.write("\n".join(operator_lines) + "\n")
    os.replace(tmp, p)
    return p


def restic_env(state: str, repo_pw: str, rest_pw: str) -> dict:
    cache = os.path.join(state, "cache")
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": state,
        "XDG_CACHE_HOME": cache,
        "RESTIC_CACHE_DIR": cache,
        "RESTIC_REPOSITORY": _b("repository"),
        "RESTIC_REST_USERNAME": _b("rest_user"),
        "RESTIC_REST_PASSWORD": rest_pw,
        "RESTIC_PASSWORD": repo_pw,
        "RESTIC_CACERT": _b("cacert"),
        "LANG": "C.UTF-8",
    }


class Restic:
    def __init__(self, binary: str, env: dict):
        self.binary, self.env = binary, env

    def run(self, *args: str, timeout: int = 7200) -> subprocess.CompletedProcess:
        return subprocess.run([self.binary, *args], capture_output=True, text=True, timeout=timeout, env=self.env,
                              stdin=subprocess.DEVNULL)


def json_summary(stdout: str) -> dict | None:
    s = None
    for line in stdout.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if isinstance(j, dict) and j.get("message_type") == "summary":
            s = j
    return s


def human(n: float) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {u}" if u != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} PB"


def backup_args(srcs: list[str], excludes_file: str, dry_run: bool) -> list[str]:
    a = ["backup", *srcs, "--host", _b("host"), "--tag", "nightly", "--exclude-file", excludes_file,
         "--exclude-caches", "--one-file-system", "--json"]
    return a + ["--dry-run"] if dry_run else a


def last_snapshot_files(r: Restic) -> int | None:
    p = r.run("snapshots", "--host", _b("host"), "--latest", "1", "--json", timeout=600)
    if p.returncode != 0:
        return None
    try:
        snaps = json.loads(p.stdout)
        return int(snaps[-1]["summary"]["total_files_processed"])
    except (ValueError, KeyError, IndexError, TypeError):
        return None


def message(summary: dict, rc: int, took: float, store: str | None, weekly: bool | None, uncovered: int) -> str:
    """Restricted content (gate: counts, listed words, punctuation only). Tested against the gate's own check."""
    s = summary
    lines = [f"{_b('host')} backup ok{' with warnings' if rc == 3 else ''}",
             f"{s.get('total_files_processed', 0):,} files | {human(s.get('total_bytes_processed', 0))} scanned",
             f"new: {s.get('files_new', 0)} | changed: {s.get('files_changed', 0)} | added: "
             f"{human(s.get('data_added_packed', s.get('data_added', 0)))}",
             f"took {took / 60:.1f} min"]
    if store:
        lines.append(f"store total: {store}")
    if weekly is not None:
        lines.append("weekly check " + ("passed" if weekly else "failed"))
    if uncovered:
        lines.append(f"uncovered paths: {uncovered}")
    if rc == 3:
        lines.append("unreadable files skipped")
    return "\n".join(lines)


class GateSender:
    """POST /telegram/send to the gate socket with the run token (exception job: no bridge, the design).
    The token is refreshed in memory at two thirds of its life for runs longer than its TTL."""

    def __init__(self, cred_dir: str, gate_socket: str, refresh_socket: str, log: Log):
        from bridge.bridge import TokenHolder, load_token
        tok = load_token(os.path.join(cred_dir, "run-token"))
        if not tok:
            raise Fail("no usable run-token from the mint")
        self.holder = TokenHolder(tok, refresh_socket, log)
        self.gate = gate_socket
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.holder.run, args=(self.stop,), daemon=True)
        self.thread.start()

    def send(self, text: str) -> None:
        import socket

        from alert.probe import _http, classify
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(30)
        try:
            s.connect(self.gate)
            status, hd, body = _http(s, "POST", "/telegram/send", json.dumps({"text": text}).encode(),
                                     {paths.TOKEN_HEADER_NAME: self.holder.get()})
        except (OSError, ValueError) as e:
            raise Fail(f"telegram send: gate unreachable ({type(e).__name__})") from None
        finally:
            s.close()
        hop = classify(status, hd, body)
        if hop:
            raise Fail(f"telegram send refused at {hop} (status {status})")

    def close(self) -> None:
        self.stop.set()


def prepare(a, log: Log):
    state = a.state
    os.makedirs(os.path.join(state, "cache"), mode=0o700, exist_ok=True)
    cov = coverage.check(a.root, a.manifests, own_class=a.own_class)
    for p in cov["uncovered"]:
        log.event("uncovered", path=p)
    excl = write_excludes(state, load_excludes(a.excludes))
    repo_pw, rest_pw = read_restic_credential(a.cred_dir)
    return state, cov, excl, Restic(a.restic, restic_env(state, repo_pw, rest_pw))


def write_json(path: str, obj: dict) -> None:
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def dry_run(a, log: Log) -> int:
    state, cov, excl, r = prepare(a, log)
    p = r.run(*backup_args(cov["sources"], excl, dry_run=True))
    s = json_summary(p.stdout) or {}
    files = int(s.get("total_files_processed", 0))
    last = last_snapshot_files(r)
    ratio = (files / last) if last else None
    problems = []
    if p.returncode not in (0, 3) or not s:
        problems.append(f"restic dry run failed (rc {p.returncode})")
    if files == 0:
        problems.append("dry run saw no files")
    if ratio is not None and ratio < MIN_RATIO:
        problems.append(f"dry run sees {files} files, newest snapshot has {last} (ratio {ratio:.3f} < {MIN_RATIO})")
    if cov["uncovered"]:
        problems.append(f"uncovered paths: {', '.join(cov['uncovered'])}")
    res = {"ok": not problems, "rc": p.returncode, "files": files, "bytes": int(s.get("total_bytes_processed", 0)),
           "last_snapshot_files": last, "ratio": ratio, "sources": cov["sources"], "uncovered": cov["uncovered"],
           "problems": problems, "stderr_tail": p.stderr.strip()[-400:] if p.returncode not in (0, 3) else "",
           "at": datetime.datetime.now().astimezone().isoformat(timespec="seconds")}
    write_json(os.path.join(state, "test-result.json"), res)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


def live(a, log: Log, sender_factory=None) -> int:
    t0 = time.time()
    # The backup matters more than its message: a missing token is reported at the end (exit 1, OnFailure alert).
    sender, sender_err = None, None
    try:
        sender = (sender_factory or (lambda: GateSender(a.cred_dir, a.gate_socket, paths.REFRESH_SOCKET, log)))()
    except Fail as e:
        sender_err = e
    try:
        state, cov, excl, r = prepare(a, log)
        p = r.run(*backup_args(cov["sources"], excl, dry_run=False), timeout=a.timeout)
        s = json_summary(p.stdout)
        if p.returncode not in (0, 3) or not s:   # 3 = some files unreadable, snapshot still made
            raise Fail(f"backup failed (rc {p.returncode}): {p.stderr.strip()[-500:]}")
        store = None
        st = r.run("stats", "--mode", "raw-data", "--json", timeout=600)
        try:
            store = human(json.loads(st.stdout)["total_size"])
        except (ValueError, KeyError, TypeError):
            pass
        weekly = None
        if a.today.weekday() == 6:
            weekly = r.run("check", timeout=3600).returncode == 0
        text = message(s, p.returncode, time.time() - t0, store, weekly, len(cov["uncovered"]))
        write_json(os.path.join(state, "last-result.json"),
                   {"rc": p.returncode, "snapshot": s.get("snapshot_id", ""), "files": s.get("total_files_processed"),
                    "weekly_check": weekly, "uncovered": cov["uncovered"],
                    "at": datetime.datetime.now().astimezone().isoformat(timespec="seconds")})
        print(text)
        if sender is None:
            raise Fail(f"backup done, result not sent: {sender_err}")
        sender.send(text)
        if weekly is False:
            raise Fail("restic check failed")
        return 0
    finally:
        if sender is not None:
            sender.close()


def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog=f"{config.site().prefix}-backup")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--check", action="store_true")
    ap.add_argument("--root", default="/")
    ap.add_argument("--manifests", default=None)
    ap.add_argument("--own-class", default=os.environ.get(f"{config.site().env_prefix}_CLASS", "backup"))
    ap.add_argument("--state", default=os.getcwd())
    ap.add_argument("--restic", default=None)
    ap.add_argument("--excludes", default=os.environ.get(f"{config.site().env_prefix}_BACKUP_EXCLUDES"))
    ap.add_argument("--cred-dir", default=os.environ.get("CREDENTIALS_DIRECTORY"))
    ap.add_argument("--gate-socket", default=paths.GATE_SOCKET)
    ap.add_argument("--timeout", type=int, default=4 * 3600 - 600)
    a = ap.parse_args(argv)
    a.restic = a.restic or _b("restic")
    a.today = datetime.date.today()
    return a


def main(argv=None, sender_factory=None) -> int:
    a = parse_args(argv)
    log = Log(f"{config.site().prefix}-backup")
    if a.check:
        res = coverage.check(a.root, a.manifests, a.own_class)
        print(coverage.format_report(res))
        rc = 1 if res["uncovered"] else 0
        if a.excludes:
            try:
                print(f"excludes ok: {a.excludes} ({len(load_excludes(a.excludes))} patterns, as the job reads it)")
            except Fail as e:
                print(f"excludes REFUSED: {e}")
                rc = 1
        return rc
    try:
        return dry_run(a, log) if a.dry_run else live(a, log, sender_factory)
    except Fail as e:
        print(f"backup: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
