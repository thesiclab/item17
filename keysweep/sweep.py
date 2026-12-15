#!/usr/bin/python3 -I
"""Key sweep with the user: the interactive sweep an install ends with, and that anyone can run again.

  item17 sweep                       (full install; root)
  item17-native sweep                (native profile; Trailcam runs it as `trailcam item17 sweep`)

1. The scan: keysweep/scan.py as the operator's user, read-only, no network (systemd-run with the weekly unit's
   sandbox, keysweep/units.py SANDBOX), with the site's key-sweep.toml. The first sweep writes that file when it is
   missing: the operator, and default excludes for package caches and allow entries for test fixtures.
2. The findings in groups (tool logins in the home, session transcripts and logs, old copies and backups, served or
   shared folders, git history, other files). For each group: what was found (path, line, kind, fingerprint; never a
   value), one plain question and a recommended action:
     move into a door   the door pipeline's generic seal (cli/door.py: mint -> gate -> agentgateway, TEST), then the
                        key is redacted where it was found
     delete             the files, as the operator
     redact             in place, as the operator: backup first, shred it after a clean scan of the file
     allowlist          with a reason, into key-sweep.toml, so the weekly key sweep stays quiet about it
     skip               for now; the next sweep asks again
3. A summary and what is left, and `<etc>/key-sweep.swept` (time and counts), which ends the reminders of
   `item17 doctor` and Trailcam.

A value is read only by gitleaks inside the scan and by keysweep/fileops.py (as the operator); it reaches this process
only to be sealed behind a door, over a pipe, and is never printed or written.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import io
import json
import os
import pwd
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from keysweep import scan, units  # noqa: E402

PY = "/usr/bin/python3"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}
SHOW = 12   # findings listed per group; the rest are counted

# gitleaks, pinned in VENDOR.md: fetched on the user's yes when the site has none.
GITLEAKS = "/usr/local/bin/gitleaks"
GITLEAKS_URL = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
GITLEAKS_TAR_SHA256 = "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
GITLEAKS_SHA256 = "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509"
GITLEAKS_MAX = 64 << 20

CACHES = [".cache", ".npm", ".cargo/registry", ".cargo/git", ".rustup", "go/pkg/mod", ".bun/install/cache",
          ".local/share/pnpm", ".m2/repository", ".gradle/caches", ".nuget/packages"]
FIXTURES = ["/*/fixtures/*", "/*/testdata/*", "/*/__fixtures__/*", "/*/node_modules/*"]

SERVED = ["/srv", "/var/www", "/tmp", "/var/tmp"]
BACKUP_RE = re.compile(r"(?i)(\.bak|\.old|\.orig|\.backup|~)$|\.bak[-.]|before-undo|/(backups?|archive|old)[^/]*/")
TRANSCRIPT_RE = re.compile(r"(\.log|\.jsonl|_history|\.history)$|/(sessions|logs|transcripts|projects)/")

# id, title, why it matters, recommended action
GROUPS = [
    ("served", "Served or shared folders",
     "Other people or programs can read files here (a web folder, /srv, /tmp).", "delete"),
    ("backups", "Old copies and backups",
     "Copies nobody uses keep a key alive long after you stopped using it.", "delete"),
    ("transcripts", "Session transcripts and logs",
     "Transcripts and logs keep what a tool printed or you pasted. The key is not needed there.", "redact"),
    ("logins", "Tool logins and keys in your home",
     "Command-line tools keep logins here. Your agent can read them, so they work without any door.", "door"),
    ("history", "Git history",
     "A key in an old commit stays in every clone. If the repository was ever pushed somewhere public, also make a "
     "new key at the service.", "allow"),
    ("files", "Other files",
     "Your agent can read these files, so the keys in them work without any door.", "door"),
]
ACTIONS = {"m": "door", "d": "delete", "r": "redact", "a": "allow", "s": "skip"}
WORDS = {"door": "move into a door", "delete": "delete the files", "redact": "redact in place",
         "allow": "allowlist with a reason", "skip": "skip for now"}

# Defaults for the door question, by gitleaks rule: name, host, a read path answering 200, header.
DOOR_HINTS = {
    "github-pat": ("github", "api.github.com", "/user", "Authorization"),
    "github-fine-grained-pat": ("github", "api.github.com", "/user", "Authorization"),
    "gitlab-pat": ("gitlab", "gitlab.com", "/api/v4/user", "PRIVATE-TOKEN"),
    "openai-api-key": ("openai", "api.openai.com", "/v1/models", "Authorization"),
    "slack-bot-token": ("slack", "slack.com", "/api/auth.test", "Authorization"),
}


class Stop(Exception):
    """The user ended the sweep (end of input)."""


# ---------------------------------------------------------------- config
def default_config(user: str) -> str:
    lines = ["# The key sweep's site config (docs/key-sweep.md). Written by the first secret sweep; the weekly key",
             "# sweep reads the same file, so what you allowlist here stays quiet there too.",
             f"user = {json.dumps(user)}", ""]
    for p in CACHES:
        lines += ["[[exclude]]", f"path = {json.dumps('~/' + p)}",
                  'reason = "package and build caches: downloaded code, no login of yours"', ""]
    for p in FIXTURES:
        lines += ["[[allow]]", f"path = {json.dumps(p)}",
                  'reason = "test fixtures and vendored packages hold sample keys by design"', ""]
    return "\n".join(lines)


def write_root_file(path: str, text: str, check=None) -> None:
    """Root-owned 0644, replaced in one step; `check(tmp)` must pass first (a bad file never lands)."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".key-sweep-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        if check:
            check(tmp)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def allow_text(entries: list[dict]) -> str:
    out = []
    for e in entries:
        out += ["", "[[allow]]"] + [f"{k} = {json.dumps(e[k], ensure_ascii=False)}"
                                    for k in ("path", "rule", "fingerprint", "reason")]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- grouping
def classify(f: dict, home: str) -> str:
    p = f["path"]
    if f["source"] == "git":
        return "history"
    if scan.under(p, os.path.join(home, "public_html")) or (
            not scan.under(p, home) and any(scan.under(p, d) for d in SERVED)):
        return "served"
    if BACKUP_RE.search(p):
        return "backups"
    if TRANSCRIPT_RE.search(p):
        return "transcripts"
    if scan.under(p, home) and p[len(home) + 1:].startswith("."):
        return "logins"
    return "files"


def recommend(gid: str, fs: list[dict], default: str) -> str:
    if gid == "logins" and all(f["rule"] == "private-key" for f in fs):
        return "allow"   # an SSH or signing key cannot go behind an HTTP door
    return default


def choices(gid: str) -> list[str]:
    return ["allow", "skip"] if gid == "history" else ["door", "delete", "redact", "allow", "skip"]


# ---------------------------------------------------------------- the live system
class Live:
    """What runs on the host: the scan and the file steps as the operator, the door pipeline as root."""

    def __init__(self, s, cfg: str, lib: str):
        self.s, self.cfg, self.lib = s, cfg, lib
        self.pw = pwd.getpwnam(s.operator)

    def scan(self) -> list[dict]:
        argv = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", f"--uid={self.pw.pw_name}",
                f"--gid={self.pw.pw_gid}", "-p", f"RuntimeMaxSec={units.RUNTIME_MAX_SEC}"]
        for prop in units.SANDBOX:
            argv += ["-p", prop]
        argv += ["--", PY, "-I", os.path.join(self.lib, "keysweep", "scan.py"), "--config", self.cfg]
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=ENV, cwd="/", check=False)
        return [json.loads(line) for line in p.stdout.decode().splitlines() if line.startswith("{")]

    def as_user(self, args: list[str]) -> tuple[int, bytes]:
        pw = self.pw
        p = subprocess.run([PY, "-I", os.path.join(self.lib, "keysweep", "fileops.py"), "--config", self.cfg, *args],
                           user=pw.pw_uid, group=pw.pw_gid, extra_groups=os.getgrouplist(pw.pw_name, pw.pw_gid),
                           env={**ENV, "HOME": pw.pw_dir}, cwd="/", umask=0o077, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, check=False)
        return p.returncode, p.stdout

    def pipeline(self, out):
        from cli import door as dm
        return dm.Pipeline(dm.Host(self.s), out=out)


def fetch_gitleaks(opener=None) -> bytes:
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({})).open
    with opener(GITLEAKS_URL, timeout=60) as r:
        data = r.read(GITLEAKS_MAX + 1)
    if len(data) > GITLEAKS_MAX or hashlib.sha256(data).hexdigest() != GITLEAKS_TAR_SHA256:
        raise ValueError("the gitleaks download does not match VENDOR.md; nothing installed")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        member = t.extractfile("gitleaks")
        binary = member.read() if member else b""
    if hashlib.sha256(binary).hexdigest() != GITLEAKS_SHA256:
        raise ValueError("the gitleaks binary does not match VENDOR.md; nothing installed")
    return binary


# ---------------------------------------------------------------- the sweep
class Sweep:
    def __init__(self, s, cfg: str, host, inp=sys.stdin, out=sys.stdout, marker: str | None = None,
                 home: str | None = None):
        self.s, self.cfg, self.host, self.inp, self.out = s, cfg, host, inp, out
        self.marker = marker or os.path.join(s.etc, "key-sweep.swept")
        self.home = home or pwd.getpwnam(s.operator).pw_dir
        self.handled: dict[str, int] = {}
        self.left: list[dict] = []

    # -- talking
    def say(self, text: str = "") -> None:
        self.out.write(text + "\n")
        self.out.flush()

    def ask(self, question: str, default: str = "") -> str:
        self.out.write(question + (f" [{default}] " if default else " "))
        self.out.flush()
        line = self.inp.readline()
        if not line:
            raise Stop()
        return line.strip() or default

    def yes(self, question: str, default: bool = True) -> bool:
        a = self.ask(question + (" [Y/n]" if default else " [y/N]")).lower()
        return default if not a else a in ("y", "yes")

    def show(self, p: str) -> str:
        return "~" + p[len(self.home):] if scan.under(p, self.home) else p

    def line(self, f: dict) -> str:
        where = f"{self.show(f['path'])}:{f['line']}" + (f" (commit {f['commit']})" if f.get("commit") else "")
        return f"  {where}  {f['rule']}  {f['fp']}"

    # -- setup
    def config(self) -> dict:
        if not os.path.exists(self.cfg):
            write_root_file(self.cfg, default_config(self.s.operator), scan.load_config)
            self.say(f"Wrote {self.cfg}: package caches are skipped and test fixtures allowed by default. "
                     "The weekly key sweep reads the same file.")
        return scan.load_config(self.cfg)

    def gitleaks(self, c: dict, fetch=fetch_gitleaks) -> bool:
        if os.access(c["gitleaks"], os.X_OK):
            return True
        if c["gitleaks"] != GITLEAKS:
            self.say(f"gitleaks is not at {c['gitleaks']} (key-sweep.toml); install it there and run the sweep again.")
            return False
        self.say("The scan uses gitleaks, which is not installed.")
        if not self.yes(f"Download gitleaks v8.30.1 (checked against VENDOR.md) to {GITLEAKS}?"):
            return False
        write_root_bin(GITLEAKS, fetch())
        self.say(f"Installed {GITLEAKS} (sha256 {GITLEAKS_SHA256[:12]}…).")
        return True

    # -- the run
    def run(self) -> int:
        self.say("Secret sweep: looks for keys in every file your user can read, and in git history.")
        self.say("It never shows a key: only where it is, its kind and a fingerprint (first 4 characters and a hash).")
        c = self.config()
        if not self.gitleaks(c):
            self.say("Sweep not run. Run it again any time.")
            return 1
        self.say("Scanning as your user, read-only, with no network. This can take a few minutes...")
        lines = self.host.scan()
        failed = [x for x in lines if x.get("kind") == "check" and not x.get("ok")]
        done = next((x for x in lines if x.get("kind") == "done"), None)
        if failed or not done:
            for x in failed:
                self.say(f"  check {x['check']} failed: {x['detail']}")
            self.say("The scan did not finish, so nothing is asked. Run the sweep again after fixing that.")
            return 1
        found = [x for x in lines if x.get("kind") == "finding"]
        errors = [x for x in lines if x.get("kind") == "error"]
        allowed = [f for f in found if "allowed" in f]
        todo = [f for f in found if "allowed" not in f]
        keys = {(f["rule"], f["fp"]) for f in todo}
        self.say(f"Found {len(found)} place(s): {len(allowed)} already allowed, {len(todo)} to look at "
                 f"({len(keys)} distinct key(s)).")
        groups: dict[str, list[dict]] = {}
        for f in todo:
            groups.setdefault(classify(f, self.home), []).append(f)
        order = [g for g in GROUPS if g[0] in groups]
        try:
            for n, (gid, title, why, default) in enumerate(order, 1):
                self.group(n, len(order), gid, title, why, recommend(gid, groups[gid], default), groups[gid])
        except Stop:
            self.say("")
            self.say("Stopped. The rest is left for the next sweep.")
            self.left += [f for gid, *_ in order for f in groups[gid] if not f.get("_done")]
        self.summary(len(found), len(allowed), errors)
        return 0

    def group(self, n: int, total: int, gid: str, title: str, why: str, rec: str, fs: list[dict]) -> None:
        files = sorted({f["path"] for f in fs})
        keys = {(f["rule"], f["fp"]) for f in fs}
        self.say("")
        self.say(f"Group {n} of {total}: {title}: {len(keys)} key(s) in {len(files)} place(s)")
        for f in fs[:SHOW]:
            self.say(self.line(f))
        if len(fs) > SHOW:
            self.say(f"  ... and {len(fs) - SHOW} more")
        self.say(why)
        allowed = choices(gid)
        keys_for = {k: v for k, v in ACTIONS.items() if v in allowed}
        self.say("  " + ", ".join(f"{k} = {WORDS[v]}" for k, v in keys_for.items()))
        rec_key = next(k for k, v in ACTIONS.items() if v == rec)
        while True:
            a = self.ask(f"What should happen to them? Recommended: {WORDS[rec]}.", rec_key).lower()
            if a in keys_for:
                break
            self.say(f"  Type one of {', '.join(keys_for)}.")
        getattr(self, "do_" + keys_for[a])(fs)

    def done(self, action: str, fs: list[dict]) -> None:
        for f in fs:
            f["_done"] = True
        self.handled[action] = self.handled.get(action, 0) + len(fs)

    def do_skip(self, fs: list[dict]) -> None:
        for f in fs:
            f["_done"] = True
        self.left += fs

    def do_allow(self, fs: list[dict]) -> None:
        for _ in range(3):
            reason = self.ask("Why are these fine? (at least 20 characters, saved with the allowlist)")
            if len(reason.strip()) >= scan.REASON_MIN:
                break
            self.say(f"  At least {scan.REASON_MIN} characters, please.")
        else:
            self.say("  No reason given; skipped for now.")
            return self.do_skip(fs)
        entries, seen = [], set()
        for f in fs:
            k = (f["path"], f["rule"], f["fp"])
            if k not in seen:
                seen.add(k)
                entries.append({"path": f["path"], "rule": f["rule"], "fingerprint": f["fp"], "reason": reason})
        with open(self.cfg, encoding="utf-8") as fh:
            text = fh.read()
        write_root_file(self.cfg, text.rstrip("\n") + "\n" + allow_text(entries), scan.load_config)
        self.say(f"  Allowlisted {len(entries)} entr{'y' if len(entries) == 1 else 'ies'} in {self.cfg}.")
        self.done("allow", fs)

    def file_step(self, action: str, path: str, fps: list[str]) -> bool:
        rc, out = self.host.as_user([action, path, *fps])
        try:
            res = json.loads(out.decode() or "{}")
        except ValueError:
            res = {}
        if rc == 0 and res.get("ok"):
            return True
        self.say(f"  {self.show(path)}: not changed: {res.get('why', 'the step failed')}")
        return False

    def do_delete(self, fs: list[dict]) -> None:
        by_file = self.by_file(fs)
        if not self.yes(f"Delete {len(by_file)} file(s)? This cannot be undone.", default=False):
            return self.do_skip(fs)
        for path, its in by_file.items():
            if self.file_step("delete", path, []):
                self.say(f"  deleted {self.show(path)}")
                self.done("delete", its)
            else:
                self.do_skip(its)

    def do_redact(self, fs: list[dict]) -> None:
        for path, its in self.by_file(fs).items():
            if self.file_step("redact", path, sorted({f["fp"] for f in its})):
                self.say(f"  redacted {self.show(path)} (a scan of the file is clean; its backup is shredded)")
                self.done("redact", its)
            else:
                self.do_skip(its)

    def do_door(self, fs: list[dict]) -> None:
        by_key: dict[tuple, list[dict]] = {}
        for f in fs:
            by_key.setdefault((f["rule"], f["fp"]), []).append(f)
        for (rule, fp), its in by_key.items():
            self.say(f"  Key {rule} {fp}, in {self.show(its[0]['path'])}" +
                     (f" and {len(its) - 1} more place(s)" if len(its) > 1 else ""))
            if not self.door_one(rule, fp, its):
                self.do_skip(its)

    def door_one(self, rule: str, fp: str, its: list[dict]) -> bool:
        from common import doors
        name, host, test, header = DOOR_HINTS.get(rule, ("", "", "", "Authorization"))
        name = self.ask("  Door name (lower case, e.g. github; empty = skip this key):", name)
        if not name:
            return False
        host = self.ask("  The service's host name (https), e.g. api.example.com:", host)
        test = self.ask("  A read path that answers 200 with this key, e.g. /user:", test)
        header = self.ask("  The header that carries the key:", header)
        try:
            d = doors.generic(name, host, test, header)
            p = self.host.pipeline(lambda t: self.say("  " + t))
            p.check_add(d)
        except Exception as e:  # noqa: BLE001 - a refused door is one line, and the key is left in place
            self.say(f"  Door not made: {e}. The key is left where it is.")
            return False
        for t in p.plan(d):
            self.say("  " + t)
        if not self.yes("  Go ahead?", default=False):
            return False
        rc, value = self.host.as_user(["extract", its[0]["path"], fp])
        if rc or not value:
            self.say("  The key could not be read again from its file; the door was not made.")
            return False
        try:
            ok = p.add(d, value) == 0
        finally:
            value = b""
        if not ok:
            self.say("  The door was not made; the key is left where it is.")
            return False
        for path, at in self.by_file(its).items():
            if self.file_step("redact", path, [fp]):
                self.say(f"  redacted {self.show(path)}: the key now lives behind door {name}")
                self.done("door", at)
            else:
                self.do_skip(at)
        return True

    @staticmethod
    def by_file(fs: list[dict]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for f in fs:
            out.setdefault(f["path"], []).append(f)
        return out

    def summary(self, found: int, allowed: int, errors: list[dict]) -> None:
        self.say("")
        self.say("Summary")
        for action in ("door", "delete", "redact", "allow"):
            if self.handled.get(action):
                self.say(f"  {WORDS[action]}: {self.handled[action]} place(s)")
        self.say(f"  already allowed: {allowed} place(s)")
        left_keys = {(f["rule"], f["fp"]) for f in self.left}
        if self.left:
            self.say(f"Left: {len(left_keys)} key(s) in {len({f['path'] for f in self.left})} place(s):")
            for f in self.left[:SHOW]:
                self.say(self.line(f))
            if len(self.left) > SHOW:
                self.say(f"  ... and {len(self.left) - SHOW} more")
        else:
            self.say("Left: nothing.")
        if errors:
            self.say(f"Not scanned: {len(errors)} place(s) the scan could not read:")
            for e in errors[:SHOW]:
                self.say(f"  {self.show(e['path'])}: {e['why']}")
        rec = {"at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "found": found,
               "allowed": allowed, "handled": sum(self.handled.values()), "left": len(self.left),
               "not_scanned": len(errors)}
        write_root_file(self.marker, json.dumps(rec) + "\n")
        self.say("Run the sweep again any time; the weekly key sweep uses the same allowlist.")


def write_root_bin(path: str, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".gitleaks-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o755)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def pending(s) -> bool:
    """True until the sweep has run once on this host (the reminders of doctor and Trailcam)."""
    return not os.path.exists(os.path.join(s.etc, "key-sweep.swept"))


REMINDER = "not run yet: it finds the keys your agent can read and asks what to do with each group"


def offer(s, lib: str, inp=sys.stdin, out=sys.stdout, command: str = "sudo tools/item17 sweep") -> int:
    """After an install: run the sweep now, or later (the reminders keep asking until it has run once)."""
    out.write("\nItem 17 is installed. Last step: the secret sweep. It looks for keys in the files your user can "
              "read\n(never showing one) and asks, group by group, what to do with them.\n"
              "Run it now? [Y/later] ")
    out.flush()
    if inp.readline().strip().lower() not in ("", "y", "yes", "now"):
        out.write(f"Later, then. Run it any time with: {command}\n"
                  "Until it has run once, doctor reminds you.\n")
        return 0
    return main([], s=s, lib=lib, inp=inp, out=out)


def main(argv=None, *, s=None, lib=None, inp=sys.stdin, out=sys.stdout) -> int:
    from common import config
    ap = argparse.ArgumentParser(description="The secret sweep with the user (root, on a terminal)")
    ap.add_argument("--config", help="key-sweep.toml (default: /etc/<prefix>/key-sweep.toml)")
    a = ap.parse_args(argv)
    if os.geteuid():
        print("the sweep runs as root (sudo): it reads as your user, writes the allowlist and seals doors",
              file=sys.stderr)
        return 1
    if not inp.isatty():
        print("the sweep asks questions: run it on a terminal", file=sys.stderr)
        return 1
    s = s or config.site()
    with config.using(s):
        fd = os.open("/root", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("another Item 17 change is running; try again when it is done", file=sys.stderr)
                return 1
            cfg = a.config or os.path.join(s.etc, "key-sweep.toml")
            return Sweep(s, cfg, Live(s, cfg, lib or s.fw_lib), inp, out).run()
        finally:
            os.close(fd)
