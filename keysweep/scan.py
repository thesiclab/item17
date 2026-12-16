#!/usr/bin/python3 -I
"""Key sweep, the scan: gitleaks over everything the operator's user can read, run AS that user.

Run by <prefix>-key-sweep-scan.service (keysweep/units.py): a root-written system unit with User= the operator, so
systemd gives it the operator's uid, primary gid and every supplementary group of the group database, and nothing
more: no capabilities, no network (PrivateNetwork=yes), the whole file system read-only (ProtectSystem=strict,
ProtectHome=read-only). What it finds is exactly what the operator's session could read and use.

  scan.py --config /etc/<prefix>/key-sweep.toml          the sweep
  scan.py --config /etc/<prefix>/key-sweep.toml --test   TEST: the checks below plus one scan of a generated key

Every run first checks its own position and stops when one fails: the uid, gid and groups are the operator's, the
only network interface is lo, and the operator's home and /tmp refuse a write. Then gitleaks `dir` over each root
(the config's roots and paths, plus the operator's home) and gitleaks `git` (all refs) over each repository found
there, minus the config's excludes. Output, on stdout (the unit points it at a root-owned file the operator cannot
write), one JSON object per line:

  {"kind": "finding", "source": "dir"|"git", "path", "line", "rule", "fp", ["commit"], ["allowed": reason]}
  {"kind": "error", "source", "path", "why"}
  {"kind": "check", "check", "ok", "detail"}
  {"kind": "done", ...counts...}             last line; missing = the scan did not finish

A secret value never leaves this process: "fp" is its first 4 characters and a sha256 prefix. gitleaks' report comes
back over a pipe, is parsed in memory and dropped.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime
import errno
import fnmatch
import grp
import hashlib
import json
import os
import pwd
import re
import socket
import subprocess
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import config, paths, root_files  # noqa: E402

REASON_MIN = 20
DEFAULTS = {
    "user": "operator",
    "gitleaks": "/usr/local/bin/gitleaks",
    "roots": ["/home", "/srv", "/tmp", "/var/tmp"],
    "paths": [],
    "schedule": ["Sun *-*-* 08:00:00"],
    "max_file_mb": 10,
    "git_history": True,
    "git_jobs": 4,
    "exclude": [],
    "allow": [],
}
ALLOW_MATCH_KEYS = ("path", "rule", "fingerprint")


class ConfigError(Exception):
    pass


# ---------------------------------------------------------------- config
def _abs(p: str, home: str, where: str) -> str:
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    if not p.startswith("/") or "\0" in p:
        raise ConfigError(f"{where}: {p!r} must be an absolute path (or start with ~)")
    return os.path.normpath(p) if "*" not in p else p


def load_config(path: str, *, trusted: bool = False) -> dict:
    """Validate the scan settings; a privileged consumer can require a root-controlled file."""
    try:
        if trusted:
            with root_files.parent(path) as (directory, name), root_files.open_file(directory, name) as f:
                raw = tomllib.load(f)
        else:
            with open(path, "rb") as f:
                raw = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"{path}: {e}") from None
    unknown = sorted(set(raw) - set(DEFAULTS))
    if unknown:
        raise ConfigError(f"{path}: unknown keys {unknown}")
    c = {**DEFAULTS, **raw}
    for k in ("user", "gitleaks"):
        if not isinstance(c[k], str) or not c[k]:
            raise ConfigError(f"{k}: must be a non-empty string")
    for k in ("roots", "paths", "schedule"):
        if not isinstance(c[k], list) or not all(isinstance(x, str) and x and "\n" not in x for x in c[k]):
            raise ConfigError(f"{k}: must be a list of strings")
    if not c["schedule"]:
        raise ConfigError("schedule: at least one OnCalendar= line")
    for k in ("exclude", "allow"):
        if not isinstance(c[k], list):
            raise ConfigError(f"{k}: must be a list of tables ([[{k}]])")
    for k in ("max_file_mb", "git_jobs"):
        if not isinstance(c[k], int) or isinstance(c[k], bool) or not 1 <= c[k] <= 1000:
            raise ConfigError(f"{k}: must be an integer 1-1000")
    if not isinstance(c["git_history"], bool):
        raise ConfigError("git_history: must be true or false")
    try:
        home = pwd.getpwnam(c["user"]).pw_dir
    except KeyError:
        raise ConfigError(f"user: no such user {c['user']!r}") from None
    c["home"] = home
    c["gitleaks"] = _abs(c["gitleaks"], home, "gitleaks")
    c["roots"] = [_abs(p, home, "roots") for p in c["roots"]]
    c["paths"] = [_abs(p, home, "paths") for p in c["paths"]]
    excl = []
    for i, e in enumerate(c["exclude"]):
        w = f"exclude[{i}]"
        if not isinstance(e, dict) or set(e) != {"path", "reason"} or not isinstance(e["path"], str):
            raise ConfigError(f"{w}: needs exactly path and reason")
        _reason(e["reason"], w)
        excl.append({"path": _abs(e["path"], home, w), "reason": e["reason"]})
    c["exclude"] = excl
    allow = []
    for i, e in enumerate(c["allow"]):
        w = f"allow[{i}]"
        if not isinstance(e, dict) or set(e) - {*ALLOW_MATCH_KEYS, "reason"} or not {"path", "fingerprint"} & set(e):
            raise ConfigError(f"{w}: keys path, rule, fingerprint, reason; path or fingerprint required")
        _reason(e.get("reason"), w)
        a = {k: e[k] for k in ALLOW_MATCH_KEYS if k in e}
        if not all(isinstance(v, str) and v for v in a.values()):
            raise ConfigError(f"{w}: path, rule and fingerprint are non-empty strings")
        if "path" in a:
            a["path"] = _abs(a["path"], home, w)
        a["reason"] = e["reason"]
        allow.append(a)
    c["allow"] = allow
    return c


def _reason(r, where: str) -> None:
    if not isinstance(r, str) or len(r.strip()) < REASON_MIN:
        raise ConfigError(f"{where}: reason must say why, at least {REASON_MIN} characters")


def under(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/") or "/"
    return path == prefix or path.startswith(prefix if prefix == "/" else prefix + "/")


def scan_roots(c: dict) -> list[str]:
    """roots + paths + the operator's home, without one nested in another and without excluded ones."""
    out: list[str] = []
    for r in sorted(set(c["roots"] + c["paths"] + [c["home"]]), key=len):
        if any(under(r, o) for o in out) or any(under(r, e["path"]) for e in c["exclude"]):
            continue
        out.append(r)
    return out


# ---------------------------------------------------------------- findings
def fingerprint(secret: str) -> str:
    """First 4 characters and a sha256 prefix: enough to match a finding across runs and places, never the value.
    A value shorter than 16 characters shows no characters at all (4 of them would be too much of it)."""
    head = secret[:4] if len(secret) >= 16 else ""
    return head + "…" + hashlib.sha256(secret.encode("utf-8", "surrogateescape")).hexdigest()[:12]


def allowed(f: dict, allow: list[dict]) -> str | None:
    """The reason of the first allow entry that matches every key it names (path: equal, under, or fnmatch)."""
    for a in allow:
        if "path" in a and not (under(f["path"], a["path"]) or fnmatch.fnmatchcase(f["path"], a["path"])):
            continue
        if "rule" in a and a["rule"] != f["rule"]:
            continue
        if "fingerprint" in a and a["fingerprint"] != f["fp"]:
            continue
        return a["reason"]
    return None


def gitleaks_config(excludes: list[dict]) -> str:
    """The default rules, plus the excludes and git's object store (history is the git scan's; .git/config and the
    rest of .git are files like any other) as path allowlists."""
    paths = [f"^{re.escape(e['path'].rstrip('/'))}(/|$)" for e in excludes] + [r"(^|/)\.git/objects(/|$)"]
    body = ", ".join(json.dumps(p) for p in paths)   # a JSON string is a valid TOML basic string
    return ("[extend]\nuseDefault = true\n\n[[allowlists]]\ndescription = \"key-sweep excludes\"\n"
            f"paths = [{body}]\n")


def records(report: list, source: str, base: str, allow: list[dict], excludes: list[dict] = ()):
    """One line per finding. History findings under an excluded path are dropped like the files there; a value that
    also appears in its own path (a file named after the key) is masked there."""
    for r in report:
        secret = r.get("Secret") or r.get("Match") or ""
        path = r.get("File") or ""
        if source == "git":
            path = os.path.join(base, path)
        if any(under(path, e["path"]) for e in excludes):
            continue
        if len(secret) >= 8:
            path = path.replace(secret, "[value]")
        f = {"kind": "finding", "source": source, "path": path, "line": r.get("StartLine") or 0,
             "rule": r.get("RuleID") or "unknown", "fp": fingerprint(secret)}
        if source == "git":
            f["commit"] = (r.get("Commit") or "")[:12]
        why = allowed(f, allow)
        if why:
            f["allowed"] = why
        yield f


def gitleaks(c: dict, mode: str, target: str, stdin: bytes | None = None) -> tuple[list, str | None]:
    """One gitleaks run; its JSON report comes back on a pipe. Returns (report, error or None)."""
    argv = [c["gitleaks"], mode] + ([target] if target else []) + [
        "--no-banner", "--log-level", "error", "--exit-code", "0", "--ignore-gitleaks-allow",
        "--max-target-megabytes", str(c["max_file_mb"]), "-f", "json", "-r", "-"]
    if mode == "git":
        argv.insert(3, "--log-opts=--all")
    env = {"PATH": "/usr/bin:/bin", "HOME": c["home"], "LANG": "C.UTF-8",
           "GITLEAKS_CONFIG_TOML": gitleaks_config(c["exclude"]),
           # no safe.directory override: git refuses a repository another user owns, whose config could run a
           # helper as the operator. Its files are still swept by the dir scan; its history is "not scanned".
           }
    try:
        p = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, cwd="/", env=env, check=False)
    except OSError as e:
        return [], f"cannot run gitleaks: {e.strerror}"
    if p.returncode != 0:
        return [], f"gitleaks exit {p.returncode}"
    try:
        report = json.loads(p.stdout or b"[]")
    except ValueError:
        return [], "gitleaks report is not JSON"
    return (report if isinstance(report, list) else []), None


def find_repos(roots: list[str], excludes: list[dict]) -> list[str]:
    """Folders holding a .git folder (worktrees, whose .git is a file, share their main repository's history)."""
    repos = []
    for root in roots:
        for dp, dirs, _files in os.walk(root):
            if ".git" in dirs:
                repos.append(dp)
                dirs.remove(".git")
            dirs[:] = [d for d in dirs if not any(under(os.path.join(dp, d), e["path"]) for e in excludes)]
    return sorted(set(repos))


# ---------------------------------------------------------------- checks
def checks(c: dict) -> list[dict]:
    """The scan's own position: the operator's identity exactly, no network, nothing writable."""
    out = []
    pw = pwd.getpwnam(c["user"])
    want = set(os.getgrouplist(c["user"], pw.pw_gid))
    have = set(os.getgroups()) | {os.getgid()}
    names = sorted(grp.getgrgid(g).gr_name for g in want if _group_exists(g))
    out.append({"check": "identity", "ok": os.getuid() == pw.pw_uid and os.getgid() == pw.pw_gid and have == want,
                "detail": f"uid {os.getuid()} gid {os.getgid()} groups {sorted(have)} (want {c['user']}: {names})"})
    ifs = sorted(n for _i, n in socket.if_nameindex())
    out.append({"check": "no-network", "ok": ifs == ["lo"], "detail": f"interfaces {ifs}"})
    for d in (c["home"], "/tmp"):
        probe = os.path.join(d, f".key-sweep-write-probe-{os.getpid()}")
        try:
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError as e:
            out.append({"check": f"read-only {d}", "ok": e.errno == errno.EROFS,
                        "detail": os.strerror(e.errno)})
        else:
            os.close(fd)
            os.unlink(probe)
            out.append({"check": f"read-only {d}", "ok": False, "detail": "a write succeeded"})
    return out


def _group_exists(g: int) -> bool:
    try:
        grp.getgrgid(g)
        return True
    except KeyError:
        return False


def test_key(seed: str = "key-sweep self test") -> tuple[bytes, str]:
    """A throwaway private-key block made at run time (never a real key), and the rule gitleaks must name."""
    body = b""
    h = seed.encode()
    while len(body) < 256:
        h = hashlib.sha256(h).digest()
        body += h
    lines = base64.b64encode(body).decode()
    text = "-----BEGIN " + "PRIVATE KEY-----\n" + "\n".join(lines[i:i + 64] for i in range(0, len(lines), 64)) + \
        "\n-----END " + "PRIVATE KEY-----\n"
    return text.encode(), "private-key"


# ---------------------------------------------------------------- main
def emit(out, obj: dict) -> None:
    out.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def version(c: dict) -> str:
    try:
        return subprocess.run([c["gitleaks"], "version"], stdout=subprocess.PIPE, text=True, check=False,
                              env={"PATH": "/usr/bin:/bin"}).stdout.strip() or "unknown"
    except OSError:
        return "missing"


def run(c: dict, test: bool, out) -> int:
    started = now()
    n = {"findings": 0, "allowed": 0, "errors": 0}
    ok = True
    for ch in checks(c):
        emit(out, {"kind": "check", **ch})
        ok = ok and ch["ok"]
    if not ok:
        emit(out, {"kind": "error", "source": "check", "path": "", "why": "a position check failed; nothing scanned"})
        return 1
    done = {"kind": "done", "test": test, "started": started, "user": c["user"], "gitleaks": version(c)}
    if test:
        key, rule = test_key()
        report, err = gitleaks(c, "stdin", "", stdin=key)
        found = any(r.get("RuleID") == rule for r in report)
        emit(out, {"kind": "check", "check": "scanner", "ok": found and not err,
                   "detail": err or f"{len(report)} finding(s) in the generated key; {rule}: {found}"})
        emit(out, {**done, "finished": now(), "roots": [], "repos": 0, **n})
        return 0 if found and not err else 1

    def put(source: str, base: str, report: list, err: str | None) -> None:
        if err:
            n["errors"] += 1
            emit(out, {"kind": "error", "source": source, "path": base, "why": err})
        for f in records(report, source, base, c["allow"], c["exclude"]):
            n["findings"] += 1
            n["allowed"] += "allowed" in f
            emit(out, f)

    roots = scan_roots(c)
    for root in roots:
        if not os.path.exists(root):
            put("dir", root, [], "missing")
            continue
        put("dir", root, *gitleaks(c, "dir", root))
    repos = find_repos(roots, c["exclude"]) if c["git_history"] else []
    with concurrent.futures.ThreadPoolExecutor(max_workers=c["git_jobs"]) as pool:
        for repo, res in zip(repos, pool.map(lambda r: gitleaks(c, "git", r), repos)):
            put("git", repo, *res)
    emit(out, {**done, "finished": now(), "roots": roots, "repos": len(repos), **n})
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Key sweep scan (run as the operator's user, read-only, no network)")
    ap.add_argument("--site", help="site.toml used for the default config path")
    ap.add_argument("--config", help="key-sweep.toml (default: [paths] key_sweep_config)")
    ap.add_argument("--test", action="store_true", help="checks and one scan of a generated key; no sweep")
    a = ap.parse_args(argv)
    try:
        s = config.load(a.site) if a.site else None
        c = load_config(a.config if a.config is not None else paths.table(s)["KEY_SWEEP_CONFIG"])
    except (ConfigError, config.SiteError) as e:
        print(f"key-sweep: config: {e}", file=sys.stderr)
        return 2
    rc = run(c, a.test, sys.stdout)
    sys.stdout.flush()
    return rc


if __name__ == "__main__":
    sys.exit(main())
