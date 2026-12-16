#!/usr/bin/python3 -I
"""Run an Item 17 agent class or probe it with --test."""
import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from item17_client import claude, env_name, gw  # noqa: E402

BRIEF_LIMIT = 64 * 1024
REPORT_LIMIT = 1024 * 1024
OUTPUT_LIMIT = 4 * 1024 * 1024
TERM_GRACE = 10
TEST_LIMIT = 120
TEST_PROMPT = "Reply with the single word OK"
FOOTER = ("\n\nWrite your report as Markdown to ./REPORT.md in the working folder. "
          "Your last message is the notification text (at most 3000 characters). "
          f"The gateway is at ${env_name('GW')}; every network call goes through it.")


def limited_text(file, limit):
    data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file exceeds its size limit")
    return data.decode("utf-8")


def read_file(path, limit, *, dir_fd=None, follow=False):
    # Opening nonblocking avoids hanging on a FIFO left by the engine. Check the descriptor, not the path.
    flags = os.O_RDONLY | os.O_NONBLOCK | (0 if follow else os.O_NOFOLLOW)
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("not a regular file")
        return limited_text(f, limit)


def signal_group(pid, sig):
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass


def run_process(argv, *, env, work, prompt, stdout, stderr, limit):
    with subprocess.Popen(argv, env=env, cwd=work, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
                          start_new_session=True) as proc:
        try:
            proc.communicate(prompt.encode("utf-8"), timeout=limit)
        except subprocess.TimeoutExpired:
            signal_group(proc.pid, signal.SIGTERM)
            # Keep the leader unreaped until after SIGKILL, even if it exits before its children.
            time.sleep(TERM_GRACE)
            signal_group(proc.pid, signal.SIGKILL)
            proc.wait()
            return "timeout"
        return "failed" if proc.returncode else "success"


def engine_result(engine, run, environ, brief, limit, test, invoke):
    home, work = run / "home", run / "work"
    model = environ.get(env_name("AGENT_MODEL"), "")
    gateway = environ[gw.ENV]
    binary = Path(environ[env_name(f"{engine.upper()}_BIN")])
    if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("engine binary must be executable")
    if engine == "claude":
        settings = Path(environ[claude.SETTINGS_ENV])
        if not settings.is_absolute() or not settings.is_file() or not os.access(settings, os.R_OK):
            raise ValueError("Claude settings must be readable")
        env = claude.child_env(home, environ, claude.read_token(environ))
        Path(env["CLAUDE_CONFIG_DIR"]).mkdir(mode=0o700)
        argv = [binary, "-p", "--output-format", "json", "--tools", "" if test else "Bash,Read,Edit,Write,Glob,Grep",
                "--strict-mcp-config", "--setting-sources", "project", "--settings", settings,
                "--no-session-persistence"]
        if model:
            argv += ["--model", model]
    else:
        env = {"HOME": home, "CODEX_HOME": home, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
               "OPENAI_BASE_URL": gateway.rstrip("/") + "/openai", "OPENAI_API_KEY": "gateway"}
        last = run / "last.txt"
        argv = [binary, "exec", "--skip-git-repo-check", "--sandbox", "danger-full-access", "--cd", work,
                "--output-last-message", last]
        if model:
            argv += ["-m", model]
        if test:
            argv += ["--disable", "shell_tool", "--disable", "unified_exec", "-c", 'web_search="disabled"']
        argv.append("-")
    env[gw.ENV] = gateway
    with (run / "stdout").open("w+b") as stdout, (run / "stderr").open("wb") as stderr:
        status = invoke(argv, env=env, work=work, prompt=TEST_PROMPT if test else brief + FOOTER,
                        stdout=stdout, stderr=stderr, limit=TEST_LIMIT if test else limit)
        if status != "success":
            return status, ""
        if engine == "codex":
            return status, read_file(last, OUTPUT_LIMIT)
        return status, claude_result(stdout, "result", str)


def claude_result(stdout, key, value_type):
    """Read a successful headless Claude result, including structured output when requested."""
    stdout.seek(0)
    try:
        result = json.loads(limited_text(stdout, OUTPUT_LIMIT))
    except RecursionError:
        raise ValueError("Claude result exceeds JSON nesting limit") from None
    if (not isinstance(result, dict) or result.get("type") != "result" or result.get("subtype") != "success"
            or result.get("is_error") or not isinstance(result.get(key), value_type)):
        raise ValueError("no successful Claude result")
    return result[key]


def report_body(work, status, text):
    try:
        fd = os.open(work, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            return read_file("REPORT.md", REPORT_LIMIT, dir_fd=fd)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return f"Agent job {status}.\n" + (f"\n{text}\n" if text else "")


def publish(path, header, body):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".agent-", delete=False, mode="w",
                                         encoding="utf-8") as f:
            temp = f.name
            f.write(header)
            f.write(body)
            os.fchmod(f.fileno(), 0o640)
        os.replace(temp, path)
        temp = None
    finally:
        if temp is not None:
            os.unlink(temp)


def run_job(environ, *, test, invoke, now, monotonic, send):
    def required(suffix):
        value = environ[env_name(suffix)]
        if not value:
            raise ValueError("empty agent job setting")
        return value

    engine = required("AGENT_ENGINE")
    if engine not in ("claude", "codex"):
        raise ValueError("unknown agent engine")
    cls = required("CLASS")
    limit = int(required("AGENT_TIME_LIMIT"))
    brief_path = Path(required("AGENT_BRIEF"))
    pub = Path(required("PUB_DIR"))
    state = Path(environ["STATE_DIRECTORY"])
    gateway = urlsplit(required("GW"))
    if gateway.scheme != "http" or gateway.hostname not in ("127.0.0.1", "localhost") or not gateway.port:
        raise ValueError("expected a loopback gateway URL")
    if limit < 60 or not all(p.is_absolute() for p in (state, pub, brief_path)):
        raise ValueError("invalid agent job settings")

    start, tick = now(), monotonic()
    runs = state / "run"
    runs.mkdir(mode=0o700, exist_ok=True)
    run = runs / start.strftime("%Y%m%dT%H%M%S.%fZ")
    run.mkdir(mode=0o700)
    try:
        (run / "home").mkdir(mode=0o700)
        (run / "work").mkdir(mode=0o700)
        try:
            brief = read_file(brief_path, BRIEF_LIMIT, follow=True)
            status, text = engine_result(engine, run, environ, brief, limit, test, invoke)
        except (KeyError, OSError, ValueError, claude.TokenMissing):
            status, text = "failed", ""
        if test:
            return "success" if status == "success" and text.strip().rstrip(".!").upper() == "OK" else "failed"

        elapsed = int(monotonic() - tick)
        header = f"# {cls} | {engine} | {start.isoformat(timespec='seconds')} | {elapsed}s | {status}\n\n"
        report = pub / (start.strftime("%Y-%m-%d-%H%M") + ".md")
        body = report_body(run / "work", status, text)
        publish(report, header, body)
        publish(pub / "latest.md", header, body)
        if environ.get(env_name("AGENT_NOTIFY")) == "1":
            message = (text[:3500] if status == "success" else
                       f"{cls}: agent job {status} after {elapsed // 60} min; report {report}")
            try:
                send(message)
            except (gw.Refused, OSError, RuntimeError, ValueError, http.client.HTTPException):
                print("agent-job: notification failed", file=sys.stderr)
                return "failed"
        return status
    finally:
        shutil.rmtree(run)


def _exec_hermes(environ, test):
    binary = Path(environ[env_name("AGENT_HERMES_PYTHON")])
    # The manifest names an installed environment, never a job-writable Python or venv.
    if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("Hermes Python is not executable")
    for path in (binary, *binary.parents, binary.resolve(), *binary.resolve().parents):
        mode = path.lstat()
        if mode.st_uid != 0 or (not stat.S_ISLNK(mode.st_mode) and mode.st_mode & 0o022):
            raise ValueError("Hermes Python must be root-owned")
        if path.is_symlink():
            for ancestor in (path.resolve(), *path.resolve().parents):
                info = ancestor.stat()
                if info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError("Hermes Python symlink must target root-owned code")
    command = [binary, "-I", Path(__file__).resolve().with_name("hermes_job.py")]
    if test:
        command.append("--test")
    env = {k: v for k, v in environ.items() if k.startswith(env_name("AGENT_"))}
    for key in ("STATE_DIRECTORY", env_name("CLASS"), env_name("GW"), env_name("HEARTBEAT")):
        env[key] = environ[key]
    os.execve(binary, command, env)


def main(argv=None, *, environ=None, invoke=run_process, now=lambda: datetime.now(timezone.utc),
         monotonic=time.monotonic, send=gw.telegram_send):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    if environ.get(env_name("AGENT_ENGINE")) == "hermes":
        try:
            _exec_hermes(environ, args.test)
        except (KeyError, OSError, ValueError):
            print("agent-job: Hermes Python installation or unit settings invalid", file=sys.stderr)
            return 1
    try:
        status = run_job(environ, test=args.test, invoke=invoke, now=now, monotonic=monotonic, send=send)
    except (KeyError, OSError, ValueError):
        status = "failed"
    if args.test:
        print("agent-job test: ok" if status == "success" else "agent-job test: failed")
    elif status != "success":
        print(f"agent-job: {status}", file=sys.stderr)
    return 0 if status == "success" else 1


if __name__ == "__main__":
    sys.exit(main())
