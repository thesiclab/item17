"""Local, object-database-only Git commands for the job store's operator tools."""
from __future__ import annotations

import os
from pathlib import Path
import resource
import signal
import subprocess


OID = rb"[0-9a-f]{40}"


class GitError(Exception):
    pass


def repository(home: str, part: str | None = None) -> Path:
    jobs = Path(home) / "jobs"
    return (jobs / part if part else jobs) / ".git"


def _limits(bound):
    resource.setrlimit(resource.RLIMIT_FSIZE, (bound, bound))
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)


def _run(repo, args, limit, *, output, source=None, timeout):
    # The operator CLIs are single-threaded. A child-only file limit stops Git even if an object
    # or an expanded tree is enormous; it also avoids holding the batch in memory while staging it.
    bound = limit + 1
    try:
        result = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", f"--git-dir={repo}", *args],
            input=source, stdout=output, stderr=subprocess.DEVNULL, timeout=timeout, check=False,
            preexec_fn=lambda: _limits(bound),
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
                 "GIT_GRAFT_FILE": "/dev/null", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
        )
    except subprocess.TimeoutExpired:
        raise GitError(f"git {args[0]} timed out") from None
    if output.tell() > limit:
        raise GitError(f"git {args[0]} exceeded its output limit ({limit} bytes)")
    if result.returncode != 0:
        raise GitError(f"git {args[0]} failed (exit {result.returncode})")


def read(repo, *args, limit=4096, timeout=60) -> bytes:
    with os.fdopen(os.memfd_create("jobs-git", os.MFD_CLOEXEC), "w+b") as output:
        _run(repo, args, limit, output=output, timeout=timeout)
        output.seek(0)
        return output.read()


def batch(repo, names, output, limit) -> None:
    _run(repo, ("cat-file", "--batch"), limit, output=output, source=b"\n".join(names) + b"\n", timeout=300)
