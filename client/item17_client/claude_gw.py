#!/usr/bin/python3 -I
"""`claude` for an engine that builds the child's environment itself, under a Claude job class. Such an engine passes
only HOME, PATH, the off-switches and the token, so the gateway's address and the job settings cannot come from the
unit's environment: they are fixed here, the same values the generated unit sets for claude.py (stamped at install).

  ANTHROPIC_BASE_URL = http://127.0.0.1:<bridge port>/anthropic   the bridge in the class's own network namespace
  --settings <root-owned job-settings.json>                       hooks off, claude.ai connectors off, deny rules
  exec the pinned claude (the site's [claude] bin) with the engine's own arguments

It refuses (exit 78) when the pinned binary is missing, so a misconfigured engine never falls back to another
claude. Telemetry and error reporting are switched off too (they would try the internet and fail in the namespace).
"""
import os
import sys

if __package__ in (None, ""):   # run as a script: python3 -I <client>/item17_client/claude_gw.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from item17_client import _stamp  # noqa: E402

BIN = _stamp.CLAUDE_BIN
SETTINGS = f"{_stamp.FW_LIB}/install/claude/job-settings.json"
BASE_URL = f"http://127.0.0.1:{_stamp.BRIDGE_PORT}/anthropic"


def argv(args):
    return [BIN] + list(args) + ["--settings", SETTINGS]


def env(environ):
    e = dict(environ)
    e["ANTHROPIC_BASE_URL"] = BASE_URL
    e.setdefault("DISABLE_TELEMETRY", "1")
    e.setdefault("DISABLE_ERROR_REPORTING", "1")
    e.setdefault("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
    for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        e.pop(k, None)
    return e


def main(args=None):
    if not os.access(BIN, os.X_OK):
        sys.stderr.write("claude_gw: the pinned claude for jobs is missing\n")
        sys.exit(78)
    os.execve(BIN, argv(sys.argv[1:] if args is None else args), env(os.environ))


if __name__ == "__main__":
    main()
