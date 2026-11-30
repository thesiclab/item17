#!/usr/bin/python3 -I
"""Print the job class's Claude setup-token for an engine that runs its own token command, under a Claude job class.

It reads $CREDENTIALS_DIRECTORY/claude-token (the class's own root-sealed credential) and prints it on stdout for the
caller to capture, never anywhere else. Exit 1 with a fixed line on stderr when there is none; the line never holds a
value. Outside a class (no credential) it always fails: the operator's engines keep their own token command.
"""
import os
import sys

if __package__ in (None, ""):   # run as a script: python3 -I <client>/item17_client/claude_token.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from item17_client import claude  # noqa: E402


def main():
    try:
        sys.stdout.write(claude.read_token() + "\n")
    except claude.TokenMissing as e:
        sys.stderr.write(f"claude_token: {e}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
