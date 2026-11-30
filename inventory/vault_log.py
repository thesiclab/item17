#!/usr/bin/python3 -I
"""The vault-call logger: optional, OFF by default, names only.

Before an existing setup moves into job classes, it helps to know which unit reads which vault item. This wrapper sits
in front of a vault CLI for a while, writes one line per call and then runs the real CLI unchanged:

    time<TAB>tool<TAB>unit<TAB>parent command<TAB>item

`unit` is the systemd unit (or scope) the call came from, read from /proc/self/cgroup. `item` holds only what is
known to be a name, by POSITION, never by how an argument looks: for a CLI in the table below (TOOLS) the matched
subcommand words and the arguments at that subcommand's item positions; for any other CLI a leading run of up to two
known subcommand words (VERBS). Every other argument is logged as <arg>, so a password passed on the command line
(`bw unlock <password>`) is never written, however name-like it is. With ITEM17_VAULT_ARGS set (for example "2,3")
exactly those argument positions are logged instead (the operator's own choice for a CLI the table does not know).
No value, no stdin and no output of the CLI is ever seen: the wrapper execs the real CLI, which talks to the terminal
or the caller directly.

Nothing installs it. To switch it on for one CLI (the operator's own choice, undone by deleting the link):

    mkdir -p ~/.local/lib/item17-vault-log
    ln -s <framework>/inventory/vault_log.py ~/.local/lib/item17-vault-log/<cli>     # e.g. op, bw, pass
    # put ~/.local/lib/item17-vault-log first on PATH for the units and shells to watch, or set
    # ITEM17_VAULT_REAL=/usr/bin/<cli> when the real CLI is not the next <cli> on PATH

The log is ${ITEM17_VAULT_LOG:-~/.local/state/item17/secret-calls.tsv} (0600, its folder 0700). `item17 inventory
--secret-log <log>` reads it. A logging failure never blocks the call: the real CLI always runs.
"""

from __future__ import annotations

import os
import re
import sys
import time

NAME_RE = re.compile(r"^[A-Za-z0-9._/:@ +-]{1,120}$")
TOKENISH_RE = re.compile(r"[A-Za-z0-9+/_=-]{32,}")


def safe(arg: str) -> str:
    """A second guard on an argument already chosen by position: nothing with "=", a tab or a token-like run."""
    if "=" in arg or not NAME_RE.fullmatch(arg) or TOKENISH_RE.search(arg) or "\t" in arg:
        return "<arg>"
    return arg


# Subcommand words a vault CLI uses; only ever logged as the leading words of a call.
VERBS = frozenset({"read", "get", "item", "items", "show", "inject", "run", "list", "ls", "unlock", "lock", "login",
                   "logout", "kv", "lookup", "view", "vault", "status", "sync", "whoami", "create", "edit", "delete",
                   "otp", "password", "username", "notes", "totp", "field", "secret", "search", "find"})

# Per CLI: (the subcommand words, the 1-based positions in argv[1:] that hold an item NAME). The first match wins; a
# subcommand with no positions logs its words and <arg> for the rest (unlock, login, create: their arguments can be
# secrets).
TOOLS: dict[str, tuple[tuple[tuple[str, ...], tuple[int, ...]], ...]] = {
    "op": ((("read",), (2,)), (("item", "get"), (3,)), (("item", "list"), ()), (("inject",), ()), (("run",), ())),
    "bw": ((("get", "item"), (3,)), (("get", "password"), (3,)), (("get", "username"), (3,)), (("get", "notes"), (3,)),
           (("get", "totp"), (3,)), (("list", "items"), ()), (("unlock",), ()), (("login",), ())),
    "pass": ((("show",), (2,)), (("otp",), (2,)), (("ls",), (2,)), (("find",), ())),
    "gopass": ((("show",), (2,)), (("ls",), ()), (("find",), ())),
    "vault": ((("kv", "get"), (3,)), (("read",), (2,)), (("login",), ())),
    "secret-tool": ((("lookup",), (2, 3, 4, 5)), (("search",), (2, 3)), (("store",), ())),
}


def item_of(argv: list[str], positions: str | None = None) -> str:
    args = argv[1:]
    if positions:
        try:
            idx = [int(x) for x in positions.split(",") if x.strip()]
        except ValueError:
            idx = []
        return " ".join(safe(args[i - 1]) for i in idx if 0 < i <= len(args))[:400]
    tool = os.path.basename(argv[0]) if argv else ""
    words, names = 0, ()
    for verbs, pos in TOOLS.get(tool, ()):
        if tuple(args[:len(verbs)]) == verbs:
            words, names = len(verbs), pos
            break
    else:
        if tool not in TOOLS:
            while words < min(2, len(args)) and args[words] in VERBS:
                words += 1
    out = [a if i < words else safe(a) if i + 1 in names else "<arg>" for i, a in enumerate(args)]
    return " ".join(out)[:400]


def unit_of(cgroup_text: str) -> str:
    for line in cgroup_text.splitlines():
        path = line.split(":", 2)[-1]
        parts = [p for p in path.split("/") if p]
        for p in reversed(parts):
            if p.endswith((".service", ".scope")):
                return p
    return "-"


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(4096)
    except OSError:
        return ""


def real_cli(argv0: str, environ: dict) -> str | None:
    real = environ.get("ITEM17_VAULT_REAL")
    if real:
        return real if os.access(real, os.X_OK) else None
    me = os.path.realpath(sys.argv[0] if argv0 is None else argv0)
    name = os.path.basename(argv0)
    here = os.path.realpath(os.path.dirname(os.path.abspath(argv0)))
    for d in environ.get("PATH", "/usr/bin:/bin").split(":"):
        if not d or os.path.realpath(d) == here:
            continue
        cand = os.path.join(d, name)
        if os.access(cand, os.X_OK) and os.path.realpath(cand) != me:
            return cand
    return None


def log_line(argv: list[str], environ: dict, now: float | None = None) -> str:
    tool = os.path.basename(argv[0])
    unit = unit_of(_read("/proc/self/cgroup"))
    parent = _read(f"/proc/{os.getppid()}/comm").strip() or "-"
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now if now is not None else time.time()))
    return "\t".join([ts, safe(tool), unit, safe(parent), item_of(argv, environ.get("ITEM17_VAULT_ARGS"))]) + "\n"


def write_log(line: str, environ: dict) -> None:
    path = environ.get("ITEM17_VAULT_LOG") or os.path.expanduser("~/.local/state/item17/secret-calls.tsv")
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)


def main() -> None:
    env = dict(os.environ)
    try:
        write_log(log_line(sys.argv, env), env)
    except Exception:  # noqa: BLE001 - the log never blocks the call
        pass
    real = real_cli(sys.argv[0], env)
    if not real:
        sys.stderr.write(f"vault_log: the real {os.path.basename(sys.argv[0])} was not found (set ITEM17_VAULT_REAL)\n")
        sys.exit(127)
    os.execv(real, [real] + sys.argv[1:])


if __name__ == "__main__":
    main()
