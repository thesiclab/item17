#!/usr/bin/env python3
"""The session hook (docs/approve.md): the guard every tool call of the agent's session passes through.

Trailcam's Item 17 extension runs it for each tool call (its `guard` setting); a Claude Code site can run it from its
managed settings file's hooks block. It is a tripwire, not a door: it never parks (the approval socket admits
listed door uids only, and this hook runs as the session's own uid); it denies a call with the way forward in the
reason, and making the same call again after the window opens is a fresh call, not a retry.

Order of things:

1. uid gate, the FIRST logic: the Sas Mode session (the agent in one of its session scopes) or os.getuid() against
   agent_uid in the root-owned /etc/<prefix>/approve/session-gate.json. The operator account ([operator] user) is
   still gated if the file is missing or malformed. Job classes and other logins exit 0 without reading tool input.
2. stdin, at most INPUT_MAX bytes, one JSON object: tool_name, tool_input.
3. a Sas Mode session refuses only what would outlive the hour: scheduled tasks and background root commands. Sas
   Mode only adds, so agents start as they do with it off. All other calls use the same fixed row mapping
   below; everything else is not this hook's business.
4. tiers_decide.decide over /etc/<prefix>/approve/tiers.json, with the window from
   /var/lib/<prefix>-approve/gate/window.json closed by lockup.json beside it (at >= opened, or the marker
   unreadable). The tier list unreadable: every row counts as Touch. run -> no output; park -> a PreToolUse deny
   decision whose reason shows the way.
5. one journal line per deny through logger -t <prefix>-session-gate (row, tool, decision), never an argument: the
   input can hold file contents.

`session_gate.py --rules` prints what Sas Mode adds, allows and blocks as one JSON object (Trailcam's access map
reads it); it reads no tool input and decides nothing.

Standard library plus the framework's own modules from FW_ROOT, the folder this file is installed in: run it as
/usr/bin/python3 -I -S, so no module path and no site-packages arrive from the environment. Nothing here reads an
environment variable for a path or a decision (the session owns its environment): the site config is the one the
framework's SITE file names. It must stay under 200 ms cold: it runs on every shell call.

Shapes this hook assumes:

- PreToolUse deny: {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
  "permissionDecisionReason": ...}} on stdout, exit 0.
- SendMessage's `to` is an ID or name; the payload does not attest membership, so every recipient gates at
  cross-session-send. Never infer trust from spelling. Trailcam sends the same message as a Write whose
  tool_input.path is agent://<id> (no file target): it gates at cross-session-send too.
- Trailcam's Bash starts a supervised long-lived service when tool_input.name is set: in a Sas Mode session that
  counts as background, like run_in_background.
- A file path is taken from tool_input file_path, notebook_path or path, relative to the event's cwd, with ~ as the
  account's home from the password database.
- RemoteTrigger's action field is `action`. The read words (list, get, list_runs, get_run_log) are Free; every other
  word (or a missing or new one) gates at cloud-schedule.
- Agent tool_input.isolation is "worktree" | "remote"; remote -> unknown-agent-remote.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import sys
import time

FW_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
# Set from the site config by _configure() (tests set them directly).
UID_FILE = TIERS_FILE = WINDOW_FILE = LOCKUP_FILE = LOG_TAG = OPERATOR = SAS_ROOT_COMMAND = SAS_ROOT_SOCKET = None
OWNER_UID = 0                      # every state file is root's; tests run as their own uid
INPUT_MAX = 1024 * 1024            # the hook input cap
FILE_MAX = 1024 * 1024             # the state file cap (common/tiers.py FILE_MAX)
LOGGER = "/usr/bin/logger"

EDIT_ROW = "edit-settings-hooks"
CROSS_ROW = "cross-session-send"
HEADLESS_ROW = "headless-claude"
MCP_CONFIG_ROW = "claude-mcp-config"
CLOUD_ROW = "cloud-schedule"
UNKNOWN_AGENT_REMOTE = "unknown-agent-remote"

WINDOW_TEXT = ("{row} needs the approval window (closed). Ask the operator to open it (Ctrl+Alt+W or /window in "
               "Trailcam). Then make the call again.")
TOUCH_TEXT = "{row} is Touch. Ask the operator to approve it or to loosen the row (/approvals tiers)."

_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DURATION = re.compile(r"^[0-9]+(\.[0-9]+)?[smhd]?$")
_PRINT_FLAG = re.compile(r"^--print(=|$)")
_REDIRECT_TARGET = re.compile(r"(?:\d)?>>?\s*([^\s;|&<>]+)")
_SEGMENT_SPLIT = re.compile(r"\|\||&&|[|;\n]")
_SHELLS = ("bash", "sh", "zsh", "dash")
_WRAPPERS = ("env", "nice", "timeout", "nohup")
_SAS_SUBSTITUTION = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
_SAS_SHELL_BREAK = re.compile(r"[();|&<>\n]*[();|\n&][();|&<>\n]*")
_SAS_ASYNC = re.compile(r"(?<![&<>])&(?![&<>])")
# Sas Mode only adds: every call that works with it off works with it on, sub-agents included. It
# refuses only what would outlive the hour. One table for the deny texts and `--rules` (Trailcam's access map).
SAS_BLOCKS = {
    "sas_scope": ("scheduled tasks (CronCreate)", "a scheduled task would outlive the hour",
                  "Sas Mode: scheduled tasks are not allowed in this session."),
    "sas_background_root": ("root commands in background Bash or a named service",
                            "a background job would keep root after Sas Mode ends",
                            "Sas Mode: run root commands in the foreground, not in background Bash."),
}
SAS_ALLOWS = ("starting agents (Agent, Task), and every call that works with Sas Mode off",)
_MCP_SUB = ("add", "remove", "add-json")
_PLUGIN_SUB = ("install", "enable")

_RT_READS = frozenset("list get list_runs get_run_log".split())
_FILE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")


# --------------------------------------------------------------- the row table


def _mcp_unknown(server: str, tool: str) -> str:
    """An id the catalog never holds for a connector tool, so decide counts it Touch with not_in_catalog unless a
    site adds the row."""
    return ("mcp-unknown-" + server + "-" + re.sub("[^a-z0-9-]", "-", tool.lower()))[:64]


def _remote_trigger(ti: dict) -> list:
    action = ti.get("action")
    if isinstance(action, str) and action in _RT_READS:
        return []
    return [CLOUD_ROW]


def _send_message(ti: dict) -> list:
    # No trusted recipient-kind field in this payload; names and IDs are not proof.
    return [CROSS_ROW]


def _agent(ti: dict) -> list:
    if ti.get("isolation") == "remote":
        return [UNKNOWN_AGENT_REMOTE]
    return []


def _segments(cmd: str) -> list:
    return [s for s in _SEGMENT_SPLIT.split(cmd) if s.strip()]


def _split(text: str) -> list:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _skip_wrappers(tokens: list, i: int = 0) -> int:
    n = len(tokens)
    while i < n:
        t = tokens[i]
        if _ASSIGN.match(t):
            i += 1
            continue
        if (t := os.path.basename(t)) in _WRAPPERS:
            i += 1
            while i < n:
                u = tokens[i]
                if u == "-u" and t == "env" and i + 1 < n:
                    i += 2
                    continue
                if u.startswith("-"):
                    i += 2 if u in ("-n", "-s", "-k", "--signal") and i + 1 < n else 1
                    continue
                if t == "timeout" and _DURATION.fullmatch(u):
                    i += 1
                    continue
                break
            continue
        return i
    return i


def _command_tokens(segment: str) -> list:
    """The real command of one segment: env/nice/timeout and assignments unwrapped,
    then one bash -c layer unwrapped the same way."""
    tokens = _split(segment)
    if not tokens:
        return []
    i = _skip_wrappers(tokens)
    if i + 2 < len(tokens) and os.path.basename(tokens[i]) in _SHELLS and tokens[i + 1] == "-c":
        return _command_tokens(tokens[i + 2])
    return tokens[i:]


def _claude_flags(tokens: list) -> list:
    rows = []
    rest = tokens[1:]
    if any(u == "-p" or u == "--print" or _PRINT_FLAG.match(u)
           or (u.startswith("-p") and len(u) > 2 and u[2:].isalpha()) for u in rest):
        rows.append(HEADLESS_ROW)
    for k, u in enumerate(rest[:-1]):
        if u == "mcp" and rest[k + 1] in _MCP_SUB:
            rows.append(MCP_CONFIG_ROW)
        if u == "plugin" and rest[k + 1] in _PLUGIN_SUB:
            rows.append(MCP_CONFIG_ROW)
    return rows


def _unquote(word: str) -> str:
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


def _protected_at(p: str, home: str) -> bool:
    if p == os.path.join(home, ".claude.json"):
        return True
    if os.path.basename(p) == "CLAUDE.md":
        return True
    if p.startswith(os.path.join(home, ".claude", "settings")) and p.endswith(".json"):
        return True
    for sub in ("hooks", "scripts"):
        if p.startswith(os.path.join(home, ".claude", sub) + os.sep):
            return True
    return False


def _protected(path, home: str, cwd: str) -> bool:
    """The settings/hooks surface: ~/.claude/settings*.json, ~/.claude.json
    (its mcpServers), any CLAUDE.md, ~/.claude/hooks/ and ~/.claude/scripts/. `home` is the account's home from the
    password database (never $HOME); a relative path is taken from the tool's working directory `cwd`; both the
    named path and where it resolves to (symlinks followed) are checked, against the home and its resolved form."""
    if not isinstance(path, str) or not path:
        return False
    p = _unquote(path)
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    p = os.path.normpath(os.path.join(cwd, p))
    homes = {home, os.path.realpath(home)}
    return any(_protected_at(q, h) for q in (p, os.path.realpath(p)) for h in homes)


def _sed_in_place(flags) -> bool:
    return any(u == "--in-place" or (u.startswith("-i") and len(u) <= 8) for u in flags)


def _writer_hit(tokens: list, home: str, cwd: str) -> bool:
    for i, t in enumerate(tokens):
        base = os.path.basename(t)
        operands = [u for u in tokens[i + 1:] if not u.startswith("-")]
        if base == "tee" and any(_protected(u, home, cwd) for u in operands):
            return True
        if base in ("cp", "mv") and operands and _protected(operands[-1], home, cwd):
            return True
        if base == "sed" and _sed_in_place(tokens[i + 1:]) and any(_protected(u, home, cwd) for u in operands):
            return True
    return False


def _writes_settings(cmd: str, home: str, cwd: str) -> bool:
    for seg in _segments(cmd):
        for m in _REDIRECT_TARGET.finditer(seg):
            if _protected(m.group(1), home, cwd):
                return True
        toks = _split(seg)
        if _writer_hit(toks, home, cwd):
            return True
        if len(toks) >= 3 and os.path.basename(toks[0]) in _SHELLS and toks[1] == "-c":
            if _writes_settings(toks[2], home, cwd):
                return True
    return False


def _bash_rows(cmd: str, home: str, cwd: str) -> list:
    rows = []
    if _writes_settings(cmd, home, cwd):
        rows.append(EDIT_ROW)
    for seg in _segments(cmd):
        toks = _command_tokens(seg)
        if toks and os.path.basename(toks[0]) == "claude":
            rows.extend(_claude_flags(toks))
    seen, out = set(), []
    for r in rows:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def rows_for(tool: str, ti: dict, home: str, cwd: str) -> list:
    """The fixed table. No file is read (a path is only resolved) and no decision is made here. `home`: the
    account's home; `cwd`: the tool's working directory, for relative paths."""
    if tool.startswith("mcp__claude_ai_"):
        server, _, name = tool[len("mcp__claude_ai_"):].partition("__")
        return [_mcp_unknown("claude-ai-" + re.sub("[^a-z0-9-]", "-", server.lower()), name or tool)]
    if tool == "RemoteTrigger":
        return _remote_trigger(ti)
    if tool == "SendMessage":
        return _send_message(ti)
    if tool == "Write" and isinstance(ti.get("path"), str) and ti["path"].startswith("agent://"):
        return _send_message(ti)          # Trailcam: a Write to agent://<id> is a message to another agent
    if tool == "Agent":
        return _agent(ti)
    if tool == "Bash":
        cmd = ti.get("command")
        return _bash_rows(cmd, home, cwd) if isinstance(cmd, str) else []
    if tool in _FILE_TOOLS:
        for key in ("file_path", "notebook_path", "path"):
            if _protected(ti.get(key), home, cwd):
                return [EDIT_ROW]
    return []


# ------------------------------------------------------------------ the state reads (uid first)


_canon = None


def _canon_mod():
    global _canon
    if _canon is None:
        if FW_ROOT not in sys.path:
            sys.path.insert(0, FW_ROOT)
        from common import approve_canon as c
        _canon = c
    return _canon


def _framework():
    if FW_ROOT not in sys.path:
        sys.path.insert(0, FW_ROOT)
    from common import tiers as catalog
    from common import tiers_decide
    return catalog, tiers_decide


def _read_bytes(path: str) -> bytes:
    """The executor's checked read of one gate state file (adapt/approve_gate_exec.py
    read_gate_file): O_NOFOLLOW, regular, one link, OWNER_UID, mode 0644, size cap.
    Missing raises FileNotFoundError; every other defect raises."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != OWNER_UID or \
                stat.S_IMODE(st.st_mode) != 0o644 or st.st_size > FILE_MAX:
            raise ValueError(f"{os.path.basename(path)}: owner, mode or size")
        data = b""
        while len(data) <= FILE_MAX:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) > FILE_MAX:
        raise ValueError(f"{os.path.basename(path)}: size")
    return data


def _read_canon(path: str) -> dict:
    doc = _canon_mod().parse_canonical(_read_bytes(path))
    if not isinstance(doc, dict):
        raise ValueError(f"{os.path.basename(path)}: not a JSON object")
    return doc


def _agent_uid(path: str = None) -> int:
    """The enrolment file: canonical {"v":1,"agent_uid":<n>}. Parsed with the stdlib only: the
    uid gate reads only this file and the site config, so a non-agent uid reads nothing else."""
    doc = json.loads(_read_bytes(UID_FILE if path is None else path))
    if not isinstance(doc, dict) or set(doc) != {"v", "agent_uid"} or type(doc["v"]) is not int or \
            doc["v"] != 1 or type(doc["agent_uid"]) is not int or not 0 < doc["agent_uid"] < 2 ** 31:
        raise ValueError("session-gate.json: shape")
    return doc["agent_uid"]


def _lockup_at(now: int, path: str = None):
    """Gate._lockup_at: the last lock up's `at`, None with no lockup.json, and the
    decision's own clock when the marker is present but defective (fail closed)."""
    try:
        at = _read_canon(LOCKUP_FILE if path is None else path).get("at")
        if type(at) is int:
            return at
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        pass
    return now


def _window(now: int, path: str = None, lockup_path: str = None):
    """Gate._window: a live window no lock up has ended. None means closed."""
    try:
        w = _read_canon(WINDOW_FILE if path is None else path)
    except (OSError, ValueError):
        return None
    opened = w.get("opened")
    if type(opened) is not int or opened > now:
        return None
    at = _lockup_at(now, lockup_path)
    return w if at is None or opened > at else None


# --------------------------------------------------------------------------------- the decision


def _deny(tool: str, row: str, reason: str) -> int:
    if reason in SAS_BLOCKS:
        text = SAS_BLOCKS[reason][2]
    elif reason == "window_closed":
        text = WINDOW_TEXT.format(row=row)
    else:
        text = TOUCH_TEXT.format(row=row)
    sys.stdout.write(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": text}}) + "\n")
    _journal(row, tool, reason)
    return 0


def _journal(row: str, tool: str, reason: str) -> None:
    line = f"row={row} tool={tool[:128]} decision=deny reason={reason}"
    try:
        import subprocess
        subprocess.run([LOGGER, "-t", LOG_TAG or "session-gate", line], check=False, timeout=0.05,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):  # journaling must not delay or reverse a deny
        pass


def _sas_shell(command):
    """Look for visible launches, not a shell sandbox. Scripts can hide what they run."""
    pending = [command]
    background = root = False
    while pending:
        text = pending.pop()
        lexer = shlex.shlex(text, posix=True, punctuation_chars="();|&<>\n")
        lexer.whitespace = " \t\r"
        lexer.commenters = ""
        lexer.whitespace_split = True
        words = []
        try:
            tokens = list(lexer)
        except ValueError:
            continue  # Bash reports malformed shell input
        for token in (*tokens, ";"):
            if not _SAS_SHELL_BREAK.fullmatch(token) or token in ("&>", ">&", "<&", "&>>", ">>&"):
                words.append(token)
                for match in _SAS_SUBSTITUTION.finditer(token):
                    pending.append(match[1] or match[2] or "")
                continue
            background |= bool(_SAS_ASYNC.search(token))
            i = _skip_wrappers(words)
            while i < len(words) and os.path.basename(words[i]) in (
                    "bg", "exec", "command", "builtin", "if", "then", "elif", "else", "while", "until", "do", "!", "{"):
                background |= os.path.basename(words[i]) == "bg"
                i = _skip_wrappers(words, i + 1)
            if i < len(words):
                executable = os.path.basename(words[i])
                root |= executable == SAS_ROOT_COMMAND or (
                    executable not in ("echo", "printf", ":") and
                    any(SAS_ROOT_SOCKET in word for word in words[i + 1:]))
                if executable in _SHELLS and words[i + 1:i + 2] in (["-c"], ["-lc"]):
                    pending.extend(words[i + 2:i + 3])
            words.clear()
    return background, root


def _sas_dispatch_reason(tool, ti):
    if tool == "CronCreate":
        return "sas_scope"
    if tool == "Bash" and isinstance(ti.get("command"), str):
        background, root = _sas_shell(ti["command"])
        supervised = isinstance(ti.get("name"), str) and bool(ti["name"].strip())   # Trailcam: a named service
        if root and (background or ti.get("run_in_background") is True or supervised):
            return "sas_background_root"
    return None


def _is_sas_session() -> bool:
    """Sas Mode is live AND this process is the Sas Mode reader: the agent in one of its session scopes
    (sasmode.access.local_status, the same lease and scope check the read path uses). Off = never."""
    if not _is_agent_by_name():
        return False  # uid gate first: other accounts read nothing but the uid file
    try:
        if FW_ROOT not in sys.path:
            sys.path.insert(0, FW_ROOT)
        from sasmode.access import local_status
        return local_status() is not None
    except Exception:  # noqa: BLE001  unreadable status or import: Sas Mode not verified (the agent stays gated)
        return False


def _gate(*, sas_session=False) -> int:
    raw = sys.stdin.buffer.read(INPUT_MAX + 1)
    if len(raw) > INPUT_MAX:
        return _deny("unknown", "session-gate-input", "input_too_large")
    event = json.loads(raw)
    if not isinstance(event, dict):
        return 0
    tool = event.get("tool_name")
    ti = event.get("tool_input")
    if not isinstance(tool, str) or not tool:
        return 0
    if not isinstance(ti, dict):
        ti = {}
    if sas_session and (reason := _sas_dispatch_reason(tool, ti)):
        return _deny(tool, "sas-background", reason)
    cwd = event.get("cwd")
    if not (isinstance(cwd, str) and os.path.isabs(cwd)):
        cwd = os.getcwd()              # the guard runs in the tool's working directory
    rows = rows_for(tool, ti, _home(), cwd)
    if not rows:
        return 0
    now = int(time.time())
    catalog, decide = _framework()
    try:
        doc = catalog.read(TIERS_FILE, owner_uid=OWNER_UID)
    except Exception:  # noqa: BLE001  unreadable tier list: every row counts as Touch
        return _deny(tool, rows[0], "touch")

    def tier_of(a):
        r = catalog.row(doc, a)
        return r["tier"] if r is not None else "touch"

    dec = decide.decide(rows, doc, _window(now), now)
    if dec.verdict == "run":
        return 0
    row = next((a for a in rows if tier_of(a) == dec.tier), rows[0])
    return _deny(tool, row, dec.reason)


def _home() -> str:
    """This account's home from the password database: the session sets $HOME, so it never decides."""
    import pwd
    return pwd.getpwuid(os.getuid()).pw_dir


def _is_agent_by_name() -> bool:
    """The enrolment file cannot vouch for itself. When it is missing or broken, the operator account is still gated
    (fail closed); every other uid (jobs, nobody) is left alone."""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name == OPERATOR
    except (KeyError, ImportError, OSError):
        return False


def _configure() -> None:
    """The names of this site, from the site config the framework's SITE file names (never the environment)."""
    global UID_FILE, TIERS_FILE, WINDOW_FILE, LOCKUP_FILE, LOG_TAG, OPERATOR, SAS_ROOT_COMMAND, SAS_ROOT_SOCKET
    if UID_FILE is not None:
        return
    if FW_ROOT not in sys.path:
        sys.path.insert(0, FW_ROOT)
    from common import config
    pointer = config.pointer_path(FW_ROOT)
    if pointer is None:
        raise ValueError("no SITE file")
    s = config.load(pointer)
    p, etc = s.prefix, s.etc
    TIERS_FILE, UID_FILE = f"{etc}/approve/tiers.json", f"{etc}/approve/session-gate.json"
    WINDOW_FILE, LOCKUP_FILE = f"/var/lib/{p}-approve/gate/window.json", f"/var/lib/{p}-approve/gate/lockup.json"
    LOG_TAG, OPERATOR = f"{p}-session-gate", s.operator
    SAS_ROOT_COMMAND, SAS_ROOT_SOCKET = f"{p}-sas-root", f"/run/{p}-sas-elevate/command.sock"


def sas_rules() -> dict:
    """What Sas Mode adds, what still works and what it blocks: `--rules`, read by Trailcam's access map."""
    return {"v": 1, "sas": {
        "adds": [f"root commands: {SAS_ROOT_COMMAND} -- 'command', in the foreground"],
        "allows": list(SAS_ALLOWS),
        "blocks": [{"what": what, "why": why} for what, why, _text in SAS_BLOCKS.values()]}}


def main() -> int:
    try:
        _configure()
    except Exception:  # noqa: BLE001  no readable site config: every call is refused (fail closed)
        return _deny("unknown", "session-gate-config", "touch")
    if sys.argv[1:] == ["--rules"]:   # a description, no decision: reads no tool input
        sys.stdout.write(json.dumps(sas_rules()) + "\n")
        return 0
    sas_session = _is_sas_session()
    if not sas_session:
        try:
            if os.getuid() != _agent_uid() and not _is_agent_by_name():
                return 0           # a stale enrolled uid never frees the operator account
        except Exception:  # noqa: BLE001  a failing hook must not stop other sessions or jobs
            if not _is_agent_by_name():
                return 0
    try:
        return _gate(sas_session=sas_session)
    except (OSError, ValueError, RecursionError):
        return _deny("unknown", "session-gate-input", "touch")


if __name__ == "__main__":
    sys.exit(main())
