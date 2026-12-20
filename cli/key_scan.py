"""Look for credential material locally without exposing the matching bytes."""

import errno
import os
from pathlib import Path
import re
import sqlite3
import stat
from contextlib import closing
from dataclasses import dataclass

ASSIGNMENT = re.compile(rb"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z_0-9]*)[ \t]*=[ \t]*(.*)$")
CREDENTIAL = re.compile(rb"(?:^|_)(?:API_?KEY|TOKEN|PASSWORD|PASSWD|SECRET|PRIVATE_KEY|ACCESS_KEY(?:_ID)?|CLIENT_SECRET|CREDENTIALS?)(?:_|$)", re.I)
PRIVATE = re.compile(rb"^-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[ \t]*$")
LITERAL = re.compile(rb"(?:[A-Za-z0-9_./+=:~@%-]+|'[^'\r\n]+'|\"[^\"\\`$\r\n]+\")[ \t]*")
STARTUP = {".bashrc", ".bash_profile", ".bash_login", ".zshenv", ".zshrc", ".zprofile", ".profile", "config.fish"}
OPAQUE = {".netrc", ".git-credentials", ".npmrc", ".pypirc", ".pgpass", ".my.cnf"}
EXCLUDE = {".git", ".hg", ".svn", "node_modules", ".venv", "__pycache__", ".cache", ".trash", "Trash"}
CLOUD_FILES = {
    (".aws", "credentials"), (".aws", "config"), (".azure", "accessTokens.json"),
    (".azure", "msal_token_cache.json"), (".azure", "service_principal_entries.json"),
    (".config", "gcloud", "application_default_credentials.json"),
    (".config", "gcloud", "credentials.db"), (".config", "gcloud", "access_tokens.db"),
}
APP_DIRS = {".docker", ".kube", ".ssh", ".gnupg", ".claude", ".hermes"}
APP_NAMES = {"auth.json", "hosts.yml", "credentials.json", ".credentials.json", "secrets.json", "tokens.json",
             "auth.toml", "credentials.toml", "secrets.toml", "credentials.yml", "secrets.yml",
             "credentials.yaml", "secrets.yaml", "environment", "config.env"}
DOLLAR = rb"(?:\$\{?[a-zA-Z_][a-zA-Z0-9_]*\}?|<[^>]*>|changeme|example|your[_-].*)"
PLACEHOLDER = re.compile(DOLLAR, re.I)
MAX_LINE = 1 << 20


@dataclass(frozen=True)
class Finding:
    path: Path
    line: int | None
    type: str

    def json(self):
        return {"path": str(self.path), "line": self.line, "type": self.type}


def content_kind(parts):
    name = parts[-1]
    if parts in CLOUD_FILES or parts[:2] == (".config", "gcloud") and (
            name in {"adc.json", "credentials.json"} or "legacy_credentials" in parts and name.endswith(".json")):
        return "cloud-credential"
    if parts[0] == ".ssh":
        return "ssh-private-key"
    if name == "agent.db":
        return "agent-db"
    if name in STARTUP or name in {".env", ".envrc"} or name.startswith(".env.") or name.endswith(".env"):
        return "environment"
    if (name in OPAQUE or name in APP_NAMES or parts in {(".docker", "config.json"), (".kube", "config")} or
            parts[:2] == (".gnupg", "private-keys-v1.d")):
        return "app-credential"
    if name.endswith((".pem", ".key", ".ppk")):
        return "private-key"
    if parts[0] in APP_DIRS or parts[0] == ".config" or name.startswith("."):
        if name.endswith((".json", ".yaml", ".yml", ".toml", ".ini", ".conf", "rc")):
            return "config"
    return None


def assignment(line):
    parsed = ASSIGNMENT.fullmatch(line.rstrip(b"\r\n"))
    if not parsed or not CREDENTIAL.search(parsed[1]):
        return None
    value = parsed[2].strip()
    if not value or value.startswith(b"#"):
        return None
    raw = value[1:-1] if value[:1] in (b"'", b'"') and value[-1:] == value[:1] else value
    return parsed if raw and not PLACEHOLDER.fullmatch(raw) else None


def literal(line):
    parsed = assignment(line)
    if parsed is None or not LITERAL.fullmatch(parsed[2]):
        return None
    value = parsed[2].rstrip()
    if value[:1] in (b"'", b'"'):
        return value[1:-1]
    return value


def open_regular(name, dir_fd):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return None  # removed since listing
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    return os.fdopen(fd, "rb")


def has_plaintext_rows(source):
    if source.read(16) != b"SQLite format 3\0":
        return False
    # Use the pinned descriptor. SQLite resolves it to the database path and
    # sees transactions in an active WAL. Query flags, never the value columns.
    uri = f"file:/proc/self/fd/{source.fileno()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            for table in ("auth_credentials", "user_secrets"):
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                if "data" in columns:
                    condition = " WHERE salt IS NULL" if "salt" in columns else ""
                    if db.execute(f"SELECT 1 FROM {table}{condition} LIMIT 1").fetchone():
                        return True
    except sqlite3.Error:
        raise OSError("Could not read the agent database credential metadata") from None
    return False


def inspect(path, source, kind):
    if kind == "agent-db":
        if has_plaintext_rows(source):
            yield Finding(path, None, "app-credential")
        return
    for number, line in enumerate(iter(lambda: source.readline(MAX_LINE + 1), b""), 1):
        if len(line) > MAX_LINE:
            # An opaque selected configuration still deserves a warning. Never scan chunks as lines.
            yield Finding(path, None, "app-credential" if kind == "config" else kind)
            return
        if b"\0" in line and kind not in {"cloud-credential", "app-credential", "private-key"}:
            return
        if PRIVATE.fullmatch(line.rstrip(b"\r\n")) or line.startswith(b"PuTTY-User-Key-File-"):
            yield Finding(path, None, "ssh-private-key" if kind == "ssh-private-key" else "private-key")
            return
        if kind in {"cloud-credential", "app-credential"} and line.strip() and not line.lstrip().startswith((b"#", b";")):
            yield Finding(path, None, kind)
            return
        if kind in {"environment", "config"} and assignment(line):
            yield Finding(path, number, "environment")
        elif kind == "config" and re.search(rb"^[\s\"']*[\w.-]*(?:secret|token|password|api[_-]?key)[\w.-]*[\"']?\s*:\s*[^\s#]", line, re.I):
            yield Finding(path, number, "app-credential")


def scan(home):
    def failed(error):
        raise error

    findings = []
    for folder, dirs, files, fd in os.fwalk(home, onerror=failed, follow_symlinks=False):
        dirs[:] = [d for d in dirs if d not in EXCLUDE]
        parent = Path(folder)
        relative = parent.relative_to(home).parts
        for name in files:
            kind = content_kind((*relative, name))
            if not kind:
                continue
            try:
                if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                    continue
                source = open_regular(name, fd)
            except OSError as error:
                if error.errno in {errno.ENOENT, errno.ELOOP}:
                    continue  # renamed or replaced during this read-only scan
                raise
            if source is not None:
                with source:
                    findings.extend(inspect(parent / name, source, kind))
    return sorted(findings, key=lambda f: (str(f.path), f.line or 0, f.type))
