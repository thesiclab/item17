"""Headless `claude -p` for a job: unchanged outside a job class, pinned and sandboxed inside one. Standard library only.

Outside a class (no $<PREFIX>_GW): nothing changes. child() hands back the bare name "claude" (or the caller's
default), no extra flags, env None (the caller's own environment) and MCP configs unchanged.

Under a Claude job class (the generated unit sets $<PREFIX>_GW, $<PREFIX>_CLAUDE_BIN and $<PREFIX>_CLAUDE_SETTINGS,
and loads the class's own setup-token as the systemd credential `claude-token`):
  bin       the pinned Claude Code, /usr/local/lib/<prefix>-claude/current/claude (never auto-updated)
  extra     ["--settings", <root-owned job-settings.json>]: hooks off, claude.ai connectors off, deny rules. Never a
            managed-settings file: that would apply to the operator's own sessions too.
  env       the child's WHOLE environment, nothing inherited: PATH, LANG, a fresh empty HOME and CLAUDE_CONFIG_DIR in
            the unit's private /tmp (removed when the block ends, so nothing like .claude/ or CLAUDE.md ever grows in
            the class's state), CLAUDE_CODE_OAUTH_TOKEN read from $CREDENTIALS_DIRECTORY/claude-token (only the claude
            child gets it in its environment), ANTHROPIC_BASE_URL = the bridge's /anthropic route (pass-through: the
            gateway forwards Authorization unchanged and never adds a credential), and the CLI's off-switches for
            background traffic, telemetry, auto-memory, CLAUDE.md files and the auto-updater.
  mcp(cfg)  an MCP config with every server pointed at the gateway: /mcp/<name> (or the path the site's client module
            gives for a server it reaches through a gateway route of its own: site_gw.mcp_path). Any headers or
            headersHelper are dropped: the gateway attaches the server's key, the job never holds it.

  with claude.child() as c:
      cmd = [c.bin, "-p", ...] + c.extra
      subprocess.run(cmd, env=c.env, ...)

TokenMissing is raised (message without any value) when the class has no readable claude-token.
"""
import json
import os
import shutil
import tempfile

from item17_client import env_name

GW_ENV = env_name("GW")
BIN_ENV = env_name("CLAUDE_BIN")
SETTINGS_ENV = env_name("CLAUDE_SETTINGS")
TOKEN_NAME = "claude-token"

# The CLI's off-switches for background traffic, auto-memory, CLAUDE.md files and the auto-updater, plus telemetry and
# error reporting, which would try the internet directly and fail inside the class's own network.
FIXED_ENV = {
    "LANG": "C.UTF-8",
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
    "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS": "1",
    "CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_AUTOUPDATER": "1",
    "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
}


class TokenMissing(Exception):
    """The class's claude-token credential is missing, unreadable or empty (the message never holds a value)."""


def active(environ=None):
    """True under a Claude job class: the bridge's gateway URL AND the pinned binary are both set."""
    e = os.environ if environ is None else environ
    return bool(e.get(GW_ENV)) and bool(e.get(BIN_ENV))


def read_token(environ=None):
    e = os.environ if environ is None else environ
    d = e.get("CREDENTIALS_DIRECTORY") or ""
    if not d:
        raise TokenMissing("no CREDENTIALS_DIRECTORY: the unit loads no claude-token")
    try:
        with open(os.path.join(d, TOKEN_NAME), encoding="utf-8") as f:
            tok = f.read().strip()
    except OSError as ex:
        raise TokenMissing(f"claude-token unreadable ({type(ex).__name__})") from None
    if not tok or "\n" in tok or " " in tok:
        raise TokenMissing("claude-token is empty or malformed")
    return tok


def child_env(home, environ, token):
    """The pinned Claude environment for a fresh job home. Do not inherit the caller's environment."""
    return {**FIXED_ENV, "PATH": "/usr/bin:/bin", "HOME": home, "CLAUDE_CONFIG_DIR": os.path.join(home, "config"),
            "CLAUDE_CODE_OAUTH_TOKEN": token, "ANTHROPIC_BASE_URL": environ[GW_ENV].rstrip("/") + "/anthropic"}


def gateway_mcp(cfg, gw):
    """cfg: {"mcpServers": {name: {...}}} -> the same names, each an http server behind the gateway."""
    servers = (cfg or {}).get("mcpServers") or {}
    out = {}
    for name in servers:
        from item17_client import site_gw     # here, not at import: site_gw imports gw
        site_path = getattr(site_gw, "mcp_path", None)
        path = (site_path(name) if site_path else None) or f"/mcp/{name}"
        out[name] = {"type": "http", "url": gw.rstrip("/") + path}
    return {"mcpServers": out}


class Child:
    def __init__(self, default_bin="claude", environ=None):
        self._environ = dict(os.environ if environ is None else environ)
        self.active = active(self._environ)
        self.bin = default_bin
        self.extra = []
        self.env = None
        self._tmp = None

    def __enter__(self):
        if not self.active:
            return self
        e = self._environ
        token = read_token(e)
        self._tmp = tempfile.mkdtemp(prefix="claude-")
        conf = os.path.join(self._tmp, "config")
        os.mkdir(conf, 0o700)
        self.env = child_env(self._tmp, e, token)
        self.bin = e[BIN_ENV]
        settings = e.get(SETTINGS_ENV) or ""
        self.extra = ["--settings", settings] if settings else []
        return self

    def mcp(self, cfg):
        """An MCP config (dict) for this run: unchanged as the operator, pointed at the gateway under a class."""
        if not self.active:
            return cfg
        return gateway_mcp(cfg, self._environ[GW_ENV])

    def mcp_json(self, cfg):
        return json.dumps(self.mcp(cfg))

    def __exit__(self, *exc):
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)
            self._tmp = None
        self.env = None
        return False


def child(default_bin="claude", environ=None):
    return Child(default_bin, environ)
