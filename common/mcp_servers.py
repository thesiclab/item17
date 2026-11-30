"""The MCP servers a job class may reach through the gateway's mcp route (`mcp/<server>`), from the site config.

One table per site ([mcp.servers.<name>] in site.toml, root-owned): where each server is, which gateway credential
agentgateway attaches (none = the server takes no key), and the READ tools a manifest may list for it, plus optional
create-only tools with the arguments they may carry. A manifest names a subset of these tools in
[routes.mcp.servers]; the schema refuses any tool not in this table, so no manifest can grant a write tool here.

Read as attributes (`mcp_servers.MCP_SERVERS`), computed from the site config when asked for.
"""

from __future__ import annotations


def servers() -> dict[str, dict]:
    from common import config
    return {k: dict(v) for k, v in config.site().data["mcp"]["servers"].items()}


def __getattr__(name: str):
    if name == "MCP_SERVERS":
        return servers()
    raise AttributeError(name)
