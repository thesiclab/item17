"""The site's own client verbs. `item17 install-core` (and `upgrade`) replace this file in the installed tree with the
site package's client module (registry entry point gateway_routes, CLIENT_SOURCE: install/client_stamp.py), for the
gateway routes the site package adds; every name in its __all__ becomes gw.<name>. An unstamped tree has none.

A site module may also define mcp_path(server) -> str | None: the gateway path for an MCP server that the site
reaches through one of its own gateway routes instead of /mcp/<server> (item17_client.claude's MCP config).
Standard library only, like the rest of the client.
"""

__all__ = ()
