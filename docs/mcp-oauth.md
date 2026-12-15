# OAuth MCP servers

Use this when a Streamable HTTP MCP server needs a user's OAuth grant rather than a static key. The operator grants access in a browser. Jobs still reach the server through `POST /mcp/<server>` on the gate. A job's manifest still lists the server and the read tools it may call.

The gateway sends calls to a relay on `127.0.0.1`. The gateway checks the relay's local TLS certificate. The relay checks the connecting gateway uid and a separate hop credential before forwarding. It attaches the OAuth access token itself. The gateway, jobs and manifests never get that token or the refresh grant.

## Set up a server

Add a table to the root-owned `site.toml` (see [examples/site.toml](../examples/site.toml)):

```toml
[mcp.servers.example-oauth]
url = "https://mcp.example.com/mcp"
read_tools = ["search"]
oauth = { issuer = "https://mcp.example.com", scope = "mcp", port = 15170 }
```

- `url` is the HTTPS MCP endpoint. `read_tools` is the site's allowed set. List only read tools you trust. Left empty,
  the server's own hints decide: a tool is offered only when it says `readOnlyHint = true` and `destructiveHint = false`;
  a tool that states neither must have a read-verb name (`get`, `list`, `describe`, `search`, or `..._report`) and no
  write-verb prefix (`create_`, `update_`, `delete_`, `clone_`, `manage_`, `preview_`, `query_`).
- `oauth.issuer` is the HTTPS authorization server issuer. `oauth.scope` is the space-separated scope to request, empty by default.
- `oauth.resource` defaults to `url` if omitted or empty. Set an HTTPS resource URL if the provider expects a different one.
- `oauth.port` is a required, unused loopback port for this relay. Do not add it to `[ports]`.
- `oauth.callback_port` is the loopback browser callback port. It defaults to `18647`.
- `oauth.authorize`, `oauth.token` and `oauth.register` can override individual HTTPS endpoints. Otherwise enrolment reads the issuer's `/.well-known/oauth-authorization-server` metadata. It checks the issuer, and seals the resolved endpoints with the grant. The relay does not rediscover them.

Leave `oauth` out to use the existing transport. `credential` and `create_tools` are not supported on an OAuth server.

Install or update the core with this `site.toml` before adding the server to job manifests. On a host already routing jobs to that server, take the old route out of service before changing its transport. The gateway needs the relay certificate and the hop credential before it can load the OAuth route.

From the installed framework directory (`/usr/local/lib/<prefix>-fw`), the operator runs this as root from a trusted terminal:

```sh
sudo python3 -m agentgateway.oauth_mcp enroll example-oauth
```

Open the printed URL in a trusted browser that can reach the host's loopback callback. Approve the requested grant and return to the terminal. The provider must support dynamic public-client registration, authorization code with S256 PKCE, and a refresh grant. No client secret is accepted.

Enrolment seals the refresh grant and the wrap key under `/etc/credstore.encrypted/<prefix>-agw/oauth-<server>/`. It also makes a local TLS certificate and seals a separate gateway hop credential. Run `install-core` again to load the new hop credential into the gateway. Then enable and start `<prefix>-oauth-mcp@<server>.service`, substituting the site prefix and server name. Add the server and its allowed tools to the jobs' manifests through the usual `install-class` flow.

To enrol again, stop that relay first, run the same command, and start the relay again. Re-enrol after changing the issuer, upstream URL, resource, scope, or explicit endpoints. If a refresh fails, the relay does not retry that grant in the running process. Check the provider and re-enrol if the grant is no longer valid. To turn the feature off, remove it from the manifests, stop and disable the relay, remove the server's configuration and sealed files, and revoke the grant at the provider.

## What it refuses

The relay accepts only `initialize`, `notifications/initialized`, `tools/list` and allowed `tools/call` requests. It does not take batches or open client GET streams. It exchanges session IDs for local handles and does not copy client headers upstream. Requests over 256 KiB and replies over 16 MiB are refused. A POST event-stream reply is read through the matching response and then closed.

Every answer is rebuilt from known fields: `initialize` keeps the protocol version, the server's name and version and
whether it has tools; `tools/list` keeps only allowed tools (name, input and output schema, description, hints); an
upstream error or a failed tool call becomes one fixed line. A tool can be called only after the same session's
`tools/list` showed it, and a tool refused once stays refused until the relay restarts. Client capabilities and `_meta`
are never forwarded. Each session must keep sending the protocol version it agreed. A 401 from the server drops the
access token so the next request refreshes. Each `tools/list` page writes one journal line with tool names and counts,
never schemas or bodies.

The relay does not follow upstream redirects, use an environment proxy, or send OAuth data to a new endpoint learned at run time. It saves a rotated refresh grant before using the new access token. It does not log URLs, tokens, headers, or message contents to the journal.
