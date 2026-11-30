# Interfaces between the parts

Fixed names, ports and paths. Every generator and service reads them from `common/paths.py`, which derives them from
site.toml. Shown here for the default prefix `i17`, the example site name `homebox` and the default ports.

## Paths and ports

| What                       | Value                                                                                                         |
| -------------------------- | ------------------------------------------------------------------------------------------------------------- |
| mint credential socket     | `/run/i17-mint/mint.sock` (0600, root connects)                                                             |
| mint refresh/narrow socket | `/run/i17-mint/refresh.sock` (0666, uid checked per call)                                                   |
| mint signing keys          | `/var/lib/i17-mint/keys/*.pem` (0600, i17-mint)                                                           |
| public JWKS                | `/var/lib/i17-mint/pub/jwks.json` (0644)                                                                    |
| gate socket                | `/run/i17-gate/api.sock` (0666; uid checked against the token)                                              |
| agentgateway listener      | `127.0.0.1:15100` (nft: only skuid i17-gate)                                                                |
| agentgateway readiness     | `unix:/run/i17-agw/ready.sock`; admin and stats `off`                                                       |
| telegram shim (adapt)      | `127.0.0.1:15110` (holds no secret; agentgateway injects the token)                                           |
| fetch shim (adapt)         | `127.0.0.1:15130` (holds no secret; resolves, validates every address, connects to the validated IP)          |
| login adapters (stub)      | `127.0.0.1:15120`                                                                                             |
| alert socket               | `/run/i17-alert/alert.sock` (0666; sanitizes everything)                                                    |
| bridge in each job         | `127.0.0.1:8088` inside the job's private network namespace                                                   |
| installed manifests        | `/etc/i17/jobs/<class>.toml`                                                                                |
| agentgateway credentials   | `$CREDENTIALS_DIRECTORY/<name>` from `LoadCredentialEncrypted=` (`/etc/credstore.encrypted/i17-agw/<name>`) |

## Job -> bridge -> gate

The bridge reads the run token from `$CREDENTIALS_DIRECTORY/run-token`, keeps it in memory, refreshes it
through the refresh socket at two thirds of its life, and adds `X-I17-Token: <jwt>` to each request
(any client-sent `X-I17-Token` is dropped). One request per connection (`Connection: close`).

Gate endpoints (all JSON unless noted):

| Route     | Job request                                                                                                    | Gate builds                                                                           |
| --------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| telegram  | `POST /telegram/send` `{"text": "..."}` or `{"document_name": "...", "document_b64": "...", "caption": "..."}` | `POST /telegram/sendMessage` or `/telegram/sendDocument` with chat_id/topic from tctx |
| anthropic | `POST /anthropic/v1/messages[?beta=true]`, `/anthropic/v1/messages/count_tokens[?beta=true]`                   | same path; Authorization + anthropic-beta passed unchanged                            |
| fetch     | `POST /fetch` `{"url": "https://host/path", "method": "GET"}`                                                  | `GET /fetch/<path>` with `x-i17-fetch-host: host`                                   |
| mcp       | `POST /mcp/<server>` JSON-RPC (initialize, tools/list, tools/call)                                             | same JSON-RPC to `/mcp/<server>`, only the class's listed tools                       |
| (site)    | a site package's gateway route (`common/registry.py` GatewayRoute) or adapter route                           | the route's own fixed verbs, from the token's tctx                                    |

Gate answers its own refusals as `{"error": "...", "hop": "gate"}` with 4xx; agentgateway unreachable
as 502 `{"hop": "agentgateway"}`; anything agentgateway returns is relayed with `X-I17-Hop: agentgateway`.

## Gate -> agentgateway

`http://127.0.0.1:15100/<route>/...`, header `x-i17-token: <jwt>` (no prefix; Authorization stays free
for the anthropic pass-through). agentgateway: `jwtAuth` strict reading `x-i17-token`, issuer
`i17-mint/homebox`, audience `i17-gw`, `jwks.file`; per-route `authorization` CEL requiring the route
in `jwt.scope`; `localRateLimit` keyed on `jwt.sub`; `backendAuth` keys from files.
