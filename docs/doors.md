# Doors

A door connects allowed callers to one fixed service. Its root-owned policy file is named `<door>.json` in the installed doors directory. Item 17 accepts only version 2.

```json
{
  "v": 2,
  "door": "reports",
  "service": "Reports API",
  "account": "report-reader",
  "upstream": "https://reports.example.invalid",
  "auth": {"type": "bearer", "credential": "report-reader"},
  "users": ["session", "jobs"],
  "rows": [
    {"id": "reports-read", "methods": ["GET"], "path": {"prefix": "/reports"}, "tier": "free"},
    {"id": "reports-delete", "methods": ["DELETE"], "path": {"exact": "/report"}, "tier": "touch", "users": ["session"]}
  ],
  "test": {"method": "GET", "path": "/reports", "expect": 200}
}
```

This example uses a reserved domain. Replace the destination and review the rows for your own service before installation.

- `upstream` is a fixed `https://host[:port]` origin or `unix:/run/<directory>/<name>.sock`. A caller cannot set it.
- `auth.type` is `none`, `bearer` (the Authorization header), `header` (set `header` and optionally `prefix`), or `query` (set `param`). For authenticated doors, `credential` names a seal; it is never the credential value. OAuth, refresh, and request-content checks belong in a local adapter behind a Unix socket, not in the door file.
- `users` can name `session` (the configured operator), `jobs` (installed classes whose manifests grant this door), `job:<class>` (a named class with a grant), or `workloads` (Kubernetes pods enrolled in `[kubernetes.workloads]`, see [agent mail](agent-mail.md#one-agent-per-kubernetes-pod)). A row can narrow that audience.
- Every row needs a stable `<door>-…` ID, an explicit list of HTTP methods, one `path.exact`, `path.prefix` or `path.pattern`, and a `free`, `window`, or `touch` [tier](approve.md). Prefixes match whole path segments: `/reports` matches `/reports/monthly`, not `/reports-old`. In a pattern, `*` is exactly one whole segment: `{"pattern": "/api/sites/*/stats"}` matches `/api/sites/7/stats`, not `/api/sites/7/8/stats`. Rows with a method in common may not match the same path. A request with no permitted row is denied.
- `max_body_bytes` is optional and lets this one door take larger uploads: more than 16777216 (16 MiB) and at most 52428800 (50 MiB). Without it the gate accepts request bodies up to 16 MiB, the job command `tools/gw` sends up to 4 MiB and `item17-door` sends up to 1 MiB. Only the door file can raise the limit, and response limits do not change. A body over 16 MiB needs a `Content-Length`; the gate checks the pass before reading it and holds at most two such uploads at once, for all callers together. Another one gets status 429 and can be tried again later. Each upload over 16 MiB has 60 seconds to reach the gate. A job that calls `gw.request` itself should pass a longer `timeout` than the default 30 seconds. The Kubernetes workload relay keeps its own 16 MiB limit.
- `test` is an optional safe read for enrollment and class TEST. It describes the expected HTTP status, not an extra grant.

Review the policy and provision any referenced seal. From the configured operator's login, install or revoke the door with:

```sh
sudo /usr/local/lib/trailcam-fw/tools/item17-native door add reports.json --operator "$(id -un)"
sudo /usr/local/lib/trailcam-fw/tools/item17-native door remove reports --operator "$(id -un)"
```

Both show their plan and ask first. A root script that already asked can set `ITEM17_CONFIRMED=1` to skip that question. A new credential is still typed at the terminal, or passed with `--secret-fd`.

An allowed operator can call the installed door with `item17-door reports GET /reports`. A request body comes from standard input and is sent as `application/json`; add `--content-type TYPE` for anything else.

`--header 'Name: value'` sends one more header and can be repeated, for example `item17-door --header 'If-None-Match: "example"' reports GET /reports`. It replaces the command's own `Accept` or `Content-Type`. The job command `gw` has the same option, and `gw.request` takes a `headers` dictionary. The clients refuse the pass and approval headers and every other `X-Item17-…` or `X-<prefix>-…` header, `Host`, length and connection headers, and values with line breaks, control characters or non-ASCII text. The gate decides which of the other headers reach the service and drops the rest without an error.

A version 1 declaration does not become a version 2 door by changing its version number: review the fixed destination, credential placement, callers, and each method/path/tier before adding a new definition.
