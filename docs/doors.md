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
- `auth.type` is `none`, `bearer` (the Authorization header), `header` (set `header` and optionally `prefix`), or `query` (set `param`). For authenticated doors, `credential` names a seal; it is never the credential value. OAuth, refresh, signing and lookups belong in a local adapter behind a Unix socket, not in the door file.
- `users` can name `session` (the configured operator), `jobs` (installed classes whose manifests grant this door), `job:<class>` (a named class with a grant), or `workloads` (Kubernetes pods enrolled in `[kubernetes.workloads]`, see [agent mail](agent-mail.md#one-agent-per-kubernetes-pod)). A row can narrow that audience.
- Every row needs a stable `<door>-…` ID, an explicit list of HTTP methods, one `path.exact`, `path.prefix` or `path.pattern`, and a `free`, `window`, or `touch` [tier](approve.md). Prefixes match whole path segments: `/reports` matches `/reports/monthly`, not `/reports-old`. In a pattern, `*` is exactly one whole segment: `{"pattern": "/api/sites/*/stats"}` matches `/api/sites/7/stats`, not `/api/sites/7/8/stats`. Rows with a method in common may not match the same path. A request with no permitted row is denied.
- A row can have `rules` that limit the content of its requests, see [Request rules](#request-rules). Without them the gate checks the method and path only, and `door add` prints `content not checked` for every such row that is not a plain read.
- `max_body_bytes` is optional and lets this one door take larger uploads: more than 16777216 (16 MiB) and at most 52428800 (50 MiB). Without it the gate accepts request bodies up to 16 MiB, the job command `tools/gw` sends up to 4 MiB and `item17-door` sends up to 1 MiB. Only the door file can raise the limit. A body over 16 MiB needs a `Content-Length`; the gate checks the pass before reading it and holds at most two such uploads at once, for all callers together. Another one gets status 429 and can be tried again later. Each upload over 16 MiB has 60 seconds to reach the gate. A job that calls `gw.request` itself should pass a longer `timeout` than the default 30 seconds. The Kubernetes workload relay follows the same limit and passes a body over 16 MiB on in pieces.
- `max_answer_bytes` is optional and lets this one door return larger answers: more than 16777216 (16 MiB) and at most 536870912 (512 MiB). The gate passes them on in pieces of up to 64 KiB, so several at once do not fill its memory. An answer that turns out larger on the way is cut off, and the caller sees an incomplete transfer. Event streams keep their limit of 64 MiB, and `gw` and `gw.request` still take answers up to 4 MiB.
- `test` is an optional safe read for enrollment and class TEST. It describes the expected HTTP status, not an extra grant.

## Request rules

`rules` on a row lists what a request may contain. The gate refuses everything else before it asks for approval and before it sends anything. It never rewrites a request: the service gets exactly the bytes that were checked.

```json
{"id": "reports-create", "methods": ["POST"], "path": {"exact": "/reports"}, "tier": "window",
 "rules": {
   "max_bytes": 40960,
   "no_secrets": true,
   "query": {"draft": {"in": ["true", "false"], "optional": true}},
   "headers": {"x-reports-version": {"match": "[0-9]{1,3}"}},
   "body": {"json": {"fields": {
     "title": {"text": 200},
     "team": {"match": "[A-Z]{2,10}-[0-9]{1,7}"},
     "tags": {"list": {"text": 40}, "size": [0, 10], "optional": true}
   }}}
 }}
```

Every key is optional. `"rules": {}` allows no query and no body.

| Key | Meaning | When it is left out |
| --- | --- | --- |
| `max_bytes` | Largest body: at most 8388608 (8 MiB), or the door's own upload limit with `"body": "any"` | 1048576 (1 MiB) |
| `no_secrets` | `true` refuses a query or body with text that looks like a key. Not possible with `"body": "any"` | off |
| `query` | Named fields, or `"any"` | no query allowed |
| `headers` | More headers to pass on, by lower-case name, each with an allowed value. Not the credential's header, `Host`, length, connection or Item 17 headers. `authorization` only with `auth.type` `none`. The Kubernetes workload relay passes on only `Content-Type`, `Accept`, `Anthropic-Version`, `Anthropic-Beta`, `Git-Protocol` and `Content-Encoding`: a row that requires another listed header refuses workloads, and an optional one is dropped | only the usual headers pass |
| `body` | `{"json": <allowed value>}`, or `"any"`, which checks only the size | no body allowed |

| Allowed value | Accepts |
| --- | --- |
| `{"in": ["a", false, 3]}` | Exactly one of these. The type counts: `0` is not `false` |
| `{"match": "[A-Z]{2,10}-[0-9]{1,7}"}` | Text that matches in full |
| `{"text": 3000}` | Any text of 1 to 3000 characters |
| `{"int": [1, 200]}` | A whole number in this range |
| `{"list": <allowed value>, "size": [1, 100]}` | A list of this length where every item fits |
| `{"fields": {...}, "more": true}` | An object with these fields. Without `more`, a field that is not listed is refused; with it, such a field is not checked |
| `{"any": true}` | Anything |

A named field or header is required unless it has `"optional": true`. Query fields and headers are text, so they cannot use `list` or `fields`, and `in` takes texts only.

`match` is a small part of regular expressions: single characters or `[...]` sets, each with an optional `{n}` or `{n,m}`. Write a special character with a backslash. At most two parts can have a variable length, and the whole text can have at most 4096 characters. `door add` also refuses a pattern that takes too many steps to check, such as two long ranges in a row or a long range before a long fixed part.

The gate also refuses content that a service could read in a second way:

- JSON with the same key twice, `NaN` or `Infinity`, a number too large to hold, more than 64 levels, half a surrogate pair, a byte order mark, or anything that is not UTF-8.
- With `more`, a field that differs from a listed one only in upper and lower case.
- A JSON body without `Content-Type: application/json`, with a charset other than UTF-8, or with a `Content-Encoding`.
- A query with the same field twice, a name without `=`, a broken `%`, `;`, `+` or a control character. Write a space as `%20` and a plus sign as `%2B`. This applies when `query` names fields or `no_secrets` is on.

`no_secrets` knows common key formats and long strings of letters and digits. It is a safety net, not proof that a request holds no secret.

`door add` refuses rules it does not know. MCP, JSON-RPC and GraphQL bodies, `show`, and two rows for the same method and path are not supported yet. Job files cannot narrow a door's rules yet either; a `rules` key under `[routes.<door>]` is refused.

A version of Item 17 without request rules cannot read a door file that has them, and then no door works. Remove those doors before you go back to an older version.

## Git over HTTP

A door can carry `git fetch` and `git push` when its rows list the two headers Git uses and the door raises the limits it needs:

```json
"max_body_bytes": 52428800,
"max_answer_bytes": 536870912,
"rows": [
  {"id": "code-refs", "methods": ["GET"], "path": {"exact": "/team/project.git/info/refs"}, "tier": "free",
   "rules": {"query": {"service": {"in": ["git-upload-pack", "git-receive-pack"]}},
             "headers": {"git-protocol": {"text": 100, "optional": true}}}},
  {"id": "code-fetch", "methods": ["POST"], "path": {"exact": "/team/project.git/git-upload-pack"}, "tier": "free",
   "rules": {"body": "any", "headers": {"git-protocol": {"text": 100, "optional": true},
                                        "content-encoding": {"in": ["gzip"], "optional": true}}}},
  {"id": "code-push", "methods": ["POST"], "path": {"exact": "/team/project.git/git-receive-pack"}, "tier": "window",
   "rules": {"body": "any", "max_bytes": 52428800,
             "headers": {"git-protocol": {"text": 100, "optional": true},
                         "content-encoding": {"in": ["gzip"], "optional": true}}}}
]
```

The gate does not read a push, so it cannot tell branches apart. Set `git config http.postBuffer 52428800` in the clone: Git otherwise sends a push over 1 MiB without a `Content-Length`, which the workload relay refuses and the gate takes only up to 16 MiB.

## Install and use

Review the policy and provision any referenced seal. From the configured operator's login, install or revoke the door with:

```sh
sudo /usr/local/lib/trailcam-fw/tools/item17-native door add reports.json --operator "$(id -un)"
sudo /usr/local/lib/trailcam-fw/tools/item17-native door remove reports --operator "$(id -un)"
```

Both show their plan and ask first. A root script that already asked can set `ITEM17_CONFIRMED=1` to skip that question. A new credential is still typed at the terminal, or passed with `--secret-fd`.

An allowed operator can call the installed door with `item17-door reports GET /reports`. A request body comes from standard input and is sent as `application/json`; add `--content-type TYPE` for anything else.

`--header 'Name: value'` sends one more header and can be repeated, for example `item17-door --header 'If-None-Match: "example"' reports GET /reports`. It replaces the command's own `Accept` or `Content-Type`. The job command `gw` has the same option, and `gw.request` takes a `headers` dictionary. The clients refuse the pass and approval headers and every other `X-Item17-…` or `X-<prefix>-…` header, `Host`, length and connection headers, and values with line breaks, control characters or non-ASCII text. The gate decides which of the other headers reach the service and drops the rest without an error.

A version 1 declaration does not become a version 2 door by changing its version number: review the fixed destination, credential placement, callers, and each method/path/tier before adding a new definition.
