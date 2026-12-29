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

- `upstream` is a fixed `https://host[:port]` origin, `unix:/run/<directory>/<name>.sock`, or [plain http to a private address](#plain-http). A caller cannot set it.
- `address` is optional and gives an `https` upstream with a host name a fixed IPv4 address, for example `"address": "192.0.2.20"`. The gateway connects there without looking the name up. The certificate must still be for the name in `upstream`, and the service gets that name as `Host`. Loopback, link-local, multicast and reserved addresses are refused. It needs no entry in `lan_cidrs`.
- `auth.type` is `none`, `bearer` (the Authorization header), `header` (set `header` and optionally `prefix`), or `query` (set `param`). For authenticated doors, `credential` names a seal; it is never the credential value. OAuth, refresh, signing and lookups belong in a local adapter behind a Unix socket, not in the door file.
- `users` can name `session` (the configured operator), `jobs` (installed classes whose manifests grant this door), `job:<class>` (a named class with a grant), or `workloads` (Kubernetes pods enrolled in `[kubernetes.workloads]`, see [agent mail](agent-mail.md#one-agent-per-kubernetes-pod)). A row can narrow that audience.
- Every row needs a stable `<door>-…` ID, an explicit list of HTTP methods, one `path.exact`, `path.prefix` or `path.pattern`, and a `free`, `window`, or `touch` [tier](approve.md). Prefixes match whole path segments: `/reports` matches `/reports/monthly`, not `/reports-old`. In a pattern, `*` is exactly one whole segment: `{"pattern": "/api/sites/*/stats"}` matches `/api/sites/7/stats`, not `/api/sites/7/8/stats`. Rows with a method in common may match the same path only in the cases under [Several rows on one path](#several-rows-on-one-path). A request with no permitted row is denied.
- A row can have `rules` that limit the content of its requests, see [Request rules](#request-rules). Without them the gate checks the method and path only, and `door add` prints `content not checked` for every such row that is not a plain read.
- `max_body_bytes` is optional and lets this one door take larger uploads: more than 16777216 (16 MiB) and at most 52428800 (50 MiB). Without it the gate accepts request bodies up to 16 MiB, the job command `tools/gw` sends up to 4 MiB and `item17-door` sends up to 1 MiB. Only the door file can raise the limit. A body over 16 MiB needs a `Content-Length`; the gate checks the pass before reading it and holds at most two such uploads at once, for all callers together. Another one gets status 429 and can be tried again later. Each upload over 16 MiB has 60 seconds to reach the gate. A job that calls `gw.request` itself should pass a longer `timeout` than the default 30 seconds. The Kubernetes workload relay follows the same limit and passes a body over 16 MiB on in pieces.
- `max_answer_bytes` is optional and lets this one door return larger answers: more than 16777216 (16 MiB) and at most 536870912 (512 MiB). The gate passes them on in pieces of up to 64 KiB, so several at once do not fill its memory. An answer that turns out larger on the way is cut off, and the caller sees an incomplete transfer. Event streams keep their limit of 64 MiB, and `gw` and `gw.request` still take answers up to 4 MiB.
- `test` is an optional safe read for enrollment and class TEST. It describes the expected HTTP status, not an extra grant.

## Plain http

`"upstream": "http://<address>:3000"` works only with a private IPv4 address (in `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`) and a port, never with a name. The address must also be in `[network] lan_cidrs` in [`site.toml`](trailcam-native.md#site-settings), or `door add` refuses the door. For a service on the same host, use a Unix socket.

Requests, answers and the credential then cross the network unencrypted, and `door add` says so in its plan. `door add` checks the list when it installs the door. Taking an address off the list later does not close an installed door; remove the door for that.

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
| `body` | `{"json": <allowed value>}`, `{"mcp": {...}}` or `{"rpc": {...}}` (see [MCP and JSON-RPC](#mcp-and-json-rpc)), `{"graphql": {...}}` (see [GraphQL](#graphql)), or `"any"`, which checks only the size | no body allowed |
| `show` | 1 to 8 field names whose values the approval card shows, see [The approval card](#the-approval-card) | the card shows no values |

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
- A JSON body without `Content-Type: application/json` (an `rpc` row also takes `application/json-rpc`), with a charset other than UTF-8, or with a `Content-Encoding`.
- A query with the same field twice, a name without `=`, a broken `%`, `;`, `+` or a control character. Write a space as `%20` and a plus sign as `%2B`. This applies when `query` names fields or `no_secrets` is on.

`no_secrets` knows common key formats and long strings of letters and digits. It is a safety net, not proof that a request holds no secret.

`door add` refuses rules it does not know. A job file can narrow a door's rules for that job, see [Job rules](agent-jobs.md#job-rules).

A version of Item 17 without request rules, `address` or plain http cannot read a door file that uses them, and then no door works. Remove those doors before you go back to an older version.

### MCP and JSON-RPC

```json
{"mcp": {"handshake": true, "tools": ["search", "create_report"],
         "arguments": {"create_report": {"fields": {"title": {"text": 200}}}}}}
{"rpc": {"methods": ["report.get", "report.create"],
         "params": {"report.create": {"fields": {"title": {"text": 200}}}}}}
```

- `tools` and `methods` list the exact names a caller may use. Every other tool or method is refused.
- `arguments` and `params` are optional and hold one allowed value per listed name. A name without one takes any arguments.
- `handshake` allows the calls an MCP client makes around its tool calls: `initialize`, `notifications/initialized`, `ping`, `tools/list` and `server/discover`. `tools/list` still names every tool the service has. A row can have `handshake`, `tools` or both.
- `"answers": true` allows the fields `inputResponses` and `requestState` in calls of the listed tools. An MCP client uses them to answer a question the service asked first, such as a confirmation before it sends a message. Without it both are refused. The gate does not check what the answer says. An approval covers it, so a first call and its answer each need their own touch on a `touch` row. The card says that a request holds such an answer. Leave out `no_secrets` on this row when the service's `requestState` is a long string of letters and digits.
- A request holds one call. A JSON array of calls is refused, and so is a field that JSON-RPC 2.0 does not have. An `id` is a whole number or a text of at most 128 characters.
- An MCP row also passes on `Mcp-Session-Id` and `MCP-Protocol-Version` with up to 128 plain characters, and `Mcp-Method` and `Mcp-Name` when they say the same as the body. The caller gets the answer's `Mcp-Session-Id` back. `item17-door` does not print it; `gw.request` returns it. The Kubernetes workload relay passes on none of these headers.
- Allow only `POST` for an MCP service. The gate does not keep sessions.

### GraphQL

```json
{"graphql": {"query": ["issue", "viewer"]}}
{"graphql": {"mutation": ["issueUpdate"]}}
```

- The list holds the exact root fields a caller may use, of a query or of a mutation. For both, write two rows, see [Several rows on one path](#several-rows-on-one-path). Subscriptions are refused.
- Only root fields are checked. Arguments, variables and everything below a listed field are not, so what a caller can reach there depends on the account.
- Every root field counts: under its own name when it has an alias, inside a fragment, and also with `@skip` or `@include`. `__schema`, `__type` and `__typename` need to be listed too.
- The body is a JSON object with `query`, and optionally `variables` and `operationName`. Any other field, such as `extensions` for a stored query, and a JSON array of requests are refused. A row with this body cannot allow a URL `query`, because some services take the document from there.
- A document has one operation, at most 65536 characters, 10000 parts (names, values and marks) and 40 levels.
- The gate refuses a document that a service could read in a second way: the same argument, variable or fragment twice, a missing fragment, a control character or unusual line break, and a block string (`"""`) with a quotation mark in it. Send such text in `variables`.

### The approval card

For a `window` or `touch` row with an `mcp`, `rpc` or `graphql` body, the first line of the card names the tool, method or GraphQL fields. `show` adds values, for example `"show": ["account_id", "code"]`:

```text
reports-create: POST /mcp: create_report
session:operator
title = "Week 3"
code = "async () => { ..." (cut, 2,310 characters in all)
1 more field, not shown
```

- A row with a `prefix` or `pattern` path also shows the exact path of each request, with or without `rules`: `Path of this request: "/reports/7/publish"`. It says when the URL has a query, but does not show it. A path segment that looks like a key is not shown. The desk touch and the lists show only the first line of a card, with the declared path.
- `show` names top-level fields of a `json` body, of a tool's `arguments` or of a method's `params`. It does not work with an `"any"` body.
- For a `graphql` body it names arguments of the listed root fields, also inside an input object: `"show": ["reportUpdate.id", "reportUpdate.input.title"]`. The card shows the value that is really used, with variables and their defaults filled in. When a document calls more than one root field, the card says how many, numbers the values, and shows at most 7 of them.
- A text is always in quotes. A quotation mark, a line break and every character outside ASCII appear as a code, such as `\"`, `\n` or `\u00e9`, so a value cannot look like the card's own words.
- A line has at most 300 characters. The card says when a value is cut, how many fields or values it does not show, and that the URL has a query.
- A value that looks like a key is not shown. That check knows common key formats only, so leave out fields that can hold a password. The approval service keeps shown values in its state file after the request ends.

What an approval covers is described in [Approvals](approve.md).

### Several rows on one path

Rows for the same method and path let one service have more than one tier, for example free reads and a window for changes:

```json
{"id": "reports-search", "methods": ["POST"], "path": {"exact": "/mcp"}, "tier": "free",
 "rules": {"body": {"mcp": {"handshake": true, "tools": ["search"]}}}},
{"id": "reports-create", "methods": ["POST"], "path": {"exact": "/mcp"}, "tier": "window",
 "rules": {"body": {"mcp": {"tools": ["create_report"]}}}}
```

`door add` accepts them when one of these holds, and refuses them otherwise:

- Both rows have an `mcp` body, or both have an `rpc` body, and no tool or method is in both. Only one of them can have `handshake`.
- Both rows have a `graphql` body, and no root field of the same kind, query or mutation, is in both. A document with fields from two rows is refused; send them separately.
- No caller can use both rows, for example `"users": ["session"]` and `"users": ["job:report-writer"]`.

- The looser row has a `prefix`, the other row has a stricter tier and covers only part of those paths, and every caller of the looser row may use the stricter one too. The stricter row then decides each request that fits both. This does not work for a row with an `mcp`, `rpc` or `graphql` body.

So one row decides a request, and the order of the rows does not matter.

The last case allows free reads with exceptions. `contains` narrows a `prefix` to paths that hold at least one of up to 50 words:

```json
{"id": "reports-read", "methods": ["GET"], "path": {"prefix": "/"}, "tier": "free"},
{"id": "reports-private", "methods": ["GET"], "path": {"prefix": "/", "contains": ["secret", "token", "/keys"]}, "tier": "window"},
{"id": "reports-members", "methods": ["GET"], "path": {"exact": "/members/"}, "tier": "window"}
```

- A word counts anywhere in the path, also inside a segment, in upper or lower case. `/keys` matches `/keys` and `/keysets/7`, not `/monkeys`. The query is not searched.
- `contains` works only on a `window` or `touch` row, so it can only make a request need more, never less. A caller who may not use the stricter row is refused; the free row is not used instead.
- The stricter row's own `rules` apply to the request, not the free row's.
- `door add` shows the words and which rows a stricter row goes before.
- New paths of the service that hold none of the words are free. List every read you know to be sensitive, and use a list of allowed paths instead where that is possible.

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

To change an installed door, run `door add` with the new version of its file and `--replace`. The jobs that use it stay installed. The change is refused when a job's grant no longer fits, and the message names the job. The door keeps its sealed credential unless you give a new one with `--secret-fd`. Passes for the earlier version stop working, so a job that is running can be refused at that door until its pass is refreshed.

`door add` takes several files. To install or replace doors and jobs together, use `klass add`, see [Agent jobs](agent-jobs.md#change-jobs-and-doors).

An allowed operator can call the installed door with `item17-door reports GET /reports`. A request body comes from standard input and is sent as `application/json`; add `--content-type TYPE` for anything else.

`--header 'Name: value'` sends one more header and can be repeated, for example `item17-door --header 'If-None-Match: "example"' reports GET /reports`. It replaces the command's own `Accept` or `Content-Type`. The job command `gw` has the same option, and `gw.request` takes a `headers` dictionary. The clients refuse the pass and approval headers and every other `X-Item17-…` or `X-<prefix>-…` header, `Host`, length and connection headers, and values with line breaks, control characters or non-ASCII text. The gate decides which of the other headers reach the service and drops the rest without an error.

A version 1 declaration does not become a version 2 door by changing its version number: review the fixed destination, credential placement, callers, and each method/path/tier before adding a new definition.
