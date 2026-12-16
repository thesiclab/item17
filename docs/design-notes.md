# Design notes

Item 17 Framework, by The SiC Lab (Dan Pittman & Mabus), https://thesiclab.mabus.ai

These notes say why the framework exists, how its pieces fit, what it defends against and what it does not, and why
the main choices went the way they did. The reference pages hold the exact names: [contracts.md](contracts.md) for
ports, paths and headers, [limits.md](limits.md) for every known gap, [quickstart.md](quickstart.md) for the steps.

## Why it exists

An always-on agent box tends to grow one way. The operator's account runs the interactive session. Then a scheduled
job joins it, then another, until fifty jobs run as that account. The account has sudo. Every job can read every
credential the account can read. Several jobs read text from outside every day: web pages, feeds, mail, chat,
pull requests. One prompt injection in any of them becomes root with every secret on the box.

The framework fixes that class of problem with four rules:

1. **One Unix user per job.** Each job class gets its own uid in a fixed block. It cannot read another job's state,
   the operator's home or the credential store.
2. **A gateway for every outside call.** A job runs in its own private network namespace. The only thing it can
   reach is a bridge on loopback, and the bridge leads to the gate. Filesystem sockets ignore network namespaces,
   so the job also sees an empty `/run` with only the framework's own sockets in it (no host resolver, no system
   bus). There is no other road out.
3. **Sealed credentials.** No raw API key sits in a job. The gateway attaches the real credential after it has
   checked the job's token. Credentials are sealed with `systemd-creds` (host key plus TPM2 when present) and loaded
   by the one unit that needs them.
4. **Nothing runs as the operator but the interactive session.** Once every job has its own user, the operator's own
   user manager holds only the session and the distribution's plumbing. The checks report anything else.

The kernel enforces the first three. The fourth is a goal that the checks and two tripwires watch (see "What it is
not" below).

## How the pieces fit

```
            systemd starts the job's unit
                        |
                        v
   mint  <-- LoadCredential= on a Unix socket: a signed token for this run
                        |
   job --> bridge --> gate (Unix socket) --> agentgateway --> upstream
   (private network)   checks uid + scope     checks the token again,
                       builds the request     attaches the credential
```

### The job class manifest

A job class is one strict TOML file: its command, schedule or `[service]` block, sandbox, inputs and outputs, routes
with their fixed verbs and limits, token lifetime, quota and any raw credential it may load. Unknown keys are errors.
Policy keys on the class, never on the uid. `item17 install-class` turns a manifest into everything the class needs:
the user, the units and timers, the sysusers and tmpfiles lines, the gate policy and the gateway routes. Then it runs
the class once in TEST mode, and only then enables the timer. `newjob --check` compares what is installed with the
manifests and reports any drift.

A manifest cannot ask for something dangerous by accident. The schema refuses binds into the operator's config and
login folders, the credential store and the mint's keys. It refuses a class code path the operator could write when
the class reads everything (the backup). It refuses routes the site does not have.

### The mint

The mint issues each run's token. systemd itself asks for it: the unit's `LoadCredential=` points at the mint's Unix
socket, and systemd connects as root with the unit name in the peer address. The mint checks the caller with
`SO_PEERCRED`, the unit's cgroup and a pidfd, refuses replays and pid reuse, and answers with a short Ed25519 JWT. The
token names the class, its routes and its parameters (chat ids, hosts, tools). It lives 15 minutes by default. A
refresh carries the class's grant as installed at that moment, so a narrowed manifest reaches a running job at its
next refresh. A job can ask the mint to narrow its own token for a helper, never to widen it: a narrowed list keeps
at least one entry and a narrowed cap stays positive, because some verbs read an empty list or a zero cap as "no
limit".

### The bridge

The bridge is the only thing a job can reach inside its private network. It reads the run token from the credential
folder, keeps it in memory, adds it to each request and refreshes it at two thirds of its life. Long-running classes
recycle before their refresh chain ends: the bridge stops the job, systemd restarts the unit and the mint hands it a
fresh chain.

### The gate

The gate listens on a Unix socket. It checks that the caller's kernel uid matches the uid in the token and that the
route is in the token's scope. Then it writes the upstream request itself from a fixed verb. A job never builds HTTP:
it asks for "send this text to my chat" or "fetch this URL", and the gate fills in the chat id, topic, host list and
caps from the token. Text that looks like a secret is refused before it leaves.

### agentgateway

[agentgateway](https://github.com/agentgateway/agentgateway) is the last hop before the upstream. It checks the token
again against a local JWKS, applies a CEL policy per route and a rate limit per class, and attaches the credential
from a sealed file. It listens on loopback, and an nft rule lets only the gate's user connect to it.

### Routes and adapters

The core ships four routes: `telegram`, `anthropic`, `fetch` and `mcp`. Everything else comes from a site package, a
private Python package the site keeps outside this repository and names in `site.toml`. A site package can add:

- **adapter routes**: a small service with its own user that holds a login (a router, a cluster, a monitoring
  server) and answers fixed verbs. The gate checks each request against the class's parameters, and the adapter
  checks it again against the class the gate names. The sample adapter in `examples/site-package/` shows the shape.
- **gateway routes**: verbs the gate builds itself, with a credential agentgateway attaches, like the core's
  `telegram` route.
- compare rules for migration, records for the close, templates, generator plugins, backup decisions, extra secret
  shapes and extra deny rules for the Claude job settings.

The loader refuses a site package path that anyone but root or the loading user can write.

### Exports from the operator

Some jobs need a little of the operator's data: a list, a note, a status. A job never reads the operator's home for
it. Instead the operator side publishes exactly what one class needs into `/srv/pub/<operator>/<name>/`, readable by
that class's user alone through a named ACL entry. The nightly check fails if anything there is readable by others or
by another class. On a box that has finished moving, the exports themselves run as system units of a service user
that reads only the paths each unit binds, never as the operator. That part is site-specific, so it lives in the site
package; the core supplies the folder, the ACL rule and the check.

### The secret guard and the checks

- **The secret guard** sits in front of the operator's vault CLI wrappers. After the close it allows a read only
  when the caller's whole cgroup path is one of the session's scopes. A scope merely named like the session's but
  started inside `app.slice` does not match.
- **`newjob --check`** compares installed units, users, groups, binds, policies and credentials with the manifests.
  After the move it also refuses every operator user unit, drop-in, enable link and transient unit except the
  distribution's plumbing and the units the site lists on purpose.
- **The session write check** proves no job user can write what the operator's session loads or runs: settings,
  hooks, start files, `~/bin`, SSH config.
- **The close scan** lists what still blocks the close: an old job still enabled beside its class, a vault read from
  an unknown unit in the last 48 hours, a state that could not be read.
- **The nightly check** runs all of the above as root, plus the export privacy rule and the operator process and
  cgroup scans, and sends one counts-only alert when anything is found.

### The egress lock

After the close, `item17 egress-lock` adds an nft table for the operator's uid. It refuses network sockets opened
from the operator's user-manager unit cgroups (`app.slice`, `session.slice`, `background.slice`, `init.scope`), loopback
included. The interactive session's scopes do not match and go out as before. A loader tied to the user manager
starts those slices, loads the table in one transaction and reads it back. A timer checks every 15 minutes that each
rule still names its live cgroup, and reloads the table when one does not.

#### Docker's egress proxy

Set `[egress] proxy` to the IPv4 loopback address and port of an existing HTTP proxy. Leave it empty when not
using a proxy. This does not open network access for other operator units. If `[egress] docker = true`, the lock
checks Docker's dedicated slice before any UID exemption. It allows loopback replies and TCP to that proxy only.
Set `[egress] allow_dns = true` to also allow TCP and UDP port 53 to the loopback stub at `[egress] dns_address`.
Both switches default to false. See [Rootless Docker](docker.md) for setup and limits.

## Threat model

The attacker is text from outside that reaches a job: a prompt injection in a page, a mail, a pull request or a chat
message, or a bug in a parser that reads it. The attacker controls what that job does next.

What each layer stops:

| Layer                                    | Stops                                                                                                           |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Own uid per class                        | reading another job's state, the operator's home, the credential store, the mint's keys                         |
| Private network namespace                | any connection except the bridge on loopback                                                                    |
| Gate (uid binding, fixed verbs)          | using another class's token; a request shape the class was not given (another chat, another host, another tool) |
| agentgateway (token, policy, rate limit) | a forged or expired token; a route outside the scope; floods                                                    |
| Sealed credentials                       | carrying a raw key off the box; a copied credential store                                                       |
| Unit hardening                           | most kernel and system interfaces a job never needs                                                             |
| Session write check                      | a job changing what the operator's session runs next                                                            |

What a compromised job still has: its own uid, its own state, and everything its routes and token allow (its verbs,
its quota, its chat or hosts). A model and the helpers it starts share one uid and one token, and the gate cannot
tell them apart. So a class gets the smallest set of routes and verbs that does its work.

## What it is not

- **Not a boundary against the operator.** The interactive session keeps full sudo by design. The framework protects
  the session, and the box, from the jobs. It does not protect the box from the session.
- **The secret guard and the egress lock are tripwires, not boundaries.** The operator can stop them, start a scope
  with a name the guard allows, or move a process between cgroups. They exist so that a job left behind as the
  operator fails loudly instead of quietly. The uid split is the boundary. A missing probe line or a nightly alert is
  the signal that a tripwire was touched.
- **Not a container platform.** One Linux box, systemd, Ubuntu 24.04 tested. No fleets, no orchestration.
- **Not a sandbox for the model's reasoning.** It limits what a job can reach, not what a model decides.
- **Not a product.** Two people built it for one box and generalised it. [limits.md](limits.md) lists every known gap.

## Main decisions and their reasons

- **systemd is the identity provider.** systemd already starts every unit, knows its cgroup and can pass it a
  credential from a socket. Letting systemd ask the mint means a job never holds a long-lived secret to prove who it
  is, and a process cannot pretend to be a unit it is not.
- **Fixed verbs in the gate, not free HTTP.** A job that builds its own requests can be talked into building any
  request. A fixed verb with parameters from the token leaves an injected instruction nothing to change. agentgateway
  checks scope and subject only, so the verbs live in the gate, and the nft rule on the gate to agentgateway hop is
  load-bearing.
- **Two checks of every adapter request.** The gate checks against the class's token, and the adapter checks again
  against the class the gate names. A bug in one check does not open the route.
- **The credential is attached outside the job.** The gateway adds it after the token check, so a compromised job
  sees only its own token, which expires in minutes and works only through the chain. The one exception is a Claude
  class's own subscription token, which the Claude client needs in its environment. Each Claude class gets its own,
  sealed for that class alone.
- **Claude job settings by `--settings`, never managed settings.** Managed settings apply to every Claude Code run on
  the machine, including the operator's own session, and would switch off its hooks. `--settings` changes only the
  one run.
- **A private network for long-running services too.** A service that needs more than the gateway gets a fixed
  forwarder (a socket unit and a relay to exactly one address) or an ingress listener (host sockets handed to the
  class). It never gets open egress.
- **Recycling instead of long tokens.** A long-running class restarts before its token chain ends, so no token lives
  longer than the class's configured maximum.
- **after_run instead of a stop step.** A step that must follow every run is a helper unit systemd starts on success
  and on failure. It gets its own token. A stop step inside the main unit would get none, because the mint answers
  only while a unit is starting.
- **One site config, one site package.** Every value that names a site (prefix, operator, uid block, ports, networks,
  time zone, MCP servers) lives in `site.toml`. Everything a site adds lives in its own package. The core can then be
  read, tested and published without anyone's hosts, accounts or jobs in it.
- **Every root step is a printed script.** Each root subcommand writes a script, prints its plan, asks
  `Go ahead? [y/N]`, writes its undo first and verifies after. `--simulate --root DIR` runs the same script against a
  temporary root. Nobody runs a root change they have not seen.
- **TEST before cutover.** When a class replaces an old job (`item17 migrate`), it runs once in TEST mode (its
  `helpers.test` unit, without the routes in `token.test_without`) before its timers are enabled. The TEST output
  is compared with the old job's last run, and the old job stays live until the TEST passes. A class without a TEST
  helper is refused, unless its migrate record says `[test] use_main_unit = true`: then the TEST is a run of the
  production unit with its full scope while the old job is still live, and the plan says so. A plain
  `install-class` also runs one TEST before it enables anything (the `helpers.test` unit, or the main unit when
  there is none; a long-running class without a TEST helper has none), but compares it with nothing.
- **Move jobs one at a time, then close.** An existing box moves job by job with `item17 migrate`, each with its own
  undo. The close comes last: it removes the old units (copies kept), turns the secret guard to enforce and makes the
  nightly check strict.
- **The egress lock names what the session is not.** nft cannot match a cgroup by wildcard, and the session's scope
  names change. So the table refuses the four fixed children of the user manager, and the nightly check reports any
  other child that would escape it.
- **Undo regenerates, it does not restore.** Undoing a class rebuilds the gateway config from the manifests that
  remain, so an undo never puts back a stale copy that another class has since changed.
- **Fakes in the tests, never the host.** No test reads the box it runs on. The real kernel and systemd path is
  proven on a real box, with every install stage tested there and an undo kept.

## Upstream

Some parts of this repository exist only because an upstream feature does not yet. A Unix socket listener for
agentgateway that exposes the peer uid would remove the loopback hop and its nft rule. Workload identity federation
for the Anthropic provider could replace the per-class subscription token. The README lists these and the other
upstream items as the roadmap.
