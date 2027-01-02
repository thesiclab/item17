# Jobs and door grants

Use `newjob` to install an agent-job class, including its command, sandbox, and schedule. A class uses its own operating-system identity; give it only the doors and rows it needs.

For a one-shot check without a model, set `[agent]` to `engine = "watch"`, `brief` (a normalized absolute file path under `/usr/local`, the framework tree or a read-only bind) and `time_limit_sec` (at least 60 and at least 120 below `sandbox.runtime_max_sec`). Item 17 passes these settings to your command and TEST through the site-prefixed `AGENT_ENGINE`, `AGENT_BRIEF` and `AGENT_TIME_LIMIT` variables. Do not set them in `[environment]`. Watch jobs take no `model`, `notify`, raw credentials or publishing grant.
Keep writable watch state separate from publication folders, including when the site supplies its own state paths.

For example, this fragment grants read access to the [reports door](doors.md):

```toml
[routes.reports]
rows = ["reports-read"]
```

The key after `routes.` is the door name. An empty `[routes.reports]` table grants every row that admits the class; `rows` narrows the grant to the listed permitted IDs. `rules` narrows what the requests may contain, see [Job rules](#job-rules). Other keys in the table are opaque parameters for that door. Item 17 carries them in the signed pass without interpreting them. Choose a read-only row for TEST; TEST must not gain permissions that the normal run lacks.

## Deterministic jobs

`newjob --skeleton --kind agent-job report-writer` creates `jobs/report-writer/job.toml` disabled, with no door grants. Keep `[agent] engine = "deterministic"` for a program that runs without a model. Replace the placeholder command and TEST with your reviewed program, choose its trigger, then run `newjob report-writer` to validate the file and print the enrollment command.

```toml
command = ["/usr/bin/python3", "-I", "/usr/local/lib/site-code/report.py", "run"]

[agent]
engine = "deterministic"

[helpers]
test = ["/usr/bin/python3", "-I", "/usr/local/lib/site-code/report.py", "--test"]
take = ["/usr/bin/python3", "-I", "/usr/local/lib/site-code/report.py", "take"]

[io]
consumes_queue = true

[schedule]
on_boot_sec = "2min"
on_unit_active_sec = "15min"
queue_trigger = "take"
```

`helpers.test` is required, even for a manual or disabled job. It must start with the **same entry point** as `command`: the executable, or for a recognized interpreter the exact argv through the first absolute script path, including interpreter options. Without an absolute script path, the entire interpreter command must be the prefix. A test flag or subcommand may follow instead of the normal arguments. A separate test script is not sufficient. TEST must not send or change anything; its door grants may contain only free reads. It never gets a timer or queue trigger.

Choose the smallest trigger that fits:

- **Manual:** omit `[schedule]` and `[service]`. `jobctl run report-writer` prints how to start it. Enrollment runs TEST, not the main command.
- **Scheduled:** use `on_calendar = ["daily"]` or `on_boot_sec` with optional `on_unit_active_sec`. A helper can have its own `[schedule.helpers.<name>]` timer.
- **Event:** `path_changed = ["/srv/pub/notes/today.json"]` starts the main command. With `io.consumes_queue = true`, `queue_trigger` starts a named helper or `"@main"` for JSON files in the class's own queue. Consume each file to avoid repeated starts. Alternatively, `queue_start = "json"` or `"uuid"` starts the main command and requires a fallback timer.
- **Always on:** use `[service]` with `heartbeat_sec = 60` and have the program update `$I17_HEARTBEAT` at least that often (default prefix). No main timer or path triggers; helper timers are allowed. For a fixed peer, use the [forwarder](#fixed-forwarders), not host networking. The install TEST must work before the service and its sockets start.

Set `enabled = true` only when ready to activate the declared triggers and sockets. Deterministic jobs cannot use `stop_post` or `after_run`. The model engines keep their existing restrictions: no host networking or forwarders, and no service or queue helper trigger for Claude or Codex.

## Backup network exception

A scheduled deterministic backup that cannot use a fixed forward needs a separate grant in the root-owned `site.toml`:

```toml
[classes]
privileged_code_dir = "/usr/local/lib/site-code"

[classes.backup_network]
archive-copy = ["192.0.2.7/32"]
```

The `archive-copy` job must request the exact same set:

```toml
[sandbox]
private_network = false
ip_address_allow = ["192.0.2.7/32"]
```

For a backup that needs a release input, list its exact current path under `[classes.release_data_binds]` for that class. A matching environment value mounts just that input read-only, from the candidate during TEST and the active release during normal runs. Program paths must be literal.

This grants IP access on **all ports** at those addresses, outside the doors, including for TEST and helpers. Everything else stays denied. Use 1–32 distinct IPv4 addresses or CIDRs no wider than `/24`. Loopback is refused except for the resolver stub `127.0.0.53`, which must be listed explicitly. Use a calendar, not a service, boot, path or queue trigger. No forwarders, binds, code roots or hardening opt-outs. The command and every helper must use [root-owned code](#site-policy); `read_everything` and credentials require their own grants. Naming a class here does not allow a plain or model job to use the exception.

## Job rules

When a door row has [request rules](doors.md#request-rules), a job can narrow them for itself. It uses the same words, under the row's ID:

```toml
[routes.reports.rules.reports-create]
max_bytes = 8192

[routes.reports.rules.reports-create.body.json.fields]
title = { in = ["Daily report", "Weekly report"] }
```

- A request must pass the door's rules and then the job's rules. A job can never allow more than the door.
- What the job does not mention stays as the door says. A field the job names becomes required, unless the job also marks it `optional`.
- `show` stays the door's: a job cannot change what the approval card shows.
- `tools`, `methods`, `query` and `mutation` lists replace the door's list with a shorter one.
- `newjob` and `klass add` refuse rules for a row the job does not have or that has no rules in the door, another kind of body, a field, tool, method or root field the door does not list, and a value that allows more than the door's.
- Two `match` patterns are compared only by the length of the text they accept. The gate still checks both, so a pattern that is too wide allows nothing extra.
- The gate reads the rules from the installed job file on every request, so changed rules also count for passes issued before. The rules are not in the pass. If the door changes and the job's rules no longer fit, the gate refuses that row for the job; `newjob --check` shows why.

An optional `[monitor]` table tells your own watcher how to check the class. Item 17 validates it but does not watch the job. Use exactly one of `success_within = "26h"` (scheduled classes: the longest time without a good run), `heartbeat_within = "15min"` or `url = "http://127.0.0.1:8090/"` (always-on `[service]` classes), or `none = "<reason>"`. `helpers = { verify = "8d" }` adds the same limit as `success_within` for a scheduled helper.

## Site policy

`[classes.release_data_binds]` in `site.toml` lists exact folders a class with `code_roots` may read as data. The folder must also be in `job_code_dirs`, or inside a folder that is:

```toml
[operator]
job_code_dirs = ["/srv/jobs", "/home/operator/jobs"]

[jobs_store]
enabled = true

[classes.release_data_binds]
sample-reader = ["/home/operator/jobs"]
```

The job file then binds it:

```toml
[sandbox]
code_roots = ["sample-reader"]
bind_read_only = ["/home/operator/jobs"]
```

The folder stays read-only and cannot hold the job's command. It is refused when it holds the operator's home or a path in `forbidden_bind_paths`.

`[classes.site_managed.<class>]` names extra job file keys (`manifest_keys`, `sandbox_keys`) that your own installer handles; Item 17 then does not install, change or remove that class.

A class with `read_everything`, a rotating credential or the backup network exception runs only root-owned code from Item 17's own folder. To keep your own code for such a class, name one more folder in `site.toml`:

```toml
[classes]
read_everything = ["backup"]
privileged_code_dir = "/usr/local/lib/site-code"
```

The folder, its parent folders and everything in it must belong to root, with no write access for anyone else and no links. `klass add`, `newjob` and `newjob --check` check this and name the first path that fails.

To hear about a failed job, name your own service in `site.toml`. Item 17 does not ship one:

```toml
[classes]
on_failure = "site-alert@%n.service"
```

systemd starts it when a run of a job or helper fails, or when the unit that starts a job from a file or queue stops working. `@%n` passes the name of the failed unit; leave it out for a service that takes no name. A normal stop of an always-on job is then not a failure. Classes use the setting they were installed with.

Only a Unix-socket adapter receives these parameters, as a base64url-encoded JSON object in `X-<prefix>-Door-Context`. Item 17 removes any caller-supplied value for this header and omits it when the parameters are empty. HTTPS upstreams never receive it.

After reviewing the full manifest, install the class with `sudo /usr/local/lib/trailcam-fw/tools/item17-native klass add job.toml --operator "$(id -un)"`. To remove it, use `klass remove <class>` with the same operator option.

## Change jobs and doors

`klass add` takes several job files, and door files after `--doors`. With `--replace` it also changes the ones that are already installed:

```sh
sudo /usr/local/lib/trailcam-fw/tools/item17-native klass add jobs/*/job.toml --doors doors/*.json --replace --operator "$(id -un)"
```

The run has one plan, one question, one saved undo and one restart of the services. Doors come before jobs, and no job starts its schedule before every TEST has passed. A failure puts everything back. A replaced job is stopped, also in the middle of a run; it keeps its user, UID, state and data. The undo refuses when one of its files was changed later: undo the later change first.

Inside the job, `gw reports GET /reports` sends `GET /reports` through the `reports` door. The pass identifies the class, unit, and UID and names only its granted doors. Gate validates the peer and pass, checks the current installed class grant and door policy, and applies the row's approval tier. The gateway independently checks the pass, door scope, and allowed subject before attaching the credential. The pass never reaches the upstream, and the job does not receive the service credential.

For a `[service]` with `ingress`, systemd creates the socket directory when the main service starts. TEST runs before the first start, so it must work without that directory. Helpers can use the directory when it exists. The rest of the host's `/run` stays hidden except for the job's allowed mounts.

## Fixed forwarders

The job keeps `PrivateNetwork=yes`. For `[sandbox.forward.peer]`, connect to the class-owned Unix socket in `$I17_FORWARD_PEER` (default prefix). The relay connects only to its fixed host and port.

A `[sandbox.forward.<name>]` table gives a job one fixed upstream outside the doors: `to = "192.0.2.20:443"` with `allow = ["192.0.2.20"]`. An address (not a host name) must be in `[network] lan_cidrs` in `site.toml`. A Tailscale address (100.64.0.0/10) must be listed there by itself, as `<address>/32`; a wider range does not admit it.
