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

### Job rules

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

A site can declare two exceptions for a class in `site.toml`. `[classes.release_data_binds]` lists exact folders a class with `code_roots` may read as data. The folder must also be in `job_code_dirs`, or inside a folder that is:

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

A class with `read_everything` or a rotating credential runs only root-owned code from Item 17's own folder. To keep your own code for such a class, name one more folder in `site.toml`:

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

### Change jobs and doors

`klass add` takes several job files, and door files after `--doors`. With `--replace` it also changes the ones that are already installed:

```sh
sudo /usr/local/lib/trailcam-fw/tools/item17-native klass add jobs/*/job.toml --doors doors/*.json --replace --operator "$(id -un)"
```

The run has one plan, one question, one saved undo and one restart of the services. Doors come before jobs, and no job starts its schedule before every TEST has passed. A failure puts everything back. A replaced job is stopped, also in the middle of a run; it keeps its user, UID, state and data. The undo refuses when one of its files was changed later: undo the later change first.

Inside the job, `gw reports GET /reports` sends `GET /reports` through the `reports` door. The pass identifies the class, unit, and UID and names only its granted doors. Gate validates the peer and pass, checks the current installed class grant and door policy, and applies the row's approval tier. The gateway independently checks the pass, door scope, and allowed subject before attaching the credential. The pass never reaches the upstream, and the job does not receive the service credential.

For a `[service]` with `ingress`, systemd creates the socket directory when the main service starts. TEST runs before the first start, so it must work without that directory. Helpers can use the directory when it exists. The rest of the host's `/run` stays hidden except for the job's allowed mounts.

A `[sandbox.forward.<name>]` table gives a job one fixed upstream outside the doors: `to = "192.0.2.20:443"` with `allow = ["192.0.2.20"]`. An address (not a host name) must be in `[network] lan_cidrs` in `site.toml`. A Tailscale address (100.64.0.0/10) must be listed there by itself, as `<address>/32`; a wider range does not admit it.
