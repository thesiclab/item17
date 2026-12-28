# Jobs and door grants

Use `newjob` to install an agent-job class, including its command, sandbox, and schedule. A class uses its own operating-system identity; give it only the doors and rows it needs.

For example, this fragment grants read access to the [reports door](doors.md):

```toml
[routes.reports]
rows = ["reports-read"]
```

The key after `routes.` is the door name. An empty `[routes.reports]` table grants every row that admits the class; `rows` narrows the grant to the listed permitted IDs. Other keys in the table are opaque parameters for that door. Item 17 carries them in the signed pass without interpreting them. Choose a read-only row for TEST; TEST must not gain permissions that the normal run lacks.

An optional `[monitor]` table tells your own watcher how to check the class. Item 17 validates it but does not watch the job. Use exactly one of `success_within = "26h"` (scheduled classes: the longest time without a good run), `heartbeat_within = "15min"` or `url = "http://127.0.0.1:8090/"` (always-on `[service]` classes), or `none = "<reason>"`. `helpers = { verify = "8d" }` adds the same limit as `success_within` for a scheduled helper.

A site can declare two exceptions for a class in `site.toml`. `[classes.release_data_binds]` lists exact folders a class with `code_roots` may read as data, for example `sample-reader = ["/home/operator/jobs"]`; they stay read-only and cannot hold its command. `[classes.site_managed.<class>]` names extra job file keys (`manifest_keys`, `sandbox_keys`) that your own installer handles; Item 17 then does not install, change or remove that class.

Only a Unix-socket adapter receives these parameters, as a base64url-encoded JSON object in `X-<prefix>-Door-Context`. Item 17 removes any caller-supplied value for this header and omits it when the parameters are empty. HTTPS upstreams never receive it.

After reviewing the full manifest, install the class with `sudo /usr/local/lib/trailcam-fw/tools/item17-native klass add job.toml --operator "$(id -un)"`. To remove it, use `klass remove <class>` with the same operator option.

Inside the job, `gw reports GET /reports` sends `GET /reports` through the `reports` door. The pass identifies the class, unit, and UID and names only its granted doors. Gate validates the peer and pass, checks the current installed class grant and door policy, and applies the row's approval tier. The gateway independently checks the pass, door scope, and allowed subject before attaching the credential. The pass never reaches the upstream, and the job does not receive the service credential.
