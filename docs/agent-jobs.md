# Jobs and door grants

Use `newjob` to install an agent-job class, including its command, sandbox, and schedule. A class uses its own operating-system identity; give it only the doors and rows it needs.

For example, this fragment grants read access to the [reports door](doors.md):

```toml
[routes.reports]
rows = ["reports-read"]
```

The key after `routes.` is the door name. An empty `[routes.reports]` table grants every row that admits the class; `rows` narrows the grant to the listed permitted IDs. Other keys in the table are opaque parameters for that door. Item 17 carries them in the signed pass without interpreting them. Choose a read-only row for TEST; TEST must not gain permissions that the normal run lacks.

Only a Unix-socket adapter receives these parameters, as a base64url-encoded JSON object in `X-<prefix>-Door-Context`. Item 17 removes any caller-supplied value for this header and omits it when the parameters are empty. HTTPS upstreams never receive it.

After reviewing the full manifest, install the class with `sudo /usr/local/lib/trailcam-fw/tools/item17-native klass add job.toml --operator "$(id -un)"`. To remove it, use `klass remove <class>` with the same operator option.

Inside the job, `gw reports GET /reports` sends `GET /reports` through the `reports` door. The pass identifies the class, unit, and UID and names only its granted doors. Gate validates the peer and pass, checks the current installed class grant and door policy, and applies the row's approval tier. The gateway independently checks the pass, door scope, and allowed subject before attaching the credential. The pass never reaches the upstream, and the job does not receive the service credential.

A `[sandbox.forward.<name>]` table gives a job one fixed upstream outside the doors: `to = "192.0.2.20:443"` with `allow = ["192.0.2.20"]`. An address (not a host name) must be in `[network] lan_cidrs` in `site.toml`. A Tailscale address (100.64.0.0/10) must be listed there by itself, as `<address>/32`; a wider range does not admit it.
