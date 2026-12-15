# Remote door

`tools/item17-remote` asks the local door to make one fixed change. The kernel identifies the caller from the Unix socket. Only the UID of `[operator].user` can ask or read records. The client's session never gets a host key or a Kubernetes token.

| Client command | Approval row | What it does |
| --- | --- | --- |
| `remote-systemctl <host> <start/stop/restart/reload> <unit>` | `remote-systemctl` | Changes one service, timer or socket after a host-side check. |
| `remote-docker <host> <op> <name>` | `remote-docker` | Starts, stops, restarts, pauses, unpauses or kills an allowed container. `pull` takes an image reference instead. |
| `remote-compose <host> <stack> <op>` | `remote-compose` | Uses the site's stack table. The caller cannot provide a project, file or flag. |
| `remote-reboot <host>` | `remote-reboot` | Schedules one reboot and observes the host and, if configured, its node. It does not send the reboot again. |
| `pod-restart <namespace> <pod>` | `k8s-delete-pod` | Replaces a managed pod. The API enforces the approved UID. Waits up to 180 seconds for a new Ready pod. |
| `k8s-scale <namespace> <deployment/statefulset> <name> <replicas>` | `k8s-scale` | Tries one patch with tests for the UID and current replica count. Zero replicas means downtime. |
| `k8s-apply-main <manifests/path.yaml>` | `k8s-apply-edit` | Applies a checked blob from the configured branch. No arbitrary manifests, shell or repository URL from the caller. |

A Free or open Window row can run immediately. Otherwise the answer gives a request ID and an approval link. The checked arguments and target bind that request. Before a write, the door reads the target again, checks Lock up and either checks the immediate decision again or spends the parked approval once. A changed target, missing grant, closed window or expired request cannot authorize dispatch. A parked request expires after at most two hours. Sas Mode does not bypass this door.

Use `status` to list recent IDs; `status <id>` shows one record; `status --week` shows counts, refusals and the slowest grant. `check-all` probes host gate replies, Kubernetes access reviews and approval socket reachability without writing. If a reply is lost, check status; do not resend. A `claimed` record without a final outcome may need investigation on the target. Records are private to the service account, mode `0600`, under `/var/lib/<prefix>-remote`.

## Install and enable

Render `templates/remote/` with `python3 install/render.py --site SITE --out DIR`. Install the rendered service under `/etc/systemd/system` and the sysusers file under `/etc/sysusers.d`. Run `systemd-sysusers` for that file. Use the public [approval service](approve.md); add the rendered remote account to `[approve].door_users` and seed the remote rows into the site's tier list (preserve existing policy). The supplied rows default to Touch.

Install root-owned `/etc/<prefix>/remote/config.json`, using [the example](../examples/remote/config.json) as a guide. Use canonical JSON: sorted keys, compact separators, UTF-8 and no trailing newline. The unit starts only when `[remote] enabled = true` in `site.toml`. This is the only new site key. Once the configuration and drop-in below are installed, reload systemd, restart the approval service and enable the remote service. Run `item17-remote check-all` as the operator before trusting the setup.

- `v` is `1`. `hosts` maps aliases to an IP literal `address`, `port`, login `user`, and `allow` list of `systemctl`, `docker`, `compose`, `reboot`. Use an empty list to allow no changes. `known_hosts` names an absolute root-controlled trust file.
- For each host, list `protected_containers`. In `stacks`, each entry has `project`, absolute `file` and `ops` from `up`, `restart`, `stop`, `start`, `pull`. The enforced host gate must use the same stack mapping. Set `node` to its Kubernetes node name or `null`. `control_plane` requires a node and makes the door check the other nodes before rebooting.
- `kubernetes` can be `null`. Otherwise set `server` to an HTTPS IP literal, `ca_path` to the root-controlled CA, and `kubectl` to an absolute trusted `path` and its verified `sha256`. Set `pod_restart_namespaces`, `scale_namespaces`, `apply_namespaces`, `protected_namespaces`, `protected_workloads` and `scale_max` (0–10). Empty allowlists turn off the corresponding writes. The door rejects writes in protected namespaces, refuses protected names and workload labels, and refuses reboots and sensitive service stops/restarts on nodes hosting protected pods.
- Put only the required `LoadCredentialEncrypted=` entries in a unit drop-in. Host roles use `ssh-systemctl`, `ssh-docker`, `ssh-compose`, `ssh-reboot`. Kubernetes roles use `k8s-read`, `k8s-pod-restart`, `k8s-scale`, `k8s-apply`. Each operation uses its own role. Add one `IPAddressAllow=` per configured SSH address or API address (`/32` for IPv4, `/128` for IPv6). The base unit denies IP egress. The door uses strict host keys and never runs an SSH agent or arbitrary commands.

The operator installs the host gates: each key is restricted to its forced class and source address, without a PTY or forwarding. For a class, `check <words>` must be read-only and answer `ALLOWED` or `REFUSED`; a bare `check` must explicitly refuse. On a write, the gate checks the same arguments and protections itself. Keep a separate Kubernetes service account for each role with namespace-scoped rights. The read account also needs the node and pod facts used in the checks. The apply account needs only server-side apply on the admitted kinds, not Secrets, RBAC, deletion or exec. The service uses private kubeconfigs with `tokenFile`; token bytes do not go in command arguments or records. Do not rely on the door to sandbox a stolen identity. Apply cluster-side admission policy too.

## Local mirror for apply

Set `apply_repository` to `null` when apply is off. Otherwise supply `url`, `branch`, `manifests_dir`, absolute `mirror` (a bare Git repository), and `deploy_key` (the credential name for the mirror updater). The public gateway has no built-in Git route. The door does not fetch or load the deploy key. Use a separate trusted updater to fetch the configured branch into `refs/heads/<branch>` in the mirror, using the read-only deploy key and independently pinned SSH host keys. For example, from the updater with its credential already configured, fetch `refs/heads/main:refs/heads/main` from `ssh://git@example.com/manifests.git`. Make the mirror and its ancestors root-controlled, not writable by the door or the operator's session. Keep the mirror fresh before asking for approval.

Only regular YAML blobs below `manifests_dir` are eligible. The door checks client and server dry runs for the same explicit objects in allowed namespaces. It refuses unsafe pod options such as host namespaces, host volumes and privileged containers, protected placement and prebound claims. It pins the exact blob, not just the path. If that path's content changes, ask for a fresh approval. Server-side apply of several objects is not transactional: a failure may leave some changed. Investigate before any further attempt.
