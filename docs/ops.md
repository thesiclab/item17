# Ops door

The optional ops door runs fixed local operations. `tools/item17-ops verbs` lists what your account can ask for. The kernel gives the socket server your Unix UID. An argument, environment variable, or JSON field cannot pick the caller or its table. Root and the door's approval account cannot call it.

## How a call goes

The door checks the verb and its exact operands first. It binds the caller, arguments, input (if any), and checked facts about the target into the approval hash. Examples of facts include a process's start time or a disk's identity. Input is bound with a random nonce and is not logged.

The strictest matching row in the live [tier list](approve.md) wins. A missing row counts as Touch. An unreadable list refuses all calls, including housekeeping.

- **Free:** the door still asks the approval service, which checks Lock up and signed denials, and runs at once. If the approval service does not answer, the call fails closed with exit 69.
- **Window:** the door uses the public approval socket and also checks the local window and lock-up marker. If the window is closed, the call parks.
- **Touch:** the call parks for a single-use grant. Opening a window does not authorize it.

The door talks to the existing approval socket as its dedicated `<prefix>-ops` system account, not as root or as the caller. If the decision changes between the two services, the door refuses. There is no separate ops approval socket or private denial API.

| Exit | Meaning |
| --- | --- |
| 0 or the operation's exit | The call ran. Output may be capped. |
| 64 | The request shape or verb is not accepted. |
| 69 | No authorization was confirmed by the approval service. |
| 70 | Unknown caller, connection error, or internal error. Check status before asking again. |
| 75 | Parked. The response names the request ID. |
| 77 | Refused by policy, or the operation is no longer eligible. |

## Parked calls

The runner checks requests oldest first. It expires old requests and deletes their input. It asks the approval service for status, rechecks the facts and the live tier, and takes the shared install lock for mutations that need it. A busy lock waits; changed facts or a changed tier require a new request.

Before a `use` RPC, the runner records `running` on disk. It executes only after a successful `use`. An ambiguous reply does not permit execution or another attempt. On restart, `running` becomes `unknown`. Check the target before asking again. The runner never replays a change.

Request state and ordinary results stay under `/var/lib/<prefix>-ops` for 14 days after they finish. Parked input is under `/run/<prefix>-ops/payload`; reboot loses it and expires the affected requests. A parked `cred-decrypt` result is only yes or no. It is kept under `/run/<prefix>-ops/secret-results` and can be fetched once, within an hour.

## Housekeeping

| Verb | What it does |
| --- | --- |
| `verbs` | List your verbs and their live rows. |
| `status [request]` | List your requests or show a single request's state and expiry. |
| `result <request>` | Return your finished request's output and exit. |
| `cancel <request>` | Cancel your own parked request and discard its input. |
| `history [-n N]` | Show your audit entries, newest last (at most 1000). |
| `bundle-submit <folder>` | Snapshot an Item 17 bundle for manual review. |

Another caller's request is indistinguishable from a missing request. A submitted bundle must be readable as the caller and outside private roots. Its snapshot and attribution live under `/var/lib/<prefix>-ops/bundles/<digest>/`. The service never runs a bundle. The public approval service does not offer the private bundle review and execution pipeline; the operator reviews the snapshot and handles it separately.

## Caller tables

Both tables include housekeeping. `requester` gets only `disk` in core, always at Touch. `agent` is the full table name, not a Unix account name.

| Full table | Scope |
| --- | --- |
| `logs`, `containers`, `host-facts`, `peek` | Bounded journal queries, projected container metadata, fixed host facts, and scoped file reads. |
| `peek-private` | Reads from configured private roots, with credential-path and caller-access checks. |
| `cred-check`, `cred-decrypt`, `cred-seal`, `cred-unseal` | Declared job credentials under the trusted encrypted store. No plaintext result. Replacement requires Touch. |
| `job`, `fw-service`, `unit-enable` | Installed job units, an explicit list of framework services, and the reviewed approval-touch restart pair. |
| `access-probe`, `job-exec`, `fw-check`, `nft-try` | Fixed identity, access, framework, and isolated firewall rule checks; no caller-provided command. |
| `rm-data`, `shred`, `job-reset`, `acl` | Data changes inside configured roots, with oversight, link, and mount checks. |
| `sysctl`, `netcfg`, `tpm-pcr`, `linger`, `broadcast`, `passwd` | Listed runtime settings, bounded console messages, and eligible account controls. |
| `apt`, `undo`, `kernel`, `reboot` | Package changes, opted-in root-owned undo scripts, boot choices, and a scheduled reboot that checks blockers again. |
| `firewall`, `fw-temp-allow`, `audit-rule` | Scoped UFW rules and ops-owned audit watches. |
| `kill`, `user-add`, `disk` | Checked process signals, nologin job accounts, and explicitly named removable disks. |

APT uses the host's configured archives. The door binds the simulated transaction and passes it to the APT protocol 3 `Pre-Install-Pkgs` hook. The hook rejects unpack, configuration, or removal outside the approved package versions and architectures before dpkg runs. There is no system-wide hook for APT invoked outside this door.

The door has no arbitrary shell, sudoers edit, private notes repository, site-specific credential export, monitoring test, or reviewer sandbox. Those are not core verbs. A site can add its own fixed operations through a trusted site package.

## Audit and alerts

The audit is root-only at `/var/log/<prefix>-ops/audit.jsonl`. Entries are hash chained, and the service writes chain heads to the journal. The log rotates monthly or at 32 MiB and retains segments for 400 days. As root, use `tools/item17-ops-audit --verify` to check the chain against the journal, or `--tail [N]` to inspect it. The door sends counts, not operation arguments or output, through the existing alert sender.

## Turn it on

1. Install the framework and set up the [approval service and live tiers](approve.md). On an existing tier list, use the normal tier policy process to add the desired `root-*` rows from `templates/approve/tiers-catalog.json`. The installer does not replace your tiers.
2. In the installed, root-owned `site.toml`, set `[ops] enabled = true` and list the permitted Unix accounts in `callers`. Add `<prefix>-ops` to `[approve] door_users`; this is the system account, not a caller. Restart the approval service after the installer has created that account.
3. Build `tools/item17 install-ops --site FILE`. Review the generated bundle and stage it under root-owned, non-writable ancestors before running `sudo bash run.sh`. The bundle installs and tests the socket and runner. It writes an undo script first. Undo removes the units and configuration it installed but retains audit and request state. Do not install from a writable checkout as root.
4. As a configured caller, run the installed `tools/item17-ops verbs`. Restart the runner and approval service after changing their site configuration. Stop `<prefix>-ops.socket` and `<prefix>-ops-runner.service` to take the door offline.

| `[ops]` key | Default and meaning |
| --- | --- |
| `enabled` | `false`. An off door accepts no caller. |
| `callers` | `{}`. Unix account name to `agent` or `requester`; duplicate UIDs are refused. |
| `data_roots` | `[]`. Absolute data roots for destructive verbs and ACL changes. |
| `private_roots` | `[]`. Absolute roots that `peek-private` may check. |
| `protected_users` | `[]`. Additional accounts protected from signals, password changes and identity probes. Root, the operator and configured callers are always protected. |
| `firewall_cidrs` | `[]`. Allowed IPv4 ranges for the firewall verbs. |
| `network_interfaces` | `[]`. Non-management interfaces that `netcfg reconfigure` may target. |
| `apt_guarded_packages` | `[]`. Packages protected against removal in addition to the core guard list. |
| `reboot_busy_units` | `[]`. Additional units that must be idle before reboot. |

The shared lock is `/run/<prefix>-lock/install.lock`. Use the framework's install bundles rather than changing live files independently of the lock. The ops socket is local only; no network gateway route grants access to it.

## Site verbs

Set `[site_package] entry_points` with `ops_verbs = "mysite.ops_verbs"`. This root-trusted module defines `ops_verbs(site)` and returns `OpsVerb` declarations. Each declares a name, permitted rows and caller tables, an input byte limit, and a `prepare(ctx, argv, body)` function. Prepare validates operands without mutating them and returns a `Plan` with rows, checked facts, a summary, and a fixed executor. A mutating executor must recheck the target under the install lock before changing it. It cannot replace a core verb. Add the site's rows to its tier policy; an unknown row is Touch, not Free. See the [example site package](../examples/site-package/README.md).
