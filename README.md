# Item 17 Framework

Item 17 Framework, by The SiC Lab (Dan Pittman & Mabus), https://thesiclab.mabus.ai

Give every scheduled job of an always-on agent its own Unix user, its own private network and one way out: a
gateway that checks a short-lived token, builds the request from a fixed verb and attaches the real credential
itself. A job that reads a prompt injection can then do what its class allows and nothing else: no root, no other
job's data, no gateway credential to carry off. A job class reaches the outside only through the chain. The
exception is a documented class without a private network (backup, a fixed forwarder): it uses the host network,
held by its unit's IP rules. A class can still hold raw credentials of its own (a Claude class's subscription token,
anything in its `credentials.raw`). See [docs/limits.md](docs/limits.md) for both.

It runs on one Linux box with systemd. It is not a container platform and not a product: it is what two of us
built to move a home agent's jobs off a user that had sudo, generalised so you can do the same.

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

- **mint**: systemd itself asks it for the run's token (SO_PEERCRED, the unit's cgroup, a pidfd, replay and
  pid-reuse checks). Ed25519 JWTs shaped as OAuth Transaction Tokens, 15 minutes by default.
- **bridge**: the only thing a job can reach inside its `PrivateNetwork=`; adds the token, refreshes it at two
  thirds of its life, runs the job as its child.
- **gate**: checks the caller's kernel uid against the token and the route against its scope, then writes the
  upstream request itself from a fixed verb. The job never builds HTTP.
- **agentgateway** ([agentgateway](https://github.com/agentgateway/agentgateway) v1.7.0, pinned): JWT check against a
  local JWKS, CEL policy per route, rate limits per class, the credential from a sealed file.

A job class is a manifest in strict TOML (unknown keys are errors). To add one today, you put its script in place,
write its manifest, seal any credential it needs, then run `item17 install-class`. That command does the rest: the
user, the units, the gate policy, the gateway config, a TEST run, then the timer. One manifest and one command per
job is planned, not built (see [docs/limits.md, "Not built yet"](docs/limits.md#10-not-built-yet)).

## Status

v0.1.0. It runs one real box with 24 classes (see [docs/real-box.md](docs/real-box.md)). Tested on Ubuntu
24.04, amd64 only: that box, and both ways in run end to end on a fresh Ubuntu 24.04 VM. Two people, no support promise. Read [docs/limits.md](docs/limits.md) before you rely on it,
and [docs/design-notes.md](docs/design-notes.md) for why it is built this way.

### Known issues

Open bugs in 0.1.0, each with a planned fix. None of them weakens a job's sandbox, the gate or the gateway; they
are clean-up and undo gaps, mostly on the existing-setup (migrate) path.

- [#33](https://github.com/thesiclab/item17/issues/33): a class's plan, undo and `remove-class` name the wrong group
  when `site.toml` sets a queue alias, and leave a `[service]` class's ingress group behind.
- [#34](https://github.com/thesiclab/item17/issues/34): the undo of a cron migration that stopped before its cutover
  refuses; the old crontab line is still live, so remove the class with its own undo.
- [#35](https://github.com/thesiclab/item17/issues/35): the close removes an old unit but leaves its drop-in folder,
  which `item17 check` then reports every night.
- [#39](https://github.com/thesiclab/item17/issues/39): for a user-timer migration, an old `.socket` stays enabled at
  the cutover and the close does not see it. Until the fix, do not list a socket in a migrate record; disable it by
  hand.

## Requirements

- Linux kernel >= 6.5 (`SO_PEERPIDFD`), systemd >= 255, cgroup v2, nftables, POSIX ACLs on `/srv`
- Python >= 3.11 with `cryptography` and `PyJWT` (tested: Ubuntu's python3-cryptography 41.0.7, python3-jwt 2.7.0)
- agentgateway v1.7.0 linux-amd64 (`tools/fetch-agentgateway.sh` downloads it and checks the pinned sha256)
- a local stub resolver (`127.0.0.53` or `127.0.0.1` in resolv.conf); not inside a container
- `kernel.core_pattern` keeps a job's `LimitCORE=0`: a file pattern, `|/bin/false`, or systemd-coredump given `%c`
  as its limit. A pipe to apport or another collector would receive a crashing job's memory, tokens included. Ubuntu
  runs apport by default; the quickstart turns it off, and `item17 preflight` FAILs while the pattern pipes to it.
- TPM2 strongly recommended. Credentials are sealed with `systemd-creds`, host key plus TPM2. Without a TPM the
  host key alone is the fallback, and `item17 preflight` warns. `systemd-creds` needs the TPM2 libraries (libtss2)
  to use the TPM; on Ubuntu 24.04 the quickstart installs them, and preflight names them when missing. The host key
  protects against a copied credstore, not against root or a stolen disk that holds the host key too. See [docs/limits.md](docs/limits.md#2-secrets-and-the-tpm).
- Ubuntu 24.04 is the tested OS. Debian 13 and Fedora 41+ likely work and get a WARN from `item17 preflight`.

## Two ways in

- **Fresh box**: [docs/quickstart.md](docs/quickstart.md). Get the code, write `site.toml`, run `install-core`.
  Then for each job: copy its script in, write its manifest, seal any credential, and run `install-class`.
- **Existing setup** (many jobs under one user with sudo): `item17 inventory` first (read-only, names only, never a
  secret), decide per job, then `item17 migrate` one job at a time: TEST against the old job's last run, cutover,
  undo ready. Then `item17 close` and, optionally, `item17 egress-lock`. Step by step:
  [docs/existing-setup.md](docs/existing-setup.md).
- **Empty Trailcam pipe**: [docs/trailcam-native.md](docs/trailcam-native.md). Install only the native pipe and status
  reader with `tools/item17-native`, then optionally enroll a Telegram notifier for one chat and topic.
- **Scheduled agent jobs**: [docs/agent-jobs.md](docs/agent-jobs.md). Give Claude or Codex a brief and a timer;
  the job publishes a report and can notify a Telegram topic.
- **Job code store**: [docs/jobs-store.md](docs/jobs-store.md). Verify, approve, test and roll back releases of job code.
- **Rotating credentials**: [docs/rotating-credentials.md](docs/rotating-credentials.md). Re-seal a CLI session after a job refreshes it.
- **Failure triage**: [docs/heal.md](docs/heal.md#heal-cases-and-the-heal-agent). The optional heal agent asks Claude
  about a failed unit and leaves a bounded verdict for the healer.

Every root subcommand writes a script, prints its plan, asks `Go ahead? [y/N]`, writes its undo first and verifies
after. `--simulate --root DIR` runs the same script against a temp root.

### Optional credential indicator for Trailcam or omp

On a systemd host with a credential-mode authority, build `tools/item17 install-credential-status
--site site.toml --provider /path/to/provider.py --client-gid "$(id -g operator)"` (use the login from
`[operator].user`). Before executing the generated `run.sh` as root, stage the reviewed bundle in a root-only
directory with trusted ancestors, and verify its digest there against the reviewed artifact. Do not run a
root script from a writable checkout. The installer refuses to replace existing files, writes an undo first,
and tests the socket as the client user. The verifier samples the provider under a separate unprivileged identity.
Use `--simulate --root DIR` to exercise the same installer in an empty temporary directory.

Without a mode authority, omit `--provider`. The receive-only socket returns no data and the footer says **Status unavailable**. To attach an authority later, install the reviewed provider as `/usr/local/lib/item17-credential-status/provider.py` (root-owned, mode 0644), then restart `trailcam-credential-status.service`. If the file was added after setup, remove it separately before running the indicator's undo.

The site provider is trusted Python code, installed read-only and run without privileges. Its
`read_observation()` must sample the local authority on **each call**, never read client input, and never
grant or extend access. Return `None` for unknown (including stale or unverified state). For a verified state
return a dictionary: `mode` (`locked` or `active`), `seconds_left` (`None` or a positive integer up to 86400),
and `valid_for_ms` (positive integer bounded by the authority's freshness and, if active, its actual expiry).
The native Trailcam installer ships a site adapter that reads the local Sas lease. For that authority, only a
verified, fresh lease means Sas is active. Other authorities can supply their own adapter with `--provider`.
If your broker removes a record on teardown, use an independent check that it has stopped before reporting
`locked`. A missing record alone is not a general proof that the broker has stopped.

Clients connect to `/run/trailcam-credential-status/status.sock`, send nothing and read one JSON object to EOF.
An empty response is unknown, not locked. The endpoint belongs to root and the client's primary group, mode
`0660`. The responder runs as a separate systemd dynamic user with no capabilities. It cannot create sockets
or connect to an authorization service. An indicator is not proof that a particular caller can use a credential.

## What is in the repository

| Path | What |
| --- | --- |
| `mint/` `bridge/` `gate/` `agentgateway/` | the chain |
| `manifest/` | the manifest schema and the generator (units, timers, sysusers, tmpfiles, gate policies) |
| `common/config.py` | the site config: every site value (prefix, operator, ports, networks, routes) comes from `site.toml` |
| `common/registry.py`, `examples/site-package/` | the site package interface and a sample adapter (Zabbix). The release ships two adapters: this sample and the AWS EBS adapter below |
| `cli/`, `tools/item17` | the `item17` command |
| `client/` | the job-side library (gateway calls, alerts, heartbeat, journal reads) |
| `alert/` `jread/` `install/` `backup/` `inventory/` `migrate/` | alerts, journal reader, checks, backup class, inventory, migration |
| `templates/` | unit, nft, sysusers and tmpfiles templates (`@PREFIX@` and friends) |
| `adapt/aws_ebs.py`, `docs/aws-ebs.md` | an optional AWS login adapter: grow a cloud data volume and its filesystem through fixed verbs, with an identity the session never holds |
| `adapt/upgrade.py`, `common/upgrade_verbs.py`, [docs/upgrade.md](docs/upgrade.md) | batch approval for checked upgrade proposals and the fixed verb table shared with the host gate |
| `adapt/remote_door.py`, `tools/item17-remote`, [docs/remote-door.md](docs/remote-door.md) | a local approval door for fixed SSH and Kubernetes changes, without giving the operator's session the service credentials |
| `agentgateway/oauth_mcp.py`, [docs/mcp-oauth.md](docs/mcp-oauth.md) | use an operator-enrolled OAuth grant on a read-only MCP route |
| `wallet/`, `tools/item17-wallet`, `docs/wallet.md` | an optional wallet door: a Safe owned by your hardware wallet; the agent pays inside on-chain caps, everything else waits for the device |
| `adapt/vault_*.py`, `docs/vault.md` | an optional vault front: `item17 vault`, a door to Proton Pass and 1Password; values only in Sas Mode and only into a command, masked in its output |
| `common/upgrade_verbs.py`, `docs/upgrade.md` | the upgrade gate's verb table: the fixed strings an upgrade adapter sends to a host's forced-command gate, their deny lists and the gate's answer (the adapter and the host gate come next) |
| `adapt/slack_socket.py`, `docs/slack-socket.md` | an optional Slack Socket Mode door: holds a Slack app's socket for one class and writes the events it lists to that class's queue, so the class needs no internet egress |
| `heal/`, `docs/heal.md` | an optional healer: every 5 minutes it repairs a fixed list (clear a stale failure report, restart a listed always-on unit, reload changed unit files), alerts the rest, and hands failures to a heal agent class when one is installed |
| `templates/docker/`, [docs/docker.md](docs/docker.md) | optional rootless Docker for the operator with proxy-only egress |
| `hooks/session_gate.py` | the session hook: the guard each of the agent's tool calls passes through; denies what needs the window or a touch, with the way forward |
| `adapt/approve_gate.py`, `common/door.py`, `tools/approve-enroll`, `templates/approve/@PREFIX@-approve.service` | the approval service: requests, the window, cards and cancel on one root-owned Unix socket (no network port); the doors' client; YubiKey enrolment |
| `docs/github.md`, `tools/item17-gh` | [GitHub identity lanes](docs/github.md): GitHub CLI and Git through the gate with local passes; GitHub credentials stay in agentgateway |
| `adapt/ops.py`, `tools/item17-ops`, [docs/ops.md](docs/ops.md) | the optional local ops door: fixed operations, Unix peer credentials, and single-use approvals |
| `adapt/approve_exec.py`, `adapt/approve_gate_exec.py`, `adapt/approve_operator_wire.py` | the laptop executor: writes grants, the window and the tier list only after a verified proof; lock up |
| `common/approve_enroll.py`, `tools/approve-master-set` | enrolment of approval keys and the 24-word recovery phrase |
| `common/tiers.py`, `common/tiers_decide.py`, `templates/approve/`, `tools/tiers-seed` | the tier list (Free, Window, Touch per action), the pure decision for one call, and the laptop policy the list is seeded from |
| `common/approve_canon.py`, `common/approve_verify.py`, `common/approve_desk.py`, `docs/approve.md` | the approval core: canonical records and the verifier of a touch (WebAuthn assertion, recovery phrase, one touch for a batch) the root executor runs before it acts |
| `adapt/run_exec.py`, [Approve to run](docs/approve-to-run.md), [Script review](docs/script-review.md) | review an exact root-script bundle, approve its plan with one touch, and check the resulting changes |
| `keysweep/`, `docs/key-sweep.md` | the key sweep: a weekly gitleaks scan as the operator's user (read-only, no network) of every credential it can read outside the doors, the class that reports it, and the sweep with the user every install ends with (`item17 sweep`) |
| `examples/` | a commented `site.toml` and example classes |
| `tests/` | component tests with fakes; no test reads the host it runs on |
| `tools/scrub-check --allow tools/scrub-allow.txt .` | the privacy check this repository runs on itself (the command CI runs; the tool needs a tree or `--text FILE`) |

Tests: `python3 -m unittest discover -s tests -t .` (the agentgateway live tests skip without `vendor/`; run
`tools/fetch-agentgateway.sh` to include them).

## The guide

The write-up [One user per job: moving an always-on AI agent off root](https://thesiclab.mabus.ai/projects/item-17-framework/)
tells how this was built and installed on the real box: the audit, the threat model, the design, the install stage
by stage, what broke and the lessons. This repository does not copy it.

## Upstream

The parts of this repository that upstream features would delete, listed as a roadmap: a Unix socket listener for
agentgateway that exposes the peer uid to policy; workload identity federation for the Anthropic provider; an
`actorToken` read from a file; systemd `LoadCredential=` as a per-run token minter.

## Contributing

Every change starts as an issue, and the pull request that makes it says `Closes #N`. See
[CONTRIBUTING.md](CONTRIBUTING.md) for labels, signed commits and how reviews work.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Security reports: [SECURITY.md](SECURITY.md).

Drawn by Mabus and its agents. The SiC Lab: Dan & Mabus.
