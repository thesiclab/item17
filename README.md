# Item 17 Framework

Item 17 runs scheduled agent jobs as separate Unix users and, by default, puts each in a private network with a gateway for outside requests.

[Apache-2.0](LICENSE) ·
[![CI](https://github.com/thesiclab/item17/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml) ·
[![Gitleaks](https://github.com/thesiclab/item17/actions/workflows/secret-scan.yml/badge.svg)](.github/workflows/secret-scan.yml) ·
[v0.1 unreleased](CHANGELOG.md#010-unreleased)

**[Reference box](docs/real-box.md):** 24 job definitions, including the daily probe, and 24 Unix job users; jobs moved off the operator's sudo account.  
**Sandbox probe:** Inside a real job's unit with its own token: **20 ok / 89 refused / 0 FAIL**. An allowed read and token refresh both worked.  
**Scope:** One run, one read-only job, one box, self-tested; no outside audit. [Deployment write-up](https://thesiclab.mabus.ai/projects/item-17-framework/).

```
            systemd starts the job's unit
                        |
                        v
   mint  <-- LoadCredential= on a Unix socket: a signed token for this run
                        |
   job --> bridge --> gate (Unix socket) --> agentgateway --> upstream
   (private network)   checks uid + scope     checks the token again,
                       builds the request     adds a credential if needed
```

## Two ways in

```sh
git clone https://github.com/thesiclab/item17.git
```

[Fresh box: try it in a VM](#10-minute-try-no-host-changes) · [Existing setup: move jobs one at a time](docs/existing-setup.md)

One Linux box with systemd, tested on Ubuntu 24.04. The [full VM quickstart](docs/quickstart.md) hasn't been run end to end yet.

**Not for you if** you need to run in containers, manage multiple hosts, or isolate the operator's interactive session. See [Limits](docs/limits.md).

## What it does

A **job class** is one kind of job and what it may do, written in a TOML file. It can be a scheduled task or a
long-running service. Each class runs as its own Unix user. The default sandbox keeps jobs out of other jobs'
private state, the operator's home and the credential store. A backup can be [given broader read access](docs/limits.md#5-inside-a-job).

By default, jobs can't connect directly to the LAN or internet. They ask the gateway for a named action, such as
“fetch this URL” or “send this chat message.” The gateway checks that the action is allowed, builds the request
and adds its own API key if the route needs one.

Some jobs, such as backups and fixed forwarders, use the host network instead of a private one. Their unit's IP
rules limit which addresses they can reach directly. See [network exceptions](docs/limits.md#3-what-the-gateway-sees-and-what-it-does-not).

Some jobs still hold a key themselves, such as a Claude Code subscription token or a backup password. On the
reference box, 13 of 24 classes hold a credential of their own. A hijacked job can leak its own credential, but
doesn't receive the keys the gateway holds. See [credentials a job holds itself](docs/limits.md#4-credentials-a-job-holds-itself).

If untrusted text or a parser bug takes over a job, the attacker can still use the job's permissions, including
sending data through an allowed route. The gateway does not judge what a request means or filter responses.

## How it works

1. When systemd starts a job, **mint** issues a signed token tied to that job's Unix user and allowed requests.
   It lasts 15 minutes by default. The job can ask for fewer permissions, not more.
2. In the default private network, **bridge** listens on the job's loopback. It adds the token to requests
   and refreshes it before it expires.
3. **Gate** checks the caller's Unix user and token scope, then builds the upstream request from the named
   action and allowed parameters rather than forwarding arbitrary HTTP from the job.
4. **agentgateway** checks the token again, limits requests per class and attaches a gateway-held credential
   when the route calls for one.

## Status

Open source under Apache-2.0. Two people built it for their own box first; no support promise. Item 17 limits
jobs, not root or the interactive operator session, which [keeps full sudo by design](docs/limits.md#1-the-operator-session-is-the-trust-anchor).

See [Design notes](docs/design-notes.md) for why the framework works this way.

Star this repository to follow v0.2 work on the operator layer.

## Requirements

### Will it run on my box?

Use these read-only checks for a first pass; the [quickstart preflight](docs/quickstart.md#3-check-the-box)
checks the site configuration against the host.

| What you need | Check |
| --- | --- |
| Linux kernel 6.5+ | `uname -r` |
| systemd 255+ | `systemctl --version` |
| cgroup v2 | `test -e /sys/fs/cgroup/cgroup.controllers` (exit status 0) |
| nftables | `command -v nft` (prints the executable path) |
| Ubuntu 24.04 is the only tested distro. Debian 13 and Fedora 41+ may work but are untested; preflight warns on other distros. | `cat /etc/os-release` |
| Bare metal or a VM, not Docker or LXC | `systemd-detect-virt -c` (should print `none`) |
| amd64 for the pinned agentgateway binary | `uname -m` (should print `x86_64`) |
| TPM2 recommended, not required; preflight warns if unusable | `systemd-creds has-tpm2` (`yes`, with all checks marked `+`) |
| Core dump settings must honor `LimitCORE=0` | `cat /proc/sys/kernel/core_pattern` (see [accepted settings](docs/quickstart.md#0-what-you-need)) |

Also needed for installation: POSIX ACLs on `/srv`; Python 3.11+ with `cryptography` and `PyJWT`; the pinned
agentgateway v1.7.0 binary; and a local stub DNS resolver. The [quickstart prerequisites](docs/quickstart.md#0-what-you-need)
turn off Ubuntu's apport crash reporter because it would otherwise receive a crashing job's memory.

With TPM2 and the libraries `systemd-creds` needs, a copied credential store or disk cannot be unsealed elsewhere.
Root on the running box can still unseal credentials. Without usable TPM2, sealing falls back to the host key
alone, which does not protect a stolen disk that also contains the key. See [Limits §2](docs/limits.md#2-secrets-and-the-tpm).

## 10-minute try: no host changes

On a throwaway VM with the prerequisites already in place, set aside 10 minutes to preview the core install.
This writes to your checkout and a temporary directory; it does not install users, units or firewall rules on
the host.

```sh
git clone https://github.com/thesiclab/item17.git
cd item17
tools/fetch-agentgateway.sh          # downloads agentgateway v1.7.0 into vendor/ and checks the pinned sha256
tools/item17 init-site ./site.toml   # a commented copy of examples/site.toml, validated
```

Follow [Write the site config](docs/quickstart.md#2-write-the-site-config), then check the VM and run the
simulation:

```sh
tools/item17 preflight --site ./site.toml
sim_root=$(mktemp -d /tmp/i17-sim.XXXXXX) &&
    tools/item17 install-core --site ./site.toml --simulate --root "$sim_root"
```

Preflight reports `PASS`, `WARN` or `FAIL`; fix failures before a real install. The simulation previews changes;
it does not test the live systemd and gateway chain.

## Installing or moving jobs

- **Fresh box**: The [quickstart](docs/quickstart.md) budgets under an hour on a fresh Ubuntu 24.04 VM.
  After installing the core, put the job's script in place, write its manifest, seal any credential it needs,
  then run `item17 install-class`. One manifest and one command per job is [planned, not built](docs/limits.md#10-not-built-yet).
  [Check the result](docs/quickstart.md#7-look-at-it): `doctor` reports each hop, and the `hello` job logs the HTTP
  status and byte count. If a step doesn't match, open an issue.
- **Existing setup**: Use `item17 inventory` to list candidate jobs without changing them. Decide which to move,
  then use `item17 migrate` one job at a time. The new job's test must pass before the old schedule is disabled;
  you can undo the move. See [Moving jobs you already run](docs/existing-setup.md) for the steps, including
  `item17 close` and the optional egress lock.

For a live install, the script prints its plan and asks `Go ahead? [y/N]`. If you agree, it writes an undo script
before applying the changes, then checks the result.
The simulation runs the same script under a temporary directory and prints, rather than runs, commands that
would change the running system.

For an example policy, see the [Claude digest manifest](examples/classes/claude-digest/job.toml): it gives the
job its own Claude subscription token and lets it post the result to one Telegram topic.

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
| `adapt/aws_ebs.py`, [AWS EBS adapter](docs/aws-ebs.md) | optional adapter for growing a data volume and its filesystem through fixed verbs |
| `examples/` | a commented `site.toml` and five example classes |
| `tests/` | component and integration tests |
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
