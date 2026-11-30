# Item 17 Framework

Item 17 Framework, by The SiC Lab (Dan Pittman & Mabus), https://thesiclab.mabus.ai

Give every scheduled job of an always-on agent its own Unix user, its own private network and one way out: a
gateway that checks a short-lived token, builds the request from a fixed verb and attaches the real credential
itself. A job that reads a prompt injection can then do what its class allows and nothing else: no root, no other
job's data, no gateway credential to carry off, no network path except the chain. A class can still hold raw
credentials of its own (a Claude class's subscription token, anything in its `credentials.raw`); see
[docs/limits.md](docs/limits.md).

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

A job class is a manifest in strict TOML (unknown keys are errors). One command installs it: the user, the units,
the gate policy, the gateway config, a TEST run, then the timer.

## Status

v0.1, unreleased. It runs one real box with 24 classes (see [docs/real-box.md](docs/real-box.md)). Tested on that one
box: Ubuntu 24.04, amd64. Two people, no support promise. Read [docs/limits.md](docs/limits.md) before you rely on it,
and [docs/design-notes.md](docs/design-notes.md) for why it is built this way.

## Requirements

- Linux kernel >= 6.5 (`SO_PEERPIDFD`), systemd >= 255, cgroup v2, nftables, POSIX ACLs on `/srv`
- Python >= 3.11 with `cryptography` and `PyJWT` (tested: Ubuntu's python3-cryptography 41.0.7, python3-jwt 2.7.0)
- agentgateway v1.7.0 linux-amd64 (`tools/fetch-agentgateway.sh` downloads it and checks the pinned sha256)
- a local stub resolver (`127.0.0.53` or `127.0.0.1` in resolv.conf); not inside a container
- TPM2 recommended (credentials are sealed with `systemd-creds`, host key + TPM2; host key only is the fallback and
  protects against a copied credstore, not against root or a stolen disk with the host key)
- Ubuntu 24.04 is the tested OS. Debian 13 and Fedora 41+ likely work and get a WARN from `item17 preflight`.

## Two ways in

- **Fresh box**: [docs/quickstart.md](docs/quickstart.md). Write `site.toml`, `install-core`, then one
  `install-class` per job.
- **Existing setup** (many jobs under one user with sudo): `item17 inventory` first (read-only, names only, never a
  secret), decide per job, then `item17 migrate` one job at a time: TEST against the old job's last run, cutover,
  undo ready. Then `item17 close` and, optionally, `item17 egress-lock`.

Every root subcommand writes a script, prints its plan, asks `Go ahead? [y/N]`, writes its undo first and verifies
after. `--simulate --root DIR` runs the same script against a temp root.

## What is in the repository

| Path | What |
| --- | --- |
| `mint/` `bridge/` `gate/` `agentgateway/` | the chain |
| `manifest/` | the manifest schema and the generator (units, timers, sysusers, tmpfiles, gate policies) |
| `common/config.py` | the site config: every site value (prefix, operator, ports, networks, routes) comes from `site.toml` |
| `common/registry.py`, `examples/site-package/` | the site package interface and a sample adapter (Zabbix) |
| `cli/`, `tools/item17` | the `item17` command |
| `client/` | the job-side library (gateway calls, alerts, heartbeat, journal reads) |
| `alert/` `jread/` `install/` `backup/` `inventory/` `migrate/` | alerts, journal reader, checks, backup class, inventory, migration |
| `templates/` | unit, nft, sysusers and tmpfiles templates (`@PREFIX@` and friends) |
| `examples/` | a commented `site.toml` and five example classes |
| `tests/` | component tests with fakes; no test reads the host it runs on |
| `tools/scrub-check` | the privacy check this repository runs on itself |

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
