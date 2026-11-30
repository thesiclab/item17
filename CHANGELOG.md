# Changelog

All notable changes to this project are written here. Versions follow SemVer; while the major version is 0, any
minor release may change behaviour. The manifest `schema = 1` and the token claims are versioned on their own and
change only with a migration note.

## 0.1.0 (unreleased)

First public release.

- mint, bridge, gate and the agentgateway generator: per-run tokens from systemd `LoadCredential=` on a Unix
  socket, a private network per job, fixed verbs per route, credentials attached outside the job.
- Core routes: `telegram`, `anthropic`, `fetch`, `mcp` (servers from site.toml).
- Manifest schema and generator (units, timers, sysusers, tmpfiles, gate policies), long-running `[service]`
  classes, ingress listeners and forwarders.
- Site config (`site.toml`) with a prefix setting (default `i17`), a site package interface (adapters, compare
  rules, migrate records, templates with placeholders of their own, generator plugins, extra secret shapes,
  gateway routes with a client module, extra deny rules for the Claude job settings) and a sample Zabbix adapter.
- The `item17` command: preflight, init-site, install-core, upgrade, uninstall, install-class, remove-class,
  migrate, seal, pin, pin-claude, close, egress-lock, check, doctor, inventory, undo. Every root subcommand
  prints its plan, asks y/N, writes its undo first and supports `--simulate --root DIR`.
- The job-side client library (`client/`), the alert path (journal or Telegram sender), the journal reader
  (jread), the secret guard, the nightly check, the backup coverage check.
- After the close: nothing runs as the operator outside the interactive session. `newjob --check` and the nightly
  check refuse every operator user unit, drop-in, enable link and transient unit except the distribution's plumbing
  and `[operator] allowed_user_units`, and report operator processes and manager cgroups outside the session.
- The egress lock (`item17 egress-lock`): an nft table that refuses network sockets from the operator's user-manager
  unit cgroups, a loader tied to the user manager and a 15-minute check that reloads it on a stale cgroup id.
- The secret guard matches the caller's whole cgroup path; the close allows only the session's scopes.
- Manifests: `after_run` (a helper started after every run of the main unit, with its own token); `[classes]
  queue_names` and `state_binds` in site.toml; migrate records name operator units that moved to a system unit.
- `tools/scrub-check`, the privacy check this repository runs on itself.
