# Limits

Stated plainly, so nobody trusts this more than it deserves.

- **The uid split is the boundary.** The secret guard and the operator egress lock are tripwires: the operator has
  sudo and can undo them. A missing probe or heartbeat line is the signal.
- **The interactive session keeps full sudo** by design. The framework protects the session, and the box, from the
  jobs; not the box from the session.
- **agentgateway enforces scope and subject only.** The fixed verbs live in the gate, so the nft rule on the
  gate-to-agentgateway loopback hop is load-bearing. A Unix socket listener upstream would remove that hop.
- **Backup can read what it backs up** (CAP_DAC_READ_SEARCH), and could send it to its one allowed address if it
  were compromised.
- **A parser bug in a job gives an attacker that job's user** and everything its routes and token allow (its
  routes, verbs and quota), short of a kernel or systemd bug. A model and its helpers share one uid and one token;
  the gate cannot tell them apart.
- **Exception classes without `PrivateNetwork=`** (backup, a fixed forwarder) talk to the gate socket directly.
  They also share the host's abstract Unix socket namespace, which the empty `/run` below does not cover.
- **Host IPC is hidden by folder, in core-written units.** Every job unit gets an empty read-only `/run`
  (`TemporaryFileSystem=/run:ro`) with only the mint, gate, alert, jread, forwarder and journal sockets bound back, so
  the host resolver's varlink socket and the system bus are out of reach. A site plugin that writes a whole unit
  itself (`Plugin.service`) must do the same (`manifest.generate.run_binds`). The alert socket stays reachable on
  purpose: a job can put text into the operator's own alert chat, marked with its uid.
- **A narrowed manifest reaches running jobs at their next token refresh**, not at once: a token already issued
  keeps its old grant until it expires (the class's `ttl_seconds`, 15 minutes by default, at most an hour).
- **The `/proc/<pid>/exe` check is off by default.**
- **Code running as the operator can start a scope with a name the guard allows.**
- **The egress lock refuses desktop terminals and IDEs** (they run in `app.slice`). Cron jobs on distributions
  whose cron PAM stack runs pam_systemd may land in an allowed `session-*.scope` (unverified). A system unit with
  `User=<operator>` passes the nft rule (the nightly check flags it). Without tmux the session scope list needs
  editing.
- **The egress lock names what the session is not.** nft has no cgroup wildcard, so the table refuses the four
  children of the operator's user manager that hold units (`app.slice`, `session.slice`, `background.slice`,
  `init.scope`). A custom slice there would pass; the nightly check reports it, not at once. A slice stopped and
  started again gets a new cgroup id the loaded rule no longer matches: the 15-minute check reloads it, so the lock
  can fail open for up to 15 minutes. Snap commands run in their own scope under `app.slice`, so a tool the session
  needs on the network must be a plain binary, not a snap.
- **A manual `nft -f` that flushes our tables** is caught only by the negative test (every 10 minutes). An
  `nftables.service` reload reloads our table right after it (`ReloadPropagatedFrom=`), and a stop or restart of
  `nftables.service` stops or restarts our nft unit and agentgateway with it (`PartOf=`). Starting
  `nftables.service` later, when it was not running, is not passed on: the negative test catches that too.
- **Sealed credentials are bound to TPM PCR 7 by default**: re-seal after a firmware or Secure Boot change.
- **Each Claude class holds its own subscription token** (the one raw credential of such a class, sealed for it
  alone). Claude Code is under Anthropic's terms; read them rather than our reading of them.
- **A class's raw credentials are in the job's hands.** Anything a manifest lists in `credentials.raw` (the
  Claude token, the backup's restic password, a site's own) is loaded into that class's unit, so a job that reads
  a prompt injection can carry it off through any route its class has. Only gateway credentials stay out of
  reach. Keep `credentials.raw` short and prefer a gateway route.
- **Provider-fetched URL sources are refused for every class.** The gate refuses an Anthropic request with an
  image or document block whose source is a URL, at any depth; no class can grant it. Send the bytes inline.
- **Token-count limits do not work on plain HTTP routes** in agentgateway v1.7.0; limits are requests per class.
- **TPM decrypt time** is about 1.8 s per credential per command on the tested box; many credentials on one unit
  add up (raise the unit's start timeout).
- **The journal alert sender has no chain probe yet**: with `sender = "journal"` install-core installs no probe.
- **Routes beyond telegram, anthropic, fetch and mcp** come from a site package (adapter routes and gateway routes,
  `common/registry.py`); the release ships one sample adapter (Zabbix) and no other route.
- **Tested on one box**: Ubuntu 24.04, amd64.
