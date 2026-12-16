# Limits

What Item 17 does not protect against, stated plainly, so nobody trusts it more than it deserves. Each limit says
what you can do about it. Read this before you rely on the framework.

The short version: Item 17 boxes the scheduled jobs. It does not box the person (or agent) at the keyboard, it does
not make root on the box safe, and it cannot stop a job from misusing what its own class is allowed to do.

## 1. The operator session is the trust anchor

- **The interactive operator session is root-equivalent.** It keeps full sudo by design. It installs classes, seals
  credentials and runs the undo scripts. The framework protects the session, and the box, from the jobs. It does not
  protect the box from the session. Whoever controls that session controls everything here, including every sealed
  credential and every guard.
  _What you can do:_ treat the session as your most sensitive account. Keep personal keys (a password manager such as
  Proton Pass, ssh keys) out of reach of anything that reads untrusted text. Run an agent in that session only if you
  accept that a prompt injection there is root.
- **Job output that reaches the session is the main way from a job to root.** Anything a job writes that the session
  later reads (a notes file, an inbox, a chat message, a summary a model turns into commands) can carry an injection
  into the one place that holds the keys. The framework gives you the boxes; it cannot see what your session does
  with their output.
  _What you can do:_ follow [hardening.md, section 4](hardening.md#4-job-output-to-the-session-typed-records-not-text):
  a job hands over a typed record from a short list of kinds, the session renders the words from fixed templates, and
  free text crosses only when a second, independent class vouches for it. Audit every path from a job's files into
  the session.
- **The guards are tripwires, not walls, against the session.** The secret guard and the operator egress lock run as
  root, and the session has sudo, so it can undo them. A missing probe line, heartbeat or nightly check report is the
  signal that something was turned off.
  _What you can do:_ send the alerts somewhere the session cannot quietly silence (for example a Telegram chat with
  its own bot) and act on a missing line, not only on a red one.
- **The approval socket trusts the operator's user.** Any program running as the operator user can ask what the
  operator's terminal asks: list the cards, request the window or a looser tier, lock up, cancel. None of that
  approves anything: only a touch of an enrolled key does (the recovery phrase only enrols a key, at the
  terminal). A desk touch is presence only and signs the waiting record the card shows: if the card is not what you
  asked for, cancel instead of touching.

## 2. Secrets and the TPM

- **The TPM binds a secret to the machine and its boot state, not to a person.** Credentials are sealed with
  `systemd-creds` (host key plus TPM2, bound to PCR 7 by default). That stops a copied credential store or a pulled
  disk from opening elsewhere. It does not stop root on the running box: root can unseal any credential, and so can
  the session.
  _What you can do:_ keep high-value admin keys in a vault the session cannot open, and move one in only for the task
  that needs it. Re-seal after a firmware or Secure Boot change (PCR 7 changes).
- **Without a TPM the seal is the host key alone.** `item17 preflight` reports TPM2 as recommended, not required. The
  host key protects against a copied credential store, not against root or a stolen disk that holds the host key too.
  _What you can do:_ use a box with TPM2 and its libraries (libtss2; preflight names them when missing). Check the
  key mode `item17 seal` prints.
- **TPM decrypt time adds up.** About 1.8 s per credential per command on the tested box. Many credentials on one unit
  can push it past its start timeout.
  _What you can do:_ keep credential lists short; raise the unit's start timeout when they cannot be.

## 3. What the gateway sees, and what it does not

The gate and agentgateway see every request a `PrivateNetwork=` job makes. The gate checks the caller's kernel uid
against the token, builds the upstream request itself from a fixed verb, refuses secret-shaped strings in chat text,
captions and documents, and logs named fields only (uid, class, route, status, reason), never headers or bodies.

What it does not do:

- **It does not judge meaning.** A job can still send data to any destination its class allows: in the text of a
  chat message, in an allowed fetch URL's path or query, in a model prompt, in a web search query on a class that has
  been granted Anthropic's web search tool. The secret check matches shapes. A secret split up, encoded or reworded
  passes.
  _What you can do:_ give each class the fewest routes, hosts and topics it needs. Prefer fixed verbs over free text.
  Watch volume per class.
- **It does not filter what comes back.** Responses (a fetched page, a model's answer, an MCP tool result) go to the
  job as they are. That is where prompt injections arrive.
  _What you can do:_ assume every job that reads outside content may be steered by it, and size its class for that.
- **It does not read Claude request bodies closely.** The `anthropic` route checks path, betas, server tools and
  refuses provider-fetched URL sources (an image or document block whose source is a URL, at any depth, for every
  class). The rest of the prompt passes through.
- **It sees nothing outside the chain.** Classes without `PrivateNetwork=` (backup, a fixed forwarder) talk to the
  gate socket directly and have the host network, held only by their unit's IP rules. They also share the host's
  abstract Unix socket namespace. The operator session's own traffic never passes the gateway.
  _What you can do:_ keep such exception classes few and fixed. Use `item17 egress-lock` if you want the operator's
  own units held to the session.
- **agentgateway enforces scope and subject only.** The fixed verbs live in the gate, so the nft rule on the
  gate-to-agentgateway loopback hop is load-bearing. The negative connect test (every 10 minutes) stops agentgateway
  if that rule is gone.
- **Token-count limits do not work on plain HTTP routes** in agentgateway v1.7.0. Limits are requests per class.

## 4. Credentials a job holds itself

- **Claude subscription tokens are passed through, not injected.** Each Claude class holds its own sealed
  setup-token, given only to its `claude` child, revocable per class. The `anthropic` route forwards Claude Code's own
  Authorization unchanged to the provider's API host. We chose this because a gateway that adds or swaps in a consumer
  subscription token leans against the provider's terms. So a compromised Claude job can read and carry off its own
  token. Claude Code is under Anthropic's terms; read them yourself rather than relying on our reading.
  _What you can do:_ one token per class, so one leak is one revoke. Use an API key or workload identity federation
  where you can; there the gateway attaches the credential and no job holds it.
- **Every raw credential is in the job's hands.** Anything a manifest lists in `credentials.raw` (the Claude token,
  the backup's restic password, a site's own) is loaded into that class's unit. A job that reads a prompt injection
  can send it out through any route its class has. Only gateway credentials stay out of reach.
  _What you can do:_ keep `credentials.raw` short and prefer a gateway route.

## 5. Inside a job

- **A bug in a job gives the attacker that job's user**, with everything its routes, verbs and quota allow, short of
  a kernel or systemd bug. A model and its helpers share one uid and one token; the gate cannot tell them apart.
  _What you can do:_ split anything that must be isolated into its own class. A sub-token inside one uid is
  accounting, not isolation.
- **Backup can read what it backs up** (`CAP_DAC_READ_SEARCH`), and could send it to its one allowed address if
  compromised. The read sweep checks secrets and credential folders for it by name but does not sweep every file in
  every home, `/etc`, `/var/lib`, `/srv` or `/opt`; it prints that note on every run.
  _What you can do:_ leave secret folders out of the backup set and keep the backup destination narrow.
- **The alert socket is reachable on purpose.** A job can put text into the operator's alert chat, marked with its
  uid. Do not let your session act on alert text without checking which class sent it.
- **A narrowed manifest reaches running jobs at their next token refresh**, not at once. A token already issued keeps
  its old grant until it expires (the class's `ttl_seconds`, 15 minutes by default, at most an hour).
  _What you can do:_ stop the class's unit when a change must take effect now.
- **systemctl does not work inside a job class.** With no system bus, `systemctl` calls and `/run` flag files fail
  there. Do not bind the bus back: systemd-resolved answers over D-Bus too. A class that shows unit states needs a
  site exporter outside the job units that writes the file `item17_client.units` reads (`<PREFIX>_UNITS_EXPORT`).
  Without it, callers should say "unknown".
- **A site plugin that writes a whole unit itself** (`Plugin.service`) must give it the same empty read-only `/run`
  (`manifest.generate.run_binds`). The core only does this for units it writes.

## 6. The sandbox on this build

Measured on Ubuntu 24.04, kernel 6.8, systemd 255 built without `BPF_FRAMEWORK`. Details in
[hardening.md](hardening.md).

- **Some systemd directives do nothing here.** `RestrictFileSystems=`, `SocketBindAllow=`/`SocketBindDeny=` and
  `RestrictNetworkInterfaces=` need `BPF_FRAMEWORK`. On this build systemd accepts them without a warning and enforces
  nothing (tested). The generator never writes them.
  _What you can do:_ do not add them by hand and read them as protection. Check your own systemd build
  (`systemctl --version`, look for `+BPF_FRAMEWORK`) before you rely on any of them.
- **No user namespace (`PrivateUsers=` is off).** It was declined because queue consumers decide who wrote a file by
  its owner uid, and inside a user namespace every other owner shows as `nobody`. A job sees the host's real uids.
- **Not used yet:** Landlock (self-restriction before parsing untrusted input), and the newer systemd options
  (`PrivatePIDs=`, `PrivateUsers=identity`, `PrivateTmp=disconnected`, `ProtectControlGroups=private`,
  `ProtectHostname=private`) that need systemd 257 or later.
- **Claude classes opt out of `MemoryDenyWriteExecute`** (Claude Code maps writable and executable memory at start).
  Every opt-out needs a reason in the manifest and is printed by `newjob --check`.
- **`LimitCORE=0` does not cover a piped core handler.** The kernel ignores the core limit when `core_pattern` pipes to
  a program. `newjob --check` reports any handler other than `/bin/false` or systemd-coredump.
  _What you can do:_ set `core_pattern` to `|/bin/false` or use systemd-coredump; never apport or a custom collector.
- **The `/proc/<pid>/exe` check in the mint is off by default.**

## 7. The operator egress lock and nft

- **The egress lock names what the session is not.** nft has no cgroup wildcard, so the table refuses the four
  children of the operator's user manager that hold units (`app.slice`, `session.slice`, `background.slice`,
  `init.scope`). A custom slice there passes until the nightly check reports it. A slice restarted gets a new cgroup id;
  the 15-minute check reloads the rule, so the lock can fail open for up to 15 minutes.
- **It refuses desktop terminals, IDEs and snaps** (they run in `app.slice`). A tool the session needs on the network
  must be a plain binary, not a snap. Without tmux the session scope list needs editing.
- **It has gaps.** Cron jobs on distributions whose cron PAM stack runs pam_systemd may land in an allowed
  `session-*.scope` (unverified). A system unit with `User=<operator>` passes the nft rule (the nightly check flags it).
  Code running as the operator can start a scope with a name the secret guard allows.
- **A manual `nft -f` that flushes our tables** is caught only by the negative test (every 10 minutes). The installed
  `nftables.service` reload override stops protected listeners before loading `/etc/nftables.conf`, restores the gateway
  and configured Git UID tables, and restarts only previously active listeners after all loads succeed. A failed load
  leaves them stopped. Host stop/restart also takes the protected units with it. Custom host reload commands must retain
  this guarded sequence; the generated override owns the distribution's default reload command. Starting
  `nftables.service` later, when it was not running, is caught by the negative test too.

## 8. Adapters and cloud IAM

- **Cloud IAM often cannot say what the adapter enforces.** For AWS EBS, `ec2:ModifyVolume` can be limited to one
  volume, but IAM has no condition key for the requested size, so it cannot express "grow only" or "at most N GiB".
  The adapter enforces those, along with windows and snapshot checks. If the adapter's host is compromised, the IAM
  policy is the only limit left. See [aws-ebs.md](aws-ebs.md), its Limits section.
  _What you can do:_ write the narrowest IAM policy your provider allows (one resource, tag conditions, no wildcards
  you can avoid), keep the adapter's host small, and alert on the provider's own audit log.
- **Root on an adapter's host can use the adapter's key.** The key is sealed for the adapter's service user, which
  is the same limit as section 2.
- **Routes beyond `telegram`, `anthropic`, `fetch` and `mcp` come from a site package.** The release ships one sample
  adapter (Zabbix) and the optional AWS EBS adapter, and no other route. A route you write is only as narrow as its
  verbs.
- **An agent job's brief is not a security boundary.** Its engine runs with the class user's file access and can use
  the routes granted to that class. See [agent jobs](agent-jobs.md).

## 9. Where it runs

- **Tested on Ubuntu 24.04, amd64 only.** It runs one real box, and the quickstart and the existing-setup path have
  run end to end on a fresh Ubuntu 24.04 server cloud image in a VM (Secure Boot, TPM 2.0). It needs Linux 6.5 or later, systemd 255 or later, cgroup v2, nftables
  and POSIX ACLs; TPM2 is strongly recommended (section 2). Other distributions get a WARN from `item17 preflight`.
  Debian 13 and Fedora 41 or later likely work; nobody has run them.
  _What you can do:_ try it first in a throwaway VM. Report what breaks.
- **The journal alert sender has no chain probe.** With `sender = "journal"`, install-core installs no chain probe,
  so a broken chain is noticed only when a job fails.
- **One box only.** There is no multi-host mode and no central control plane.

## 10. Not built yet

- **Distribution packages.** No `.deb`, `.rpm` or per-distribution release builds. You install from a git checkout.
- **The one-manifest workflow.** Today a new job takes several steps: put its script in place, write its manifest,
  seal any credential, then run `install-class`. One manifest and one command per job is planned, not built.
- **The upstream features that would remove our own code**, listed in the README: a Unix socket listener for
  agentgateway that exposes the peer uid, workload identity federation for the Anthropic provider, an `actorToken`
  read from a file, and systemd `LoadCredential=` as a per-run token minter. Until they exist, the gate and the mint
  are our code, with our bugs.
