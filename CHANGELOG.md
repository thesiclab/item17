# Changelog

All notable changes to this project are written here. Versions follow SemVer; while the major version is 0, any
minor release may change behaviour. The manifest `schema = 1` and the token claims are versioned on their own and
change only with a migration note.

## Unreleased

- [Native profile](docs/trailcam-native.md#seal-a-key): seal a standalone gateway key, then run its undo before
  uninstalling. Seal and preflight output distinguish TPM sealing from host-key-only trial mode.
- Add optional [GitHub identity lanes](docs/github.md) for local users and service units, with sealed gateway credentials and approval tiers for writes and merges.
- [Site settings](docs/site-settings.md): wallet and key-sweep paths follow the site, and example files render with its prefix and install paths.
- Job manifests can use named [Telegram destinations](docs/site-settings.md) from site.toml; Docker's DNS stub is configurable, and the [credential-status provider interface](docs/credential-status.md) is documented.
- [Site approval settings](docs/site-approval-settings.md) seed optional tier rows from `site.toml`; native approval page setup reads its listen address and device list from the installed site config.
- [Rotating job credentials](docs/rotating-credentials.md) can re-seal a refreshed CLI session after a run.
- Add the optional [upgrade adapter](docs/upgrade.md): one Touch for a checked batch, with per-host keys and run records.
- Add the optional [remote door](docs/remote-door.md) for approved systemd, Docker, Compose and Kubernetes changes.
- The optional [job code store](docs/jobs-store.md) installs verified releases after approval and candidate TESTs, with one rollback.
- [Approve to run](docs/approve-to-run.md): one touch runs a reviewed root-script bundle in a restricted unit. The executor checks what changed and can plan the saved undo.
- The [script-review class](docs/script-review.md) snapshots and lints submissions, then publishes a Claude attestation for the exact bundle.
- Optional [rootless Docker](docs/docker.md) for the operator, with a pinned installer and a dedicated egress lock.
- New `[egress]` settings for the local proxy and the optional DNS exception.
- The YubiKey connector ([docs/approve.md](docs/approve.md#the-yubikey-connector),
  [#164](https://github.com/thesiclab/item17/issues/164)): the desk key can stay plugged into the operator's own
  computer; a tap-only connector there (`connector/trailcam_connector.py`) signs through the approval page, and the
  touch service checks the assertion and co-signs. Enrol it with `adapt/approve_connector.py --enrol`.
- The [wallet door](docs/wallet.md): a Safe owned by your hardware wallet, with a Zodiac Roles v2 role that lets a
  sealed door key pay x402 and send to allowlisted addresses inside on-chain caps (Free); everything else is a Safe
  transaction signed on the hardware wallet. Automatic fallback to the Safe Allowance Module, Lock up sweeps the pocket
  money, and subscriptions can be paid within their own on-chain allowances. New door-file key
  `"money": true` (Free write rows, loopback signer only), new optional `[ports] wallet`, `tools/item17-wallet`.
- [Automatic wallet subscriptions](docs/wallet.md#paying-subscriptions-automatically): the agent-free `wallet-subs`
  job pays the due batch once a day and sends one Telegram receipt per payment or one alert for a failed run.
- The secret sweep with you ([key-sweep.md](docs/key-sweep.md#the-sweep-with-you-at-install)): `item17 sweep` and
  `item17-native sweep` scan as the operator (read-only, no network), group what they find and ask one question per
  group: move into a door, delete, redact (backup, re-scan, shred), allowlist with a reason, or skip. Never a value
  on screen. Every install ends with it, now or later; `item17 doctor` reminds until it has run once. The
  allowlist is the weekly key sweep's.
- The OAuth MCP relay rebuilds every answer from known fields, offers only tools a session listed, can let the
  server's read-only hints decide when `read_tools` is empty, and refreshes after a 401
  ([#138](https://github.com/thesiclab/item17/issues/138)).
- Native install: ships the approval page, its account and its certificate units (not started) and the alert
  sender the approval service needs to start; `tools/item17-native approve-page setup` turns the page on
  ([trailcam-native.md](docs/trailcam-native.md#approval-page),
  [#161](https://github.com/thesiclab/item17/issues/161)). Phone alerts stay with the full install.
- MCP routes can use an [operator-enrolled OAuth grant](docs/mcp-oauth.md) through a read-only loopback relay.
- The vault front, `item17 vault` ([docs/vault.md](docs/vault.md),
  [#143](https://github.com/thesiclab/item17/issues/143)): a vault door with Proton Pass and 1Password as optional
  providers, a keep list of readable items, a registry of never-exported items, tier rows `vault-read`,
  `vault-list`, `vault-put`, `vault-login`, and `item17 install-vault`. Values are Sas Mode only and go only into
  a command: `item17 vault get --exec NAME ... -- <command>` masks them in its output. New site keys `[vault]`
  (`vaults`, `default`, `pass_cli`, `op`) and `[sas]` (`vault_provider`, `vaults`, `provider_sha256`, `tpm_pcrs`,
  `prf_input`; empty `vault_provider` keeps Sas Mode root only). Sas Mode's teardown now also kills every
  `<prefix>-sas-run-*.scope`, so no command started with a value outlives the lease.
- An optional [healer](docs/heal.md): every 5 minutes it clears stale failure reports, restarts listed always-on
  units and reloads changed unit files, and sends one alert for everything else. It never starts a one-shot unit
  and never touches Sas Mode units ([#133](https://github.com/thesiclab/item17/issues/133)).
- The optional [heal-agent class](docs/heal.md#heal-cases-and-the-heal-agent) triages failed units with tool-free Claude and leaves rerun, clear or escalate verdicts for the healer.
- Phone alerts for approvals: a phone opts in on the approval page with its own passkey; the approve-push class
  sends one payload-free Web Push per phone when something new waits (`[approve] push_class`, gateway route
  `webpush`, `tools/approve-push-key`).
- The approval page: approve, deny, cancel, open the window, edit tiers and add or remove keys from a phone over
  HTTPS on the site's private address, installable as an app (`adapt/approve_web.py`, `[approve] web_user`, `listen`,
  `operator_devices`, `cert_tool`). `tools/approve-enroll LABEL` enrols the first phone key through the page;
  `tools/approve-cert` renews its certificate.
- Desk touch: the touch service writes the circle's state (`/srv/pub/<prefix>-approve/indicator.json`: red, green,
  grey) for a status light or kiosk, and one touch approves every batchable waiting item. A touch that has waited
  `[approve] away_reminder_s` (default 15 minutes) sends one alert with a link to the page, never the request's words.
- Schedule headless Claude or Codex jobs from a Markdown brief, with published reports and optional Telegram summaries.
- Approvals: a signed Deny (phone passkey or security key) ends a waiting request, and the same call stays refused
  for the rest of that request's life even if its row moves to Free. The approval socket has a role for the
  approval page's service (`[approve] web_user`). Cards mask names in `METHOD /path` summaries.
- Alerts: `[alert.telegram] topics` sends each alert kind to its own Telegram topic; a kind not listed, or a topic
  Telegram refuses, goes to the default topic.
- Key sweep ([docs/key-sweep.md](docs/key-sweep.md), [#131](https://github.com/thesiclab/item17/issues/131)): a
  weekly gitleaks scan, run as the operator's user with no network and a read-only file system, of every credential
  that user can read outside the doors (homes, `/srv`, `/tmp`, `/var/tmp`, git history). Job class `key-sweep`
  publishes the report (path, line, kind and fingerprint per finding; never a value) and sends the counts to
  Telegram. Site config `/etc/<prefix>/key-sweep.toml` holds the roots, excludes and the allowlist with reasons.
- An optional [Slack Socket Mode door](docs/slack-socket.md): a receiver holds a Slack app's socket and writes the
  events a site lists to one class's queue, so the class needs no internet egress
  ([#136](https://github.com/thesiclab/item17/issues/136)).
- Add the opt-in [ops door](docs/ops.md) for fixed local operations with peer-selected callers, live tiers, single-use approvals, and an audit chain.
- Native Trailcam installs stage [Sas Mode](docs/sas-mode.md): one dedicated touch grants an hour of foreground
  root commands in the operator's session. Commands are logged before running; Lock up and `/sas off` end the lease.
- Native Trailcam installs show **Credentials locked** when there is no valid Sas lease and show the remaining
  time when Sas Mode is on.
- The session hook allows agents in Sas Mode: Sas Mode only adds, so it refuses just scheduled tasks and background
  root commands. `session_gate.py --rules` prints what Sas Mode adds, allows and blocks for Trailcam's access map
  ([#117](https://github.com/thesiclab/item17/issues/117)).
- Approval core, part 6: the session hook (`hooks/session_gate.py`), the guard each of the agent's tool calls passes
  through. It maps a call to the tier list's session rows and denies what needs the window or a touch, with the way
  forward in the reason; site names come from the config the framework's `SITE` file names.
- Doors (`docs/doors.md`): one door file per door (service, upstream, auth header, tier rows, TEST call, probe for
  the access map). `tools/item17-native door add` runs mint (seal the key) -> gate (add the tier rows) ->
  agentgateway (generate and load the route, TEST as the operator, `nobody` refused), undo written first, stops at
  the first failure and takes back what it did; `door remove` runs it in reverse; `door doctor` reports any door
  missing a step; `seal NAME --for HOST --test PATH` is a generic door through the same pipeline. `agentgateway/gen.py
  --doors` writes a door route only with its sealed key and tier rows, refuses a key with no route and a hand-edited
  config (`config.yaml.sha256`), and keeps the last good config. The mint gives the operator's uid a five-minute door
  pass (`{"op": "issue"}`); the gate decides each door request from its tier rows and the window. The session calls
  a door with `tools/item17-door NAME METHOD /PATH`. New `[approve] tiers` site key (the tier list's path).
- Approval core, part 5: the approval service (`adapt/approve_gate.py`) on one root-owned Unix socket, no network
  port. Doors park, check, spend and cancel through `common/door.py`; the operator lists cards, requests the window or
  a looser tier, tightens a tier, locks up and cancels; root and signer users begin and finish with a proof, one touch
  for a batch included. `tools/approve-enroll` enrols a YubiKey plugged into the machine. Unit template in
  `templates/approve/`; `docs/limits.md` says what the socket trusts.
- Approval core, part 4: the laptop executor (`adapt/approve_exec.py` with the gate verbs of
  `adapt/approve_gate_exec.py`): single-use grants, the 8-hour window, tier loosening after a verified touch and
  free tightening, key changes, the recovery phrase for enrolment only (checked before the commit, spent after its
  checks and before anything acts), and lock up (which revokes local approvals first, then turns Sas Mode off through
  `adapt/approve_operator_wire.py`).
- Approval core, part 3: `common/approve_enroll.py` (registration answers, the enrolled key list, the recovery
  phrase with its guess limit) and `tools/approve-master-set` (24 words shown once, four asked back, undo first).
  New `[approve]` site section; `APPROVE_ETC`, `APPROVE_STATE` in `common/paths.py`. The EFF word list is credited
  in NOTICE.
- Approval core, part 2: the tier list (`common/tiers.py`), the decision for one call and one grant
  (`common/tiers_decide.py`), the laptop policy (`templates/approve/tiers-catalog.json`, `tiers-answers.json`) and
  `tools/tiers-seed`.
- Approval core, part 1: `common/approve_canon.py` (canonical JSON) and `common/approve_verify.py` (the verifier of an
  approval record: WebAuthn ES256 and Ed25519 assertions, a desk proof, the recovery phrase, one touch for a batch,
  nonce and counter under one state lock) and `common/approve_desk.py` (a YubiKey's presence-only assertion
  co-signed by the touch service's key). `docs/approve.md`.
- CI publishes the native framework archive Trailcam pins: a tag `native-<full commit ID>` makes the GitHub release of
  that name with `item17-native.tar` (`git archive`) and checks the download from the public URL.
  `docs/trailcam-native.md`, Release.
- `common/upgrade_verbs.py`: the upgrade gate's verb table (status, apt, compose, Helm, cluster image and binary
  verbs with their undo verbs), built-in deny lists a site can only add to (`extra_deny`), and the gate's RESULT
  line and exit codes. Pure, shared by the upgrade adapter and the host gate. `docs/upgrade.md`.
  Package names follow Debian Policy 5.6.1 and versions 5.6.12 (a version starts with a digit, after an optional
  epoch); image references follow the OCI repository name grammar with an optional registry port, always pinned by
  digest; the apt deny list covers runc, podman, cri-o and the packages that provide the sudo binary;
  `check_middle()` uses the same 1024-character budget as `build()`; `build()` refuses arguments a verb does not
  use; `parse_result()` requires the exit code and the run-id sent. `docs/upgrade.md` states what a gate must do:
  pass `pkg=version` as one argv element without a shell, and look a package name up as an exact installed binary
  package before running apt, with the deny check on the resolved name.

## 0.1.0 (2026-12-01)

First public release. Known issues: #33, #34, #35, #39 (README, Known issues).

- Hardening defaults: every generated job unit also gets PrivateIPC, MemoryDenyWriteExecute,
  `SystemCallFilter=~@privileged:EPERM @resources:EPERM` then a plain `~capset` (so systemd 255 drops a
  non-root unit's bounding set before the filter; issue #17), LimitCORE=0, NoExecPaths on every path the job can write,
  loopback-only IPAddressDeny for PrivateNetwork classes and InaccessiblePaths for the install records. A manifest
  drops one only in `[sandbox.hardening_opt_out]` with a reason; `newjob --check` lists them; Claude classes must
  drop MemoryDenyWriteExecute (a JIT). `install/hardening_plan.py` previews the change for installed classes.
- The read sweep (`install/read_sweep.py`, also in the nightly check): what each job class can READ (secrets, the
  framework's files, other classes' folders, secret-shaped names in home binds), with a site allow file
  (`"skip": true` entries are never entered). It searches the tmpfs folders systemd makes above a bind as the unit
  sees them, adds Group= and SupplementaryGroups= to the identity, checks the read_everything class's home
  credential folders and bind aliases of its hidden secrets, judges secret-named links at their target, skips no
  folder by name, and reports anything it cannot inspect. `docs/hardening.md`.
- NoExecPaths also covers a service's ingress RuntimeDirectory; the schema refuses an executable under a NoExecPaths
  path and a TEST helper that does not run the class's own entry point. `newjob --check` reports a core_pattern that
  pipes to a handler other than systemd-coredump (the kernel ignores LimitCORE for pipes) and package-folder drop-ins
  that touch a class.
- `item17 preflight` FAILs on the same core_pattern rule and names the way out for apport, which the stock Ubuntu
  image runs; the quickstart turns apport off in step 0 (issue #18).
- Undo: install-core's undo and uninstall remove the operator's groups it recorded as created once their folders are
  gone and only the operator is a member (purge no longer removes them by name, and never empties the operator's
  queue), and the folders it recorded, `<etc>` and `/etc/sysusers.d` included; install-class and seal undos remove
  the folders their runs created, when empty (issue #19).
- install-core's negative connect test accepts the framework's own socket unit on the adapter port, so the sign-off
  passes on a fresh machine (issue #11).
- `item17 preflight` names the TPM2 libraries (libtss2) `systemd-creds` needs when they are missing, and the
  quickstart installs them in step 0 (issue #12).
- A class undo no longer prints "groupdel ." for a class without groups of its own (issue #23).
- install-core's apply defines the group helpers it calls, so it records only the operator's groups it creates
  (issue #32).
- A failed class install inside `item17 migrate` prints migrate's own message and undo (issue #24).
- mint, bridge, gate and the agentgateway generator: per-run tokens from systemd `LoadCredential=` on a Unix
  socket, a private network per job, fixed verbs per route, credentials attached outside the job.
- install-class and migrate refuse in their checks, before any change, when the installed `site.toml` is not the
  file the bundle was built with, and say to run install-core again after a site edit (issue #21).
- Core routes: `telegram`, `anthropic`, `fetch`, `mcp` (servers from site.toml).
- `item17 migrate` records the old units it moved in `<etc>/migrated/<class>.units`, so the close removes them
  and blocks on a second copy without a site package (issue #22).
- Manifest schema and generator (units, timers, sysusers, tmpfiles, gate policies), long-running `[service]`
  classes, ingress listeners and forwarders.
- Site config (`site.toml`) with a prefix setting (default `i17`), a site package interface (adapters, compare
  rules, migrate records, templates with placeholders of their own, generator plugins, extra secret shapes,
  gateway routes with a client module, extra deny rules for the Claude job settings) and a sample Zabbix adapter.
- The `item17` command: preflight, init-site, install-core, upgrade, uninstall, install-class, remove-class,
  migrate, seal, pin, pin-claude, close, egress-lock, check, doctor, run, shell, inventory, undo. Every root subcommand
  prints its plan, asks y/N, writes its undo first and supports `--simulate --root DIR`.
- The job-side client library (`client/`), the alert path (journal or Telegram sender), the journal reader
  (jread), the secret guard, the nightly check, the backup coverage check.
- After the close: nothing runs as the operator outside the interactive session. `newjob --check` and the nightly
  check refuse every operator user unit, drop-in, enable link and transient unit except the distribution's plumbing
  and `[operator] allowed_user_units`, and report operator processes and manager cgroups outside the session.
- An optional AWS login adapter (`adapt/aws_ebs.py`, `docs/aws-ebs.md`): fixed EBS verbs (describe, status,
  snapshot, grow) with an IAM Roles Anywhere identity the operator session never holds (a TPM-bound key sealed for
  the adapter, one-hour sessions), every rule IAM cannot express (size only, larger only, a cap, windows, no grow
  while a modification runs, a recent tagged snapshot first) checked before any AWS write, and two forced-command
  SSH verbs per host (free space, grow the filesystem). The session calls it with `tools/ebs.py` through a Unix
  socket checked by SO_PEERCRED. Not installed by install-core; `examples/aws-ebs/` holds a placeholder config, an
  example unit and the host's gate. The adapter sends the volume id to the host's gate, which finds the device by the
  id's NVMe serial path, checks the mount is ext4 on it and resizes that path. The filesystem grow runs only on
  evidence: the volume's newest modification is the one the adapter started (recorded from ModifyVolume's answer) or
  a completed grow to the cap the operator adopts explicitly, an in-policy grow that reached optimizing, and the host
  sees the new device size; afterwards the filesystem must have grown. Writes refuse unless timedatectl says
  NTPSynchronized=yes and check windows again immediately before the HTTPS send or ssh dispatch, with a margin for
  the request; rate limits are saved before the call and fail closed on any malformed record; EC2 errors pass as
  codes only; the door checks the peer uid before reading, caps open requests, bounds the whole request and never
  waits on the journal; no core dumps.
- The egress lock (`item17 egress-lock`): an nft table that refuses network sockets from the operator's user-manager
  unit cgroups, a loader tied to the user manager and a 15-minute check that reloads it on a stale cgroup id.
- The secret guard matches the caller's whole cgroup path; the close allows only the session's scopes.
- Manifests: `after_run` (a helper started after every run of the main unit, with its own token); `[classes]
  queue_names` and `state_binds` in site.toml; migrate records name operator units that moved to a system unit.
- `tools/scrub-check --allow tools/scrub-allow.txt .`, the privacy check this repository runs on itself.
- Docs: `docs/quickstart.md` (the fresh path), `docs/existing-setup.md` (moving jobs you already run, step by step;
  issue #25), `docs/hardening.md`, `docs/limits.md`, `docs/design-notes.md`, `docs/aws-ebs.md`.
