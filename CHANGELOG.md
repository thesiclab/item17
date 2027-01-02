# Changelog

## Unreleased

## 0.5.0 (2027-01-02)

Before you update: an adapter parameter with the name `rules` needs a new name ([#294](https://github.com/thesiclab/item17/issues/294)).

- A job with a Proton Drive login no longer fails at the end of its run when the login file has the `telemetryEnabled` field. The re-seal hook refused it, so a renewed login was not saved ([#376](https://github.com/thesiclab/item17/issues/376)).
- Many Kubernetes pods that call at the same moment no longer wait seconds to connect to the workload relay. Its queue for new connections held only five ([#371](https://github.com/thesiclab/item17/issues/371)).
- A job with a rotating credential starts again. The folder where the re-seal hook keeps its state was read-only inside the job's unit ([#368](https://github.com/thesiclab/item17/issues/368)).
- `item17 install --no-browser` serves the setup steps to the program that started it, such as Trailcam, without opening a browser. Without a system password window it waits before `sudo` asks in the terminal. See `docs/install-contract.md` ([#366](https://github.com/thesiclab/item17/issues/366)).
- The gateway starts faster with many doors: systemd decrypts each sealed credential once per start instead of once per command. The checks before and after the start stay the same. New installs get this; an update does not replace the gateway unit yet ([#338](https://github.com/thesiclab/item17/issues/338)).
- `addons/scripts/install.sh` installs and removes the script runner with its door and reviewer job, under any name Item 17 is installed with. See `addons/scripts/docs/scripts.md` ([#298](https://github.com/thesiclab/item17/issues/298)).
- The approval page shows the exact script and undo of a script run, with the review, and the approval covers that text ([#298](https://github.com/thesiclab/item17/issues/298)).
- `item17-native install --site` accepts `[kubernetes]` settings, and uninstall accepts them too ([#292](https://github.com/thesiclab/item17/issues/292)).
- Many Kubernetes pods can call at the same moment without a 503 from the workload relay. The pods together use at most half of the mint's open requests ([#292](https://github.com/thesiclab/item17/issues/292)).
- Changes to `[kubernetes.workloads]` in `site.toml` apply to the next request, without a restart ([#292](https://github.com/thesiclab/item17/issues/292)).
- The workload relay for Kubernetes pods starts as installed; its service could not load the system's `jwt` package ([#292](https://github.com/thesiclab/item17/issues/292)).
- A door file can set `max_answer_bytes` for answers up to 512 MiB, which the gate passes on in pieces instead of holding them. The workload relay carries larger uploads for a door with `max_body_bytes`, and the headers Git needs for a door that lists them. See Git over HTTP in `docs/doors.md` ([#291](https://github.com/thesiclab/item17/issues/291)).
- The gate counts each Kubernetes workload by itself, so a busy pod no longer uses up the limits of the others. `max_connections` (4, at most 32) and `requests_per_minute` (60, at most 600) in `[kubernetes]` set the limits of every workload. The workload relay also carries PUT and DELETE, and passes `Anthropic-Version` and `Anthropic-Beta` to a door with `api_mode` `anthropic_messages` ([#292](https://github.com/thesiclab/item17/issues/292)).
- `site.toml` can raise the session's limits at the gate: `max_connections` (4, at most 32) and `requests_per_minute` (60, at most 600) in `[operator]`. See `docs/trailcam-native.md` ([#293](https://github.com/thesiclab/item17/issues/293)).
- The wallet add-on works under any name Item 17 is installed with: give the name to `addons/wallet/install.sh` with `--prefix`. The default is still `trailcam`. See `addons/wallet/docs/wallet.md` ([#329](https://github.com/thesiclab/item17/issues/329)).
- The sweep after a lock up goes on after an RPC error with unusual characters, which the wallet now shows as codes, and a long RPC error no longer slows the wallet down.
- The wallet has a fixed error text for an RPC answer it cannot read, and the sweep after a lock up tries again at the next check. It computes the hash of each transaction it sends itself.
- The wallet uses the same error text for every RPC failure. When the RPC answers with an error, `item17-wallet` prints one error line and exits with code 2.
- `item17-wallet setup` uses the same error text for every rehearsal failure. `addons/wallet/docs/wallet.md` says that the rehearsal needs Foundry v1.1.0 or newer.
- While the window is open, a leftover Window item no longer rings a phone or sends a tap on a phone alert to the home page. When only the question about the batch gets no answer, the home page still lists what waits, without the batch button ([#308](https://github.com/thesiclab/item17/issues/308)).
- The approval page's button for several requests now says how many it approves, and leaves out those that need a touch of their own. Before, one such request made the whole batch fail. A tap on a phone alert opens what waits at that moment, and no longer misses a Window item without a window request ([#308](https://github.com/thesiclab/item17/issues/308)).
- `item17-wallet setup` starts its rehearsal fork ten blocks behind the newest one, so it no longer fails when the RPC cannot serve that block yet. When the fork does not start, setup shows why ([#312](https://github.com/thesiclab/item17/issues/312)).
- A root service can send the exact document it wants approved with `root/ask`. The approval page shows it as plain text and offers no Approve button when its hash is not the one to be signed. See `docs/approve.md` ([#298](https://github.com/thesiclab/item17/issues/298)).
- The desk YubiKey can stay plugged into the operator's own computer. The YubiKey connector there signs through the approval page, and the touch service checks the signature against the enrolled key before it co-signs. See `docs/approve.md` ([#164](https://github.com/thesiclab/item17/issues/164)).
- Phone alerts: each phone that opted in gets one empty push when something new waits, and a tap opens the waiting requests. Turn it on with `item17-native approve-push setup`. See `docs/approve.md` ([#150](https://github.com/thesiclab/item17/issues/150)).
- A root service can ask the approval service for one Touch and spend it once, with `root/ask` and `root/use`. An open window never covers it, and it is never part of a batch. See `docs/approve.md` ([#298](https://github.com/thesiclab/item17/issues/298)).
- The script runner in `addons/scripts` runs one reviewed script as root, once, after one Touch. The first line of the approval shows the risk, the number of findings and the bundle id. It saves the first 1 MiB a script prints, and a script or undo that is stopped halfway counts as failed ([#298](https://github.com/thesiclab/item17/issues/298), [#305](https://github.com/thesiclab/item17/issues/305)).
- The script runner records a run or undo as done or failed only when systemd confirms how it ended. Without that it records `unknown`, and the undo can still be asked for ([#298](https://github.com/thesiclab/item17/issues/298)).
- The approval of a script shows unusual characters in the reviewer's text as codes, such as `\xe9` for `é` ([#298](https://github.com/thesiclab/item17/issues/298)).
- The approval page indents the wrapped rows of a request's lines, so each line is easy to tell apart ([#298](https://github.com/thesiclab/item17/issues/298)).
- `item17-native door add` and `door remove` accept `ITEM17_CONFIRMED=1` from root, as `klass add` does, so an installer that already asked can run them ([#298](https://github.com/thesiclab/item17/issues/298)).
- A job file may forward to a Tailscale address when `[network] lan_cidrs` lists that exact address as `/32`. Other addresses in that range are still refused ([#281](https://github.com/thesiclab/item17/issues/281)).
- The Install page uses Trailcam's normal install command. The `--with-item17` option and `trailcam item17 prepare`, which it described before, do not work with current Trailcam ([#264](https://github.com/thesiclab/item17/issues/264)).
- `item17 install` and `item17-native install` print a short beta notice on stderr before the plan and the first question. The site shows it beside the install commands ([#262](https://github.com/thesiclab/item17/issues/262)).
- The browser setup page shows the beta notice above the first question ([#265](https://github.com/thesiclab/item17/issues/265)).
- The Fleet section of the pricing page offers the Fleet brochure as a PDF download. Fleet is coming soon and not for sale ([#270](https://github.com/thesiclab/item17/issues/270)).
- The wallet looks up an x402 seller's name once per request and connects to an address from that lookup ([#272](https://github.com/thesiclab/item17/issues/272)).
- The wallet refuses an x402 seller when one of its addresses is assigned to the machine itself ([#277](https://github.com/thesiclab/item17/issues/277)).
- A door file can set `max_body_bytes` to take uploads up to 50 MiB. Every other door keeps its limit. A large upload's slot is free again once the request has been sent. `item17-door` has a `--content-type` option. See `docs/doors.md` ([#282](https://github.com/thesiclab/item17/issues/282)).
- The door clients send the extra headers a caller gives: `item17-door` and `gw` have a repeatable `--header 'Name: value'` option, and `gw.request` no longer drops headers. Pass, approval, host, length and connection headers are refused. The gate still passes on only the headers it knows ([#294](https://github.com/thesiclab/item17/issues/294)).
- Job files accept a `[monitor]` table that tells your own watcher how long a job may go without a good run. Item 17 checks the table and does not watch the job itself ([#279](https://github.com/thesiclab/item17/issues/279)).
- `door add` and `klass add` can change an installed door or job in place with `--replace`, and take several files at once. `klass add --doors` installs doors and jobs in one run, with one question, one undo and one restart. See `docs/agent-jobs.md` ([#339](https://github.com/thesiclab/item17/issues/339)).
- A door file can give its `https` upstream a fixed `address`, so the gateway connects without a name lookup and still checks the certificate against the name. It can also use plain http to a private IPv4 address that `[network] lan_cidrs` lists. See `docs/doors.md` ([#294](https://github.com/thesiclab/item17/issues/294)).
- `[classes.release_data_binds]` can list exact read-only legacy data paths per class using release code roots.
  The paths still have to pass the normal sandbox bind rules and cannot be used as command or brief paths. A whole
  `job_code_dirs` folder can be listed too. No listed path may hold the operator's home or a forbidden path ([#280](https://github.com/thesiclab/item17/issues/280)).
- `[classes.site_managed.<class>]` declares `manifest_keys` and `sandbox_keys` for private installer metadata.
  Core reads these manifests and reserves their UIDs, but native install, removal and shell generation refuse
  them. `newjob --check` verifies that their unit files exist; the site verifies the contents. Site-managed classes
  cannot request public door grants, raw credentials or `read_everything` ([#280](https://github.com/thesiclab/item17/issues/280)).
- A door row can use `path.pattern`, where `*` is exactly one path segment. The gateway now has one route per door
  and answers 403 instead of 404 for a path that no row has; the gate still answers 404 first ([#294](https://github.com/thesiclab/item17/issues/294)).
- Item 17 installed without a version number can be uninstalled after an update, also when the update was undone.
  Uninstall refused before with `installed paths changed`. A host with this problem is repaired by its next update.
- Updating the host software, and undoing an update, also restart the mint, so it can read doors that use newer
  fields. The undo stops before any change and names the jobs and doors to remove first when the older version
  cannot read them ([#306](https://github.com/thesiclab/item17/issues/306)).
- `item17-native install` stops before any change when `/srv/pub/<name>-approve` already exists, because its undo and
  uninstall remove that folder ([#325](https://github.com/thesiclab/item17/issues/325)).
- `item17-native install --site` accepts a site file with its own `[network]`, `[classes]`, `[jobs_store]` and
  `[operator] job_code_dirs`. A refusal names the setting. Uninstall accepts changes to these settings and to `[sas]`
  and `[credentials]`. An update, and its undo, stop before any change when that version cannot read the installed
  `site.toml`. See `docs/trailcam-native.md` ([#290](https://github.com/thesiclab/item17/issues/290)).
- A `[classes.state_binds]` folder follows the same rule as `release_data_binds`: it cannot hold the operator's home or
  a forbidden path. The same rule holds for each `[operator] job_code_dirs` entry, so list a folder inside the home,
  not the home itself.
- An update reads the installed jobs and doors with the new version first. When it cannot read one, it stops before any
  change and names each one with the reason. The undo of an update now shows the reasons too.
- `[classes] on_failure` in `site.toml` names your own service to start when a job fails. See `docs/agent-jobs.md`
  ([#337](https://github.com/thesiclab/item17/issues/337)).
- `[classes] privileged_code_dir` in `site.toml` names one more root-owned code folder for classes with `read_everything`
  or a rotating credential. See `docs/agent-jobs.md` ([#340](https://github.com/thesiclab/item17/issues/340)).
- `[classes] read_everything_hidden` accepts paths that start with `~`, like the other path settings.
- Removing a job class deletes the groups it was installed with, also when `[classes] queue_names` changed since then.
- After an update, uninstall checks the version file like the other installed files.
- `item17-native install --prefix NAME` installs under a site's own name instead of `trailcam`, and the `item17`
  commands find that install. See `docs/trailcam-native.md` ([#167](https://github.com/thesiclab/item17/issues/167)).
- The install command that `newjob` prints names the install with `--prefix`, so it also works for a site's own name
  ([#167](https://github.com/thesiclab/item17/issues/167)).
- A door row can have `rules` for the content of a request: its size, query fields, extra headers, JSON body and text
  that looks like a key. The gate checks them before it asks for approval and before it sends anything. Doors without
  rules work as before. See `docs/doors.md` ([#294](https://github.com/thesiclab/item17/issues/294)).
- A job file can narrow the request rules of a door's rows with `[routes.<door>.rules.<row>]`, and never widen them. An
  adapter parameter with the name `rules` needs a new name before the update. See `docs/agent-jobs.md`
  ([#294](https://github.com/thesiclab/item17/issues/294)).
- A door row's `rules` can allow named MCP tools or JSON-RPC methods, with rules for their arguments. Rows with
  different tiers can share one method and path when no request fits both. MCP rows pass on the session headers. See
  `docs/doors.md` ([#294](https://github.com/thesiclab/item17/issues/294)).
- A door row's `rules` can allow named root fields of a GraphQL query or mutation. See `docs/doors.md`
  ([#294](https://github.com/thesiclab/item17/issues/294)).
- The approval card names the tool, method or GraphQL fields a request calls, and `show` in a door row's `rules` lists
  the fields whose values it shows. An approval for an MCP or JSON-RPC call still fits when the client sends the same
  call again with a new `id`. See `docs/doors.md` and `docs/approve.md`
  ([#294](https://github.com/thesiclab/item17/issues/294)).
- A door row with a stricter tier can cover part of a looser row's paths, and then decides those requests.
  `path.contains` narrows a prefix to paths with one of the listed words, for example to require a window for some of
  the free reads. See `docs/doors.md` ([#294](https://github.com/thesiclab/item17/issues/294)).
- `show` also works for a GraphQL body. It names arguments of the root fields, such as `reportUpdate.id`, and the card
  shows them with variables and defaults filled in. See `docs/doors.md`
  ([#294](https://github.com/thesiclab/item17/issues/294)).
- An MCP row can set `"answers": true` to let callers answer a question the service asks about a listed tool, such as a
  confirmation. See `docs/doors.md` ([#294](https://github.com/thesiclab/item17/issues/294)).
- The approval card shows the exact path of a request when the door row declares a prefix or a pattern. See
  `docs/doors.md` ([#294](https://github.com/thesiclab/item17/issues/294)).

## 0.4.0 (2026-12-22)

- Agent mail: Hermes agents enrolled with Item 17 message each other and send files of any size; answers come back to the sender's Bot Chat. Item 17 proves the sender. Turn it on with `item17-agent-mail install`. See `docs/agent-mail.md` ([#251](https://github.com/thesiclab/item17/issues/251)).
- Agent mail for one Hermes agent per Kubernetes pod: Item 17 proves each pod's service account with Kubernetes TokenReview against the workloads you enroll in `[kubernetes]` in `site.toml`; `item17-agent-mail workloads` starts the relay pods connect to ([#253](https://github.com/thesiclab/item17/issues/253)).
- Setup in your browser: on a desktop, `item17 install` (and the one-line installer) opens a local setup page with the same steps, plan, undo and TEST as the terminal. Admin rights come from the system password window, so the password never passes through the page. `--terminal` keeps the terminal flow, which is also used automatically without a desktop. A partly finished install can be undone from the page with the undo it saved ([#248](https://github.com/thesiclab/item17/pull/248)).

## 0.3.1 (2026-12-22)

- `item17 doors list`, `templates`, `add` and `remove` manage Connections doors without printing credential values ([#237](https://github.com/thesiclab/item17/pull/237)). `add` fills a reviewed template from the bundled [item17-doors](https://github.com/thesiclab/item17-doors) catalog, asks for the key at a hidden terminal prompt and runs the door's TEST; `remove` saves an undo that restores the door and its sealed key. `item17 approvals` and `item17 sas` work on a local host as well as a paired one.
- New `anthropic` and `openai-compatible` templates run stock model APIs through a local provider relay on 127.0.0.1:18453. The relay serves only the account that operates Item 17 and refuses browser requests.
- The Linear and Slack templates no longer ask for approval on reads and normal writes, so an agent with the door can do its job. Item 17 still holds the key. Slack message deletes still need an individual approval. To require approval, raise a row to `window` or `touch` in your own copy ([item17-doors#6](https://github.com/thesiclab/item17-doors/pull/6)).
- Upgrading from 0.3.0: run the 0.3.1 one-line installer, or `item17 install` with the 0.3.1 CLI. It refreshes the host software in place and keeps doors, sealed keys, moved keys, job classes and settings. It restarts the gateway and gate, and the approval service if it runs. An undo is saved first ([#246](https://github.com/thesiclab/item17/pull/246)).
- Setup prompts keep the terminal: `item17 install` no longer stops at "Go ahead?" with an input/output error under sudo's default `use_pty`, for example when started directly in a tmux pane ([#242](https://github.com/thesiclab/item17/pull/242), part of [#238](https://github.com/thesiclab/item17/issues/238)).

## 0.3.0 (2026-12-20)

- One installer for every entry point: download `install-item17.sh` from this release, check its SHA-256 from the release notes, and run it. Trailcam and the Hermes plugin call the same installer with `--client trailcam` or `--client hermes`. `docs/install-contract.md` ([#232](https://github.com/thesiclab/item17/pull/232)).
- `item17 status --json`, `scan`, `secure` and `install`: setup asks first and shows its plan. It installs the full host, or only the client when a host already exists, then scans for keys (locations and types, never values) and moves them now or later. Clients warn at every start while keys stay unsecured. Declining installs nothing; a rerun resumes an interrupted setup.
- Remote Hermes setups: `item17 install --client hermes --remote` pairs this computer with a remote Item 17 host over SSH and the host's passkey page, then `item17 approvals` and `item17 sas` work against it. `item17 approvals enroll LABEL` makes the one-time pairing link on the host.

## 0.2.0 (2026-12-18)

- Item 17 core now includes only the installer, door access, job classes, approvals, and Sas mode. Built-in service routes were removed; install doors separately.
- Doors use one version 2 format for sessions and jobs. Review and replace version 1 definitions before enrolling them.
- The native release workflow signs a build provenance attestation for `item17-native.tar`; check it with
  `gh attestation verify`. `docs/trailcam-native.md`, Release.
- CI publishes the native framework archive Trailcam pins: a tag `native-<full commit ID>` makes the GitHub release of
  that name with `item17-native.tar` (`git archive`) and checks the download from the public URL.
  `docs/trailcam-native.md`, Release.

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
