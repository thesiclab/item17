# Hardening defaults, opt-outs, the read sweep, and job output to the session

Three questions from a review: how narrow is the path from job output to the operator's (root-equivalent) session,
what can jobs READ (not only write), and does the generator turn on the rest of systemd's hardening by default.
Behind the choices is a sourced survey of namespaces, bubblewrap, firejail, nspawn, every systemd sandbox directive,
Landlock, seccomp, gVisor and Kata.

Short version of the research: a container is not one kernel object but a bundle (namespaces, cgroups, dropped
capabilities, a seccomp filter, an LSM profile, often its own root). A generated systemd unit already is that bundle
for one job user, so the framework stays non-container: no image, no runtime, no daemon. What containers taught us is
a few more directives, an honest list of directives that do nothing on this build, and Landlock for later.

## 1. What every job unit gets

Measured on the reference host: Ubuntu 24.04, kernel 6.8, systemd 255 built with `-BPF_FRAMEWORK`.

The base list (`manifest/generate.py` HARDENING) has been on every class from the start and can never be dropped by a
manifest: `PrivateTmp`, `PrivateDevices`, `NoNewPrivileges`, an empty `CapabilityBoundingSet`, `ProtectSystem=strict`,
`ProtectHome=tmpfs` (only named binds come back), the `ProtectKernel*` set, `ProtectControlGroups`, `ProtectClock`,
`ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid`, `RestrictNamespaces`, `RestrictRealtime`,
`RestrictSUIDSGID`, `LockPersonality`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`,
`SystemCallFilter=@system-service`, `SystemCallArchitectures=native`, `KeyringMode=private`, `RemoveIPC` and
`PrivateMounts` (implied already; written for the reader). Plus `TemporaryFileSystem=/run:ro` with only the
framework's socket folders bound back, `PrivateNetwork=yes` for most classes, and `UMask=0027`.

`EXTRA_HARDENING` is ON for every class by default, each line droppable only with a reason (section 2):

| Name                       | Line(s)                                                            | What it buys                                                                    | Measured                                                                                                              |
| -------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| PrivateIPC                 | `PrivateIPC=yes`                                                   | own SysV IPC and POSIX queue namespace                                          | no job uses host IPC                                                                                                  |
| MemoryDenyWriteExecute     | `MemoryDenyWriteExecute=yes`                                       | no writable+executable memory: shellcode cannot be staged                       | Python, Go (restic), git fine; Claude Code maps W+X at startup (strace), so Claude classes opt out                    |
| SystemCallFilterPrivileged | `SystemCallFilter=~@privileged:EPERM`, then `SystemCallFilter=~capset` | chown, setuid family, chroot, ... answer EPERM; capset kills the job        | enforced on 255 (tested under DynamicUser with the bounding set dropped: chown, setuid, nice return EPERM, the job lives) |
| SystemCallFilterResources  | `SystemCallFilter=~@resources:EPERM`                               | nice, ioprio, sched_set\*, mbind, setrlimit answer EPERM                        | `@system-service` includes both groups, so these lines narrow it; glibc setrlimit goes through prlimit64, which stays |
| LimitCORE                  | `LimitCORE=0`                                                      | no core file (a core holds tokens)                                              | holds for a file pattern, `\|/bin/false` and systemd-coredump only: see below                           |
| NoExecPaths                | `NoExecPaths=/tmp /var/tmp /dev/shm -/var/lib/<class> -<rw paths>` | nothing the job can WRITE can be executed (also its ingress RuntimeDirectory)   | code it reads (binds, /usr) untouched, so venv extensions still load; TEST runs the entry point under it (below)      |
| IPAddressDeny              | `IPAddressDeny=any`, `IPAddressAllow=127.0.0.0/8 ::1/128`          | PrivateNetwork classes: loopback only, a second wall behind the empty namespace | numeric ranges because systemd-run 255 refuses `localhost` through `-p`                                               |

Every class except the read_everything one also gets `InaccessiblePaths=` for the install records
(`/usr/local/lib/<prefix>-fw-install`: world-readable, needed by no job; found by the read sweep, section 3).

`LimitCORE=0` and a piped core_pattern: the kernel does not apply RLIMIT_CORE when core_pattern pipes to a program
(fs/coredump.c: "core limits are irrelevant to pipes"), and systemd has no directive that makes a process
non-dumpable (`CoredumpFilter=` only trims which mappings a dump holds). systemd-coredump honours the limit itself (it
stores nothing when the limit the kernel passes it as `%c` is below a page), and so does the kernel for a file
pattern. So `newjob --check` (the nightly check, and an install script's TEST step that runs it; a plain
`newjob apply` does not) reads `/proc/sys/kernel/core_pattern` and reports a mismatch for anything but
`|/bin/false`, a file pattern, or `/usr/lib/systemd/systemd-coredump` given `%c` (a constant in that slot hides the
job's limit; apport and custom collectors would receive the job's memory). It runs whenever any class keeps
LimitCORE.

`NoExecPaths=` and the TEST: the schema refuses a manifest whose command, helper or stop_post executable lies under a
path NoExecPaths covers (execve would fail; the path is normalised, a link into such a path fails the TEST), and a TEST
helper must begin with the class's own entry point: the executable, and for an interpreter (python, bash, node, env,
...) every argument up to and including its script, or the whole command when it names none (`python -c`); a test
flag may follow. The TEST unit is generated with the main unit's
hardening lines, the same NoExecPaths line included (the ingress folder carries `-`, so systemd skips it where it is
absent), so a TEST that passes has started the class's entry point under the same NoExecPaths. A Python extension
module loaded from a writable path would fail the same way in both.

Per-group errors (`~@privileged:EPERM`) keep the base filter's behaviour for every other call: a call outside
`@system-service` and outside the two groups still kills the job (noisy, OnFailure alerts), while every call in the
two groups answers EPERM, also the few that `@system-service` leaves out (chroot, for one), except capset (below).

Why capset is denied plainly (issue #17): systemd 255 drops a non-root unit's capability
bounding set with capset: before loading the filter when the filter would kill capset (a plain `~` deny), after it
otherwise. The per-entry errno of `~@privileged:EPERM` made it the late drop, and the filter refused it: "Failed to drop bset
capabilities: Operation not permitted", status=218/CAPABILITIES, before the job ran, for every class that keeps
SystemCallFilterPrivileged. The plain `SystemCallFilter=~capset` after it removes the entry again: the drop runs
early, and a job that calls capset is killed like any other call outside `@system-service` (measured on 255.4 with a
unit under DynamicUser: the unit starts, capset from the job is SIGSYS, chown, setuid and nice return EPERM).
`tests/test_unit_start.py` checks the rendered lines and, as root or with `ITEM17_LIVE_SYSTEMD=1`, starts `/bin/true`
under the [Service] lines generated for the example classes (minus their user, folders and credentials).

Not adopted, with the reason:

- `RestrictFileSystems=`, `SocketBindAllow/Deny=`, `RestrictNetworkInterfaces=`: need `BPF_FRAMEWORK`. On this build
  systemd accepts them without a warning and enforces nothing (tested). The generator never writes them, so nobody
  reads them as protection.
- `PrivateUsers=yes`: group and ACL access keep working (tested), but every file owner outside the job's own uid
  shows as `nobody`. Queue consumers decide WHO wrote a file by its owner uid (the kernel's answer), and that check
  would break. Later, per class, after a TEST.
- `RestrictAddressFamilies=AF_UNIX`: every PrivateNetwork class talks to its bridge on 127.0.0.1, and a class
  without a private network (backup, a fixed forwarder) needs IP. No class fits today.
- `RootDirectory=`/`RootImage=`, nspawn, bubblewrap inside jobs: the unit already is the sandbox; `RestrictNamespaces`
  correctly blocks nested namespaces. firejail is setuid root with a root escalation history. gVisor and Kata are a
  container runtime per job on a one-host system: cost without a matching gain. (A small shell container such as
  Bocker shows the same point from the other side: a container is a few kernel features you can call yourself.)
- Newer than 255 (worth it after an upgrade): `PrivatePIDs=`, `PrivateUsers=identity`, `PrivateTmp=disconnected`,
  `ProtectControlGroups=private`, `ProtectHostname=private`. systemd has no Landlock directive.
- Later: Landlock (kernel ABI 4 here: files plus TCP bind/connect) as a self-restriction a job takes before it parses
  untrusted input (a tarball, a feed), below what its unit allows.

## 2. Opt-outs: in the manifest, with a reason, reported

```toml
[sandbox.hardening_opt_out]
MemoryDenyWriteExecute = "Claude Code (a Bun/JavaScriptCore binary) maps writable+executable memory at startup for its JIT"
```

- Only the names in `schema.HARDENING_OPT_OUTS` (equal to `generate.EXTRA_HARDENING`, a test holds them equal). The
  base list cannot be named.
- Each needs a reason of 20 to 300 characters; a missing or short reason refuses the manifest.
- A class with `routes.anthropic` must opt out of MemoryDenyWriteExecute: the schema says so instead of quietly
  dropping the line, so the exception is visible in the manifest.
- `IPAddressDeny` can only be named by a PrivateNetwork class.
- `newjob --check` prints every opt-out as `OPT-OUT <class>: <name>: <reason>` and counts them in its summary line.
  An opt-out is never a mismatch.
- `install/hardening_plan.py` (read-only) runs every installed manifest through the new generator, adds the opt-outs
  each needs, and prints the lines each unit gains; `--write-manifests DIR` writes the manifests with the missing
  keys added (into an existing `[sandbox.hardening_opt_out]` table, else a new one appended), for an install script.
  A manifest that is not TOML, or holds the table inline, is reported and counted (exit 1); the rest are still planned.
- `newjob --check` also reports a drop-in in the distribution's unit folders that touches a class: a `<prefix>-*` prefix
  drop-in always, a type-wide one (`service.d`) when it sets any key but Ubuntu's timeout default (a key the unit
  does not set adds to it: `ReadWritePaths=/`, `ExecStartPre=+...`).

## 3. The read sweep

The write sweep (`install/item16_check.py`) asks whether a job can change what the session loads. The read sweep
(`install/read_sweep.py`, run as root, read-only, also part of the nightly check) asks what each class can READ:

- it models the unit's view (ProtectHome hides /home, /root and /run/user except the binds; /run is hidden except the
  framework's folders; PrivateTmp; InaccessiblePaths; a plugin's own unit, such as an always-on display, keeps the
  host view). The folders systemd makes on those empty tmpfs mounts to hold a bind (`/home/op` above a bound `/home/op/jobs/<class>`) are root 0755 in
  the unit, whatever the host's folder is (a home is often 0750), and are searched as such;
- rights: the class user's uid, its primary group, every group the group database gives it, and the `Group=` and
  `SupplementaryGroups=` the unit sets (the union); mode, owner, group, POSIX ACL with mask, search on every folder on
  the way;
- roots: the secrets (credential stores, the mint's signing key, password databases, ssh host keys, vault logins),
  the framework's private files (/etc/<prefix>, the install records, the services' /var/lib folders, the site's state_binds folders), every other class's
  state, publish folder and queue, and secret-shaped names (files and links, judged at the link's target) inside the
  class's binds of a home. Secret-shaped: key and env files and keystores by name (`.env`, `*.pem`, `*.key`, `id_*`,
  `.netrc`, `*.kdbx`, ...), and the words credential, token, secret, password unless the name is source code or
  documentation (`token.py` is code);
- the read_everything class (backup, CAP_DAC_READ_SEARCH) reads every class's folders by design. For it: no secret
  may be reachable through another mount (a bind of it, of a folder above it or of a file inside it, from the
  host's mount table). In every home (a home or folder that is a link is swept at its target) the credential stores
  (`.ssh`, `.gnupg`, `.aws`, `.docker`, `.kube`, `.npmrc`, `.netrc`, ...) count by place (every file, except what is
  public by design: known hosts, authorized keys, ssh client config, public keyrings, kubectl's cache), and the top
  level, `.config`, `.local/state` and `.claude` by name. What it does not sweep (the rest of each home, /etc, /var/lib, /srv, /opt: package files and
  job data, thousands of word matches) is printed on every run as a note;
- a readable file is a finding unless the manifest gives it to the class (its own state, publish folder, queue,
  binds, `reads_pub`, the consumer's answers to it, `/etc/<prefix>/<class>`; in a queue it only submits to, its own files
  only), the built-in list covers it (manifests, gate caps, the sign-off marker, the mint's public keys, ssh's public
  files), or the site allow file `/etc/<prefix>/read-sweep-allow.json` does (`[{"class", "path", "reason"}]`, reasons of
  20+ characters). An entry with `"skip": true` is a path the sweep never enters, a file or a folder (another
  person's home), nor reaches through a link; every run prints it as a note, the nightly check too;
- nothing it cannot inspect passes: a folder it cannot list, a stat or ACL read that fails, a link loop, a root over
  200,000 files, a missing or empty manifest folder are findings (`cannot inspect`). No folder is skipped by name (`.git`, `.venv` and `node_modules`
  inside a sensitive root are walked);
- prints `read <class> <path>: readable (<why>)`, never content; exit 1 on any finding.

## 4. Job output to the session: typed records, not text

The operator's interactive session is root-equivalent, so any text a job can place in front of it is the main way an
injected job reaches root. On the reference site that path was an inbox: a request-handling class wrote one line per
file, and the session merged the lines into a notes file every session loads. The merger checked a length, control
characters and a fixed prefix, so whoever could write as that class (the one most exposed to hostile input: it
unpacks pull request tarballs and relays a second model's answers) could put about 1,000 characters of its choosing
in front of every session, and a refused file's NAME reached the session through the start hook's output.

The rule the reference site moved to, and the one this framework recommends for any job-to-session path:

- the job hands over a typed record from a short list of kinds, with exactly the keys of its kind and a size cap;
- the session's own code checks every field against a fixed shape and renders the text from fixed templates: the job
  picks no words;
- free text crosses only when a second, independent writer vouches for it (on the reference site, the person's note
  is kept only when every word stands in the saved record a DIFFERENT class wrote when it received the event; one
  compromised class can drop or reorder words, never add one);
- a cap per pass, a bounded refused folder, and output about refusals that carries counts, never job-chosen bytes.

## 5. Subscription-token pass-through

The pattern (as asked for): the gateway attaches the provider credential for a job's request; the job process never
holds it; headers are never logged; the route reaches exactly one upstream host over TLS. In the framework that is a
route with `backendAuth` in agentgateway (`agentgateway/gen.py`), a credential sealed for the gateway's
unit (`/etc/credstore.encrypted/<prefix>-agw/<name>`), and a gate verb that DROPS the client's Authorization and
forwards a short header list. The gate logs named fields only (`gate/server.py` events: uid, class, route, status,
reason), never headers; the generated agentgateway config adds no header fields to its logs; every route has a fixed
upstream (`DEFAULT_UPSTREAMS`), and the per-job network leaves no other way out.

Where it applies:

- API keys and service tokens (Telegram, Linear, Slack, GitHub, a model provider's API key): the gateway attaches
  them; no job holds one.
- A consumer subscription setup-token (Claude Code's `claude setup-token`): NOT this pattern, on purpose. A terms
  check found the gateway adding or swapping in a consumer subscription token leans not allowed (the Usage Policy
  forbids services that route requests through consumer subscriptions; gateway credentials are documented as
  replacing the subscription), while a pass-through gateway that forwards Claude Code's own Authorization unchanged
  is documented. So each Claude class holds its own per-class setup-token (root-sealed, given only to the `claude`
  child, revocable per class), and the `anthropic` route forwards Authorization and the OAuth beta unchanged to
  api.anthropic.com only, with path, beta and server-tool limits. Injection for Claude waits for a written yes from
  Anthropic, or moves to an API key or workload identity federation, where a gateway attaching per-workload
  credentials is the documented model.
