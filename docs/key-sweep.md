# Key sweep

A weekly job that answers one question: which credentials can the operator's user read, and so use, outside the
framework's doors and sealed stores? A key the session can read in a file works without any door, so every such key
is either moved into a vault behind a door or deleted. Plain code, no model.

## The sweep with you (at install)

Every install ends with it: `item17 install-core --run`, `tools/item17-native install` and `trailcam item17 install`
ask "Run it now? [Y/later]" when the install has passed. Say `later` and it waits: `item17 doctor` and Trailcam remind
you until it has run once. Run it any time, as often as you like:

```sh
sudo tools/item17 sweep                                      # full install
sudo /usr/local/lib/<prefix>-fw/tools/item17-native sweep    # native profile
trailcam item17 sweep                                        # Trailcam (it asks for sudo)
```

1. **The scan** is the weekly scan below, started now: `keysweep/scan.py` as your user, through `systemd-run` with
   the scan unit's sandbox (read-only, no network, no capabilities), with `/etc/<prefix>/key-sweep.toml`. The first
   sweep writes that file when it is missing: your user, package caches excluded (`~/.cache`, `~/.npm`, cargo, go,
   rustup, bun, pnpm, maven, gradle, nuget) and test fixtures allowed (`fixtures`, `testdata`, `__fixtures__`,
   `node_modules` folders). When gitleaks is not installed, the sweep offers to download the release pinned in
   [VENDOR.md](../VENDOR.md) to `/usr/local/bin/gitleaks` and checks both digests; no answer, no download.
2. **The groups.** What was found, in the order that matters most: served or shared folders (`/srv`, `/var/www`,
   `/tmp`, `~/public_html`), old copies and backups, session transcripts and logs, tool logins and keys in your
   home, git history, other files. Each group lists its findings (path, line, kind, fingerprint), says in one line
   why it matters, and asks one question with a recommended action (Enter takes it):

   | Answer | What happens |
   | --- | --- |
   | `m` move into a door | for each key: door name, host, a read path and the header (known kinds come filled in), then the door pipeline's plan and `y/N` ([doors.md](doors.md)). The key goes from its file straight into the seal; after the door's TEST passes, it is redacted where it was found. A door that fails leaves the key where it is |
   | `d` delete | the files, as your user, after one more `y/N` |
   | `r` redact | in place, as your user: a private backup first, every copy of the key replaced with `REDACTED`, the file scanned again; clean, the backup is shredded; not clean, the original is put back |
   | `a` allowlist | with a reason (20 characters or more): one `[[allow]]` entry per place in `key-sweep.toml`, so the weekly sweep lists it under its reason instead of asking |
   | `s` skip | for now; the next sweep asks again |

   Recommended: delete for served folders and old copies, redact for transcripts and logs, a door for logins and
   other files (allowlist for SSH and signing keys, which cannot go behind a door), allowlist for git history (a key
   in a commit stays in every clone: if the repository was ever public, also make a new key at the service). Only
   allowlist and skip are offered for history.
3. **The summary**: what each answer did, what is left (path, line, kind, fingerprint) and what could not be read.
   `/etc/<prefix>/key-sweep.swept` records the time and counts; it ends the reminders.

Nothing the sweep prints or writes holds a value. Files are changed only by `keysweep/fileops.py`, run as your user
(a file another user owns, or a symlink, is refused). A value reaches the root process only to be sealed behind a
door, over a pipe.

## How it runs

1. `<prefix>-key-sweep-scan.timer` (Sunday 08:00 by default) starts `<prefix>-key-sweep-scan.service`. That unit runs
   `keysweep/scan.py` with `User=` the operator: systemd gives it the operator's uid, primary gid and every
   supplementary group from the group database, and nothing else. No capabilities, `PrivateNetwork=yes`, the whole
   file system read-only (`ProtectSystem=strict`, `ProtectHome=read-only`; `/tmp` is the real one, read-only).
   Before it scans, it checks that position: the identity is exactly the operator's, `lo` is the only interface, and
   a write to the home and to `/tmp` fails. A failed check stops it before any scan.
2. It runs [gitleaks](https://github.com/gitleaks/gitleaks) (pinned in [VENDOR.md](../VENDOR.md), default rules)
   `dir` over each root, then `git --log-opts=--all` over each repository found under the roots (a key deleted from
   the files but still in a commit is still readable). Files over `max_file_mb` are skipped. Inline `gitleaks:allow`
   comments are ignored: a key someone marked as fine in a repository is still a key on this disk. `.git/config`
   and the rest of `.git` are scanned like other files; only `.git/objects` is left to the history scan. A
   repository another user owns gets no history scan (git refuses it, and its config could run a helper as the
   operator): it is listed under "Not scanned", and its files are still swept.
3. Its stdout is a file systemd opens as root before it drops to the operator
   (`/var/lib/key-sweep/scan/findings.jsonl`, a folder root:job-key-sweep 0750 inside the class's own `/var/lib`
   folder): the class reads it, only root writes it, and the backup keeps it with the class's state. One JSON line per
   finding: source, path, line, gitleaks rule, fingerprint, commit for history, and the allow reason when an allow
   entry matches. The last line says the scan finished, with counts.
4. When the scan ends, either way, systemd starts the job class `key-sweep` (`OnSuccess=` and `OnFailure=`). It
   reads only that file and writes `report-<date>.md`, `latest.md` and `latest.json` to its publish folder, keeps
   the newest 12 reports, and sends one Telegram line: the counts, the distinct secrets by kind, and the report's
   path. A scan that did not finish gets a Telegram line saying so, and no report.

A secret value never leaves the scan process. gitleaks' JSON report comes back over a pipe, is parsed in memory and
dropped (the unit sets `LimitCORE=0`, so no core dump keeps it); every output carries a fingerprint instead: the
value's first 4 characters and a 12-character sha256 prefix (no characters for a value shorter than 16), enough to
match one secret across places and weeks. A value that also appears in its own path is masked there as `[value]`.

## The report

The counts first (findings, distinct secrets, allowed, not scanned), a table by kind, then one section per secret:
its kind and fingerprint, every place it was found (path and line, plus the commit for history), and what to do:
move it into a vault behind a door, or delete it. Then the allowed findings with their reasons, then the roots or
repositories the scan could not read.

## Site config: `/etc/<prefix>/key-sweep.toml`

Root-owned, 0644. `examples/classes/key-sweep/key-sweep.toml` is a commented copy. Unknown keys are errors, `~`
expands against the operator's home.

| Key | Default | What |
| --- | --- | --- |
| `user` | `operator` | whose read access is swept; the scan runs as this user |
| `gitleaks` | `/usr/local/bin/gitleaks` | the scanner |
| `roots` | `/home`, `/srv`, `/tmp`, `/var/tmp` | swept; the user's home is always added; nested roots are folded |
| `paths` | none | more paths to sweep |
| `schedule` | `Sun *-*-* 08:00:00` | the scan timer's `OnCalendar=` lines |
| `max_file_mb` | 10 | larger files are skipped |
| `git_history` | true | also every commit of each repository under the roots |
| `git_jobs` | 4 | repositories scanned at once |
| `[[exclude]]` | none | `path`, `reason`: not scanned at all. For what the framework manages itself and bulk folders that hold no credential |
| `[[allow]]` | none | `path` (equal, under, or a glob), `rule`, `fingerprint`, `reason`: findings there by design. Every key an entry names must match; `path` or `fingerprint` is required |

Every `reason` is at least 20 characters. An allowed finding stays in the report under its reason, so the list is
reviewed every week.

## Install

Before installing `examples/classes/key-sweep/job.toml`, configure its `key-sweep` destination in `./site.toml`:

```toml
[telegram.targets]
key-sweep = { chat_id = "-1001234567890", topic = 106 }
```

Use your own numeric chat ID and omit `topic` if you don't use a thread. If `[telegram.targets]` already exists,
add the `key-sweep` entry to that table. Use the same site settings for the core and class installs, and seal
the gateway's `telegram-bot-token` credential before installing the class. See [Telegram destinations](site-settings.md#telegram).

Render and install the class first (its TEST sends one line; until the scan's self test has run it says so).
Then render and install the scan units. The config path defaults to `/etc/<prefix>/key-sweep.toml`. To use another
path, set `[paths] key_sweep_config`. Set `key_sweep_config` below to that path or its default.
The unit renderer requires a root-owned config under root-owned directories, with no symlinks or group/other write
access. Set `user` to a non-root account.

```sh
python3 -I install/render.py --site ./site.toml --file examples/classes/key-sweep/job.toml > job.toml
python3 -I install/render.py --site ./site.toml --file examples/classes/key-sweep/key-sweep.toml > key-sweep.toml
sudo tools/item17 install-class job.toml --site ./site.toml --run
sudo install -m 0644 -o root -g root key-sweep.toml "$key_sweep_config"
sudo install -d -m 0750 -o root -g job-key-sweep /var/lib/key-sweep/scan
sudo python3 -I keysweep/units.py --site ./site.toml --out /etc/systemd/system
sudo systemctl daemon-reload
sudo systemctl start <prefix>-key-sweep-scan-test.service   # the self test: position checks + one generated key
sudo systemctl start <prefix>-job-key-sweep-test.service    # the class's TEST again: now it reads the self test
sudo systemctl enable --now <prefix>-key-sweep-scan.timer
```

## Limits

- History is read from folders holding a `.git` folder. A submodule's history lives in its parent's `.git/modules`
  and is not read on its own; a worktree shares its main repository's history.

- The scan runs as the operator's uid, so a process of that user could interfere with it while it runs: stop it
  (the report then says the scan did not finish), or, where `kernel.yama.ptrace_scope` is 0, trace it and change
  what it writes.
- gitleaks finds what its rules describe. A credential with no recognisable shape (a bare password in a file named
  `notes`) is not found.
