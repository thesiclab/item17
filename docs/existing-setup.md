# Existing setup: moving jobs you already run

The second way in (README, "Two ways in"): a box where one user (the operator, often with sudo) already runs jobs as
user timers, system units or cron lines. You move them one at a time into job classes, then close. Use a throwaway VM
the first time.

Do [quickstart.md](quickstart.md) steps 0 to 4 first (prerequisites, the code, `site.toml`, preflight,
install-core). Then:

## 1. Inventory

```sh
tools/item17 inventory --site ./site.toml --drafts ./drafts --out ./inventory.md
```

Read-only, names only. It lists every job candidate (unit or cron line that runs your code outside the session) and
writes one draft manifest per job into `./drafts`. A draft is a starting point, not a decision: it still names the old
command and has no TEST helper. The inventory reads paths it can see written out in the code; a token file named
through `$HOME` or a variable is not flagged, so read each script yourself.

## 2. Decide, per job

For each job, one of:

- **a class**: it moves (the rest of this page);
- **stays as the operator**: list its units in `[operator] allowed_user_units` (a job whose work is the operator's
  own files, such as a tidy of a folder in the home: a class cannot write the operator's home), then run install-core
  again with the edited `site.toml` (the close and the nightly check read the installed copy);
- **removed**.

## 3. Rewrite the job for its class

A class is not the old job under a new user. Its code changes:

- The script lives under `/srv/jobs/<class>/` (root-owned, read-only): `sudo install -d -m 0755 /srv/jobs/<class>`,
  `sudo install -m 0644 <script> /srv/jobs/<class>/`. The manifest's `command` and `sandbox.bind_read_only` name it.
- The working directory is the class's own state folder, `/var/lib/<class>/state`. `HOME` is the class's, not yours.
- The class has no network but the bridge on its own loopback. Outside reads go through the client library
  (`gw.fetch(url)`, as `examples/quickstart/hello.py` does), and every host must be in `[routes.fetch] hosts`.
- A TEST helper (`[helpers] test = [...]`) must start with the class's own command (add a flag such as `--test`). It
  runs before the cutover while the old job is still live, so it should not post or overwrite anything.

### A job that reads a token file

1. Add the credential's name to `[credentials] raw` in `site.toml`.
2. Run install-core again with the edited file (`sudo tools/item17 install-core --site ./site.toml --run`). The
   framework reads the site config from `/etc/<prefix>/site.toml`, which only install-core writes. Skip this and
   migrate stops in its checks, before any change: `FAIL the installed site config /etc/<prefix>/site.toml differs
   from ./site.toml ...: after a site edit, run item17 install-core again with it`.
3. Seal the value from the file (stdin), for the class: `sudo tools/item17 seal <name> --for class:<class> --site
./site.toml --run < <token file>`.
4. In the manifest: `[credentials] raw = ["<name>"]`. The job reads it from `$CREDENTIALS_DIRECTORY/<name>`.

## 4. The migrate record

`item17 migrate` takes the manifest and a record that says what it replaces. Keep records beside your manifests
(for example `jobs/migrate/<class>.toml`), not in the framework's own `migrate/` folder.

```toml
schema = 1
class = "news-fetch"

[old]
kind = "user-timer"                       # user-timer | system-unit | cron
units = ["news-fetch.service", "news-fetch.timer"]   # user-timer, system-unit: the old units
# cron = "10 6 * * * /home/me/jobs/news-fetch.sh"    # cron: the exact crontab line instead of units
# log_unit = "news-fetch.service"         # the old unit whose journal the TEST is compared with (default: the
                                          # first .service in units)

[[state]]                                 # copied once before the TEST, owner the job user (optional, repeatable)
from = "~/state/news.html"                # "~" is the operator's home
to = "/var/lib/news-fetch/state/news.html"   # under /var/lib/<class>/

[windows]
refuse = ["06:05-06:20"]                  # local times in which the move is refused (the job's own run time)

[test]
compare = ""                              # a compare rule of your site package; "" = the TEST exit code only
timeout_sec = 300
use_main_unit = false                     # true only for a class without helpers.test: then the TEST is one
                                          # PRODUCTION run of the class while the old job is still live
```

Compare rules come only from a site package (`examples/site-package/`). Without one, use `compare = ""`.

## 5. Migrate one job

```sh
sudo tools/item17 migrate news-fetch --manifest jobs/news-fetch.toml --record jobs/migrate/news-fetch.toml \
    --site ./site.toml --run
```

It installs the class with its timers off, copies the state, runs the TEST once, and only when it passes turns the
old timers (or cron line) off and the class's timers on. A FAIL before the cutover leaves the old job live. Every run
prints its undo; `sudo tools/item17 undo list --site ./site.toml` shows them, and `undo run <id>` of a migrate puts
the old job back on and removes the class. Undo and migrate again as often as you like (one known exception: the undo
of a cron migration that stopped before its cutover refuses, issue #34).

Just before the cutover, migrate writes `/etc/<prefix>/migrated/<class>.units`: one line per old unit it replaces,
`user <unit>` for a user timer and `system <unit>` for a system unit (none for a cron line). The close reads it to
know which old unit files are yours to remove; the migrate undo puts the previous record back or removes it.

Look at the class with `sudo tools/item17 run <class> --site ./site.toml` (it follows the journal; Ctrl-C to stop)
and `tools/item17 check --site ./site.toml`. Until the close, `check` reports the old unit files as MISMATCH.

Run every root command with `sudo ... --run`. After the first one, `./build` is root-owned, so a build without sudo
fails with "Permission denied".

## 6. Close

When every job has moved (or is listed in `allowed_user_units`):

```sh
sudo tools/item17 close --site ./site.toml --run
```

It learns the moved jobs' old units from `/etc/<prefix>/migrated/` (and from a site package, if you have one). It
refuses while a moved job's old unit is still enabled, and when a record there is empty, unreadable or holds a line
it does not know (it never reads a bad record as "nothing moved"). Then it removes the disabled old unit files
(copies kept in the install records folder, undo ready), writes the secret guard's policy and the close marker, and makes the nightly check strict: from then on any
operator unit outside the session and `allowed_user_units` is a finding.

## 7. Egress lock (optional)

```sh
sudo tools/item17 egress-lock --site ./site.toml --run
```

An nft table that refuses network traffic from the operator's user-manager slices (`systemd-run --user`, desktop
terminals and IDEs in `app.slice`); login sessions and tmux scopes still go out. It prints every live operator
process with its verdict first. A tripwire, not a boundary: see [limits.md](limits.md).
