# Quickstart: a fresh box

The fresh path end to end: the journal alert sender (no chat account needed) and one fetch class against
`example.com`. Plan on under an hour on a fresh Ubuntu 24.04 VM. Use a throwaway VM the first time, not a box you
care about.

> v0.1. This page has been run end to end, step 0 to step 8, on a fresh Ubuntu 24.04 server cloud image in a VM with
> Secure Boot and a TPM 2.0. If a step here does not match what you see, that is a bug: please open an issue.

## 0. What you need

A Linux box that meets the requirements in the [README](../README.md#requirements), a user with sudo, `git`, and
Python 3.11+ with `cryptography` and `PyJWT`, plus the TPM2 libraries `systemd-creds` loads to seal with the TPM (the
stock Ubuntu 24.04 server image does not ship all of them; without them every credential is sealed with the host key only):

```sh
sudo apt install python3-cryptography python3-jwt \
    libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64 libtss2-tcti-device0t64
systemd-creds has-tpm2               # on a box with a TPM: "yes", every line "+"
```

`item17 preflight` (step 3) names any TPM2 part that is still missing.

Turn off apport, Ubuntu's crash collector. It pipes every core dump to itself, and the kernel ignores a job's
`LimitCORE=0` for a pipe, so a crashing job's memory (its tokens) would reach it. Stopping it sets
`kernel.core_pattern` back to the file pattern `core`, which `LimitCORE=0` stops:

```sh
sudo systemctl disable --now apport.service    # where apport is installed (stock Ubuntu)
cat /proc/sys/kernel/core_pattern     # core or |/bin/false; preflight FAILs on a pipe to apport or a like collector
```

If it still shows a pipe, a sysctl file or another service sets it (`grep -rs core_pattern /etc/sysctl.d
/run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /etc/sysctl.conf`). systemd-coredump is fine too when `%c`
is its sixth argument (its core limit).

## 1. Get the code and agentgateway

```sh
git clone https://github.com/thesiclab/item17.git
cd item17
tools/fetch-agentgateway.sh          # downloads agentgateway v1.7.0 into vendor/ and checks the pinned sha256
```

## 2. Write the site config

```sh
tools/item17 init-site ./site.toml   # a commented copy of examples/site.toml, validated
```

Edit at least:

- `[site] name`: your trust domain, e.g. `homebox` (tokens say `spiffe://homebox/job/<class>`)
- `[site] prefix`: keep `i17` unless you have a reason (units become `i17-mint.service`, config `/etc/i17`)
- `[operator] user` and `home`: the user your interactive session runs as
- `[alert] sender = "journal"` (alerts go to the journal; `telegram` needs its own bot)

Every key is explained in the file. Unknown keys are errors.

## 3. Check the box

```sh
tools/item17 preflight --site ./site.toml
```

Read-only. Every requirement gets PASS, WARN or FAIL. Fix every FAIL before you go on. On a fresh box two WARNs
are expected: agentgateway is not yet under `/usr/local/lib/<prefix>-agw` (install-core installs the copy step 1
put in `vendor/`), and linger is off for the operator (only `item17 migrate` needs it).

## 4. Install the core

```sh
sudo tools/item17 install-core --site ./site.toml --run
```

This builds a script under `./build/item17/` (without `--run` it stops there and prints how to run it; read it
first if you like), prints its plan and asks `Go ahead? [y/N]`. The question is read from the terminal
(`/dev/tty`), so run it in one: piping `y` in fails with "No such device or address". Every `--run` and every
`undo run` asks the same way. It writes its undo first,
then creates the service users, the layout under `/etc/<prefix>` and `/srv`, the units, the nft tables, the mint's
signing key and the agentgateway config, runs the negative connect test as a hard sign-off, and verifies. Nothing
starts a job yet.

To see what it would do without touching the box: add `--simulate --root /tmp/i17-sim`.

When the install has passed, it asks to run the secret sweep: it looks for keys your user can read (never showing
one) and asks, group by group, what to do with them. Answer `later` to skip it; `sudo tools/item17 sweep` runs it
any time, and `doctor` reminds you until it has run once ([key-sweep.md](key-sweep.md#the-sweep-with-you-at-install)).

Without the optional login adapter, the negative test prints `warn: user i17-login not created yet
(i17-login.service not installed); nothing may listen on 15120`. That is expected; install-class and the class undo
print it too.

With the journal sender, install-core installs no chain probe and says so (REPORT-ONLY). A probe needs an outbound
test route; with the Telegram sender, seal the bot token (step 6) and the 05:30 probe class is installed.

## 5. Declare a class

Render the quickstart class and its script with your [site settings](site-settings.md):

```sh
mkdir -p jobs
python3 -I install/render.py --site ./site.toml --file examples/quickstart/hello.toml > jobs/hello.toml
python3 -I install/render.py --site ./site.toml --file examples/quickstart/hello.py > jobs/hello.py
sudo install -d -m 0755 /srv/jobs/hello
sudo install -m 0644 jobs/hello.py /srv/jobs/hello/hello.py
```

`hello.toml` fetches `https://example.com/` once a day and has no chat route (the journal sender needs none).
Change `uid` if 20100 is outside your `[site] job_uid_min..job_uid_max`. The manifest's `command` and
`sandbox.bind_read_only` both point at `/srv/jobs/hello`. If you start from one of the bigger examples instead,
change every path in it (its `command`, `helpers`, `sandbox.bind_read_only`), not only the class name: a bind of a
folder that does not exist stops the unit before your command starts.

For a scheduled headless Claude or Codex run, use an [agent job](agent-jobs.md): write a brief instead of a script.

A job reaches the gateway only through the bridge on its own loopback; the site-prefixed `GW` variable says where (an
`http://127.0.0.1:<port>` URL or a `unix:<path>` socket). Use the client library in `client/`, as `hello.py`
does: `gw.fetch(url)` sends `POST /fetch` with `{"url": ...}` in a JSON body. There is no `/fetch/<url>` path.

## 6. Install the class

```sh
sudo tools/item17 install-class jobs/hello.toml --site ./site.toml --run
```

Validate, user, units, gate policy, agentgateway config (restart and the negative test), one TEST run, then the
timer. The TEST run starts the class's `helpers.test` unit (or its main unit, when it has no TEST helper) once and
waits; nothing is enabled unless it exits 0. A long-running `[service]` class without a TEST helper has no TEST run:
its unit is enabled and the verify checks it is active.

So a class takes these steps today: copy its script in (step 5), write its manifest (step 5), seal any credential
(below), then run `install-class`. One manifest and one command per job is planned, not built (see
[limits.md, "Not built yet"](limits.md#10-not-built-yet)).

If a class needs a credential (a raw one in `[credentials]`, or a gateway one for a route), seal it before
`install-class`:

```sh
sudo tools/item17 seal <name> --for gateway --site ./site.toml --run   # or --for class:hello; the value from stdin
```

A raw credential's name must first be in `[credentials] raw` in `site.toml` (seal refuses a name the site does not
allow). After any edit of `site.toml`, run step 4 again (`sudo tools/item17 install-core --site ./site.toml --run`):
the framework reads `/etc/<prefix>/site.toml`, which only install-core writes. Until you do, install-class and
migrate stop in their checks, before any change, with:

```
FAIL the installed site config /etc/<prefix>/site.toml differs from ./site.toml, which this bundle was built with: after a
site edit, run item17 install-core again with it (or build with --site /etc/<prefix>/site.toml)
```

## 7. Look at it

Set `prefix` below to the value of `[site] prefix` in your site file.

```sh
sudo tools/item17 doctor --site ./site.toml   # the chain hop by hop: mint, JWKS, gate, agentgateway
                                              # (without sudo the agentgateway hop is SKIP: its socket is in
                                              # agentgateway's own private runtime folder)
tools/item17 check --site ./site.toml      # installed state against the manifests (the nightly check runs the same)
sudo tools/item17 run hello --site ./site.toml  # as root: start the class's unit once and follow it
                                                # (without root it prints the commands instead)
journalctl -u "${prefix}-job-hello.service" -u "${prefix}-gate.service" -o cat --since -10min
```

What to expect: `run` keeps following the journal after the job ends; stop it with Ctrl-C. doctor says `SKIP
credentials` while no gateway credential is sealed (`hello` needs none). `check` without sudo says `NOT VISIBLE` for
the class's own state folder (`/var/lib/hello/state` is the job user's, mode 0700); with sudo it can look. In the
gate's journal a `refuse` line for uid 0 is doctor's own test that the gate refuses a request without a token.

## 8. Undo

```sh
sudo tools/item17 undo list --site ./site.toml     # the undo scripts are in a root-only folder;
                                                   # one you already ran says [APPLIED <time>]
sudo tools/item17 undo run <id> --site ./site.toml # puts back what one root subcommand changed
sudo tools/item17 uninstall --site ./site.toml --run   # removes exactly the files install-core wrote
```

To take everything off, newest first: `undo run` each class (and each seal) you added, then either the first
install-core run's undo or `uninstall --run` (it refuses while a class is still installed). Add `--purge` to
`uninstall` to remove the framework's state too (the mint's keys, `/etc/<prefix>`, the sealed gateway credentials);
it prints the list and asks first.

The undo of an install-core run reverses that run only: a re-run's undo puts back the files it replaced and keeps
the framework. The first install's undo also removes the operator's groups and queue folder it made (a group once its
folder is empty and gone). Accounts and folders that existed before install-core are never removed, and
`uninstall --purge` leaves anything under `/srv/pub` and `/srv/queue` that install-core or a class of this site did
not make.

What the undos leave on purpose (the fresh-machine VM test finds exactly these after step 8):

- `/usr/local/lib/<prefix>-fw-install/`: the undo scripts and run records (root only). No undo removes them; delete
  the folder by hand once you are done.
- `/var/lib/<class>/` for each class you undid (its home and state), and `/srv/pub/<class>` or `/srv/queue/<class>`
  if it had them. The class undo names them as "left for a hand check".
- `/var/lib/<prefix>-mint/` (the mint's private signing key and JWKS). The install-core undo names it; `uninstall
  --purge` removes it. Do remove it: its owner account is gone, and a later account can get the same uid.
- systemd's own files: `/var/lib/systemd/credential.secret` (the host key `systemd-creds` made at the first seal;
  other software may use it) and `/var/lib/systemd/timers/stamp-<prefix>-*.timer`.
- Your own job scripts under `/srv/jobs` (step 5).

## Later

- More classes: [examples/](../examples/) has fetch and notify, a Claude digest, a long-running bot, publishing to
  the operator, backup, a weekly agent job, and the key sweep.
- When every job runs as its own user: `sudo tools/item17 close --site ./site.toml --run` (the secret guard to
  enforce, the nightly check strict) and, if you want the operator's own units held to the session,
  `sudo tools/item17 egress-lock --site ./site.toml --run`. Without `--run` they only build the script. Moving jobs
  you already run: [existing-setup.md](existing-setup.md).
- Read [limits.md](limits.md).
