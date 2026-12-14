# Sas Mode on the laptop

Sas Mode gives the configured operator's interactive agent session root access for **one hour**. Turn it on from
Trailcam and approve the **Sas Mode On** card with the desk YubiKey or a phone passkey. It takes its own touch: no
batch, approval window, or recovery phrase can turn Sas Mode on. Ordinary door touches can be skipped for a
verified interactive caller; fixed rows still require a touch. Ordinary tools and background work that do not use
root still work.

The full card appears on the first, fifth and twentieth requests:

> For one hour your agent is root on this laptop. It can read sealed keys and change anything, and changes can last
> after the hour ends. Everything is logged.

On the other requests the card says **Sas Mode on: touch YubiKey**.

In the interactive session, run one foreground command at a time:

```sh
trailcam-sas-root -- 'id -u'
```

This prints `0` when Sas Mode is on. A supported tmux pane already has a session scope; without tmux, use the
installed framework's `tools/item17-operator-shell trailcam` to open the session. The runner requires the operator's
Unix identity and that session scope. The scope is a marker, not an isolation boundary between programs under the
same Unix account. Do not run a root command as a background job or a supervised service.

Commands are logged to `/var/lib/trailcam-elevate/root-commands.jsonl` before they run. Input and output are not
logged; use `--stdin` for piped input rather than putting a secret in the command itself. Root can edit the log.
An optional `--timeout S` (1–300 seconds) can shorten the command's time limit, which never extends the lease.

Sas Mode turns off after the hour, on **Lock up**, on `/sas off`, or if the service fails. It is off after reboot.
Turning it off stops the root runner and its unit's processes, not the agent session. It does not undo changes
made as root or recall processes deliberately started outside the runner's unit.
