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

Commands are logged to `/var/log/trailcam-elevate/root-commands.jsonl` before they run. Input and output are not
logged; use `--stdin` for piped input rather than putting a secret in the command itself. Root can edit the log.
An optional `--timeout S` (1–300 seconds) can shorten the command's time limit, which never extends the lease.

Sas Mode turns off after the hour, on **Lock up**, on `/sas off`, or if the service fails. It is off after reboot.
Turning it off stops the root runner and its unit's processes, not the agent session. It does not undo changes
made as root or recall processes deliberately started outside the runner's unit.

## With a vault

The same one-hour lease can also let the interactive session read from a vault. Leave `[sas] vault_provider`
empty to keep the laptop setup above. For a vault, set it to `pass` (Proton Pass) or `op` (1Password). Install the
matching CLI, set its absolute path in `[vault]`, and put its reviewed SHA-256 in `[sas] provider_sha256`.
The broker runs the pinned image, not a later replacement at that path. Pass proxy settings to the lease unit
only if the provider needs them.

Map vault names to provider IDs in `[vault] vaults`. List the names the lease may read in `[sas] vaults`.
Set `[vault] default` to an allowed name to omit the name in a read. For Proton Pass, take the share IDs from
the credential you will enroll: two members of the same vault may see different IDs. Use a credential with
read-only access to just the needed vaults. The 1Password credential is a service-account token.

Set these values in a copy of the native site template before a fresh install. Pass that file with
`tools/item17-native install --operator LOGIN --gateway FILE --site SITE_FILE`. A laptop install without a
vault does not stage the vault service settings or sweep unit. Editing `site.toml` alone does not add them.

### Enroll and turn on

Make sure the systemd host credential key exists first. If it does not, run `sudo systemd-creds setup`.

From the operator's own terminal, run `sudo item17 sas enroll`. If `item17` is not on the command path,
use `sudo <FW_LIB>/tools/item17 sas enroll`, where `<FW_LIB>` is the installed framework directory.
Do not use a terminal that records input. Read the plan and confirm it. Enter the provider credential,
enroll a dedicated desk key with hmac-secret, and enter a recovery passphrase twice. The prompts hide the
secrets. Keep the recovery passphrase offline;
it does not turn Sas Mode on from an approval card. Use `--re-enroll` to replace the whole set. Keep the
printed undo information until you have tested the keys with a restricted credential.

The enrollment stores only an encrypted provider credential per key and an encrypted recovery envelope.
The other share is sealed by systemd. `[sas] tpm_pcrs` selects the PCRs; an empty value uses the host key
without a TPM. Changing the PCR policy, replacing the host or TPM, or changing `[sas] prf_input` can make
existing envelopes unusable. Re-enroll with a known-good credential rather than bypass the factor check.

Use the **Sas Mode On** card and select an enrolled key. The desk key needs a fresh touch. A WebAuthn client
must send a PRF result from the selected credential and require user verification. Use only a security key
with verified touch and UV, or a platform authenticator verified to be fingerprint-only without a PIN or
passcode fallback. WebAuthn does not prove which UV method it used. Browser enrollment is implemented
as a protocol; it is not wired to a page. For a compatible approval client, `sas/devices` lists the enrolled
devices and `sas/begin` takes the selected `credential_id`. Use its `challenge` and `prf_input` for the
assertion, then send `request`, `assertion`, and the base64url PRF result (`results.first`) to `finish`.
The web client and TLS terminator must not log approval bodies: the PRF result is confidential.

### Read and turn off

Use the vault client from the same supported interactive session. For example, pass the selected value to
a foreground command with `item17 vault get --exec ...`. Prefer a non-secret canary and discard output for
your first TEST. Do not print real values, put them on a command line, or send them to the conversation.
Check that a read from outside the interactive session is refused. Turn Sas Mode Off between key tests.

The credential and provider cache stay in the lease service's private runtime. The broker reads one field
at a time and accepts only the configured vaults. It records the caller's scope, item and outcome in a
root-private read audit. It does not log the returned value. An unsafe or full audit stops the broker.

Off, expiry, Lock up, or service failure stops the provider and removes its runtime. Teardown stops the root
runner and kills the operator's `<prefix>-sas-run-*.scope` processes without killing the session. A command
admitted just before Off can run until systemd kills it. Off cannot recall a copied value or undo changes
made as root. Root can start work outside the units and can change the audit. Command text is logged and
may be visible in process arguments; stdin is not logged.

### Sweep report and limits

After the lease, the sweep looks for delivered values and lines that match the gate's secret patterns in
recent operator-owned files. Read `/srv/pub/<prefix>-sas-sweep/report.json` as the operator. It reports paths
and rule names, not file contents or values. The scan is bounded. It can miss short, encoded or concatenated
values, files outside the scanned locations, and unscanned parts of large files. A clean report is not proof
that a value was never copied. A failed or incomplete sweep is reported separately and does not delay Off.

The session check trusts the operator's Unix identity and the exact scope, not the program that created it.
A same-UID process with access to the user manager can create a matching scope. A background process in a
permitted pane shares its scope. Do not run background work there during a lease. Session services that keep
panes inside their own service cgroup do not qualify. Test the actual scope layout and suspend, expiry,
and Lock up on the target before relying on vault access.
