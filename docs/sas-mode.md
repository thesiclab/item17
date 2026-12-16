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

## Optional SSH certificates

SSH certificates are off by default. To use an existing SSH user CA and existing host trust, set
`ssh_certificates = true` under `[sas]`. Missing or invalid SSH setup does not stop local Sas commands
or vault access. No host trust, accounts, SSH grants, or CA material are installed by Sas Mode.

Supply these root-owned inputs through root-controlled, nonsymlinked directories:

- `/etc/<prefix>/sas-ssh/user_ca.pub`: the existing Ed25519 CA public key.
- `/etc/credstore.encrypted/<prefix>-sas-ssh/ssh-user-ca`: the existing encrypted systemd credential,
  sealed for credential name `ssh-user-ca`, mode `0600`. Only the isolated signing unit loads it.
- `/etc/<prefix>/sas-ssh/hosts.json`: an object with `principal` (the exact principal hosts already
  accept), `sources` (one or two distinct canonical IPv4 `/32` source addresses as seen by the hosts),
  and `hosts` (a nonempty object keyed by lowercase aliases). Each host has `address` (canonical IPv4),
  `port` (integer), `user` (remote login), and `host_key` (the pinned `ssh-ed25519` public key line,
  without the address prefix). Use independently verified pins; there is no trust-on-first-use.

An existing deployment may need its private site package to map these inputs to its existing trust.
Preserve the CA's existing serial high-water mark and issuance ledger when migrating with the same CA;
do not share a CA with an independent serial allocator. The patch does not migrate site state.

Once Sas Mode is on, use the existing foreground root runner, for example
`trailcam-sas-root -- 'ssh -F "$TRAILCAM_SAS_SSH_CONFIG" ALIAS'` (use your own site prefix and alias).
If the config is not ready, SSH fails without falling back; see the elevate unit's SSH diagnostics.
The temporary identities are bound to the verified lease. Certificates allow a PTY, not forwarding,
and expire no later than the verified deadline or five minutes from the verified heartbeat used to issue
them. Off, Lock up and expiry stop local clients in the elevate unit and remove its temporary identities.

The elevate state directory retains the issuance ledger and `revocations.txt`, a cumulative OpenSSH KRL
serial specification. Rendering it does not build or distribute a KRL or change host trust. Certificate
expiry prevents new logins; the SSH host uses its own clock, so keep issuer and host clocks
synchronized. Expiry does not end detached remote work or undo remote changes. The Pipecall
forced-command door does not use these certificates.

## With a vault

The same one-hour lease can also let the interactive session read from a vault. Leave `[sas] vault_provider`
empty to keep the laptop setup above. For a vault, set it to `pass` (Proton Pass) or `op` (1Password). Install the
matching CLI, set its absolute path in `[vault]`, and put its reviewed SHA-256 in `[sas] provider_sha256`.
Use a native executable, not a script or shim. The broker runs the pinned ELF image and requires any
ELF interpreter to be root-controlled. Pass proxy settings to the lease unit only if the provider needs them.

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
secrets. Keep the recovery passphrase offline. If all devices are lost, run `sudo item17 sas recover` from
the operator's terminal with the passphrase and intact sealed share. Recovery replaces the devices and
recovery factor without printing the provider credential or turning Sas Mode on. Use `--re-enroll` instead
if you have the provider credential. Keep the printed undo information until you have tested the new keys.

The enrollment stores only an encrypted provider credential per key and an encrypted recovery envelope.
The other share is sealed by systemd. `[sas] tpm_pcrs` selects the PCRs; an empty value uses the host key
without a TPM. The selected PCR policy must match enrollment before a live lease can unseal the share.
If you change it, renew enrollment. Older enrollments without a recorded PCR policy can be migrated using
terminal recovery, but cannot start a lease directly.
Replacing the host or TPM, or changing `[sas] prf_input`, can also make existing envelopes unusable.

From the foreground operator terminal that will use the vault, run `item17 sas devices` and then
`item17 sas begin CREDENTIAL_ID`. The desk key needs a fresh touch. A WebAuthn client
must send a PRF result from the selected credential and require user verification. Use only a security key
with verified touch and UV, or a platform authenticator verified to be fingerprint-only without a PIN or
passcode fallback. WebAuthn does not prove which UV method it used. Browser enrollment is implemented
as a protocol; it is not wired to a page. A local client can submit `sas/begin` from that foreground
session, but a separate signer can only relay proof. Use the returned `challenge` and `prf_input`
for the assertion, then send `request`, `assertion`, and the base64url PRF result (`results.first`) to `finish`.
The web client and TLS terminator must not log approval bodies: the PRF result is confidential.

### Read and turn off

Run the vault client in the same terminal and session, in the foreground. For a non-secret canary:

```sh
item17 vault get --reason 'commissioning test' --field password 'Canary' --exec /bin/cat
```

The broker starts the command as the operator inside the lease service. The value goes only to its stdin;
stdout and stderr are discarded, and the client receives only the command's exit status. Commands have a
minimal environment, no supplementary groups, and start at `/` in the lease sandbox. They cannot access
the operator's home from this sandbox. Use only commands you trust with the value, and do not put values
on a command line or send them to the conversation. Check that a read outside the approved foreground
session is refused. Turn Sas Mode Off between key tests.

The credential and provider cache stay in the lease service's private runtime. The broker serves one field
at a time, from the configured vaults only. Set up the vault registry and keep list as described in
[Vault setup](vault.md#setup) before reading: the broker refuses protected or retired items, unlisted items
or fields, and reads that require a fresh touch. Use the vault door's named form for those touch approvals.
The root-private read audit records the caller's scope, outcome and resolved item title when available,
not the supplied selector, command, reason or value. An unsafe or full audit stops the broker.

Off, expiry, Lock up, or service failure stops the provider, vault commands and their descendants in the
lease service, and the root runner, without killing the operator session. Off cannot recall a copied value
or undo changes made as root. Root can start work outside the units and can change the audit.

### Sweep report and limits

After the lease, the sweep looks for delivered values and lines that match the gate's secret patterns in
recent operator-owned files. The resulting `/srv/pub/<prefix>-sas-sweep/report.json` is readable by the
operator, not other members of the operator's group. It reports device and inode numbers with rule names,
never pathnames or file contents. The scan is bounded. It can miss short, encoded or concatenated values,
files outside the scanned locations, and unscanned parts of large files. A clean report is not proof that a
value was never copied. A failed or incomplete sweep does not delay Off.

The broker binds reads to the requesting foreground terminal's kernel session and exact scope at Sas On.
A matching scope name elsewhere or a background job in the approved pane is not enough. This is not
isolation from programs that already control the approved terminal or operator process. Test the actual
scope layout, suspend, expiry and Lock up on the target before relying on vault access.
