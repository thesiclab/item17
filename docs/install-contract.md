# Item 17 installer contract (v1)

Item 17 runs on Linux with systemd. It keeps credentials behind per-job grants; an agent cannot read the raw keys, and restricted operations require operator approval. Trailcam and Hermes delegate setup to the public `item17` command rather than staging their own host runtime.

Run as the account operating the client, not as root. The installer elevates only host changes. Interactive commands need a controlling terminal; they display a plan and default to No. `item17 install` first prints a short beta notice on stderr; the browser setup page shows it too. The bootstrap is the `install-item17.sh` asset of a numbered Item 17 release. It calls `item17 install` with any supplied flags and keeps the CLI at `~/.local/bin/item17` only after setup succeeds. If the host plan is declined, neither the host nor the CLI is installed. Pin a numbered release that ships this contract, never `latest` or a mutable branch.

Clients use an exact numbered release URL and a SHA-256 pin for that release's **bootstrap script**, published with the reviewed release. Substitute those two pins before providing this one-line command; do not fetch the expected hash at install time. Use `--client trailcam` instead for Trailcam, append `--remote` for remote Hermes, or omit the client flags for standalone setup.

```sh
( asset=$(mktemp) && trap 'rm -f -- "$asset"' EXIT && curl -fsSL --proto '=https' --proto-redir '=https' -o "$asset" 'https://github.com/thesiclab/item17/releases/download/vX.Y.Z/install-item17.sh' && printf '%s  %s\n' 'PINNED_SHA256' "$asset" | sha256sum --check --status && bash "$asset" --client hermes )
```

## Exit status

| Code | Meaning |
| --- | --- |
| `0` | Successful query or operation, including an absent result from `status`, nothing to secure, and an already complete host install. |
| `1` | Operational error, including an unsupported install platform, an incomplete host installation that must not be overwritten, or no terminal for a required prompt. |
| `2` | Invalid command or flags. |
| `3` | Operator declined the requested change. Deferring migration at the end of a successful full install is not a failure and returns `0`. |

JSON commands emit exactly one JSON object plus newline to stdout on success. Diagnostics go to stderr. No command emits a credential value. The interactive commands have no JSON mode.

## `item17 status [--json]`

Reports host installation, not the presence of the CLI on `PATH`. Does not elevate, start services, or scan. An incomplete install has `installed: false` but at least one component present; it is not safe to reinstall over it. Components describe presence, not live service health. Version is the installed host release version if known, otherwise `null` (including legacy installations).

```json
{
  "schema": 1,
  "installed": false,
  "version": null,
  "components": {
    "mint": false,
    "gate": false,
    "agentgateway": false,
    "credstore": false,
    "jobs": false
  },
  "unsecured_keys": {"schema": 1, "state": "not_scanned", "count": null}
}
```

## `item17 install [--client {trailcam,hermes}] [--remote] [--page | --no-browser | --terminal]`

On a desktop session (`DISPLAY` or `WAYLAND_DISPLAY` set and `xdg-open` present) setup opens a page in the browser at `http://127.0.0.1:<random port>/s/<random token>/`. The page answers only the installing account's browser on that exact address and only changes from its own origin. It closes when setup ends or after 10 minutes without the page. Admin rights come from `pkexec` (the system password window), or `sudo` in the launching terminal when `pkexec` is missing. `--terminal`, `--remote` or no desktop session use the terminal prompts below. Moving keys stays a terminal step (`item17 secure`).

`--no-browser` is for a client that shows the steps itself, and cannot be combined with `--remote`. See [Setup steps for a client](#setup-steps-for-a-client).

On a new machine this installs the host suite (mint, gate, agentgateway, encrypted credentials and per-job identity support), runs one live pipe TEST, then scans as the operator and offers migration now or later. It saves undo before host changes. Supplying `--client` also records setup for that client at `${XDG_CONFIG_HOME:-$HOME/.config}/item17/clients/<client>.json`. The record is `{"schema":1,"client":"trailcam"}` or the equivalent for Hermes; the client itself owns runtime transport and any client-private configuration.

On a host that was previously set up, `--client` only sets up that client, with no sudo, service changes, scan, or migration. Without `--client`, an installed host is left untouched. If this release's host install succeeded but its initial setup was interrupted, re-run the same install command as the installing account to resume client setup, scanning, migration and phone setup without reinstalling the host. Deferring migration or phone setup completes initial setup; either can be run later. A matching client record is success without a prompt.

`--remote` is valid only with `--client hermes`. It pairs the local client to a remote host for approvals and Sas Mode, without local host detection, service changes or scan. On successful pairing the registration is `{"schema":1,"client":"hermes","remote":true}` in the same `clients/hermes.json` file. The plugin does not show the local scan warning in this mode.

### Setup steps for a client

`item17 install --client NAME --no-browser` serves the same steps as the browser page and opens no browser. It prints one line `Item 17 setup steps: http://127.0.0.1:<port>/s/<token>/`. Keep that address private: with it, any program of the installing account can answer.

- `GET state` returns `{"seq", "screen", "data", "log", "client", "final", "notice"}`. Ask about once a second; setup counts as abandoned after 10 minutes without it. Show `notice` with the first question. When `final` is true, setup is over.
- `POST answer` with `Content-Type: application/json`, the page's own `Origin` and `{"seq", "choice", "fields"}` answers the current step. `409` means that step is no longer current.

| `screen` | `data` | `choice` |
| --- | --- | --- |
| `loading` (before the first step) | | none |
| `welcome`, `resume`, `connect` (`text`), `undone`, `tested` | | `yes`, `no` (`tested` has only `yes`) |
| `check` | `items` (`ok`, `label`, `sub`), `ready`, `detail` | `yes` when `ready`, `again`, `no` |
| `plan` | `version`, `prefix` | `yes`, `no` |
| `refresh` | `version` | `yes`, `no` |
| `half-done` | `present`, `prefix` | `yes`, `no` |
| `password` | `what` | `yes`, `no` |
| `working` | `what`, `pkexec` | none |
| `no-admin`, `failed` | `what` | `again`, `no` |
| `keys` | `findings` (`path`, `line`, `type`) | `leave`, `terminal` |
| `keys-terminal` | | `next`, `back` |
| `phone` | `hostname`, `listen`, `tailscale` | `yes` with the fields `hostname` and `listen`, `no` |
| `done` | `phone`, `keys` (a count or null), `note`, `undo` | none |
| `stopped`, `unsupported` (`machine`), `error` (`text`) | | none |

`what` is `install`, `refresh`, `rollback` or `phone`. `password` comes only with `--no-browser`, when there is no system password window: `sudo` asks in the terminal right after `yes`, so stop drawing there first. It follows a `working` step in which setup downloads what it needs, and another `working` step follows it. Take the terminal back when `log` has a line that starts with `==> ` or `screen` is no longer `working`. No step carries a password or a key. `findings` and `log` can hold paths and names from the computer, so do not pass them to an agent.

### Remote pairing and transport

The remote host must run this Item 17 release, have its HTTPS approval page configured, and be reachable both by the browser and over SSH, for example on a tailnet. The client uses your existing SSH login as the configured Item 17 operator. Set up that SSH login, agent/key and trusted host key before pairing; the client never accepts an unknown host key or forwards your SSH agent. No additional listener, SSH key, or sudo grant is installed.

1. Start `item17 install --client hermes --remote` on the client and enter the SSH destination.
2. On the remote host, run `item17 approvals enroll LABEL` as its configured operator, with a new label. Enter the one-time HTTPS enrollment link it prints at the private client prompt.
3. Create a passkey in the browser, confirm its displayed fingerprint in the remote host terminal, then type the same fingerprint at the client prompt.

The client saves the SSH destination, verified HTTPS origin and enrolled key fingerprint in `${XDG_CONFIG_HOME:-$HOME/.config}/item17/remote.json`; it never saves the enrollment link or private key. Removing that passkey on the host invalidates this pairing. SSH provides operator metadata and starts or ends a Sas request via the existing local approval socket. Approvals, Deny, and Sas activation continue to be signed only on the existing HTTPS passkey page.

### Approval and Sas commands

The same commands and JSON work locally and against a paired host. With no pairing, the local operator uses the local approval socket; signed actions still open the existing HTTPS passkey page.

`item17 approvals enroll LABEL` is the host-side, interactive enrollment command. It finds the installed public native profile, elevates the existing passkey enrollment tool and issues its one-time link. It has no `--json` mode.

- `item17 approvals list [--json]` lists waiting requests. JSON: `{"schema":1,"requests":[{"id":"q20261220090000-a1b2c3d4","who":"job","operation":"Read report","tier":"touch"}]}`.
- `item17 approvals approve REQUEST [--json]` and `item17 approvals deny REQUEST [--json]` open the existing request page, where the user signs for that action. The Deny URL ends in `#deny`.
- `item17 sas on [--json]` requests a lease on the paired host using its configured default duration and opens the same passkey page. It does not activate the lease until signed.
- `item17 sas off [--json]` ends the lease via the authenticated operator socket. `item17 sas status [--json]` reads the lease. Both return `{"schema":1,"on":false,"until":null}` when off; `until` is Unix seconds when on.

For commands requiring a passkey, `--json` returns `{"schema":1,"request":"q20261220090000-a1b2c3d4","state":"awaiting_passkey","url":"https://approve.example.org/r/q20261220090000-a1b2c3d4"}` instead of opening the browser. Exit `0` means the handoff is ready, not that the user signed it. Each SSH call times out after 60 seconds.

## Connections

`item17 doors list --json` returns one row per enrolled door, in name order. A paired client reads the remote host; otherwise it reads the local installation. On a local host without an approval socket it requests `sudo` to read the catalogue and check for the encrypted seal.

```json
{"schema":1,"doors":[{"name":"umami","service":"Umami Cloud analytics","upstream_host":"api.umami.is","status":"ok","template":"umami"}]}
```

Status is `ok`, `missing credential`, or `error`. It reports policy and seal presence, not upstream health. A hand-written door has `template: null`; Unix upstreams have `upstream_host: null`. Invalid policy rows show `error` and null metadata. Values, private paths and seal names are never emitted. Provider doors have two additional fields: `base_url` is the local loopback relay URL and `api_mode` is `chat_completions` or `anthropic_messages`. Use the URL only on the host running that relay; a remote inventory's loopback URL is not a local provider.

`item17 doors templates --json` reads the bundled catalog without a host install, SSH, network access, or elevation. Releases bundle the public catalog at the commit in `install/catalog-revision`; clients never fetch templates at run time. Results are sorted by template name.

```json
{"schema":1,"templates":[{"name":"umami","title":"Umami Cloud analytics","description":"List websites visible to an Umami Cloud API key.","fields":[{"key":"account","label":"Account label","example":"Umami Cloud API key","secret":false},{"key":"seal","label":"Seal name","example":"umami-cloud-read","secret":false},{"key":"credential","label":"Service credential","example":null,"secret":true}]}]}
```

`item17 doors add NAME [--set key=value ...]` enrolls the named bundled template. Set `account` (display label), `seal` (unused seal name, when authenticated) and `host` (trusted HTTPS hostname, optional port, when the template has `{{host}}`). Fields not set are prompted; existing template literals are defaults. Never include fields with `secret: true` in `--set`; the CLI asks for the credential in a hidden terminal prompt. Review the plan and approve it before enrollment. A declared safe operator TEST is called once; without one the door still enrolls and the CLI says the first real request is the test.

`item17 doors remove NAME` removes the policy and any unshared seal after confirmation, saving a root-only undo that restores the policy and encrypted seal. Run add and remove at the Item 17 host's terminal, including for paired installations.

## `item17 scan [--json]`

Scans the operator's home: environment files (including home projects), shell initialization files, credential dotfiles, common app and cloud CLI configurations, Trailcam agent databases and SSH private keys. An agent database is reported once if its credential schema indicates plaintext rows. It skips symlinks, VCS history, dependency trees and caches. It doesn't scan other users or process environments. Success writes the latest warning state; if an I/O error prevents completion, the warning becomes `not_scanned`. Findings are detection hints, not proof that unlisted locations contain no secrets.

```json
{
  "schema": 1,
  "findings": [{"path":"/home/alex/project/.env","line":2,"type":"environment"}]
}
```

`findings` is sorted by path, then line, then type. A whole-file finding uses `line: null`. `type` is one of `environment`, `ssh-private-key`, `cloud-credential`, `app-credential`, or `private-key`. Metadata never contains secret values, fingerprints, or matching text.

## `item17 secure [--undo ID]`

Scans again, shows locations and types, and asks which supported findings to move. For each literal environment assignment, select a reviewed [door definition](doors.md) with a new seal name. Item 17 saves an encrypted undo, enrolls the door and replaces only the selected assignment in place. It prints the gateway command and adds a source comment with a reference if there is room. Apps that used the variable must be reconfigured to call the door. SSH keys, opaque credentials and nonliteral assignments stay in place and keep the warning active. Migration uses the public Item 17 host layout, not the legacy private site profile.

`--undo ID` restores the exact source assignment after confirmation, if the migration comment is still in its recorded location. It updates the warning and intentionally leaves the door installed; use its separate recorded undo when the door is no longer needed. There are no plaintext rollback files.

## Startup warning

Both `status --json` (`unsecured_keys`) and `${XDG_STATE_HOME:-$HOME/.local/state}/item17/unsecured-keys.json` expose the same warning object. The file belongs to the operating account, is replaced atomically, and stores no finding records or credential values.

| `state` | `count` | Client behavior |
| --- | --- | --- |
| `not_scanned` | `null` | Warn on each start that keys have not been checked; suggest `item17 scan` or `item17 secure`. Also use when the file is missing or unreadable after client setup. |
| `unsecured` | positive integer | Warn on each start that keys remain unsecured; suggest `item17 secure`. |
| `clear` | `0` | No warning. A later scan can set `unsecured` again. |

Do not warn users who did not install or connect Item 17. Do not rescan on each client start; read the state file or use `status --json`.
