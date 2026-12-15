# The vault front: `item17 vault`

`item17 vault` lets the operator's session use a value from a password vault without the value reaching the
conversation. It is optional. Two providers ship with it, Proton Pass (`pass-cli`) and 1Password (`op`); a site
uses either, both or neither. With no vault configured, nothing here runs and nothing else changes.

**Values are Sas Mode only.** Outside Sas Mode an agent never holds a raw key: it asks the gateway to do the job
(Item 17). In Sas Mode a value goes only into a command, never to stdout:

```sh
item17 vault get --exec TOKEN "deploy the site" "deploy token" -- ./deploy.sh
item17 vault get --exec USER "log in" "mail login" username --exec PASS "mail login" -- ./login.sh
```

Each `--exec NAME` group reads one value: `<item> [field] [vault]` (the first group also starts with the reason,
which covers them all). The command gets each value as the environment variable `NAME`. Its output passes through
a filter that prints `[Sas value hidden]` wherever a value appears. The default field is `password` for Proton
Pass and `credential` for 1Password; the default vault is `[vault] default`.

The other words need no Sas Mode and return no values:

| Command | What it does |
| --- | --- |
| `item17 vault list <vault>` | the titles and IDs of a vault's items (protected items left out) |
| `item17 vault put <reason> <title> [vault]` | creates a new 1Password item from one line on stdin, reads it back |
| `item17 vault status` | provider login state, the kept-item count, the registry's SHA-256 |
| `item17 vault keep-check` | how many kept items are missing (the daily timer runs the same) |
| `item17 vault log --since <ISO time>` | your own audit lines |
| `item17 vault relogin pass` | renews the Proton Pass session |

## How it fits together

- **The vault door** (`adapt/vault_door.py`, unit `<prefix>-vault.service`, user `<prefix>-vault`) holds the
  provider logins, sealed as systemd credentials. Its socket `/run/<prefix>-vault/door.sock` is open to the group
  `<prefix>-vault-clients` (the operator). It checks the kernel peer: only the operator's uid, and outside Sas Mode
  only a unit the secret guard allows. A value goes only to a peer pinned to the live Sas lease (the operator's
  interactive session scope); every other read is refused with `sas_only` before any provider lookup, rate count,
  park or grant spend.
- **The Sas broker** (docs/sas-mode.md): with `[sas] vault_provider` set, Sas On also opens that provider's
  vaults in a root broker for the hour. Broker execution uses stdin, not named environment variables.
  Named reads always use the vault door, including for `[sas] vaults`. When a broker is configured, the client
  tells it about each door value so the end-of-lease sweep can look for it.
- **The masked runner** (`adapt/sas_exec.py`) runs the command in a transient scope
  `<prefix>-sas-run-<uuid>.scope` directly under the operator's user manager, so it keeps the session's egress.
  It checks that the lease that granted the read is still live after joining the scope. When the lease ends,
  every such scope is killed.

## Setup

1. Name the vaults in `site.toml`:

   ```toml
   [vault]
   vaults = { personal = "pass:<share id>", work = "op:<vault id>" }
   default = "work"
   ```

   Add `<prefix>-vault` to `[approve] door_users`, so reads that need an approval can park.
2. `sudo item17 install-vault --run` installs the units, the user and group (with the operator in the group), the
   log, and an empty registry (`<etc>/vault/auth.json`) and keep list (`<etc>/vault/keep.json`), both `0640
   root:<prefix>-vault`. Its TEST starts the door. The operator's session needs a new login to pick up the group;
   restart the approval service after adding `<prefix>-vault` to `[approve] door_users`.
3. Seal the provider credentials for the door, each from stdin or a hidden prompt:

   ```sh
   sudo item17 seal vault-op-token --for adapter:vault --run      # 1Password service account token
   sudo item17 seal vault-pass-token --for adapter:vault --run    # Proton Pass personal access token
   sudo item17 seal vault-pass-key --for adapter:vault --run      # Proton Pass session encryption key
   ```

4. List the items the session may read in `keep.json` (below), then `item17 vault status`.

## The keep list

`<etc>/vault/keep.json` is root-owned canonical JSON: `{"items": [...], "v": 1}`. Each entry names one provider
object by vault name and immutable item ID:

```json
{"decided":"operator","deliver":"pipe","fields":["password"],"item":"mail login","item_id":"<id>",
 "needed_by":"the mail job","row":"vault-read","vault":"personal"}
```

- `item` is a display label only: a rename neither moves the item to another row nor out of the list.
- `fields`: 1Password fields by field ID, Proton Pass fields by the exact name `pass-cli` reads; `["*"]` allows
  every field of that one item. The door resolves a caller's label to the field ID, binds that ID into the grant and
  reads that ID at delivery, so a label moved to another field after parking cannot redeem.
- `row`: `vault-read`, or a row of its own `vault-keep-<name>` that you add to the tier list.
- `deliver`: `pipe`, or `door-only` (always a fresh touch, even in Sas Mode). A `door-only` item needs a row whose
  tier is Touch (a `vault-keep-<name>` row): with a Window row it is refused `not_eligible`.
- An unlisted object or field is refused before the gate. A malformed file refuses every read.

## The registry

`<etc>/vault/auth.json` names the provider items that hold credentials of other things (the door's own logins,
the source of a sealed key): `{"key_provider": "env", "protected": [...], "retired": [...], "v": 1}`, each item
`{"provider", "vault_id", "item_id"}`. These are never exportable: not at Window, not after a touch, not in a
list. `key_provider` is the Proton Pass session key provider: `env` (the sealed `vault-pass-key`) or `fs`.

A running door compares the registry on disk with the one it loaded on every request; once they differ it refuses
everything (`restart_required`) until restarted. To protect a new credential item: turn Sas Mode Off, stop the
door, register the item ID, start the door, check `registry_sha256` in `item17 vault status`, and only then put
the credential in the item.

## Approvals and audit

Reads, lists, creates and logins are tier rows (`vault-read`, `vault-list`, `vault-put`, `vault-login`). A parked
request shows the provider, vault, item title, field, the caller's unit and its reason. A parked read is rerun with
`--request <id>` (in its own `--exec` group) after the approval; the grant binds the exact item, field and caller.
A request that cannot be shown in full is refused with `cannot_show`. In Sas Mode an ordinary row needs no touch
for the interactive session; a fixed row or a `door-only` item still does.

The audit log (`/var/log/<prefix>-vault/reads.jsonl`, opened by systemd, `0640 root:<prefix>-vault`) records the
caller's uid, unit and cgroup, the operation, row, verdict and byte count, never the value. Each caller reads only
its own lines. Refusals and touched reads raise a count-only alert.

## Limits

- **The uid is the boundary.** The cgroup check cannot tell one operator workload from another: the operator's
  user manager can start a scope with an allowed name. Any process running as the operator can reach the door
  as the session can. Other users and job classes are refused.
- **The output filter is a tripwire.** It masks values that appear as they are. A command that writes a value to
  a file or hands it to a process outside its scope is not covered; the end-of-lease sweep looks for it in files.
- **What the filter does not see.** A command that writes to the terminal device itself (`/dev/tty`) rather than to
  its stdout or stderr bypasses the mask. A value is handed over without a final line feed.
- **One grant per group.** A run with several `--exec` groups spends each group's grant as it reads it; if a later
  group then parks, rerun the whole command with each group's `--request`.
- **Protected titles.** A read of a protected item answers `not_exportable`, so a caller can tell a protected title
  from a missing one. The value, the ID and the list entry stay hidden.
- **Approval cards** show the facts the door sends (provider, vault, item, field, caller, reason); how many lines a
  card shows is the approval page's choice.
- **One account per provider.** The door uses one 1Password service account and one Proton Pass login. A vault
  the account cannot see answers `provider_error`.
- In Sas Mode the session is root: the vault door's checks protect against mistakes, not against the session.
