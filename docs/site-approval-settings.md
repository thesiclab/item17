# Site approval settings

Use root-owned `site.toml` for the initial tier policy and approval page addresses. HTTP doors use their own root-owned JSON descriptions. A fresh site has the framework's tier rows, no HTTP doors, and no approval page listener.

## Initial tier list

`[tiers] answers` defaults to `{}`. It extends `templates/approve/tiers-answers.json` and `tiers-catalog.json` when you create a tier list. Use the commented examples in `examples/site.toml`:

- `add`: new rows with `id`, `area`, `action`, `what` and `tier`.
- `set`: entries with `id` and `tier` to change an initial tier.
- `split`: entries with `from` and `into` to replace a row with new rows of the same shape as `add`.
- `fixed`: row IDs that must stay Touch. This extends, not replaces, the framework's fixed list.

The seed refuses invalid and duplicate rows, unknown IDs, and attempts to split or lower a fixed row. A row may use `free`, `window` or `touch`.

When using `--site`, the file must be a regular file owned by the effective user (root for a real install).
Its parent directories must be owned by root or that user. Neither the file nor its parents may be group- or
other-writable, and symlinks are not accepted.

To create a list, run from the framework directory:

```sh
tools/tiers-seed --catalog templates/approve/tiers-catalog.json \
  --answers templates/approve/tiers-answers.json --site /etc/PREFIX/site.toml --out tiers.json
```

Install the result as root at `[approve] tiers` (default `/etc/PREFIX/approve/tiers.json`). The [native installer](trailcam-native.md#install) seeds its initial list automatically and accepts `install --site FILE` for these answers. The seed tool never overwrites a list. On an existing site, change tiers through the [approval service](approve.md), not by reseeding. Existing rows, including any from an older catalog, are left alone.

## HTTP doors

Describe each site's upstream and tier rows in its own JSON file. Use [`door add`](doors.md) to seal the key, add the rows and install the description under `/etc/PREFIX/doors/<name>.json`. Do not also seed these rows: `door add` refuses an existing row ID. The gateway refuses a door without a valid description, sealed key and tier rows.

## Approval page

In `[approve]`, set `rp_id` to the page's host name and `listen` to its private IPv4 address. HTTPS uses port 443. `listen` defaults to an empty string, so no listener is installed. `operator_devices` defaults to `{}`, so no device can cancel or use the connector through the page. To allow devices, set a table of lowercase names to private IPv4 addresses. Do not include the listener's own address. Use RFC 1918 addresses or addresses in `100.64.0.0/10`.

After [setting up the approval service](approve.md#the-approval-page), run `tools/item17-native approve-page setup --operator OPERATOR` on a native install. It reads the installed site config and refuses a missing or invalid listen address or an invalid device table. Its undo stops the listener and restores the site file as it was before setup. On other installs, follow the manual setup in the approval guide.
