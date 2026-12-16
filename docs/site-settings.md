# Site settings

Keep `site.toml` root-owned on the installed host. Set `[site] name` and, for a new install, choose `[site] prefix` or leave it at `i17`. The prefix supplies the unit and service user names, the configuration and framework directories, and the names of the job environment variables. Changing the prefix does not rename an existing install. The installed framework gets its site file from `SITE`; commands run from a checkout can take `--site FILE`.

## Vault IDs

Set `[vault] vaults` to a map from a short local name to a provider reference, such as `pass:<share-id>` or `op:<vault-id>`. Put the provider IDs in the site file, not in scripts or units. Set `[vault] default` to one of those names if reads should use it when no vault is named. `[sas] vaults` lists names from the same map, not a second set of IDs. It accepts only vaults of the configured Sas provider. Unknown providers, malformed IDs and references to missing names are refused. By default the map and Sas list are empty and there is no default vault. See [Vault](vault.md) and [Sas Mode](sas-mode.md) to enable reads.

## Paths

The optional `[paths]` table overrides these defaults:

| Key | Default |
| --- | --- |
| `key_sweep_config` | `/etc/<prefix>/key-sweep.toml` |
| `wallet_config` | `/etc/<prefix>/wallet.toml` |
| `wallet_credstore` | `/etc/credstore.encrypted/<prefix>-wallet` |

The overrides must be normalized absolute paths below `/`. Relative paths, `~`, globs and template markers are refused.
Leave the settings out to keep the defaults. These settings do not enable the wallet or start a sweep.

Keep the config files and all parent directories root-owned, not writable by group or others, and free of symlinks.
The key-sweep unit renderer requires a non-root scan user. The wallet signer must be able to read `wallet_config`;
its sandbox hides `/home`, `/root`, `/run/user` and uses private `/tmp`, `/var/tmp` and `/dev`. Use a location such as `/etc`.

The wallet credential store also needs root-owned, non-symlink directories that are not writable by group or others.
If you move the wallet credentials, seal them at the new path and run `install-core` again to update the unit.
Wallet state stays under `/var/lib/<prefix>-wallet` for the installed service.

## Render an example

Examples with placeholders need your site values before you install them. From the checkout:

```sh
python3 -I install/render.py --site ./site.toml \
    --file examples/classes/agent-weekly/job.toml > agent-weekly.toml
```

The renderer writes to standard output and does not install or start anything. It refuses an unknown placeholder. Review the result before using it. Values in the examples that are marked as fake, such as chat IDs and hosts, still need to be replaced for a real install. See [examples/site.toml](../examples/site.toml) for commented examples of the settings.

## Telegram

Alerts go to the journal by default. To use Telegram, set `[alert] sender = "telegram"`, set `[alert.telegram] chat_id`, and seal the alert bot credential. Set `topic` to a thread ID or leave it unset to send without a thread ID. The optional `topics` table routes alert kinds to specific threads. An unlisted kind or a topic Telegram refuses uses the default destination.

The installed chain probe uses `[probe.telegram]` when set, otherwise `[alert.telegram]`. It is installed only with the Telegram alert sender. The upgrade adapter has its own root-owned [config](upgrade.md#enable-the-adapter). Native enrollment records its destination in the root-owned class manifest.

For a job class, put a destination in `[telegram.targets]` and reference it with `target` in the class manifest. For example:

```toml
# site.toml
[telegram.targets]
weekly-report = { chat_id = "-1001234567890", topic = 103 }
```

```toml
# job.toml
[routes.telegram]
target = "weekly-report"
verbs = ["sendMessage"]
```

The targets table defaults to empty. Each named target requires a numeric chat ID. Omit `topic`, or use zero,
to send without a thread ID. A missing target is an error, not a fallback to another chat. A source manifest
can use `chat_id` and `topic` directly, but cannot combine them with `target`. The manifest still controls
verbs, content and any additional allowed threads (`topics`). To leave Telegram off for a job, omit its Telegram route.

A class bundle records the resolved destination in the installed manifest. Editing or removing a site target
does not change an already pinned destination, even after Mint restarts. To change the destination, rebuild
from the source manifest and apply the class bundle. Undo restores the destination from the previous pinned
manifest.

If you have an older installed manifest that still contains `target`, rebuild and apply it before changing or
removing that target. Older copies restored by undo still use the live alias.

## Egress proxy

`[egress] proxy` is the IPv4 loopback address and TCP port of an existing HTTP proxy. It defaults to empty. Item 17 does not start a proxy. A hostname, non-loopback address or URL is not accepted. Set `[egress] docker = true` to use the proxy for [rootless Docker](docker.md); it does not grant egress to other operator units.

`[egress] allow_dns` is off by default. When enabled for Docker, the unit and the egress lock allow TCP and UDP port 53 to `[egress] dns_address`. That address defaults to `127.0.0.53` and must be IPv4 loopback. It has no effect when the DNS exception is off. The RootlessKit gateway address and protocol ports are not site identifiers.

If a caller needs to read the proxy's journal, list the actual proxy unit in the root-owned `/etc/<prefix>/jread.json`. The example policy does not grant access to a proxy unit by default.

See [Credential status](credential-status.md) for the optional read-only site adapter. It is not configured by a site TOML key.
