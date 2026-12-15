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
