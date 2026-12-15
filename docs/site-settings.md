# Telegram destinations and the egress proxy

Put site values in the root-owned `/etc/<prefix>/site.toml`. The shipped examples contain no live destinations.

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
