# Examples

- `site.toml`: a commented site config. `tools/item17 init-site PATH` writes a copy and validates it.
- `classes/`: small job classes, one per feature. All values are fake (`example.com`, chat id
  `-1001234567890`, topics 101-109, RFC 5737 addresses).

Render examples with placeholders before using them, as described in [Site settings](../docs/site-settings.md).

| Class | Feature |
| --- | --- |
| `daily-score` | fetch and notify: one public API, a restricted line to a chat topic, a TEST helper |
| `claude-digest` | Claude Code inside a class, through the `anthropic` route, with its own sealed token; reads example 4's output |
| `status-bot` | a long-running `[service]` class with a heartbeat and a 24 h token chain |
| `publish-report` | publish to the operator: no route out at all, an output folder the operator reads |
| `backup` | the stated exception: `read_everything`, one allowed address, a raw credential |
| `agent-weekly` | a scheduled agent job: a brief, a published Markdown report, and a Telegram summary |
| `key-sweep` | a class another unit starts: the key sweep's report (`docs/key-sweep.md`), with its site config `key-sweep.toml` |

- `quickstart/`: the smallest class, `hello.toml` (one fetch of example.com, no chat route) and its script
  `hello.py`; [Quickstart](../docs/quickstart.md) renders both.
- `jobs/gw-probe/`: the daily chain probe's class (install-core installs it with the Telegram sender).
- `aws-ebs/`: a placeholder site config for the optional AWS login adapter (`docs/aws-ebs.md`), its example
  unit and sysusers templates in `templates/aws-ebs/`, and the host-side forced-command gate.
- `site-package/`: a sample site package with one adapter (Zabbix, read-only verbs) and two compare rules: the
  pattern a site's private adapters follow.

`tests/test_examples.py` checks that every class here parses and generates units, that the values are from the
documented fake set, and that the quickstart class and its script do what the quickstart says.
