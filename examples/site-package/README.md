# Example site package

A site package holds what is one site's alone: its adapters, compare rules, migrate records, templates, backup
decisions, generator plugins, extra secret shapes, gateway routes (routes the gate builds and agentgateway forwards
with a credential it attaches, plus a job-client module for them) and extra deny rules for the Claude job settings
(`common/registry.py`; `tests/test_gateway_routes.py` has a small gateway route as a worked fixture). This one ships one sample adapter,
**zabbix**: a monitoring API read (open problems) and a narrow write (push numeric values to items the class lists),
with an API token the adapter holds. Every value is fake; point `[adapters.zabbix] url` at your own server.

```toml
# site.toml
[ports]
adapt = 15120                      # the shared adapter port the sample listens on

[site_package]
path = "/usr/local/lib/<prefix>-site/current"   # substitute [site] prefix; root-owned, writable by root only
entry_points = { adapters = "item17_example.adapters", compare_rules = "item17_example.compare",
                 secret_patterns = "item17_example.secret_shapes" }

[adapters.zabbix]
url = "http://zabbix.example.com/api_jsonrpc.php"
```

A class names the route like a core route:

```toml
[routes.zabbix]
verbs = ["problems", "history_push"]
items = ["web01:jobs.backup.age"]      # host:key pairs this class may push to
```

The pieces, and who runs them:

- `zabbix_verbs.py`: the fixed verbs and the argument check. The gate runs it on every request (against the
  class's own parameters from its token), and the adapter runs it again. Pure: no network, no secrets.
- `adapters.py`: the registry entry (route name, verbs, argument check, manifest parameter schema, response cap, credential).
  The mint and the gate import only this and the verb table.
- `zabbix_adapter.py`: the service. It reads the token from `$CREDENTIALS_DIRECTORY` (sealed with `systemd-creds`),
  makes exactly one fixed API call per verb, and projects the answer to a few fields.
- `compare.py`: two TEST compare rules for the example classes (`item17 migrate` uses them).
- `secret_shapes.py`: token shapes of the site's own services. The gate refuses them in Telegram messages and the job
  client's scrub removes them, next to the core's shapes.
- `ops_verbs.py`: a fixed read-only verb for the optional [ops door](../../docs/ops.md). Add
  `ops_verbs = "item17_example.ops_verbs"` to `entry_points` to see it in the full caller table.
