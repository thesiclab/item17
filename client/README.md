# client/: the job-side library

`item17_client` is what a job imports to reach the gateway from inside its class: no network, no credentials, only
the bridge on its own loopback. Standard library only; it never imports the framework itself.

    import sys
    sys.path.insert(0, "/usr/local/lib/<prefix>-fw/client")
    from item17_client import gw, gwhttp

    if gw.active():                        # $<PREFIX>_GW is set: we run as a job class
        status, body = gw.fetch("https://example.com/feed.xml")
        gw.telegram_send("3 new items")
    gwhttp.install()                       # existing urllib code now goes out through the fetch route

| Module | What it does |
| --- | --- |
| `gw` | fetch / fetch_page / open_url, telegram_send / telegram_react, `call(route, verb, args)` for the site's adapter routes; the verbs of the site's own client module (`site_gw`). A gateway refusal raises `Refused`; an upstream status is an answer. |
| `gwhttp` | `urllib.request.urlopen` over the fetch route (GET/HEAD only). |
| `alert` | one fixed-template alert to `<prefix>-alert` (also a CLI). |
| `claude`, `claude_gw`, `claude_token` | headless Claude Code under a Claude class: pinned binary, job settings, the class's token only in the child. |
| `heartbeat`, `journal`, `forward`, `units`, `scrub` | long-running classes, journal reads via jread, forwarder sockets, unit status across both scopes, secret-shaped text removal. |

Every module keeps the caller's old path when `$<PREFIX>_GW` is not set, so the same job code runs before and after
it moves into a class.

## The stamp

Jobs cannot read the site config, so `item17 install-core` and `item17 upgrade` write the site's values into
`item17_client/_stamp.py` of the installed tree (`install/client_stamp.py`): the prefix (environment names
`<PREFIX>_*`, headers `X-<Prefix>-*`, units `<prefix>-job-*`), the bridge port, the framework and Claude paths, the
site package's adapter routes and the values its gateway routes give their client module. The site package's client
module for its gateway routes (registry entry point `gateway_routes`, `CLIENT_SOURCE`) is copied in as
`item17_client/site_gw.py`; each name in its `__all__` becomes `gw.<name>`. The files in this repository hold an
unstamped tree's defaults (prefix `i17`, no adapters, an empty `site_gw`). To try a stamped copy without
installing: `python3 install/client_stamp.py --site site.toml --out /tmp/x`.

Tests: `tests/test_client.py` (fakes only, plus the real mint -> bridge -> gate chain with the client as the job).
