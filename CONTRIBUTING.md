# Contributing

Thanks for looking. The organisation's contribution rules apply: changes come as pull requests, commits are signed,
and a maintainer reviews and merges every pull request. AI-assisted contributions are fine if you stand behind them.
Contributions are accepted under this repository's license (Apache-2.0).

Every change starts as an issue: a feature, an upgrade, a fix or a docs change. Open it with one of the issue forms,
a maintainer labels it (`type: ...`, `status: planned`, an `area: ...`), and the pull request that makes the change
says `Closes #N`. The organisation's [CONTRIBUTING.md](https://github.com/thesiclab/.github/blob/main/CONTRIBUTING.md)
has the label list and the full flow.

For this repository in particular:

- A change to the mint, the gate, the nft rules, the unit hardening or the secret guard needs a test that fails
  without it, and a line in `docs/limits.md` or the threat model in `docs/design-notes.md` when it changes what is protected.
- Site-specific adapters belong in your own site package (see `examples/site-package/`), not in the core. Tell us
  about good ones and we will link them.
- No real hosts, addresses, ids or tokens in tests or examples. Use the documented fake set: `example.com` and its
  subdomains, chat id `-1001234567890`, topics `101`-`109`, RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`) where an address must not be public, job uids inside the default block `20000`-`29999`,
  host paths under the example layout (`/home/operator`, `/srv`, `/var/lib`, `/usr/local/lib/i17-*`,
  `/etc/i17`; `tests/test_examples.py` checks the examples).
  `tools/scrub-check --allow tools/scrub-allow.txt .` runs in CI and flags shapes outside that set (domains,
  IPv4 and IPv6 addresses, MACs, chat ids and chat-workspace member ids, e-mail addresses). It finds shapes, not words: a private
  name written as plain text passes it, which is why maintainers also run it with a private deny list
  (`--deny FILE`) before every push. An allow entry names its exact term; a `*` term only accepts shape hits.
  IPv6 samples: `2001:db8::/32`.
- Run the tests: `python3 -m unittest discover -s tests -t .` (with `vendor/` from `tools/fetch-agentgateway.sh`
  for the live agentgateway tests).
