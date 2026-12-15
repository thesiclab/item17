# GitHub identity lanes

The gate accepts a short-lived, UID-bound pass. The pass works only on this host and is not a GitHub token. Agentgateway sends the sealed GitHub credential to GitHub. The mint, the gate, `item17-gh` and Git never receive it.

## Turn it on

- Copy [the example identities file](../examples/github-identities.toml) under `/etc/<prefix>/github/`. Use a root-owned directory and a root-owned regular file, mode `0644`. Replace the fake names with your own accounts, units and grants. Do not put tokens in this file.
- In `site.toml`, set `[github] identities` to the absolute file path. An empty path (the default) or a missing file grants no access. `[github] git_port` is the IPv4 loopback Git listener port; it defaults to `15181`.
- Seal the GitHub token as `github-classic` with `item17 seal github-classic --for gateway`. If you configure `[machine]`, seal that account's separate token as `github-machine` the same way. Use the least privileges that cover the grants. The token must belong to the account you intend to use; `machine.login` records that account, but does not verify the token's owner.
- Configure [the approval service](approve.md), add `<prefix>-gate` to `[approve] door_users`, and restart the approval service. The tier seed includes `github-read` (Free), `github-write` (Window) and `github-pr-merge` (fixed Touch). Existing tier lists must include these rows without replacing existing rows or their history. Every request consults approval, including reads; administrators may tighten the read row to Window or Touch. An unavailable approval service denies access.
- Run `item17 install-core --site <site.toml> --run` to install the configuration and listener rules. Remove any same-name generic GitHub door before enabling the lanes. Restart the mint, gate, and agentgateway after changing grants; rebuild agentgateway's configuration and reload the Git listener rules by rerunning `install-core`. To turn the feature off immediately, remove the identities file and restart the mint and gate. Regenerate agentgateway and retire the sealed GitHub credentials when no longer needed.

## Who can do what

- `[users]` maps local account names to `operator` or `crew`. A crew account can read. An operator account can also submit writes for approval. Do not grant the operator profile to an untrusted account.
- Each `[units.<class>]` names a systemd service, its local user, and one or more `lanes`. Give the service `LoadCredential=run-token:/run/<prefix>-mint/mint.sock`. Unit grants are read-only and must fit the pass size budget. `git` and `api` require `repos`; `graphql` requires `orgs` and `authors`. An `api`-only unit for one repository can set `calls = ["release"]` to get just release and related tag and ancestry reads. Both clients share a private, activation-bound refresh cache; a unit that lets its last pass expire must restart to obtain a new credential.
- A permitted read is Free. Ordinary writes, including Git push, require an open Window. Pull request merges, merge queue operations, and branch merges require Touch. With the optional `[machine]` table, eligible writes by its named operator users to its `owner` organization use the machine account. Reads and merges use the classic credential. Reviews that could approve a merge in the machine organization or in `[review_guard] owners` also require Touch.
- The gate refuses requests not covered by the grant and GraphQL operations it cannot classify. It does not follow GitHub redirects. For example, a release asset served from a separate download host cannot be downloaded through this lane.
- Scoped GraphQL PR reads must use an owner-and-author-filtered search; direct PR lookup by number is refused. Review selections need an explicitly granted author; unfiltered review threads are refused. Machine-routed mutations may select only result identifiers and `clientMutationId`; selections of other data use the classic credential.

## Use it

Run `<FW_LIB>/tools/item17-gh api user` or pass other `gh` arguments to the wrapper. Install `/usr/bin/gh` with support for `http_unix_socket`. The wrapper points `gh` at the gate's dedicated Unix socket and sets the pass for that invocation only. Do not use `gh auth login` for this setup. Git operations spawned by `gh` need the loopback remote too.

Use an HTTP remote of the form `http://127.0.0.1:15181/github/git/example-org/project.git`. Use the actual site port and repository. Set a credential helper for that remote only. Clear inherited helpers for the remote so the pass is not stored elsewhere, and enable `useHttpPath` so the helper can check the path:

```ini
[credential "http://127.0.0.1:15181/github/git/example-org/project.git"]
    helper =
    helper = /usr/local/lib/i17-fw/tools/git-credential-item17-github
    useHttpPath = true
```

Use your site's framework path in place of `/usr/local/lib/i17-fw`. The helper never stores Git credentials. It accepts only the numeric IPv4 loopback remote and releases a pass only while the client's live connection belongs to Gate's UID; the HTTP challenge stays open for that check and one authenticated retry. The Git listener is bound to loopback, and nftables restricts it to the configured local users. An admitted connection still needs a pass for that UID. For an approval error, open the Window or approve the card, then retry the same request. A Touch grant can be spent only once. A failed optional Git port bind disables that listener without taking down Gate's Unix sockets.
