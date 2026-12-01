# Plan: the GitHub adapter (#26), boxed agents, and the Dependabot steward

Written 2026-12-01 by Mabus for Dan. A plan, not a build: nothing here is installed, and each build step below lands
as its own small issue and pull request. GitHub and Claude Code documentation was read on 2026-12-01 (links in
[Sources](#sources)).

## In one look

- **#26 is one adapter route, `github`, with fixed verbs.** It holds two GitHub identities, each sealed for the
  adapter's own service user, and never hands either to a job:
  - `steward`, a private GitHub App owned by the org. It reads pull requests and checks, and approves and
    squash-merges pull requests by authors on an allow list (`dependabot[bot]`), and nobody else;
  - `mabus`, the mabusthesic account, through a narrow fine-grained token. It opens pull requests and issues and
    comments, so lab pull requests stop being opened with Dan's login. It cannot approve, merge or push.
- **Nothing approves or merges its own work.** The identity that writes (`mabus`) has no approve or merge verb. The
  identity that merges (`steward`) acts only on pull requests whose author and every commit are on the allow list.
  The adapter checks this against GitHub at the moment of the write, not against what a job says.
- **Section 2: boxing the agents Mabus spawns.** Claude Code's own subagents run inside the session's process, as
  the session's user, so they cannot be boxed by user. The real box is a separate `claude -p` run as an Item 17
  Claude class: its own uid, its own network namespace, only the routes its task needs. The session starts it with
  a typed task record. It hands back a patch and a typed result, never a push.
- **Section 3: the Dependabot steward**, a daily job class and the adapter's first user. It merges a Dependabot pull
  request only when every rule holds (patch or minor, every expected check green, verified Dependabot commits, no
  breaking-change notes) and sends one Telegram alert listing the rest.

## 1. The GitHub adapter (#26)

### 1.1 How an adapter is built and installed today

What the framework already gives an adapter (README, `docs/contracts.md`, `common/registry.py`):

- **Two kinds of site route.** A _gateway route_ (`registry.GatewayRoute`): the gate builds the upstream request
  from a fixed verb and agentgateway attaches a static credential from a sealed file (`backendAuth`). An _adapter
  route_ (`registry.Adapter`): the gate checks the request against the class's parameters (from the run token's
  tctx) and forwards it, and a small service with its own user holds the login, checks the request a second time
  against the installed manifest of the class the gate names, and makes the one upstream call per verb.
- **The parts of an adapter route:** a pure verb module that the mint and gate can import (verbs, `validate`,
  `params` for the manifest's `[routes.<route>]` table); the service (`adapt.adapters.LoginAdapter` shape, credential
  from `$CREDENTIALS_DIRECTORY`, answers projected and capped, errors name the hop and status, never the token); a
  `[ports]` entry and an nft rule so only the gateway user reaches the service; site values in
  `[adapters.<name>]` of `site.toml`, which the adapter validates itself.
- **Install order today:** put the code in place (a site package registers the adapter through its `adapters`
  entry point), install the adapter's unit and sysusers line on purpose (as `examples/aws-ebs/` shows; install-core
  does not), `item17 seal <name> --for adapter:<service>`, then `item17 install-class` for each class that grants
  the route. That command regenerates the gate policy and the agentgateway config, runs a TEST, then enables the
  timer. Every root step prints its plan, asks y/N, writes its undo first and verifies after.
- **Prior art.** `adapt/aws_ebs.py` is the model for write discipline: checks run again as the last step before
  the write, a write is never retried, state is saved atomically, and the limits are written down next to the
  code. The reference box's private line also runs a read-only GitHub App adapter for its kiosk. It taught us three
  things this plan keeps: an App's installation token lives one hour, so a sealed static file cannot hold it; reading
  a pull request's commits needs Contents: read; and installation tokens are no longer 40 characters (GitHub's
  stateless `ghs_` format, rolled out from April 2026).

### 1.2 Which kind of route, and which token

**An adapter route with its own service (`<prefix>-github.service`), not a gateway route.** The deciding fact:
GitHub's check-run endpoints accept only GitHub App tokens. The permissions reference lists
`GET /repos/{owner}/{repo}/commits/{ref}/check-runs` for user and installation access tokens (UAT, IAT), and the
fine-grained token reference has no Checks permission at all. Our CI reports through GitHub Actions check runs, so
"is it green" needs an App. An App's installation token lasts one hour and is minted from the App's private key, so
something must hold the key and mint. agentgateway's `backendAuth` attaches a static file, so it cannot. That
makes this an adapter with its own service, like the kiosk's.

**Identity `steward`: a private GitHub App owned by the thesiclab org**, installed only on the repositories the site
lists. Reasons, from GitHub's guidance: an App is recommended over a token for a long-lived integration; it does not
depend on a person's account; and each installation token can be narrowed per request with the `repositories` and
`permissions` body parameters of `POST /app/installations/{id}/access_tokens`. The adapter uses that: every call
mints (or reuses, until five minutes before expiry) a token for **one repository and only the permissions its verb
needs**:

| Verb group                                                          | Token asks for                                            |
| ------------------------------------------------------------------- | --------------------------------------------------------- |
| reads (`pr_list`, `pr_view`, `pr_files`, `pr_checks`, `pr_reviews`) | metadata, pull_requests, checks, statuses, contents: read |
| `pr_approve`                                                        | pull_requests: write, plus the reads                      |
| `pr_merge`                                                          | contents: write, pull_requests: write, plus the reads     |

The App is registered with exactly the union of those (Metadata, Checks, Commit statuses: read; Contents, Pull
requests: read and write). **No Workflows, Administration, Actions write, Issues, Secrets or Members.**

**Identity `mabus`: a fine-grained personal access token for mabusthesic**, used only by the verbs that speak as
Mabus (open a pull request or issue, comment). Repository access: the thesiclab repositories the site lists.
Permissions: Pull requests: read and write, Issues: read and write, Metadata: read. **No Contents**, so it cannot push
or merge. The org's default lifetime policy caps fine-grained tokens at 366 days; Dan rotates it once a year and
re-seals it. This is a separate token from the broad one Dan's scripts use today.

Why a token and not an App for `mabus`: an App's own installation token acts as `<app>[bot]`, not as mabusthesic.
GitHub's way to act _as a user_ through an App is a user access token, which expires after eight hours and comes
with a refresh token (six months) that is replaced on each refresh. The adapter would have to rewrite a live secret
in its state folder, which `LoadCredentialEncrypted=` cannot do: the sealed file is read-only to the service. A
sealed, narrow, yearly token fits the framework better. GitHub recommends Apps over tokens for long-lived
integrations, and this choice goes against that for one reason: authorship. Dan decides (open question 1).

**The residual risk of the `mabus` token, stated plainly:** Pull requests: write lets a holder submit a review. If the
token leaked, its approval would count (mabusthesic has write on the repositories), so it could approve a pull
request someone else opened. The adapter has no approve verb for `mabus`, the token sits only in the adapter's
sealed credential, and `docs/github.md` will list this under its limits.

### 1.3 Verbs

Every verb takes `{repo, ...}` with `repo` a bare name from the site's list (the owner comes from site config, never
from the job). The gate checks the class's grant, the adapter checks again against the installed manifest, then
reads GitHub again before any write.

| Verb         | Identity | Who may hold it                           | What it does                                                                                           |
| ------------ | -------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `pr_list`    | steward  | job, operator                             | open pull requests: number, author login and type, head sha, base, labels, draft                       |
| `pr_view`    | steward  | job, operator                             | title, body (capped), state, mergeable state, head sha, base, changed-file count, additions, deletions |
| `pr_files`   | steward  | job, operator                             | changed paths with status and line counts (no patch text)                                              |
| `pr_checks`  | steward  | job, operator                             | the newest check run per name on the head sha: name, app id, status, conclusion; plus commit statuses  |
| `pr_reviews` | steward  | job, operator                             | reviews: author, state, commit id                                                                      |
| `pr_approve` | steward  | job (allow-listed authors only), operator | `APPROVE` with `commit_id` = the sha the caller names; body from a fixed template                      |
| `pr_merge`   | steward  | job (allow-listed authors only), operator | squash merge with `sha` = the sha the caller names                                                     |
| `pr_open`    | mabus    | operator only in v1                       | open a pull request from a branch already pushed, into the default branch                              |
| `issue_open` | mabus    | operator only in v1                       | open an issue with title, body and labels from the site's label list                                   |
| `comment`    | mabus    | operator only in v1                       | comment on an issue or pull request                                                                    |

`pr_open`, `issue_open` and `comment` are operator-only at first (the `job_verbs` field of `registry.Adapter`), the
way the aws-ebs verbs are. They replace Dan running a `*-as-mabus` script for each pull request. Granting them to a
job class comes later, if ever, and needs its own issue.

Free text (titles, bodies, comments) is checked by the gate's secret-shape filter, like Telegram text, and capped.

### 1.4 What it may never do

The adapter refuses, whatever the job or the session asks:

- **any approval or merge of a pull request whose author is not on the site's `merge_authors` list** (default
  `["dependabot[bot]"]`). That list is an allow list, not a deny list, so a new account is refused by default. It also
  refuses when the author is the App itself (it reads its own `<slug>[bot]` login at start), mabusthesic, or any
  login in the site's `never_merge` list, even if someone adds one of those to `merge_authors` by mistake;
- an approval or merge when any commit on the pull request was authored or committed by anyone but that allowed
  author, or carries a signature GitHub does not mark verified;
- any merge method but squash. The repositories allow only squash today; the adapter sends `merge_method: squash`
  and the schema has no other value;
- a merge without `sha`, so a push between the check and the merge cancels it (GitHub's `sha` parameter);
- a merge unless, read at that moment: the head sha equals the approved sha; every check the site lists for that
  repository has a newest run on that sha from the expected app (GitHub Actions, app id 15368) with conclusion
  `success`; no other check run or commit status on the sha is failed, cancelled, timed out or still running (the
  site can mark a check informational, like the "Newest Python" job); GitHub reports the pull request mergeable;
  and the base is the default branch;
- for a Dependabot author: an update type above the site's `max_update_type` (default `minor`), read from the
  `updated-dependencies` block Dependabot writes into its commit message. So a compromised steward job still cannot
  merge a major bump;
- more than `max_merges_per_day` merges per repository (default 5);
- every push, branch or tag write, release, force push, branch deletion, settings or ruleset change, collaborator
  change, secret, workflow dispatch, check re-run, review dismissal, closing or reopening a pull request, and label
  change. These are not verbs, and the App holds no permission for most of them.

A write is never retried. GitHub's answer goes back as status and error code only, never upstream text. Each call
writes one journal line: verb, identity, repository, number, a short sha, result. Never the token.

### 1.5 Site config and manifest

```toml
[ports]
github = 15150                      # the adapter's own loopback port; nft lets only the gateway user connect

[adapters.github]
owner = "example-org"
repos = ["item17", "kitchen-table"]
app_credential = "github-app"       # sealed JSON {app_id, installation_id, private_key} for adapter:github
mabus_credential = "github-mabus"   # sealed fine-grained token for the mabus identity
mabus_login = "mabusthesic"
branch_prefixes = ["mabus/", "fix/", "docs/", "chore/"]   # heads pr_open accepts
labels = ["type: bug", "type: feature", "type: docs", "type: chore"]
merge_authors = ["dependabot[bot]"]
never_merge = ["example-maintainer"]
max_update_type = "minor"
max_merges_per_day = 5

[adapters.github.checks.item17]
app_id = 15368
required = ["Test (Python 3.11)", "Test (Python 3.12)", "Live agentgateway tests", "Scrub check", "Gitleaks"]
informational = ["Newest Python (informational)"]
```

```toml
# a class's grant (a subset of the site's values; the schema refuses anything wider)
[routes.github]
repos = ["item17"]
verbs = ["pr_list", "pr_view", "pr_files", "pr_checks", "pr_reviews", "pr_approve", "pr_merge"]
merge_authors = ["dependabot[bot]"]
```

### 1.6 Where the code goes

The adapter is generic: every value that names a site comes from `site.toml`. So it ships in the core as an optional
adapter, like aws-ebs, and a site turns it on with one line in its site package's `adapters` entry point.

- `common/github_verbs.py`: verbs, `validate`, `params`, the `Adapter` record (pure; the gate and mint import it);
- `adapt/github.py`: the service (App JWT and token minting with per-verb narrowing, the token for `mabus`, the
  write checks);
- `tools/gh-mabus.py`: the session's command for the operator-only verbs, over the adapter's Unix socket (like
  `tools/ebs.py`);
- `examples/github/`: unit, sysusers line, site config sample;
- `docs/github.md`: creating the App and the token, sealing, the verbs, and a Limits section; plus a section 8 entry
  in `docs/limits.md`;
- `tests/test_github.py`: offline, a fake GitHub on loopback (as the kiosk adapter's tests do).

The unit follows the kiosk adapter's unit: its own user, `LoadCredentialEncrypted=` for both credentials, egress to
public addresses only (LAN, tailnet and loopback ranges denied except the inbound port and the stub resolver),
the default hardening, and `LimitCORE=0` with the process set non-dumpable.

### 1.7 Tests

Every test is offline, against a fake GitHub:

- the three that #26 names: **a refused repository; a refused self-approval** (author = the App, mabusthesic, a
  `never_merge` login, or anyone not on `merge_authors`); **a merge refused on a red check and on a stale check**
  (the head moved after approval, or the newest run is on an older sha);
- a pending check, a missing required check, a required check from the wrong app id, a failed informational check
  that does not block, a failed commit status that does;
- a commit by a second author, an unverified commit, a major update type, a grouped update with one major entry;
- a merge without `sha`, any method but squash (refused by the schema), the daily cap;
- token narrowing: each verb asks for one repository and only its permissions (the fake checks the mint body);
- a failed mint backs off; a 401 on a read re-mints once; a write is never sent twice;
- answers capped; GitHub's error text never reaches the caller; the token never appears in a journal line;
- the manifest schema: an unknown verb, a repository outside the site list, `merge_authors` wider than the site's,
  an operator-only verb granted to a class;
- the gate and the adapter each refuse on their own (the double check).

### 1.8 Install, verify, undo

Install, by Dan on the reference box, one printed script with y/N and its undo written first:

1. Dan creates the App in the org's settings (private, no webhook, the permissions in 1.2), installs it on the
   listed repositories, and saves the App id, installation id and private key in the password manager. He creates
   the `mabus` token as mabusthesic with the permissions in 1.2.
2. `item17 seal github-app --for adapter:github` and `item17 seal github-mabus --for adapter:github` (the values on
   stdin at run time).
3. The adapter's unit, sysusers line, `[ports]` entry and nft rule; start it; it logs its own App slug.
4. **A live check on a throwaway repository before any real class** (the docs leave these open, see 1.9): an App
   approval counts for the ruleset; a squash merge by the App lands signed; a pull request that changes
   `.github/workflows` is refused without the Workflows permission; `pr_open` as mabusthesic shows mabusthesic as
   author.
5. Read verbs from the session; then the steward class (section 3), first in TEST mode.

Undo: `item17 remove-class` for each class that grants the route, stop and remove the adapter's unit, remove both
sealed credentials (our undo stroke covers sealed credentials). On GitHub: suspend or uninstall the App and revoke the
token. A merge that should not have happened is undone with a revert pull request, which Dan merges.

### 1.9 What the docs do not settle, so the live check does

- **Does an App's approval count toward "required approving reviews"?** The ruleset docs say approvals "from people
  with write permissions". We expect an App with Pull requests: write to count (GitHub has a separate org setting to
  let Actions approve pull requests, which only matters because those approvals count), but we test it on a scratch
  repository first. If it does not count, the steward stops at "approved, waiting for Dan" and alerts. **We do not add
  the App as a ruleset bypass actor.**
- **Merging a pull request that changes workflow files.** The permissions tables list the Workflows permission for
  content and ref writes, not for the merge endpoint. We expect the merge to be refused without it, and the plan does
  not grant it either way (open question 2).
- **The ruleset has no required status checks today.** The org ruleset on `main` requires one approval, last-push
  approval, resolved threads and signed commits, but no check. GitHub would let a red pull request merge, so the
  adapter's own check is the only one. Recommended, an addition: run the org rules script's required-checks step
  so GitHub refuses a red merge too (open question 6).

## 2. Boxing the agents Mabus spawns

### 2.1 The honest picture

Item 17 boxes scheduled jobs. It does not box the session (`docs/limits.md`, section 1), and the agents Mabus spawns
today are part of the session:

- **Claude Code subagents run inside the session's own Claude Code process, as its user.** Subagent definitions
  can restrict tools (`tools`, `disallowedTools`), set a `permissionMode`, scope MCP servers, add hooks and run in a
  git worktree. Nothing in them sets a different Unix user, network namespace or credential set. A background build
  agent therefore has whatever the session has: Dan's GitHub login, the ssh keys, sudo and the open network.
- **Claude Code's sandbox wraps Bash only.** With the sandbox on, shell commands run under bubblewrap with
  filesystem and network limits. The docs say the built-in file and web tools (Read, Edit, Write, WebFetch), hooks and
  local MCP servers run outside it "with your full access". The docs also say how to put everything behind one
  boundary: run the Claude Code process itself in a container, a VM or the sandbox runtime.
- So the same rule as in `docs/limits.md` section 5 applies: **inside one uid, a restriction is a tripwire, not a
  wall. An agent that must be isolated runs as its own class.**

### 2.2 Two levels

**Level 1, a tripwire, in the session (cheap, same uid).** For agents that stay in-process: definitions with a
short `tools` list, deny rules for the secret paths (ssh keys, the gh config, the password manager CLIs) and for
`gh` itself, the Bash sandbox with `allowUnsandboxedCommands: false` and a short `allowedDomains`, and the existing
PreToolUse hooks. This catches mistakes. It does not stop an agent that has been steered by what it read, because it
is still the session's user.

**Level 2, the box: a boxed agent is an Item 17 Claude class.** The framework already runs Claude Code as a job
(`examples/classes/claude-digest`: `claude -p` with root-owned `--settings`, Anthropic reached only through the
`anthropic` route, its own setup-token sealed for that class). A boxed agent is the same thing, started on demand:

| Piece               | How                                                                                                                                                                                                   |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| identity            | a class per kind of agent, each its own uid: `agent-review` (reads only) first, `agent-build` (writes a patch) second                                                                                 |
| start               | the session writes a typed task record into the class's queue; the class's `schedule.queue_trigger` path unit starts the run                                                                          |
| input               | the task record (kind, repository, base sha, task text) and a fresh checkout the session prepares; the class reads nothing of the session's                                                           |
| network             | its private network namespace; the `anthropic` route; for `agent-review`, the `github` read verbs for the listed repositories; nothing else                                                           |
| GitHub              | read verbs only. No push, no pull request, no comment: the class gets no write verb                                                                                                                   |
| tools               | `agent-review`: Read, Grep, Glob. `agent-build`: also Edit, Write and Bash, safe here because the kernel box is the wall, not the tool list                                                           |
| output              | `agent-build` writes `git format-patch` output and a typed result record (kind, task id, files changed, tests passed yes/no) to its published folder; `agent-review` writes findings as typed records |
| back in the session | Mabus reads the patch as data, reviews it, applies it, commits signed as Mabus, pushes with its own key, and opens the pull request through `pr_open`. Dan approves and merges                        |

What this needs from the core, each its own issue:

- a Claude settings variant for `agent-build` that allows Edit, Write and Bash (today's job settings deny all
  three), named in the manifest with its reason and listed in `docs/limits.md`;
- repository content neutralised before the run. Claude Code's headless mode runs a project's
  `.claude/settings.json` hooks and connects its `.mcp.json` servers even in a folder never trusted. The box contains
  what they can reach, but the checkout given to the class drops `.claude/` and `.mcp.json`, and the job settings
  keep `disableAllHooks`. (`--bare` would skip them too, but bare mode reads no subscription login.)
- a session-side `boxed-agent` command: write the task record, wait for the result record, print the paths. The
  Agent tool cannot start a process as another user, so Mabus calls this command instead of the Agent tool for boxed
  work.

What it costs, honestly:

- **No steering.** A boxed run is one `claude -p`. Mabus cannot message it mid-run; it starts again with a new task.
- **One run at a time per class.** A queue trigger runs serially. Parallel boxed agents need more classes (one uid
  each), added later if the queue backs up.
- **Offline work only, at first.** No package registry route, so only tasks whose tests run without the network
  (this repository's tests do).
- **A subscription token per class.** Each Claude class holds its own (`docs/hardening.md`, section 5). Running
  several boxed agents is ordinary Claude Code use under Anthropic's terms; we read the terms again before adding
  classes.
- **The patch is still text the session reads.** A patch from a steered agent can carry an injection aimed at
  Mabus. Mabus reviews it like a pull request from outside, and the GLM and Codex reviewers read it too.

What moves first: reviews of anything from outside (pull requests from people we do not know, upstream changes) go
to `agent-review`. Lab build work goes to `agent-build` once the patch flow has run cleanly on a few small issues.
Quick local reads in the session (Explore-style) stay as Level 1.

## 3. The Dependabot steward

### 3.1 What it is

A job class, `dep-steward`, run daily from a timer. It is the first user of the `github` route and of
`pr_approve` and `pr_merge`.

```toml
schema = 1
class = "dep-steward"
uid = 20040
description = "Daily: merge the Dependabot pull requests every rule allows, one alert for the rest"
command = ["/usr/bin/python3", "-I", "/srv/jobs/dep-steward/steward.py"]

[helpers]
test = ["/usr/bin/python3", "-I", "/srv/jobs/dep-steward/steward.py", "--dry-run"]

[schedule]
on_calendar = ["*-*-* 17:30:00"]     # after work hours; see open question 4

[token]
test_without = ["github:pr_approve", "github:pr_merge"]   # proposed: the TEST token lacks the write verbs (see 3.5)

[sandbox]
runtime_max_sec = 600
bind_read_only = ["/srv/jobs/dep-steward"]

[routes.github]
repos = ["item17"]
verbs = ["pr_list", "pr_view", "pr_files", "pr_checks", "pr_reviews", "pr_approve", "pr_merge"]
merge_authors = ["dependabot[bot]"]

[routes.telegram]
chat_id = "-1001234567890"
topic = 104
verbs = ["sendMessage"]
max_bytes = 3000
content = "text"
```

No Claude, no model. The decision is plain rules (3.3).

### 3.2 A run

For each listed repository: `pr_list`, keep pull requests by `dependabot[bot]` that are not drafts. For each one,
`pr_view`, `pr_files`, `pr_checks`, `pr_reviews`, then decide:

- **merge:** `pr_approve` with the head sha, then `pr_merge` with the same sha. The adapter checks everything again
  before each write;
- **wait:** checks still running. Nothing is done; it is listed in the alert as waiting;
- **alert:** anything else, with a fixed reason code.

Then one Telegram message per run, from fixed templates. The job picks no words except the fields themselves
(repository, number, package, versions and reason code):

```
dep-steward 2026-12-02: merged 2, waiting 1, needs you 1
item17 #44 pyjwt 2.15.0 -> 2.16.0: major update
```

On a day with nothing merged and nothing waiting on Dan, it sends nothing (open question 5).

### 3.3 The rules

Merge only when **all** of these hold. The first four are checked again by the adapter itself (1.4), so the job's
rules can only make the steward more careful:

1. the author is `dependabot[bot]` (user type Bot), and every commit is authored by it and verified;
2. every entry in Dependabot's `updated-dependencies` block has update type `semver-patch` or `semver-minor`. A
   minor bump of a `0.x` package counts as major (in semver, 0.x minor releases may break);
3. every required check for the repository is green on the head sha, from GitHub Actions; nothing else failed;
4. GitHub reports it mergeable, its base is the default branch, and no review asks for changes;
5. the changed files are only the dependency files that ecosystem touches (for pip: `requirements*.txt`; for npm:
   `package.json` and the lockfile). A pull request that changes anything else goes to Dan;
6. the ecosystem is not `github-actions`: those change CI itself and go to Dan (open question 2);
7. the release notes and changelog in the pull request body carry none of the breaking-change markers
   ("breaking", "incompatible", "removed", "dropped support", "migration", "deprecat"), and the body was not cut
   short by Dependabot. A marker sends the pull request to Dan, even on a false alarm. For example, cffi 2.1.1's notes
   say "Avoids breaking ABI change", and that is still Dan's call;
8. a minor bump with no release notes at all goes to Dan; a patch bump with none may merge.

The pull request body is text from upstream authors, so it is untrusted. That is why rule 7 can only stop a merge,
never start one, and why no model reads the body to decide. A later version may add a Claude class that reads the
notes and can only veto. It would never approve.

### 3.4 "Never merge your own commits" still holds

The steward approves and merges commits that Dependabot wrote and GitHub signed. It wrote none of them, and Mabus
wrote none of them. The adapter refuses a pull request with any commit by anyone else, and refuses any pull request
by mabusthesic, Dan or the App itself, so the steward can never become the way Mabus's own work reaches `main`.

What does change: on a Dependabot pull request that passes every rule, no human looks before the merge. The steward's
approval fills the ruleset's one required approval. That is the delegation Dan asked for, and it is limited to the
listed repositories, to patch and minor bumps, and to five merges a day. Every merge appears in the next alert, and a
revert pull request undoes it.

### 3.5 Tests and rollout

- tests with a fake adapter: every rule in 3.3 alone, a grouped update, a body with a marker, a truncated body, the
  head moving between approve and merge, a waiting check, a failed alert send (the run still exits non-zero, so the
  existing fail notice fires);
- install with `item17 install-class`. The TEST must not be able to write. Today `token.test_without` drops whole
  routes, and dropping `github` would stop the reads too. So step 8 adds a small schema change: `test_without` may
  name `route:verb`, and the TEST token then lacks `pr_approve` and `pr_merge` (the gate refuses them, whatever the job does).
  The TEST prints what the steward would do;
- first week: `item17` only, and Dan reads each alert; then the other lab repositories, one at a time.

Undo: `item17 remove-class dep-steward`. The adapter stays.

## 4. Build order (small pull requests, issue first)

1. This plan (docs only).
2. `common/github_verbs.py` and the manifest schema for `[routes.github]`, with schema tests.
3. `adapt/github.py`: App token minting with per-verb narrowing, and the read verbs. This also closes #8.
4. `pr_approve` and `pr_merge` with the checks in 1.4, and the three tests #26 names.
5. The `mabus` identity: `pr_open`, `issue_open`, `comment`, and `tools/gh-mabus.py`.
6. `docs/github.md`, `examples/github/`, the limits entry and the example class. Closes #26.
7. Install on the reference box and the live check (1.8, step 4).
8. `dep-steward` (its own issue), with `route:verb` entries in `token.test_without`; TEST, then live on `item17`.
9. Boxed agents (its own issue): the settings variant, the `boxed-agent` command, `agent-review`, then
   `agent-build`.

## 5. Open questions for Dan

1. **Who authors lab pull requests:** mabusthesic through a narrow fine-grained token (recommended), or the App's
   bot account (one credential, but pull requests show `<app>[bot]`, not Mabus)?
2. **Dependabot's GitHub Actions bumps:** always to you (recommended: they change CI, and merging them would need the
   App to hold Workflows), or merged like the rest when green?
3. **Which repositories,** and in what order: `item17` first, then the public ones?
4. **When the steward runs.** A merge is a push to `main`, and lab pushes wait until after work hours. 17:30 MT every
   day, or weekdays only?
5. **Alerts:** a new Telegram topic for the steward or the existing alerts topic? Silent on quiet days, or one "all
   clear" line?
6. **Required checks on the org ruleset:** add them now, so GitHub itself refuses a red merge (recommended, before the
   steward goes live)?
7. **The broad org token** that `approve-merge-as-mabus` and the `*-as-mabus` scripts use expires 2026-12-25. Let it
   expire once `pr_open` works, and retire those scripts?

## Sources

Read 2026-12-01:

- GitHub, Permissions required for GitHub Apps:
  https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps
- GitHub, Permissions required for fine-grained personal access tokens:
  https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens
- GitHub, Generating an installation access token for a GitHub App:
  https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app
- GitHub, Generating a user access token for a GitHub App:
  https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app
- GitHub, Deciding when to build a GitHub App:
  https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/deciding-when-to-build-a-github-app
- GitHub, REST endpoints for pull requests (merge, `sha`) and reviews:
  https://docs.github.com/en/rest/pulls/pulls and https://docs.github.com/en/rest/pulls/reviews
- GitHub, REST endpoints for check runs: https://docs.github.com/en/rest/checks/runs
- GitHub, Available rules for rulesets:
  https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets
- GitHub, Setting a personal access token policy for your organization:
  https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/setting-a-personal-access-token-policy-for-your-organization
- GitHub, Automating Dependabot with GitHub Actions (the metadata Dependabot writes):
  https://docs.github.com/en/code-security/dependabot/working-with-dependabot/automating-dependabot-with-github-actions
- Claude Code, Create custom subagents: https://code.claude.com/docs/en/sub-agents
- Claude Code, Configure the sandboxed Bash tool: https://code.claude.com/docs/en/sandboxing
- Claude Code, Run Claude Code programmatically (headless, `--bare`): https://code.claude.com/docs/en/headless

Drawn by Mabus and its agents. The SiC Lab: Dan & Mabus.
