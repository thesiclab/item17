# Plan: the GitHub adapter (#26), boxed agents, and the Dependabot steward

Written 2026-12-01 by Mabus for Dan. A plan, not a build: nothing here is installed, and each build step below lands
as its own small issue and pull request. GitHub and Claude Code documentation was read on 2026-12-01 (links in
[Sources](#sources)). GLM and Codex reviewed the first draft; their findings are folded in (see
[Review notes](#review-notes)).

## In one look

- **#26 is one adapter route, `github`, with fixed verbs.** It holds two GitHub identities, each sealed for the
  adapter's own service user, and never hands either to a job:
  - `steward`, a private GitHub App owned by the org. It reads pull requests and checks, and approves and
    squash-merges pull requests by authors on an allow list (`dependabot[bot]`), and nobody else;
  - `mabus`, the mabusthesic account, through a narrow fine-grained token. It opens pull requests and issues and
    comments, so lab pull requests stop being opened with Dan's login. It cannot approve, merge or push.
- **Nothing approves or merges its own work.** The identity that writes (`mabus`) has no approve or merge verb. The
  identity that merges (`steward`) acts only on pull requests whose author and every commit are on the allow list,
  and the adapter itself applies every hold-for-Dan rule. It checks against GitHub at the moment of the write, not
  against what a job says.
- **What this does not fix, said up front.** The adapter limits what jobs and routine session calls can do. It does
  not make "only Dan approves Mabus's work" enforceable by GitHub: a stolen App key could approve a Mabus pull request
  (1.9), and the operator session still holds Dan's own GitHub login (2.1).
- **Section 2: boxing the agents Mabus spawns.** Claude Code's own subagents run inside the session's process, as
  the session's user, so they cannot be boxed by user. The real box is a separate `claude -p` run as an Item 17
  Claude class: its own uid, its own network namespace, only the routes its task needs. It hands back a patch and a
  typed result, never a push.
- **Section 3: the Dependabot steward**, a daily job class and the adapter's first user. It merges a Dependabot pull
  request only when every rule holds (patch or minor, every expected check green, verified Dependabot commits,
  dependency files only, no breaking-change notes) and sends one Telegram alert listing the rest.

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
  `[ports]` entry, which joins the nft rule that lets only the gateway user reach the service; site values in
  `[adapters.<name>]` of `site.toml`, which the adapter validates itself.
- **Install order today:** put the code in place (a site package registers the adapter through its `adapters`
  entry point), install the adapter's unit and sysusers line on purpose (as `examples/aws-ebs/` shows; install-core
  does not), `item17 seal <name> --for adapter:<service>`, then `item17 install-class` for each class that grants
  the route. That command regenerates the gate policy and the agentgateway config, runs a TEST, then enables the
  timer. `install-class` refuses when the installed `site.toml` is not the one the bundle was built with, so a new
  `[ports]` entry goes in through the installed site config and its nft cutover first. Every root step prints its
  plan, asks y/N, writes its undo first and verifies after.
- **Prior art.** `adapt/aws_ebs.py` is the model for write discipline: checks run again as the last step before
  the write, writes are serialised, a rate-limit attempt is saved before the request is sent, a write is never
  retried, state is saved atomically, and the limits are written down next to the code. The reference box's private
  line also runs a read-only GitHub App adapter for its kiosk. It taught us three things this plan keeps: an App's
  installation token lives one hour, so a sealed static file cannot hold it; reading a pull request's commits needs
  Contents: read; and installation tokens are no longer 40 characters (GitHub's stateless `ghs_` format, rolled out
  from April 2026).

### 1.2 Which kind of route, and which token

**An adapter route with its own service (`<prefix>-github.service`), not a gateway route.** Two facts decide it:

- GitHub's permissions reference lists the check-run endpoints (`GET /repos/{owner}/{repo}/commits/{ref}/check-runs`
  and the rest of the "Checks" group) for user and installation access tokens (UAT, IAT). The fine-grained token
  reference has no Checks permission at all. Our CI reports through GitHub Actions check runs, and our repositories
  are mostly private (public ones allow unauthenticated reads, but we do not rely on that), so "is it green" needs
  an App.
- An App's installation token lasts one hour and is minted from the App's private key. agentgateway's
  `backendAuth` attaches a static file, so something else must hold the key and mint. That is an adapter service,
  like the kiosk's.

**Identity `steward`: a private GitHub App owned by the thesiclab org**, installed only on the repositories the site
lists. GitHub recommends an App over a token for a long-lived integration; it does not depend on a person's account;
and each installation token can be narrowed per request with the `repositories` and `permissions` body parameters of
`POST /app/installations/{id}/access_tokens`. The adapter uses that: every call mints (or reuses, until five minutes
before expiry) a token for **one repository and only the permissions its step needs**:

| Step                                                                | Token asks for                                                                        |
| ------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| reads (`pr_list`, `pr_view`, `pr_files`, `pr_checks`, `pr_reviews`) | metadata, pull_requests, checks, statuses, contents: read                             |
| the approval inside `pr_merge` (and dismissing it again, 1.4)       | pull_requests: write, plus the reads                                                  |
| the merge inside `pr_merge`                                         | contents: write, plus the reads (GitHub lists the merge endpoint under Contents only) |

The App is registered with exactly the union of those (Metadata, Checks, Commit statuses: read; Contents, Pull
requests: read and write). **No Workflows, Administration, Actions write, Issues, Secrets or Members.** Narrowing
protects against a leaked _installation token_. It does not protect against a leaked _App key_, which can mint any
of those permissions for any installed repository (1.9).

**Identity `mabus`: a fine-grained personal access token for mabusthesic**, used only by the verbs that speak as
Mabus (open a pull request or issue, comment). Repository access: the thesiclab repositories the site lists.
Permissions: Pull requests: read and write, Issues: read and write, Metadata: read. **No Contents**, so it cannot push
or merge. The org's default lifetime policy caps fine-grained tokens at 366 days; Dan rotates it once a year and
re-seals it. This is a separate token from the broad one Dan's scripts use today.

Why a token and not an App for `mabus`: an App's own installation token acts as `<app>[bot]`, not as mabusthesic.
GitHub's way to act _as a user_ through an App is a user access token, which expires after eight hours and comes
with a refresh token (six months) that is replaced on each refresh. The adapter would have to rewrite a live secret
in its state folder, which `LoadCredentialEncrypted=` cannot do: the sealed file is read-only to the service. A
sealed, narrow, yearly token fits the framework better. This goes against GitHub's general advice for one reason:
authorship. Dan decides (open question 1).

**The residual risk of the `mabus` token:** Pull requests: write lets a holder submit a review. If the token leaked,
its approval would count (mabusthesic has write on the repositories), so it could approve a pull request someone else
opened. The adapter has no approve verb for `mabus`, and the token sits only in the adapter's sealed credential;
`docs/github.md` will list this under its limits.

### 1.3 Verbs

Every verb takes `{repo, ...}` with `repo` a bare name from the site's list (the owner comes from site config, never
from the job). The gate checks the class's grant, the adapter checks again against the installed manifest, then
reads GitHub again before any write.

| Verb         | Identity | Who may hold it                           | What it does                                                                                            |
| ------------ | -------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `pr_list`    | steward  | job, operator                             | open pull requests: number, author login and type, head sha, base, labels, draft                        |
| `pr_view`    | steward  | job, operator                             | title, body (capped, with `body_truncated`), state, mergeable state, head sha, base, changed-file count |
| `pr_files`   | steward  | job, operator                             | changed paths with status and line counts (no patch text)                                               |
| `pr_checks`  | steward  | job, operator                             | every check run on the head sha: name, workflow, app id, status, conclusion; plus commit statuses       |
| `pr_reviews` | steward  | job, operator                             | reviews: author, state, commit id                                                                       |
| `pr_merge`   | steward  | job (allow-listed authors only), operator | approve at the named sha if no steward approval stands, then squash-merge at that sha                   |
| `pr_open`    | mabus    | operator only in v1                       | open a pull request from a branch already pushed, into the default branch                               |
| `issue_open` | mabus    | operator only in v1                       | open an issue with title, body and labels from the site's label list                                    |
| `comment`    | mabus    | operator only in v1                       | comment on an issue or pull request                                                                     |

Approve and merge are one verb on purpose: if the merge fails after the approval, the adapter dismisses its own
approval in the same call, so a refused merge never leaves a ruleset-satisfying approval behind.

**Operator-only means the schema refuses it.** The `params` callback of `[routes.github]` refuses `pr_open`,
`issue_open` and `comment` in any manifest (the `job_verbs` field alone only filters at request time). The session
reaches every verb through the adapter's own Unix socket, which serves only the operator's uid (SO_PEERCRED, checked
at accept, as the aws-ebs door does). `tools/gh-mabus.py` is the session's command for all of them.

**Free text is checked by the adapter itself.** The gate's secret-shape filter runs only in its Telegram builder, and
operator calls do not pass the gate at all. So the adapter caps every title, body and comment and refuses
secret-shaped text (the gate's patterns plus the site's), on both doors.

**Reading outside pull requests from the session is an injection path.** `pr_view` on a pull request from someone we
do not know puts untrusted text in front of the session. The session uses the read verbs for our own and Dependabot
pull requests; outside ones go to a boxed reviewer (section 2).

### 1.4 What it may never do

The adapter refuses, whatever the job or the session asks:

- **any approval or merge of a pull request whose author is not on the site's `merge_authors` list** (default
  `["dependabot[bot]"]`). That list is an allow list, so a new account is refused by default. It also refuses when
  the author is the App itself (it reads its own `<slug>[bot]` login at start), mabusthesic, or any login in the
  site's `never_merge` list, even if someone adds one of those to `merge_authors` by mistake;
- an approval or merge when any commit on the pull request was authored or committed by anyone but that allowed
  author, or carries a signature GitHub does not mark verified;
- **any decision on incomplete evidence.** Every list (commits, files, check runs, statuses, reviews) is read page by
  page to the end; a failed page, a capped answer or a pull request with more than 250 commits (the list endpoint's
  limit) is a refusal, never a judgement on part of the list;
- any merge method but squash. The schema has no other value;
- a merge without `sha`, so a push between the check and the merge cancels it (GitHub's `sha` parameter);
- a merge unless, read at that moment: the head sha equals the named sha; for each check name the site requires,
  exactly one run on that sha from the expected app (GitHub Actions, app id 15368) and the expected workflow, with
  conclusion `success` (two runs with one name is a refusal); no other check run or commit status on the sha is
  failed, cancelled, timed out or still running (the site can mark a check informational, like the "Newest Python
  (informational)" job); no review in state `CHANGES_REQUESTED` stands; GitHub reports the pull request mergeable;
  and the base is the default branch;
- for a Dependabot author, **the steward's hold-for-Dan rules**, all of them in the adapter so a compromised steward
  job cannot skip one:
  - every entry of the `updated-dependencies` block in every commit message has `update-type` exactly
    `version-update:semver-patch` or `version-update:semver-minor` (up to the site's `max_update_type`). A missing
    block, a missing entry, an unknown value or a parse failure is a refusal;
  - a minor bump of a `0.x` version counts as major (from `dependency-version` and the pull request title);
  - the changed files are only the site's dependency files for that repository (for pip, `requirements*.txt`);
  - no changed path under `.github/workflows/`, whatever the live check finds about GitHub's own rule (1.9);
  - the body is complete (`body_truncated` false, no Dependabot truncation note) and carries none of the site's
    breaking-change markers (3.3, rule 7). The body can only stop a merge;
- more than `max_merges_per_day` merges per repository (default 5). Merges are serialised per adapter; the attempt is
  saved before the merge request is sent, and an answer that never arrives counts as a merge (the aws-ebs pattern);
- every push, branch or tag write, release, force push, branch deletion, settings or ruleset change, collaborator
  change, secret, workflow dispatch, check re-run, closing or reopening a pull request, and label change. These are
  not verbs, and the App holds no permission for most of them. The only review dismissal is the adapter undoing its
  own approval after a refused merge.

A write is never retried. GitHub's answer goes back as status and error code only, never upstream text. Each call
writes one journal line: verb, identity, repository, number, a short sha, result. Never the token.

**What the `sha` does not cover.** It binds the head commit. It does not bind the base: if `main` moves after CI ran,
the squash is a tree no check saw. And checks read a moment before the merge can change before GitHub acts. The
adapter narrows that window by reading checks last. GitHub closes it only with required status checks on the ruleset
and "require branches to be up to date" (open question 6).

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
operator_uids = [1000]              # who may use the adapter's Unix socket
branch_prefixes = ["mabus/", "fix/", "docs/", "chore/"]   # heads pr_open accepts
labels = ["type: bug", "type: feature", "type: docs", "type: chore"]
merge_authors = ["dependabot[bot]"]
never_merge = ["example-maintainer"]
max_update_type = "minor"
max_merges_per_day = 5
breaking_markers = ["breaking", "incompatible", "removed", "dropped support", "migration", "deprecat"]

[adapters.github.repo.item17]
dependency_files = ["requirements-ci.txt"]
checks_app_id = 15368
required = ["Test (Python 3.11)", "Test (Python 3.12)", "Live agentgateway tests", "Scrub check", "Gitleaks"]
informational = ["Newest Python (informational)"]
```

```toml
# a class's grant (a subset of the site's values; the schema refuses anything wider, and any operator-only verb)
[routes.github]
repos = ["item17"]
verbs = ["pr_list", "pr_view", "pr_files", "pr_checks", "pr_reviews", "pr_merge"]
merge_authors = ["dependabot[bot]"]
```

The adapter looks up the installed manifests on each request (or `install-class` restarts it), so a class added or
narrowed after the adapter started is seen at once. The sample Zabbix adapter reads them only at start, and
`install-class` restarts the mint, the gate and agentgateway, not the adapter.

### 1.6 Where the code goes

The adapter is generic: every value that names a site comes from `site.toml`. So it ships in the core as an optional
adapter, like aws-ebs (which, unlike this one, has no job route), and a site turns it on with one line in its site
package's `adapters` entry point.

- `common/github_verbs.py`: verbs, `validate`, `params` (which refuses operator-only verbs), the `Adapter` record
  (pure; the gate and mint import it);
- `adapt/github.py`: the service (App JWT and token minting with per-step narrowing, the token for `mabus`, the
  write checks, the text checks, the Unix socket door, the merge-attempt state file);
- `tools/gh-mabus.py`: the session's command, over the adapter's Unix socket (like `tools/ebs.py`);
- `examples/github/`: unit, sysusers line, site config sample;
- `docs/github.md`: creating the App and the token, sealing, the verbs, and a Limits section; plus a section 8 entry
  in `docs/limits.md`;
- `tests/test_github.py`: offline, a fake GitHub on loopback (as the kiosk adapter's tests do), with fixtures copied
  from real Dependabot pull requests (single and grouped, rebased, with GitHub's separate author, committer and
  signature fields).

The unit follows the kiosk adapter's unit: its own user, `LoadCredentialEncrypted=` for both credentials, egress to
public addresses only (LAN, tailnet and loopback ranges denied except the inbound port and the stub resolver), the
default hardening, and `LimitCORE=0` with the process set non-dumpable.

### 1.7 Tests

Every test is offline, against a fake GitHub:

- the three that #26 names: **a refused repository; a refused self-approval** (author = the App, mabusthesic, a
  `never_merge` login, or anyone not on `merge_authors`); **a merge refused on a red check and on a stale check**
  (the head moved after the read, or the only run is on an older sha);
- a pending check, a missing required check, a required check from the wrong app id or workflow, two runs with one
  name, a failed informational check that does not block, a failed commit status that does, a standing
  `CHANGES_REQUESTED` review;
- a commit by a second author, an unverified commit, a major update type, a grouped update with one major entry, an
  unknown `update-type`, a missing metadata block, a `0.x` minor bump, a file outside the dependency list, a workflow
  file, a truncated body, a marker in the body;
- incomplete evidence: a negative item on a later page, a failed page, more than 250 commits;
- a merge without `sha`, any method but squash (refused by the schema), the daily cap under two concurrent calls, a
  merge whose answer is lost (counts against the cap), a restart between attempt and answer;
- a merge GitHub refuses after the approval: the adapter dismisses its own approval;
- token narrowing: each step asks for one repository and only its permissions (the fake checks the mint body);
- a failed mint backs off; a 401 on a read re-mints once; a write is never sent twice;
- the `mabus` verbs: a head outside `branch_prefixes`, a base that is not the default branch, a label outside the
  site list, an oversize title or body, a secret-shaped title, body or comment (on the socket door, which skips the
  gate), a caller uid not in `operator_uids`;
- answers capped; GitHub's error text never reaches the caller; the token never appears in a journal line;
- the manifest schema: an unknown verb, a repository outside the site list, `merge_authors` wider than the site's,
  an operator-only verb granted to a class;
- a class installed after the adapter started is served, and a removed class is refused;
- the gate and the adapter each refuse on their own (the double check).

### 1.8 Install, verify, undo

Install, by Dan on the reference box, one printed script with y/N and its undo written first:

1. Dan creates the App in the org's settings (private, no webhook, the permissions in 1.2), installs it on the
   listed repositories and on one scratch repository, and saves the App id, installation id and private key in the
   password manager. He creates the `mabus` token as mabusthesic with the permissions in 1.2.
2. `item17 seal github-app --for adapter:github` and `item17 seal github-mabus --for adapter:github` (the values on
   stdin at run time; the seal step writes the unit's credentials drop-in).
3. The installed `site.toml` gets `[ports] github` and `[adapters.github]`; the nft rules and the negative-test
   expectations are rendered again from it and loaded; the script checks that only the gateway user can reach the
   port before the adapter starts. Then the adapter's sysusers line and unit; start it; it logs its own App slug.
4. **A live check on the scratch repository, under a copy of the production ruleset, before any real class** (the
   docs leave these open, see 1.9):
   - an App approval counts for the ruleset, and a squash merge by the App lands signed;
   - the negative case: **a pull request opened as mabusthesic cannot be merged without Dan**, with the App
     installed and the adapter refusing; and what a direct App-token approval of it would do (the stolen-key case);
   - a pull request that changes `.github/workflows` (what GitHub does without the Workflows permission; the adapter
     refuses it either way);
   - `pr_open` as mabusthesic shows mabusthesic as author;
   - one real, eligible Dependabot pull request on the scratch repository, merged through the steward end to end.
5. Read verbs from the session; then the steward class (section 3), first in TEST mode.

Undo, printed by the same script before it changes anything: `item17 remove-class` for each class that grants the
route; stop, disable and remove the adapter's unit and its credentials drop-in; remove both sealed credentials; put
back the installed `site.toml` from the copy taken before step 3 and render and load nft again; remove the sysusers
line and say whether the adapter's user and its state folder (the merge-attempt file) are kept or removed; verify the
chain (the probe and the negative test). On GitHub: suspend or uninstall the App and revoke the token. A merge that
should not have happened is undone with a revert pull request, which Dan merges.

### 1.9 What the docs do not settle, and what stays open

- **Does an App's approval count toward "required approving reviews"?** The ruleset docs say approvals "from people
  with write permissions" and do not mention Apps. The live check settles it. If it does not count, the steward stops
  at "approved, waiting for Dan" and alerts. **We do not add the App as a ruleset bypass actor.**
- **If it does count, a stolen App key can approve a Mabus pull request.** The ruleset requires one approval from
  anyone with write; it cannot tell "Dependabot pull requests may be approved by the App" from "Mabus pull requests
  need Dan". The adapter refuses it; a holder of the App key bypasses the adapter. Today that key sits sealed for
  one service user, bound to the TPM (`docs/limits.md`, section 2: root can still unseal it). Closing this at
  GitHub's level would mean a required-reviewer rule for Dan's team on everything except the dependency files, which
  would also let a Mabus pull request that touches only those files through. Dan decides whether to accept the
  residual risk (open question 8).
- **Merging a pull request that changes workflow files.** The permissions tables list the Workflows permission for
  content and ref writes, not for the merge endpoint. The live check finds out. The adapter refuses workflow files
  for the steward regardless, and the App does not get Workflows.
- **The ruleset has no required status checks today.** The org ruleset on `main` requires one approval, last-push
  approval, resolved threads and signed commits, but no check. GitHub would let a red pull request merge, so the
  adapter's own check is the only one. Adding required checks is a change to the org's settings that Dan makes. The
  plan's "no settings changes" rule is about the adapter, which never makes one (open question 6).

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
- **And the session itself keeps Dan's GitHub login.** Moving pull request creation to the `mabus` identity means
  Mabus no longer _needs_ Dan's login, so Dan can approve. It does not stop a steered session from using that login
  to approve as Dan. Taking it out of the session is a separate decision (open question 7).

### 2.2 Two levels

**Level 1, a tripwire, in the session (cheap, same uid).** For agents that stay in-process: definitions with a
short `tools` list, deny rules for the secret paths (ssh keys, the gh config, the password manager CLIs) and for
`gh` itself, the Bash sandbox with `allowUnsandboxedCommands: false` and a short `allowedDomains`, and the existing
PreToolUse hooks. This catches mistakes. It does not stop an agent that has been steered by what it read, because it
is still the session's user.

**Level 2, the box: a boxed agent is an Item 17 Claude class.** The framework already runs Claude Code as a job
(`examples/classes/claude-digest`: `claude -p` with root-owned `--settings`, its own HOME and config folder,
Anthropic reached only through the `anthropic` route, its own setup-token sealed for that class). A boxed agent is
the same thing, started on demand:

| Piece               | How                                                                                                                                                                                                                                                                                             |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| identity            | a class per kind of agent, each its own uid: `agent-review` (reads only) first, `agent-build` (writes a patch) second                                                                                                                                                                           |
| start               | the session submits a typed task record to the class's queue; the class's `schedule.queue_trigger` path unit starts the run                                                                                                                                                                     |
| input               | the job script, before Claude starts, stages what the task needs into the class's work folder: the checkout the session prepared and, for `agent-review`, the pull request's metadata and checks read through the `github` read verbs. Claude's tools only read files; they cannot call a route |
| network             | its private network namespace; the `anthropic` route; for `agent-review`, the `github` read verbs for the listed repositories (used by the job script); nothing else                                                                                                                            |
| GitHub              | read verbs only. No push, no pull request, no comment: the class gets no write verb                                                                                                                                                                                                             |
| tools               | `agent-review`: Read, Grep, Glob. `agent-build`: also Edit, Write and Bash, safe here because the kernel box is the wall, not the tool list                                                                                                                                                     |
| output              | `agent-build` writes `git format-patch` output and a typed result record (kind, task id, files changed, tests passed yes/no) to its published folder; `agent-review` writes findings as typed records                                                                                           |
| back in the session | Mabus reviews the patch, applies it, commits signed as Mabus, pushes with its own key, and opens the pull request through `pr_open`. Dan approves and merges                                                                                                                                    |

What this needs from the core, each its own issue:

- **an operator-to-class queue.** Today a class queue's writers are other job classes (`submits_to`), and the
  operator is not in the queue's group. The core needs the session as a named writer of a class queue, plus what
  `queue_trigger` does not give: atomic hand-in, a claim-and-remove step so a bad record does not retrigger the
  helper forever, a task id carried from the task record to the result record, and an ACL so the session can read
  the class's published result;
- **a third Claude settings profile and a way to pick it.** Today a manifest picks the default job settings (Bash,
  Edit and Write denied) or, for classes the site lists in `edit_tool`, the Edit profile. `agent-build` needs a build
  profile (Edit, Write and Bash) chosen by a manifest key the site gates the same way, with its reason in
  `docs/limits.md`, and the launcher must use the unit's chosen path;
- **repository content kept out of Claude's configuration.** Headless mode can load hooks, MCP servers and settings
  from the working folder and its parents. The class already runs with its own HOME and config folder and
  `disableAllHooks`; the checkout given to the class also drops `.claude/` and `.mcp.json`, sits outside any other
  project, and the pinned Claude Code version is tested to load no project configuration from it. (`--bare` would
  skip these too, but bare mode reads no subscription login.)
- **a session-side `boxed-agent` command:** submit the task record, wait for the result record, print the paths. The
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
- **The patch is still text the session reads, and that breaks the typed-record rule.** `docs/hardening.md`
  section 4 says a job hands the session a typed record and the session picks the words. A patch is free text by
  nature: a steered agent can put instructions in it aimed at Mabus. The result record stays typed and the session
  renders its summary from fixed templates, but the patch itself is the same risk as reading a pull request from
  outside, and GLM and Codex reading the same bytes are not an independent source. This is an accepted exception,
  limited to patches against our own repositories, written down in `docs/limits.md`, and Dan still reviews the pull
  request.

What moves first: reviews of anything from outside (pull requests from people we do not know, upstream changes) go
to `agent-review`. Lab build work goes to `agent-build` once the patch flow has run cleanly on a few small issues.
Quick local reads in the session (Explore-style) stay as Level 1.

## 3. The Dependabot steward

### 3.1 What it is

A job class, `dep-steward`, run daily from a timer. It is the first user of the `github` route and of `pr_merge`.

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
test_without = ["telegram", "github:pr_merge"]   # "github:pr_merge" is proposed: the TEST token lacks the write verb (3.5)

[sandbox]
runtime_max_sec = 600
bind_read_only = ["/srv/jobs/dep-steward"]

[routes.github]
repos = ["item17"]
verbs = ["pr_list", "pr_view", "pr_files", "pr_checks", "pr_reviews", "pr_merge"]
merge_authors = ["dependabot[bot]"]

[routes.telegram]
target = "dep-steward"                  # configure [telegram.targets] in site.toml
verbs = ["sendMessage"]
max_bytes = 3000
content = "text"
```

No Claude, no model. The decision is plain rules (3.3).

### 3.2 A run

For each listed repository: `pr_list`, keep pull requests by `dependabot[bot]` that are not drafts. For each one,
`pr_view`, `pr_files`, `pr_checks`, `pr_reviews`, then decide:

- **merge:** `pr_merge` with the head sha. The adapter checks every rule again and approves, then merges;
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

Merge only when **all** of these hold. The adapter applies every one of them again itself (1.4), so the job's copy
only lets it skip a call that would be refused:

1. the author is `dependabot[bot]` (user type Bot), and every commit is authored and committed by it and verified;
2. every entry in Dependabot's `updated-dependencies` block has `update-type` `version-update:semver-patch` or
   `version-update:semver-minor`, and anything unknown or missing means no. A minor bump of a `0.x` version counts as
   major (in semver, 0.x minor releases may break);
3. every required check for the repository is green on the head sha, from GitHub Actions and the expected workflow;
   nothing else failed or is still running;
4. GitHub reports it mergeable, its base is the default branch, and no review asks for changes;
5. the changed files are only the repository's dependency files (for pip: `requirements*.txt`). A pull request that
   changes anything else goes to Dan;
6. no workflow file changes, so the `github-actions` ecosystem always goes to Dan (open question 2);
7. the release notes and changelog in the pull request body carry none of the breaking-change markers
   ("breaking", "incompatible", "removed", "dropped support", "migration", "deprecat"), and the body is complete:
   neither cut by the adapter's cap nor by Dependabot. A marker sends the pull request to Dan, even on a false alarm.
   For example, cffi 2.1.1's notes say "Avoids breaking ABI change", and that is still Dan's call;
8. a minor bump with no release notes at all goes to Dan; a patch bump with none may merge.

The pull request body is text from upstream authors, so it is untrusted. That is why rule 7 can only stop a merge,
never start one, and why no model reads the body to decide. A later version may add a Claude class that reads the
notes and can only veto. It would never approve.

### 3.4 "Never merge your own commits" still holds

The steward approves and merges commits that Dependabot wrote and GitHub signed. It wrote none of them, and Mabus
wrote none of them. The adapter refuses a pull request with any commit by anyone else, and refuses any pull request
by mabusthesic, Dan or the App itself, so the steward can never become the way Mabus's own work reaches `main`
through the adapter (1.9 covers a stolen App key, which skips the adapter).

What does change: on a Dependabot pull request that passes every rule, no human looks before the merge. The steward's
approval fills the ruleset's one required approval. That is the delegation Dan asked for, and it is limited to the
listed repositories, to patch and minor bumps of dependency files, and to five merges a day. Every merge appears in
the next alert, and a revert pull request undoes it. `CONTRIBUTING.md` says a maintainer reviews and merges every
pull request, so the steward's build step also adds one sentence there naming this exception: Dependabot pull
requests that pass the steward's rules, and nothing else.

### 3.5 Tests and rollout

- tests with a fake adapter: every rule in 3.3 alone, a grouped update, a body with a marker, a truncated body, the
  head moving before the merge, a waiting check, a failed alert send (the run still exits non-zero, so the existing
  fail notice fires);
- the TEST must not write. Today `token.test_without` drops whole routes, and dropping `github` would stop the reads
  too. So the steward's build step adds a small schema change: `test_without` may name `route:verb`, and the TEST
  token then lacks `pr_merge`, on the first token and on every refresh. An end-to-end test proves it: the mint's TEST
  token and its refreshed copy can read, and the real gate refuses `pr_merge`. The TEST also drops `telegram`. It
  prints what the steward would do;
- before the first real run, the scratch-repository merge in 1.8 step 4, because `item17` may see no eligible
  Dependabot pull request for weeks (its CI pins are ignored on purpose);
- first weeks: `item17` only, and Dan reads each alert; then the other lab repositories, one at a time.

Undo: `item17 remove-class dep-steward`. The adapter stays.

## 4. Build order (small pull requests, issue first)

1. This plan (docs only).
2. `common/github_verbs.py` and the manifest schema for `[routes.github]`, with schema tests.
3. `adapt/github.py`: App token minting with per-step narrowing, the Unix socket door and the read verbs. This also
   closes #8.
4. `pr_merge` with every check in 1.4, the merge-attempt state, and the three tests #26 names.
5. The `mabus` identity: `pr_open`, `issue_open`, `comment`, the text checks, and `tools/gh-mabus.py`.
6. `docs/github.md`, `examples/github/`, the limits entry and the example class. Closes #26.
7. Install on the reference box and the live check (1.8).
8. `dep-steward` (its own issue), with `route:verb` entries in `token.test_without` and the `CONTRIBUTING.md`
   sentence; TEST, then live on `item17`.
9. Boxed agents (its own issue): the operator-to-class queue, the build settings profile, the `boxed-agent`
   command, `agent-review`, then `agent-build`.

## 5. Open questions for Dan

1. **Who authors lab pull requests:** mabusthesic through a narrow fine-grained token (recommended), or the App's
   bot account (one credential, but pull requests show `<app>[bot]`, not Mabus)?
2. **Dependabot's GitHub Actions bumps** always come to you, because the adapter refuses workflow files. Agreed, or
   do you want a later, separate rule for them?
3. **Which repositories,** and in what order: `item17` first, then the public ones?
4. **When the steward runs.** A merge is a push to `main`, and lab pushes wait until after work hours. 17:30 MT every
   day, or weekdays only?
5. **Alerts:** a new Telegram topic for the steward or the existing alerts topic? Silent on quiet days, or one "all
   clear" line?
6. **Required checks on the org ruleset,** with "branches must be up to date": add them before the steward goes live,
   so GitHub itself refuses a red or stale merge (recommended)? This is a change you make to the org's settings.
7. **Dan's GitHub login in the session.** Once `pr_open` works, the session no longer needs it for lab work. Take it
   out (or narrow it), so a steered session cannot approve as you? And let the broad org token behind
   `approve-merge-as-mabus` and the `*-as-mabus` scripts expire on 2026-12-25?
8. **The stolen-key risk in 1.9:** accept it (the App key sealed for one service user), or add a required-reviewer
   rule for your team that the dependency files are exempt from?

### Dan's answers (2026-12-01)

Dan took every recommendation:

1. Lab pull requests are authored by mabusthesic through the narrow fine-grained token.
2. Dependabot's GitHub Actions bumps always come to Dan; no separate rule.
3. `item17` first for one to two weeks, then the other public lab repositories one at a time, busiest first.
4. The steward runs on weekdays at 17:30 MT.
5. Alerts go to the existing Security topic, silent on quiet days (it speaks only when it holds something or a merge fails).
6. Required status checks with "branches must be up to date" go on the org ruleset before the steward goes live (Dan's settings change; Mabus gives the clicks from GitHub's docs).
7. Dan's GitHub login is narrowed in the session once `pr_open` works, and the broad org token behind the `*-as-mabus` scripts expires on 2026-12-25 and is not renewed.
8. A required-reviewer rule for Dan's team is added, with the dependency files exempt, so a stolen App key cannot land a Mabus pull request.

## Review notes

GLM (glm-5.3) and Codex (gpt-6.2-sol) reviewed the first draft on 2026-12-01. Folded in: the adapter now applies every
hold-for-Dan rule itself, including no-changes-requested, dependency files only, no workflow files, the `0.x` rule and
the body markers; Dependabot's real `update-type` values, with unknown values refused; refusal on incomplete lists and
truncated bodies; approve and merge as one verb that withdraws its own approval when the merge fails; the merge token
narrowed to Contents (GitHub lists the merge endpoint there only); the adapter's own text checks, because the gate's
secret filter covers only Telegram and the socket door skips the gate; operator-only verbs refused by the schema;
check identity by app, workflow and name; serialised merges with the attempt saved first; the adapter seeing new
classes; the full install order and undo; the negative live test (a Mabus pull request cannot land without Dan); a
scratch Dependabot merge before the pilot; the TEST dropping Telegram and an end-to-end test of `route:verb`; the
missing operator-to-class queue, the existing Edit profile, staging GitHub reads before Claude starts, and the
headless configuration boundary; the stolen-key and session-login limits stated in 1.9 and 2.1; the patch hand-back
named as an exception to the typed-record rule; the `CONTRIBUTING.md` exception. Not taken: a claim that Actions
approvals do not count (low confidence; the plan no longer relies on it either way, the live check settles it).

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
