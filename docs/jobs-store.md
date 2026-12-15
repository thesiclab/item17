# Job code store

The job code store runs approved job code from root-owned releases, not from the
operator's checkout. It uses the existing job manifests and the [approval
service](approve.md). Jobs that do not name release code keep their old layout.

## Turn it on

1. Set `[jobs_store] enabled = true` in the site's `site.toml`. Set
   `repository = "example-org/jobs"` if you will poll GitHub releases. Leave it
   empty for local staging only. `release_tag_re` defaults to `r-[0-9a-f]{7}`.
   `watch_classes` and `private_parts` are lists of class names and start empty.
   `review` defaults to false: the installer skips review and says so on the
   approval card. Approval and candidate TESTs are not skipped.
2. Install the framework with `item17 install-core` to place the rendered
   units, sysusers and tmpfiles. In `[approve] door_users`, list
   `<prefix>-jobs-install` (not `root`). Add the new rows from the approval tier
   catalog to an existing tier list through your normal tier administration;
   on an empty install seed the list as described in [Approval](approve.md).
   The rows are `jobs-install` and `jobs-rollback` (Window), and
   `jobs-install-watch` (fixed Touch). Restart the approval service after
   adding the door user. Log in again to pick up `q-<prefix>-jobs-install`.
3. Enable `<prefix>-jobs-install.path` and `<prefix>-jobs-install.timer` with
   `systemctl enable --now`. Run `jobs-stage --repo /path/to/checkout/.git`
   as the operator. Use the scripts under `<fw-lib>/tools` or link them into
   the operator's `PATH`. The first approved release seeds the empty store.
   Use `jobs-status` to see the commit, pending requests and approval links.
4. To move an existing class, add e.g. `code_roots = ["reports", "lib"]`
   to its `[sandbox]`. Put the release entry points and inputs under
   `/usr/local/lib/<prefix>-jobs/run/`. Give the class an explicit `test`
   helper. Reinstall it with `item17 install-class`. Normal units mount
   `current` read-only at `run/`; the TEST mounts `candidate` there instead.
   A running unit keeps its original mount. A release input in `environment`
   using an absolute `current/<path>` is read from the same pinned mount.
5. For a private part, use a class name in `private_parts` and put a directory
   of that name in the public release for the private bind. Install the class
   account first and run `adapt/jobs_install.py init-private` as root from the
   installed framework. Stage the first private commit with
   `jobs-stage --private CLASS --repo /path/to/private/.git`. Then move the
   class to release binds with roots such as `CLASS/reports`. Only that class's
   group can read the private release files. Private staging shows no preview
   and public status does not show private diagnostics.

## What happens to a request

`jobs-stage [COMMIT]` stages raw Git objects, not the working tree. It defaults
to `main` in `~/jobs`. The root installer does not run Git. It checks each
object hash and, after the first install, checks ancestry before writing the
staging tree. It refuses symlinks, submodules, unsafe names and oversized
input. It computes a SHA-256 digest of the staged tree and binds the approval
to that digest and the base commit. The approval summary contains counts and
class names, not commit messages or file contents.

A watched class, shared code under `lib/`, changes to `backup/excludes.txt`,
or an opaque file require Touch even while the Window is open. If
`review = true`, the installer writes a SHA-256-named `jobs-diff` JSON input to
`/srv/queue/<prefix>-jobs-install-review/`. The separate `script-review`
class must return a matching version-1 JSON verdict (`kind`, `input`,
`verdict`) within two hours. Public verdicts go in
`/srv/pub/script-review/jobs/`. Private inputs are group-readable only by the
reviewer and use `jobs-diff-private`; private verdicts go in
`/var/lib/script-review/state/jobs-private/`. A blocking verdict requires
Touch even when a Window is open. This feature does not install a reviewer.

The installer spends a parked approval at most once. Under
`/run/<prefix>-lock/install.lock` it checks the base and candidate again,
recomputes the affected classes, and waits for busy units. Only then does it
run each affected class's TEST against the candidate. It refuses missing
entry points or a TEST with no evidence of a fresh successful invocation.
It changes `current` with an atomic symlink replacement and checks the new
invocations and mounts of affected running services. It restores all pointers
and the affected services after a failure. The installer records interrupted
switches before it moves pointers, so the next run can recover them.

`jobs-stage --retry REQUEST` gives a busy request one more approval attempt.
`jobs-stage --rollback` requests one rollback of the latest successful
install. It uses the same checks and TESTs but does not request another
review. A watched rollback still needs Touch. The store keeps the newest ten
releases, plus pointers, pending requests and releases on live mounts. Status
includes fixed systemd results and invocation IDs, never journal text.

## Poll GitHub releases

There is no GitHub route in the public gateway. Run
`python3 install/render.py --site /path/to/site.toml --out DIR` to render
`jobs-store/jobs-release.toml`. Choose an unused job UID in the site's range,
then use `item17 install-class DIR/jobs-store/jobs-release.toml --run`. The class uses the existing
fetch route with exact hosts for the GitHub API, download and asset redirects.
Enable `<prefix>-jobs-release.timer` only after installing the class. Its
unprivileged fetch requires a published stable release whose tag ends with the
first seven hex digits of a commit on the default branch. The release must
include `<repo-name>-<short-commit>.tar.gz` (a `git archive` of the commit)
and a matching `.sha256` asset.

After fetch, the root unit snapshots and checks the handoff offline. It verifies
the checksum, commit marker, paths, modes and size limits before staging it.
A checksum detects a changed archive; it is not a publisher signature. Release
polling does not bypass the install approval, review or TESTs.
