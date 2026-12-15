# Approve to run

The operator can run a reviewed script on this host without giving the submitting account root. The reviewer publishes a decision for the exact bundle. The executor makes a read-only plan. The approval card binds that plan to the bundle and its review. Read the plan before touching the key. The model's pass is not permission to run.

## Turn it on

1. Set up [the approval service](approve.md). Include these rows in the site's tier list: `root-script-run` (Touch), `root-script-undo` (Window), and `root-script-keep` (Free). The catalog includes them for new tier lists. For an existing list, add only the missing rows from the catalog; do not reset other tiers or their history.
2. Set `[scripts] enabled = true` in the site file. Add `<prefix>-scripts` to `[approve] door_users`. Run `item17 install-core` to create the scripts account, directories, and units. Restart the approval service to pick up the new door user, then install the [script-review class](script-review.md).
3. Enable and start `<prefix>-scripts.service` and `<prefix>-run-local.socket` with `systemctl enable --now`. The local socket accepts only the scripts service account. It is not the approval socket and is not a network endpoint.

| `[scripts]` key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Install and allow the local script runner. |
| `review_class` | `"script-review"` | Installed Claude class whose snapshots and reviews are trusted. |
| `max_run_s` | `3600` | Upper bound on the execution seconds a bundle can ask for (60–3600). |
| `wait_human_s` | `900` | Upper bound on extra time a bundle can ask to wait for the operator (0–900). |
| `test_credentials` | `[]` | Credential names a test unit may request. Empty means none. A credential also needs an exact credential, user, and path entry in root-owned `/etc/<prefix>/scripts/test_credentials.json`. |

The optional credential file uses `{"v":1,"pairs":[{"credential":"example-test-token","user":"operator","path":"/etc/credstore.encrypted/example-test-token"}]}`. It contains names and paths, not values. Leave it absent if tests do not use credentials.

## Submit, check, and recover a run

- Run `item17 script submit BUNDLE_DIRECTORY` as the operator. It prints the bundle ID and review receipt. The adapter queues a passing review for approval after it gets a valid plan. It sends notices through the existing alert service, with no chat controls.
- `item17 script list` lists run IDs. `item17 script status RUN_ID` shows the plan and approval link, then the outcome. Executor reports, including a redacted output tail, are in `/srv/pub/<prefix>-scripts/runs/`.
- `item17 script check BUNDLE_ID` runs just the checks and the plan for a reviewed bundle. `item17 script status RECEIPT` reads the reply to this command. This does not start an apply.
- `item17 script undo RUN_ID` asks for a plan from the exact saved undo. An open approval window is required by default. `item17 script keep RUN_ID` leaves the changes from a blocked run in place and clears its failed-test block without running another script. Both commands return a receipt.

The executor refuses expired reviews, mismatched digests, failed checks, and missing approval. It runs the plan without root or network. Apply runs in a separate restricted unit. The watcher answers yes only if the unit prints the same plan again and does not fail a check. It audits writes under the site framework and config roots and `/etc/systemd/system`. A failed test blocks subsequent apply runs until the operator undoes or keeps the run. An unexplained change or lost watcher can latch the runner instead: inspect the root run record and repair the host before restarting work. Keep does not clear a latch. A missing reply does not cause the adapter to send an apply a second time.
