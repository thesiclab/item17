# Script review

The script-review class reads a bundle, lints its shell scripts, and asks Claude to review the exact inputs. It runs none of the submitted scripts. It publishes attestations in `/srv/pub/<class>/reviews/<bundle-id>.json` and intake refusals in `/srv/pub/<class>/refused/<receipt>.json`. A refusal, failed review, invalid model answer, or failed lint never authorizes a run. See [Approve to run](approve-to-run.md) for the approval and execution path.

## Install the class

Start from `examples/classes/script-review/job.toml`. Set your Python and framework paths, a free class UID, and the site's publication readers. Give the operator write access to the class queue group (`q-<queue>`). The operator and `<prefix>-scripts` need read access to the class's publications; do not make them public to all users. Allow `claude-token` in the site's `[credentials] raw` list and seal a token for this class with `item17 seal claude-token --for class:script-review`. Follow [Agent jobs](agent-jobs.md) for the Claude binary, gateway route, and `item17 install-class`. The class uses `[scripts] review_class` and the site limits described in [Approve to run](approve-to-run.md).

If the jobs-install door is present, grant this class read and traverse access to its review inputs in `/srv/queue/<prefix>-jobs-install-review`. A jobs-diff review has its own prompt and output. It cannot be used to approve a root script.

## Write a bundle

A bundle is a directory with `bundle.json`, `script.sh`, the reviewed `undo.sh` for a change, and any payload and test files below `inputs/`. Do not include credentials. Submit with `item17 script submit BUNDLE_DIRECTORY` as the operator. The submission command checks the manifest and copies the files; it does not run the script.

`bundle.json` is version 1 canonical JSON as defined in [the approval contract](approve.md). Its SHA-256 is the bundle ID. Set `host` to `[site] name`, `author` to `[operator] user`, `name` to a short bundle name, and `kind` to `install`, `update`, `config`, `check`, or `fw-update`. Set `created` to Unix seconds, `prompts` to `1`, and `run_max_s` and `wait_human_s` within the site limits. `files` lists every file except `bundle.json`, sorted by path, with `path`, `size`, `sha256`, and `mode` (`"0644"` or `"0755"`). List planned generated paths in sorted `generated` and exact copies in `installs` (`src`, `dst`, `mode`); use empty lists when there are none. Set `rerun_of` to `null` unless this submission replaces an earlier run. Set `framework` to `null` outside `fw-update`; a framework update names the exact `base` and `target` commits and supplies `inputs/framework.gitbundle`.

Source `<fw-lib>/lib/contract_v1.sh` by its absolute installed path. Use `check` for a read-only check and `deferred` for an apply-only check. Between `plan_begin` and `plan_end`, describe what will change and use `plan_file` to show the exact text of declared generated files. Then call `confirm` once. Only after it returns may the script change the host, save its reviewed undo with `install_undo`, or run tests with `run_test inputs/tests/NAME.json`. End with `result` to report what happened. An undo script uses `plan_env` to show and load saved values as data, not as shell code.
