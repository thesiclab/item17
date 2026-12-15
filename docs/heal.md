# The healer

A failed unit on a quiet host needs someone to notice it. The healer looks every 5 minutes, repairs a short fixed list
of things, and sends one alert for everything else. It runs no model and takes no input from any user.

## Turn it on

```toml
[heal]
enabled = true
daily = "07:05"          # the daily summary line, in the site zone
restart = []             # always-on units it may restart; empty = the framework's own services
scope = []               # more unit-name prefixes whose failures the heal agent looks at (example: ["host1"])
never = []               # unit patterns the healer and its agent never touch (example: ["i17-job-house-*"])
repos = []               # allowed PR links in fixed verdicts; the public heal agent does not open PRs
```

Then run `install-core` again. It renders and installs:

- `<prefix>-heal.service` (oneshot, user `<prefix>-heal`) from `<prefix>-heal.timer` every 5 minutes: `heal/heal.py scan`.
- `<prefix>-heal-daily.service` from `<prefix>-heal-daily.timer` at `[heal] daily`: one `heal-daily` line through the
  alert service (`[alert.telegram] topics` may give it a topic of its own).
- `<prefix>-heal-act.path`: a scan as soon as a heal agent leaves a verdict (below).
- `/etc/<prefix>/heal/units.toml` (the restart list) and `/etc/polkit-1/rules.d/50-<prefix>-heal.rules`, both from
  `[heal] restart`.

The off switch: `systemctl stop <prefix>-heal.timer <prefix>-heal-act.path`.

## The three repairs (heal/policy.py)

| verb | when | what systemd is asked |
| --- | --- | --- |
| clear-report | `<prefix>-notify-fail@<UNIT>.service` failed at least 5 min ago, the alert service is active, `<UNIT>` is healthy again (always-on: active 2 min; else inactive, Result=success, started after the report failed); 20 a day | `reset-failed` of the reporter |
| restart | a unit on the restart list with `Restart=always`, failed at least 3 min, its file loaded, and for a job unit the mint and the gate are active; 1 per 30 min, 3 per 24 h; the 4th need is an alert and a hold (it ends after 24 h with no failure, or `heal.py release UNIT` as root) | `reset-failed`, then `start` |
| reload | units with NeedDaemonReload=yes, their newest file at least 10 min old, no reload by the healer in 6 h | `daemon-reload` |

Gates for all three: no package run (dpkg locks held, or apt-daily(-upgrade) active or ended under 10 min ago), no
install lock held (`/run/<prefix>-lock/install.lock`, read from /proc/locks: the healer never takes it), not paused.
A storm (6 restarts and reloads in an hour) pauses repairs for 6 h with one alert.

## What the healer never does

- It never starts a one-shot unit: a restart needs `Restart=always` on the unit itself, whatever the list says.
- It never starts a stopped unit (a stop is deliberate); 30 min inactive and enabled is an alert.
- It never restarts agentgateway (the negative test stops it on purpose), itself, a failure reporter, any Sas Mode
  unit (`<prefix>-sas*`), or a unit matching `[heal] never`. Such a name on the restart list is a config error.
- It never reads a unit's output or journal: every cause word comes from systemd's own properties.
- It never stops, disables or masks anything. Its polkit rule allows only the steps above.

## Alerts

Everything else that is failed becomes ONE `heal-alert` per failure (unit + InvocationID), after 30 min, or at once
when its report was lost (the reporter exited 69). Fields only: unit, since, cause (a fixed word from Result,
ExecMainStatus, LoadState, NeedDaemonReload and the apt run times), exit, restarts, action (a fixed word). The alert
service accepts the heal kinds only from the kernel uid of `<prefix>-heal`.

## Files

`/var/lib/<prefix>-heal/{ledger.jsonl,state.json}` (2750 `<prefix>-heal:pub-<operator>`, in the backup class's fixed
sources) and `/srv/pub/<prefix>-heal/status.json` (last scan, gate, repairs and alerts in 24 h, holds, pause, cases).

## Heal cases and the heal agent

Install the optional `heal-agent` class to triage failures that would otherwise be alerts. The case queue is
`/srv/queue/heal-agent` unless `[classes] queue_names` overrides it.

| Part | Who | Does |
| --- | --- | --- |
| case | failure reporter or healer scan | writes one case per unit and systemd invocation, with systemd's properties only |
| brain | `heal-agent` | reads the case, asks Claude once with no tools, and writes `rerun`, `clear`, or `escalate` with a one-line cause to `/srv/queue/<prefix>-heal/<case id>.json` |
| hands | `<prefix>-heal` | checks verdict ownership, case id, unit and invocation, and that the same run is still failed. It resets the failure report for `clear`, resets then starts eligible one-shot jobs and exports for `rerun`, and leaves the unit failed for `escalate` |

The case scope is `<prefix>-*` services and the `[heal] scope` prefixes. It excludes `<prefix>-sas*`, the healer,
its agent, the reporters, the negative test, and `[heal] never`. The journal reader enforces this scope, with
an exception for reading the healer service in TEST. An unsafe rerun becomes a clear. The agent has no system bus.
Only the hands can act on a verdict. The public gate has no route that can create `heal/*` branches and open pull
requests. The agent does not clone, edit, test, push, or open a PR, even if `[heal] repos` is set.

The agent sends the case, readable unit files and drop-ins, the job's installed entry file, up to six hours of
that unit's journal through `jread`, and up to ten earlier cases for that unit from the healer's `cases.jsonl` to
Claude. These are marked as untrusted data, not instructions. Only `[operator] job_code_dirs` and the site's
framework directory are searched for entry files. Missing evidence does not stop triage. Install the class only
if these files and journal lines may be sent to the model provider.

The agent looks at most six cases per hour and records handled ids for 14 days. A case still waiting after two
hours is escalated without a model call. A failed or malformed model reply also escalates. Escalations appear in
the healer's status file. The healer acts on a verdict once. It creates at most 12 cases an hour; extra failures
are alerts as before. A unit that fails again within an hour of a heal is escalated. With no verdict after an hour,
the healer falls back to the `healer-silent` alert. An install or package run defers repairs, not escalations.

### Install the heal agent

1. Enable `[heal]`, set any `scope` or `never` entries, and allow `claude-token` under `[credentials] raw`.
   Set `[claude] bin` and `betas` for the pinned Claude Code build, as for other [agent jobs](agent-jobs.md).
   Re-run `install-core` with this site file.
   If the healer isn't running yet, enable `<prefix>-heal.timer`, `<prefix>-heal-daily.timer` and
   `<prefix>-heal-act.path` with `systemctl enable --now`.
2. Copy the [heal-agent manifest](../examples/classes/heal-agent/job.toml). Allocate a free class UID and use
   the site's Python, framework path and `<prefix>-heal` verdict queue. If an entry file needs a read-only bind,
   name just its code directory in `sandbox.bind_read_only`.
3. Seal `claude-token` for `class:heal-agent` with `item17 seal`, then run `item17 install-class` with the manifest
   and the same site file. The bundle installs the journal policy before TEST. TEST checks the healer journal
   is readable, a Sas Mode journal is refused, and a made-up case gets a structured answer. It writes no state or
   verdict. After TEST passes, the class wakes on queued cases and on a 15-minute timer for deferred work.

To turn off case triage and get ordinary alerts again, remove the class with `item17 remove-class`, then move its
remaining case queue out of `/srv/queue` after reviewing it. The remove bundle keeps queue contents for inspection.
