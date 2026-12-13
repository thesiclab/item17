# The healer

A failed unit on a quiet host needs someone to notice it. The healer looks every 5 minutes, repairs a short fixed list
of things, and sends one alert for everything else. It runs no model and takes no input from any user.

## Turn it on

```toml
[heal]
enabled = true
daily = "07:05"          # the daily summary line, in the site zone
restart = []             # always-on units it may restart; empty = the framework's own services
scope = []               # more unit-name prefixes whose failures the heal agent looks at (example: ["crew"])
never = []               # unit patterns the healer and its agent never touch (example: ["i17-job-house-*"])
repos = []               # "owner/name" repositories a heal agent may open fix pull requests in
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

A heal agent turns failures into fixes instead of messages. The healer's side is built here; the agent is a job
class of its own (`heal-agent`). While the class's queue `/srv/queue/heal-agent` exists:

| Part | Who | Does |
| --- | --- | --- |
| case | `<prefix>-notify-fail@<unit>` at once; the scan after 60 s for anything it would have alerted | one file `/srv/queue/heal-agent/<case id>.json` (the id comes from unit + invocation: one failure, one case) with systemd's properties only |
| brain | job class `heal-agent` | reads the case and whatever its manifest grants (the unit's journal, the job's code), decides, and writes ONE verdict `/srv/queue/<prefix>-heal/<case>.json`: `rerun`, `clear`, `fixed` (with a pull request link in `[heal] repos`) or `escalate`, with one line of cause |
| hands | `<prefix>-heal` (`heal/hands.py`) | checks the verdict (owner `job-heal-agent`, the case id matches the unit and its run, the unit is still failed in that run) and does the one step it allows: rerun = reset-failed + start (a one-shot `<prefix>-job-*` or `<prefix>-export-*` only, else a clear), clear and fixed = reset-failed, escalate = nothing |

The scope (`heal/cases.py`): `<prefix>-*` services and the `[heal] scope` prefixes; never Sas Mode's units, the
healer, its agent, the reporters, the negative test, or `[heal] never`.

Bounds: a verdict is carried out once; at most 12 cases an hour (more are alerts as before); a unit that fails again
within an hour of a heal is escalated, whatever the verdict says; a case with no verdict after an hour becomes the old
alert (`healer-silent`). While a package or install run holds, a heal waits; an escalation does not.

Why the model has no systemd access: a job class has no system bus, so the agent never reaches systemd. The polkit
rule belongs to the hands, which run no model.
