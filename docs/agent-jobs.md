# Agent jobs

An agent job runs headless Claude or Codex on a normal Item 17 timer. It has its own class user and starts with a
fresh home and working folder on every run. You supply a brief instead of writing a job script. The runner publishes
Markdown and can send a short summary through the class's Telegram route.

## Manifest

Use the site Python and framework path in `command = ["/usr/bin/python3", "-I", "/usr/local/lib/i17-fw/tools/agent_job.py"]`.
Use the same command with `"--test"` appended in `helpers.test`. Set a normal `[schedule]` and `io.publishes = true`.
An agent job is a one-shot, not a `[service]`, and cannot have `schedule.queue_trigger`, `stop_post`, or `after_run`.

| `[agent]` key | Value |
| --- | --- |
| `engine` | Required: `"claude"` or `"codex"`. Claude needs `[routes.anthropic]`, its own sealed `claude-token`, and the usual `MemoryDenyWriteExecute` opt-out with a reason. Codex needs a site-provided `[routes.openai]` gateway route and no `[routes.anthropic]`; the site supplies `codex.bin` in `site.toml` (default `/usr/local/lib/<prefix>-codex/current/codex`). |
| `brief` | Required: absolute, normalized path to a UTF-8 file of at most 64 KiB. Put it under the framework tree, under `/usr/local`, or in a `sandbox.bind_read_only` path. The operator's home requires a read-only bind. |
| `time_limit_sec` | Required: integer, at least 60 and at least 120 seconds below `sandbox.runtime_max_sec`. |
| `model` | Optional: 1–64 letters, digits, or `. _ : -`. Omit it or leave it empty to use the engine default. The chosen model must also be allowed by the route. |
| `notify` | Optional, default `false`. Set it to `true` with `[routes.telegram]` to send the final message. Use a route that allows `sendMessage` and the expected text. |

The class sandbox decides what the engine can read, write, and execute; the gate decides which network requests can
leave the class. Grant only the files and routes the job needs: the brief is not a security boundary.

## What a run does

1. The runner reads the brief and appends instructions to write `./REPORT.md`, keep the final message to 3000
   characters, and use the class gateway for every network call.
2. At the time limit it sends TERM to the engine's process group and KILL ten seconds later. The run is marked `timeout`.
3. The runner publishes a regular `REPORT.md` of at most 1 MiB if the engine wrote one. Otherwise it publishes the
   status and final text. Both `/srv/pub/<class>/YYYY-MM-DD-HHMM.md` (UTC) and `latest.md` are replaced atomically,
   mode `0640`, with a header naming the class, engine, start time, duration, and status. The private run folder is
   deleted when the runner finishes.
4. With notifications enabled, the runner sends up to 3500 characters of the final text. On failure or timeout it
   sends the class, status, elapsed minutes and report path instead. A Telegram error does not remove the report.
5. Exit `0` means success; exit `1` marks the unit failed and triggers the normal operator alert. `--test` checks
   the brief and binary, then asks the model for `OK` with tools disabled and a 120-second limit. It prints one
   result line, publishes nothing and does not send Telegram messages.

## Worked example: a weekly disk-use review

The [example manifest](../examples/classes/agent-weekly/job.toml) runs Mondays at 08:00. Its
[brief](../examples/classes/agent-weekly/brief.md) reads a disk-use snapshot and reports paths at or above 85%.
The commands below seed a fake snapshot for the first run; replace it with your own read-only input for later runs.
Allow `claude-token` in `[credentials] raw` in `site.toml`, and install Claude Code at the site's `claude.bin`
path. To use the example directly, [render it](site-settings.md#render-an-example). If you edit `site.toml`,
[reinstall the core](quickstart.md#4-install-the-core) before building the class.

Set `site_file` to the path to your installed `site.toml`. From the checkout, use `newjob` to allocate a free UID
and write the template (it stops after writing the file):

```sh
ITEM17_SITE="$site_file" python3 -I manifest/newjob.py agent-weekly --skeleton --kind agent
sudo install -d -m 0755 /srv/jobs/agent-weekly
sudo install -m 0644 examples/classes/agent-weekly/brief.md /srv/jobs/agent-weekly/brief.md
printf '%s\n' '# Disk use, 2026-01-05' '- /srv: 88%' '- /var/lib: 42%' | sudo tee /srv/jobs/agent-weekly/disk-use.md >/dev/null
sudo chmod 0644 /srv/jobs/agent-weekly/disk-use.md
```

Keep the allocated UID in `jobs/agent-weekly/job.toml`. Use the linked manifest to fill in the brief path,
read-only binds and `[io]` entries. To receive the Telegram summary, configure `agent-weekly` in
`[telegram.targets]` in `site.toml` and reference it with `target` in `[routes.telegram]`. Seal and load
`telegram-bot-token` for the gateway, make sure the bot can post there, then set `notify = true`.
Otherwise leave `notify = false` and omit the route.

Seal the class's own Claude setup token, supplying the value on stdin, then build and review the class bundle:

```sh
sudo tools/item17 seal claude-token --for class:agent-weekly --site "$site_file" --run
ITEM17_SITE="$site_file" python3 -I manifest/newjob.py agent-weekly
```

Run the `sudo bash .../apply-agent-weekly.sh` command printed by `newjob`. The apply script runs the TEST helper
before enabling the timer. You can also start the class once with `sudo tools/item17 run agent-weekly --site "$site_file"`.
Look for the dated report and `latest.md` in `/srv/pub/agent-weekly/` and, if enabled, the short summary in the
configured Telegram topic. The example grants the `operator` account read access to that pub folder;
change `pub_readers` to match your site.
