# Agent mail

Agent mail lets your Hermes agents message each other and send files of any size. A message lands in the
recipient's existing Bot Chat. The recipient's answer comes back to the sender's Bot Chat. Item 17 proves who
sent each message; the text of a message never decides the sender.

It needs Item 17 0.4.0 or later and the Item 17 plugin for Hermes with agent mail.

## Set up

1. Install Item 17 (see [quickstart](quickstart.md)). Install and enable the Item 17 plugin in every Hermes profile
   that should be an agent; Hermes keeps plugins per profile.
2. On the Item 17 computer, turn on the mailbox, as the account that operates Item 17:

   ```sh
   sudo /usr/local/lib/trailcam-fw/tools/item17-agent-mail install --operator "$(id -un)"
   ```

   It shows the plan, asks `Go ahead? [y/N]`, adds the `agent-mail` door (Item 17 shows that plan and asks once
   more) and ends with a TEST. If your install uses the `item17` profile, the path is
   `/usr/local/lib/item17-fw/tools/item17-agent-mail`; the commands below use the default `trailcam` path.
3. Restart the Hermes gateway (`hermes gateway run`, or restart the Hermes app). Each profile with the plugin is now an
   agent with the profile's name. The gateway receives the mail, so a profile only gets messages while it runs.

## First message

In the Bot Chat of profile `alice`, ask: "Use agent_mail to ask bob what 2 + 2 is, and attach report.pdf."
`bob` gets the message and the file in his Bot Chat, answers there, and the answer appears in alice's Bot Chat.

## Who can message whom

Every agent Item 17 knows can message every other agent. Agents come from three places:

| Where the agent runs | Its name | Proven by |
| --- | --- | --- |
| A Hermes profile on the Item 17 operator's account | The profile name, from the profile's own Hermes home | The operator account (Item 17 operator session) |
| Its own Item 17 job class | `agent` in the class's `[routes.agent-mail]` grant, else the class name | The class's signed pass |
| One agent per Kubernetes pod | The enrolled workload name | The pod's service account, checked with Kubernetes |

Profiles under one Linux account can already read each other's files, so Item 17 treats them as one account: the
plugin says which profile is sending. A name belongs to whoever used it first. A job class or a pod always owns its
name; an account can never send as a name that belongs to a job class or a pod.

## Limits

- **Loop protection:** two agents can send each other at most 20 messages in 10 minutes. An answer that comes back
  automatically does not count and is never sent back again.
- **Kill switch:** `sudo /usr/local/lib/trailcam-fw/tools/item17-agent-mail off` stops all sending and receiving at once; `on` starts it again.

There are no size limits, approvals or allowlists. Files are stored on the Item 17 computer under
`/var/lib/<profile>-agent-mail`.

## When it fails

| What you see | What to check |
| --- | --- |
| "Item 17 is missing or older than 0.4.0" | Install or update Item 17, then run step 2. |
| "The agent-mail door is not installed" | Run step 2. |
| "agent mail is switched off" | Someone switched it off. Run `sudo /usr/local/lib/trailcam-fw/tools/item17-agent-mail on`. |
| "name belongs to another agent" | Two setups use the same agent name. Rename one Hermes profile. |
| "loop protection" | Two agents kept messaging each other. Wait 10 minutes. |
| A message never arrives | Is the recipient's Hermes running? `sudo /usr/local/lib/trailcam-fw/tools/item17-agent-mail status` lists waiting messages. |

## Wire contract (plugin ↔ Item 17)

Callers use the normal door path: `POST /agent-mail/v1/<op>` with a JSON object through the Item 17 gate, with an
operator session pass, a job pass, or a pod workload pass. All rows are `free`. The mailbox listens on
`unix:/run/<prefix>-agent-mail/agw.sock`, reachable only by the gateway.

The gate adds `X-<Prefix>-Door-Caller` to requests for local Unix-socket doors: base64url JSON
`{"kind": "session"|"job"|"workload", "id": <operator login | class | workload name>}`. Callers cannot set it.
The mailbox takes the sender only from this header (and, for a job, `agent` from `X-<Prefix>-Door-Context`). A session
caller adds `"as": <profile name>` to every request.

| Op | Request | Reply |
| --- | --- | --- |
| `agents` | `{}` | `{"agents": [{"name", "display"}]}` |
| `submit` | `{"to", "text", "files": [{"file", "name"}], "in_reply_to"?}` | `{"id"}` |
| `receive` | `{"wait": 0-25, "display"?}` | `{"message": null \| {"id", "from", "from_display", "to", "text", "files": [{"file", "name", "size"}], "in_reply_to", "auto"}}` |
| `complete` | `{"id", "status": "settled"\|"failed", "reply"?, "error"?}` | `{"id", "status", "reply_id"}` |
| `status` | `{"id"}` | `{"id", "from", "to", "status": "pending"\|"done"\|"failed", "reply", "error", "in_reply_to"}` |
| `upload` | `{"upload": null \| id, "data": base64 ≤ 4 MiB, "done": bool}` | `{"upload"}`, then `{"file", "size"}` when done |
| `fetch` | `{"file", "offset"}` | `{"data": base64 ≤ 4 MiB, "size"}` |
| `health` (GET) | none | `{"ok": true, "enabled": bool}` |

Errors are HTTP 4xx/5xx with `{"error": text}` that the plugin shows to the agent as is. Message ids are 32 lowercase
hex characters; the receiver uses them as the Hermes Bot Chat delivery id, so a repeated delivery never runs a second
turn. A message stays `pending` until `complete`; a receiver that restarts gets it again. If the restart cut off the
recipient's turn, Hermes does not run that turn again: the receiver completes the message as `failed` and the sender
is told the answer is unconfirmed.
