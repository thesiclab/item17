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

## One agent per Kubernetes pod

Each pod runs Hermes and the Item 17 relay sidecar from the Item 17 plugin for Hermes (`adapter/`). The sidecar sends
the pod's projected service account token to the Item 17 computer. Item 17 asks the cluster (TokenReview) whether the
token is real, then checks it against your enrollment: the namespace, the service account and the service account's
UID. Hermes never sees the token. A pod can send only as its enrolled name.

To enroll workloads, as the operator of the cluster and of the Item 17 computer:

1. In the cluster, make a service account per agent and one reviewer that may create TokenReviews:

   ```sh
   kubectl -n agents create serviceaccount agent-alice
   kubectl -n agents create serviceaccount item17-reviewer
   kubectl create clusterrolebinding item17-reviewer --clusterrole=system:auth-delegator \
     --serviceaccount=agents:item17-reviewer
   kubectl -n agents get serviceaccount agent-alice -o jsonpath='{.metadata.uid}'   # the UID to enroll
   kubectl -n agents create token item17-reviewer --duration=8760h > reviewer       # copy to the Item 17 computer
   ```

   The cluster's issuer is `iss` in any pod's token; the API server's CA is the cluster's `ca.crt`.
2. On the Item 17 computer, put the reviewer token and the CA under `/etc/<prefix>/kubernetes/` (reviewer: mode 0640,
   group `<prefix>-mint`), make a TLS certificate for the relay's address (key readable by `<prefix>-workload-relay`),
   and add to `site.toml`:

   ```toml
   [kubernetes]
   api = "https://10.0.0.10:6443"
   issuer = "https://kubernetes.default.svc"
   audience = "item17-agent-mail"
   ca_file = "/etc/item17/kubernetes/ca.crt"
   reviewer_file = "/etc/item17/kubernetes/reviewer"
   listen = "10.0.0.5:18453"
   tls_cert = "/etc/item17/kubernetes/relay.crt"
   tls_key = "/etc/item17/kubernetes/relay.key"

   [kubernetes.workloads.alice]
   namespace = "agents"
   service_account = "agent-alice"
   uid = "0f6c5c2e-1d0b-4f5e-9a7e-3b1f2a9d8c11"
   ```

3. Start the relay: `sudo /usr/local/lib/item17-fw/tools/item17-agent-mail workloads`. It shows the plan, asks
   `Go ahead? [y/N]` and ends with a TEST.
4. In each pod, project a token with the same audience into the sidecar only, and point Hermes at the sidecar (see
   the plugin's `adapter/README.md`).

To add or remove a workload later, edit `[kubernetes.workloads]`; the mint and the gate read it on every request, so no restart is needed. A
service account that is deleted and made again gets a new UID and is refused until you enroll the new UID.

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
| A pod gets "Item 17 refused this workload" | The mint's log names why: not enrolled, service account replaced (enroll its new UID), wrong audience, expired, or TokenReview unavailable. |
| A message never arrives | Is the recipient's Hermes running? `sudo /usr/local/lib/trailcam-fw/tools/item17-agent-mail status` lists waiting messages. |

## Wire contract (plugin ↔ Item 17)

Callers use the normal door path: `POST /agent-mail/v1/<op>` with a JSON object through the Item 17 gate, with an
operator session pass, a job pass, or a pod workload pass. All rows are `free`. The mailbox listens on
`unix:/run/<prefix>-agent-mail/agw.sock`, reachable only by the gateway.

A pod's sidecar sends the same request over TLS to the workload relay (`[kubernetes] listen`) with
`Authorization: Bearer <projected token>` and no name of its own. The relay trades the token at the mint
(`{"op": "workload", "token"}` on the refresh socket, from the relay's own account only) for a pass of at most 60
seconds with `sub = <sub prefix>workload:<name>` and `req_wl = "workload"`, and forwards to the gate. The gate admits a
workload pass only from the relay's account and only while the name is still enrolled. Doors admit workloads with the
door user `workloads`; the `agent-mail` door does.

The relay carries GET, POST, PUT and DELETE to any door that admits workloads; the door's rows decide which of them
are allowed. The gate counts each workload by itself: 4 open calls and 60 requests a minute, and 64 and 6,000 for
agent mail. `max_connections` (at most 32) and `requests_per_minute` (at most 600) in `[kubernetes]` change the first
two for every workload; the gate reads them when it starts, so restart `<prefix>-gate` after a change. A door with `"api_mode": "anthropic_messages"` also gets the pod's `Anthropic-Version` and
`Anthropic-Beta` headers.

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
