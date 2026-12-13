# The Slack Socket Mode door

A Slack bot job needs Slack's events. Socket Mode delivers them over a WebSocket to Slack's own hosts, which have no
published address list, so a job that held that socket would need open internet egress. This door holds the socket
instead, so the job keeps its private network.

```
job (chat-bot) --POST /slack-socket/connect--> gate --> agentgateway --> <prefix>-slack-socket --wss--> Slack
                                                                                 |
                                               /srv/queue/<queue>/slack-<event id>.json  <---+
```

## What it does

`<prefix>-slack-socket.service` (`adapt/slack_socket.py`) holds the Slack app's app-level token (`xapp-...`). On a
gated `connect` request it opens Slack's WebSocket, waits for Slack's hello and a pong, then reads.

- Every envelope is acknowledged, so Slack does not resend it.
- An Events API event whose type is listed in `[slack_socket] events` (default: `app_mention`) is first written to the
  class's queue as `slack-<event id>.json` (0640, by rename), with fixed fields only: type, user, channel, ts,
  thread_ts, text (cut at 40,000 characters), bot_id, subtype. A resend after a lost acknowledgement lands on the
  same file name.
- A file that cannot be written is not acknowledged, so Slack sends the event again.
- Everything else is acknowledged and dropped.
- On disconnect it closes the socket. A new `connect` request opens another.

## What it never does

- It runs no model and interprets nothing.
- It never posts to Slack. The job's Web API calls go through a gateway route of their own, where agentgateway attaches
  the bot token (a site package gateway route; this door does not provide one).
- It logs counts and envelope types only, never message text.
- It writes no core dump: the process is not dumpable and `LimitCORE=0`, so a crash never leaves the token on disk.
- It answers only connections from agentgateway's own uid (checked from the kernel's socket table) and only requests
  the gate marked with the receiving class. nft lets only agentgateway reach its port.

## Turn it on

In `site.toml`:

```toml
[ports]
slack_socket = 985               # the receiver's loopback port, held by its .socket unit

[slack_socket]
class = "chat-bot"               # the one class whose queue gets the events
events = ["app_mention"]         # Events API types written to the queue
```

Both keys go together: one without the other is a config error. Then:

1. Create a Slack app with Socket Mode on, subscribe it to the events you listed, and make an app-level token with
   `connections:write`.
2. Seal it for the receiver: `item17 seal app-token --for adapter:slack-socket` (it reads the value at a hidden prompt).
3. Give the class the route and a queue in its manifest:

   ```toml
   [io]
   consumes_queue = true

   [routes.slack-socket]
   ```

   Only the class named in `[slack_socket] class` may hold the route; it needs its own queue.
4. Run `install-core` again: it renders `<prefix>-slack-socket.service`, `.socket` and its user (a member of the
   queue's group), and the nft table that keeps the port for agentgateway.

The class calls `POST /slack-socket/connect` with `{}` (connect unless the reader runs) or `{"fresh": true}` (409
while the reader runs: a start check). It then reads its queue.

| Answer | Meaning |
| --- | --- |
| 200 `{"connected":true}` | the reader runs |
| 403 | the request is not from the receiving class |
| 409 | `fresh` asked, but the reader already runs |
| 502 | Slack did not answer, refused the token, or did not say hello in 10 seconds |
