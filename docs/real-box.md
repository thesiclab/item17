# How a real box looks

One deployment, in counts, with every name left out. It is the box the framework was built on: an always-on agent
whose interactive session and every scheduled job used to run as one user with sudo.

## Before

- One user ran the interactive session and every job: about 50 user units (timers, path units, services) plus a few
  long-running bots. That user had passwordless sudo and the docker group.
- The jobs read outside text every day: web pages, feeds, mail, chat, pull requests, transcripts.
- Every guard (settings, hooks) was a file that user could write.

## After

| What | Count |
| --- | --- |
| Manifests (job classes plus the daily chain probe) | 24 |
| Job users | 24 |
| Old units of the operator removed at the close (copies kept for the undo) | 51 |
| Classes on a timer or trigger / always on (`[service]`) | 20 / 4 |
| Classes with the `telegram` route / `fetch` / `anthropic` (Claude) / `mcp` | 15 / 10 / 10 / 3 |
| Grants of site adapter routes (read-only logins to a router, a cluster, a monitoring and an automation server; one router write adapter) | 11 |
| Grants of site gateway routes (from the private site package) | 6 |
| Classes that publish to the operator | 14 |
| Classes with a raw credential (mostly the Claude classes' own tokens) | 13 |
| Fixed forwarders / ingress listeners | 2 / 2 |
| Classes without a private network (the backup) | 1 |

Still under the operator after the first pass: the interactive session and about fifteen small glue units (the
exports the operator made for the classes, a request runner, housekeeping, a scheduler). A second pass moved them:

- the exports to system units of one service user that reads only the paths each unit binds;
- the request runner to a job class of its own, which took over the operator's queue;
- housekeeping into the session itself, so it runs only when someone is there.

After it the operator's user manager holds only the distribution's plumbing, `newjob --check` refuses any other
operator unit, and the egress lock refuses network sockets from the operator's unit cgroups.

## The order it was installed in

1. **Measure**: an inventory of every unit, and a week of a vault wrapper that logged caller and item name (never a
   value).
2. **Foundations**: service users, the mint, the gate, agentgateway, the nft rules, the negative test as sign-off.
3. **Backup** as a class, first, so everything after it was covered.
4. **A pilot**: one small fetch-and-notify job, TEST against the old job's last run, cutover, undo kept.
5. **Operations jobs**, with the login adapters.
6. **Claude jobs**, each with its own token.
7. **Long-running services** (bots, an ingress, forwarders).
8. **The hard ones**: a job with several third-party API keys, a private reading job (its host list kept out of
   the world-readable manifest).
9. **The close**: the old units removed, the secret guard to enforce, the nightly check on.
10. **The second pass** (above), then the strict check and the egress lock.

First install to close took about a day and a half; the second pass took another day. Every step had a TEST and a written undo; one undo was used
(a gateway start that timed out on credential decrypt time).
