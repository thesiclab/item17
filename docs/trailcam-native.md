# Trailcam native pipe

This is a fresh, empty profile, not `install-core`, a migration, or an approval or hardware authority. It installs the mint, gate, pinned standalone agentgateway, read-only credential status, and the client/bridge files. There are no job classes, routes, grants, plaintext provider credentials, or seals. A dedicated firewall table restricts the loopback gateway listener to the gate's Unix UID. The profile does not change the operator's groups, home, or egress. Do not run the full installer or its `install-class`, `seal`, `upgrade`, and `uninstall` commands against this profile.

## Install

Bring a reviewed public checkout and a locally staged agentgateway v1.7.0 linux-amd64 binary verified against [VENDOR.md](../VENDOR.md). Root must control the checkout, binary, and their parent directories; do not execute the installer from an operator-writable working tree. The install does not fetch anything. Prepare Linux amd64 with kernel 6.5+, cgroup v2, running systemd 255+, Python 3.11+ with `cryptography` and `jwt`, nftables, and normal systemd, iproute2 and account tools. Use an existing non-root login with a non-root primary group. The host must have non-delegated service IDs available and no competing site-specific unit overrides.

From a root terminal whose current directory is the verified checkout, replacing `operator` and the binary path:

```sh
tools/item17-native install --operator operator --gateway /root/stage/agentgateway-linux-amd64
```

Review the printed plan and answer `y` to proceed; everything else declines. The installer refuses existing paths, units, users, and competing listeners rather than adopting them. TEST verifies the empty policy, status, and running pipe, including a denied direct gateway connection. `--simulate --root DIR` uses an existing private scratch directory instead of the system. It still checks the binary digest and asks for confirmation, but does not run systemd, nftables, or account changes.

To customize the initial approval tiers, add `--site /root/stage/site.toml` to the install command. The installer
uses only `[tiers] answers` from that file and still writes the stock Trailcam site configuration. See
[site approval settings](site-approval-settings.md#initial-tier-list) for the file format and trust requirements.

The profile owns `/etc/trailcam`, `/usr/local/lib/trailcam-fw`, and root-only `/usr/local/lib/trailcam-native-install` for undo records. `trailcam-nft.service` loads only its own table in one atomic transaction. It is ordered after `nftables.service`; a systemd reload or restart reapplies the native table. A host-wide flush and this reapplication are separate transactions. If an administrator runs `nft flush ruleset` outside systemd, **restart `trailcam-nft.service`** before relying on the pipe. For planned manual firewall changes, stop the pipe first. The installer does not edit the host firewall configuration.

The credential indicator is available to the operator's primary group. Trailcam shows **Credentials locked**
unless there is a valid, unexpired Sas lease, in which case it shows the remaining time. The provider reads
the root-published lease at `/srv/pub/trailcam-mode/status.json`; Sas Mode itself is installed separately.
Native uninstall removes the indicator, not the lease.

## Secret sweep

When the install has passed, it asks to run the secret sweep: keys your user can read, group by group, each with one
question and a recommended action (door, delete, redact, allowlist, skip); values are never shown. Answer `later`
to run it another time with `tools/item17-native sweep` from the installed tool (Trailcam: `trailcam item17
sweep`); Trailcam reminds you until it has run once. See [key-sweep.md](key-sweep.md#the-sweep-with-you-at-install).

## First service: Telegram notifier

1. Prepare a dedicated Telegram bot and add it only to the receiving chat, with permission to post there. Get the numeric chat ID and, for a forum, the numeric thread ID. Omit `--topic` for an ordinary chat; this binds the default/no-thread destination. Use a dedicated unused numeric UID in 20000–29999. The bot token must not be in the checkout, shell history, environment, or arguments.
2. Prepare systemd's host credential key as a separate host prerequisite. If `/var/lib/systemd/credential.secret` does not already exist, review the host-wide change before having root run `systemd-creds setup`. This key is not owned or removed by the profile. Host-only sealing is not TPM binding and does not protect against root or theft of the host key alongside the seal.
   Enrollment also checks that the host's crash collector respects service core-dump limits and that the class UID is not delegated by a subordinate-ID provider. It does not change either system policy.
3. In a root terminal, use the **installed root-owned tool**, substituting the login used for installation and your destination:

   ```sh
   cd /usr/local/lib/trailcam-fw
   tools/item17-native enroll-telegram --operator operator --uid 20042 --chat "$CHAT_ID" --topic "$TOPIC_ID"
   ```

   Check the plan, answer `y`, and enter the bot token at the hidden prompt. The offline TEST checks local services and verifies that the installed grant accepts this UID and destination and rejects another. It sends nothing and does not validate the token with Telegram. To deliberately send `test ready` to the selected chat, start `trailcam-job-trailcam-notifier.service` from an administrative terminal. No timer is enabled. Do not grant the operator write access to the unit, manifest, or program.

The class's installed manifest is the grant row. The mint issues a five-minute pass to the systemd executor for that class; the in-unit Unix bridge attaches it to the request. The gate verifies the signature, issuer, audience, expiry, kernel UID, unit, operation, and exact signed destination against the row. The request body cannot override the destination or add a document, reaction, or reply. Agentgateway matches only the scoped `sendMessage` route and loads the sealed token; the socket-activated Telegram shim converts the injected credential header into the Bot API URL. The class has no IP sockets or direct Telegram egress. It does not receive the bot token.

## Doors

Doors let the operator's session use an HTTP service without holding its key. Add, remove and check them with
`tools/item17-native door add|remove|doctor` and `seal NAME --for HOST --test PATH`, as root from the installed tool
(`/usr/local/lib/trailcam-fw`); see [doors.md](doors.md). A door needs the tier list, so install the approval service
first.

## Approval page

The install stages the approval page (`trailcam-approve-web.service`, its account and its certificate timer) but does
not start it. Set `[approve] rp_id` and `listen` in the installed `site.toml`, and optionally set `operator_devices`.
See [site approval settings](site-approval-settings.md). With `trailcam-approve.service` running, turn the page on
as root from the installed tool:

```sh
tools/item17-native approve-page setup --operator operator
```

It sets `[approve] web_user`, installs the listener on the configured `listen`:443, restarts the approval service,
gets the certificate with `[approve] cert_tool` (or uses the pair installed by hand in `/etc/trailcam/approve/tls`
when `cert_tool = ""`) and starts the listener.
Its TEST asks `https://<rp_id>/healthz` over TLS on `listen`. Its undo turns the page off and restores `site.toml`.
Phone alerts (Web Push) need the full install: a native grant never holds a raw credential, so the push class
cannot run here; laptops get phone approvals later through Trailcam's phone relay. The away reminder still alerts.

## Seal a key

In a root terminal, from the installed root-owned tool:

```sh
cd /usr/local/lib/trailcam-fw
tools/item17-native seal example-token --operator operator
```

Check the plan, answer `y`, and enter the value at the hidden prompt. The key is never shown or written unsealed.
Agentgateway loads the seal from `/etc/credstore.encrypted/trailcam-agw/` (directory root 0700, file root 0600).
TEST checks that the seal opens in a throwaway unit without reading it and verifies gateway isolation.
The result says `sealed to the TPM` with a working TPM, or `sealed with the host key (trial mode, weaker: a copy of this disk can open it)` without one.

A standalone seal does not create a route. Use `seal NAME --for HOST --test PATH` above to create a door instead.
Standalone seals cannot share the gateway with doors or Telegram enrollment. To switch, undo the standalone seals
or remove the existing doors and enrollment first. Save the printed undo paths and run them newest first; undo
restores the previous sealed file (or removes the new one) and clears the standalone credential drop-in when empty.

## Remove

Run the exact `undo-native-enroll-telegram-…sh` path printed by enrollment, as root from a terminal, and confirm the plan. It withdraws the grant, stops its units, removes the seal and account, and checks that the empty pipe answers. Revoke the bot token with Telegram if it is no longer needed. Then use `trailcam item17 uninstall` as the original user, or from the verified checkout as root:

```sh
tools/item17-native uninstall --operator operator
```

Uninstall refuses if a class, door or seal remains. Remove each door and undo any standalone seals first.
It keeps a root-only undo snapshot of the empty pipe including its mint key; retain it for rollback, or dispose of
it using your retention policy once rollback is no longer needed. Use the printed uninstall undo path for restoration.
Do not run historical undo scripts against a new installation.

## Dispatch to a named Hermes role

Use a root-installed Hermes runtime with the native `gateway attach` session protocol and websockets 15.
Set `[gateway].ollama_port` to a loopback Ollama listener with cloud disabled. Generate each role separately
with `newjob CLASS --kind agent --engine hermes --skeleton`, set the named profile and exact model grant,
and name the unprivileged Trailcam user in `dispatch_users`. Stage a credential-free profile copy in that
job's private state (`home/.hermes/profiles/ROLE`); leave original homes in place. Use the normal Item 17 class
installation and TEST flow. Do not enable Hermes Webapp ingress for these jobs.

Trailcam can invoke the local client with the installed Hermes Python, as the dispatch user, without sudo:

```sh
HERMES_PYTHON -I FRAMEWORK/tools/hermes_dispatch.py PREFIX CLASS ROLE \
  --create REQUEST_ID --submission SUBMISSION_ID < prompt.txt
HERMES_PYTHON -I FRAMEWORK/tools/hermes_dispatch.py PREFIX CLASS ROLE \
  --session SESSION_ID --admission ADMISSION_ID
```

The first command emits the session and durable admission as JSON lines, not completion. Add `--wait` to
also wait for settlement, or use the second command from a fresh client. Retain both stable request IDs if
an acknowledgment is lost; replay only the same request and prompt. A timeout is not cancellation.

Stock Arthur Desktop's saved Remote Machine connections require Hermes Webapp operator authentication,
not a scoped Unix capability. They cannot safely connect to this endpoint. Desktop needs a session-only
connection type that authenticates to a role-bound adapter and uses only create, resume, submit and receipt;
do not provide an operator token or expose the upstream Webapp to work around this.

## Release

Trailcam downloads `item17-native.tar` from the release `native-<full commit ID>` and checks it against the revision and SHA-256 in its `item17-release.json`. To publish one, push a tag of that name on the reviewed `main` commit: `git tag native-$(git rev-parse HEAD) && git push origin native-$(git rev-parse HEAD)`. The `Release native` workflow makes the archive with `git archive --format=tar --prefix=framework/`, publishes it, downloads it from the public release URL and checks its SHA-256. The release notes carry the revision and SHA-256 to pin in Trailcam.

## Offline tests

```sh
python3 -m unittest -v tests.test_native tests.test_gate tests.test_mint tests.test_bridge tests.test_client tests.test_adapt tests.test_agentgateway_gen tests.test_negtest
```

The native tests use a temporary root. With the binary from [VENDOR.md](../VENDOR.md) already staged under `vendor/agentgateway-v1.7.0`, the Telegram test checks a pass issued by mint, authorization by gate, injection by the actual pinned gateway, and delivery to a loopback stub. No download or live Telegram credential is needed.
