# Approvals: a touch before a risky action

An agent with keys sealed away still needs to do real work. The approval core lets it ask, and lets the person at
the machine answer with a touch: a YubiKey, a phone passkey, or (when every key is lost) the 24-word recovery
phrase. Nothing here trusts the agent's words: every approval is a signed record that the root executor verifies
again before it changes anything.

## Three tiers

Every action a door or the session hook can take has a row in the tier list (`tiers.json`):

- **Free**: runs, no touch.
- **Window**: needs an open approval window. One touch opens it for 8 hours; Lock up closes it with no touch.
- **Touch**: needs a touch each time, even with the window open.

Loosening a row takes a touch; tightening is free. Both are logged in the row's history. Fixed rows (the approval
system's own actions) stay Touch for good. Cancelling a waiting request needs no key: it only removes power.

`common/tiers.py` is the file format and its pure edits; `common/tiers_decide.py` decides one call (the strictest
row it matches wins; a row that is not in the list counts as Touch) and whether a grant covers exactly one call.

The laptop policy is `templates/approve/tiers-catalog.json` with `tiers-answers.json`: the door rows (GitHub reads
Free; issue, comment, pull request and push Touch; merge Touch and fixed), the generic routes (reads Free, writes
Touch; a preset may mark an AI completion call as a read), lending a key (Touch), Sas Mode on (Touch, fixed), and
the session hook's rows. `tools/tiers-seed --catalog ... --answers ... --out tiers.json` builds the list once; it never
overwrites one.

See [Sas Mode on the laptop](sas-mode.md) for the separate one-hour root approval.

## The record and the envelope

A request becomes a record (canonical JSON, `common/approve_canon.py`):

```
{"v":2,"kind","request","host","target_credential","subject","issued","not_after","nonce","rp_id","origin"}
```

- `kind`: `touch` (one parked action), `window-open`, `tier-change` (loosen one row), `key-add`, `key-remove`.
- a `touch` subject names every row the call matched (`actions`), the row its grant names (`action`, one of them),
  the argument hash, the door and the summary.
- `request`: `q<UTC yyyymmddHHMMSS>-<8 hex>`; the 8 hex name the subject (or, for `key-remove`, the key).
- `host`: the site's host label; `rp_id` and `origin`: the WebAuthn relying party.
- A record lives at most 300 seconds and carries a fresh 16-byte nonce.

A key signs `SHA-256("item17-approve/v2\n" + canonical(record))`. One touch may approve several waiting `touch`
and `window-open` items: it signs `SHA-256("item17-approve-batch/v1\n" + challenge_1 + ... + challenge_n)`, and
each member is still its own envelope, nonce and commit. A `touch` that matched a fixed row, or a row not in the
tier list, never joins a batch.

The envelope the executor receives: `{"v":2,"record","proof"}` (plus `new_key` for `key-add`), where the proof is
a WebAuthn assertion, a desk assertion with the touch service's co-signature, or the recovery phrase.

## What the verifier checks (`common/approve_verify.py`)

Two phases, so a replay changes nothing. `verify()` has no side effects: record shape and life, the WebAuthn
assertion (W3C Web Authentication Level 3, section 7.2; ES256 and Ed25519 only, user verification required, the
origin and relying party exact, no cross-origin or framing), the enrolled key and its backup flag, the signature
(openssl, file arguments only), and the kind's own checks (a tier change only loosens and never a fixed row; a key
never approves its own removal). `commit()` runs inside the one state lock: expiry and revocation again, the nonce,
the signature counter (a counter that does not move forward is a clone signal), then the nonce and counter are
written and fsynced before anything acts. Any doubt refuses.

A desk proof (`common/approve_desk.py`) contains both a presence-only YubiKey signature and the desk touch service's
Ed25519 co-signature. The executor requires both.

## Keys and the recovery phrase

`common/approve_enroll.py` checks a new key's registration answer (WebAuthn `none` attestation, or the raw answer
of `fido2-cred` for a desk YubiKey), keeps the enrolled key list (`approvers.json`, root 0644) and owns the recovery
phrase (`master.json`, root 0600: an scrypt hash, never the words). Five wrong tries in an hour lock the phrase for an
hour. The phrase is for enrolment only: the executor accepts it for a `key-add` (enrolling a key when yours is lost)
and refuses it for every other kind. A used phrase is spent: enrolling with it once means making a new one.

`tools/approve-master-set` makes the phrase: it shows 24 words from the EFF large word list once ("Write these 24
words down. They let you enrol a new key if you lose yours."), clears the screen, asks four of them back, saves the
old hash as its undo and installs and tests the new one. Run it as root at the terminal; it refuses without one.

Site values: `[approve]` in `site.toml` (`rp_id`, the window, grant and request lives, the door and signer users,
`tiers`: the tier list's path, default `/etc/<prefix>/approve/tiers.json`);
files under `/etc/<prefix>/approve/` and `/var/lib/<prefix>-approve/`.

## The executor

`adapt/approve_exec.py` is the only code that writes the tier list, the window and grants, and only after a verified
proof (`adapt/approve_gate_exec.py` holds its verbs). It runs inside the root approval service and is called in the
same process:

- `gate`: one envelope. A `touch` writes a single-use grant for exactly that action and argument hash (it lives at most
  `grant_life_s`); a `window-open` writes `window.json` for `window_s`; a `tier-change` loosens one row; a `key-add`
  or `key-remove` changes the enrolled keys.
- `lock_up`: no proof. Writes `lockup.json` before it closes the window, and from then on refuses every approval
  signed or granted at or before that second; only then, with the state lock released, it turns Sas Mode off (through
  `adapt/approve_operator_wire.py`; nothing to do when Sas Mode is not installed) and reports that result on its own.
- `tier_tighten`: no proof; one row gets stricter. `grant_use`: a door spends its grant once. `gate_state`: the window,
  the recovery phrase's status and the live grants; an expired window, or one opened at or before the last lock up, is
  closed here.

Gate state is in `/var/lib/<prefix>-approve/gate` (root 0755, files root 0644) so doors and the session hook can read
it; the verifier's own state is in `/var/lib/<prefix>-approve/exec` (root 0700).

## The approval service and its socket

`adapt/approve_gate.py` is the approval service: root, on the machine where the agent runs, outside the agent's
process (`templates/approve/@PREFIX@-approve.service`). It keeps the waiting requests (`state.json`, root 0600), makes
the record a key signs, hands each proof to the executor and answers the doors. It opens no network port: everything
goes through one Unix socket, `/run/<prefix>-approve/approve.sock` (0666 in a root 0755 folder), and the kernel names
each caller (SO_PEERCRED). The caller's user decides what it may ask:

| Caller | Line | Ops |
| --- | --- | --- |
| a door user (`[approve] door_users`) | `{"v":1,"op":...}` (`common/door.py`) | `park`, `status`, `use`, `cancel` (its own requests only) |
| the operator (`[operator] user`) and root | `{"v":1,"op":...,"body":{...}}` | `reviews`, `pending`, `state`, `status`, `approvers`, `tiers`, `window/begin`, `tier/begin`, `lock_up`, `cancel`, `cancel/all` |
| root and `[approve] signer_users` | the same | also `begin`, `finish`, `finish_batch`, `desk_queue`, `connector/sync` |
| the approval page's service (`[approve] web_user`) | the same | `reviews`, `pending`, `state`, `status`, `approvers`, `tiers`, `window/begin`, `tier/begin`, `tier/status`, `lock_up`, `cancel`, `cancel/all`, `begin`, `finish`, `finish_batch`, `deny`, `key/add/start`, `key/add/attest`, `key/remove/begin`, `push/*`, `connector/poll`, `connector/answer`; never a desk proof |

A door parks a call with its rows and the SHA-256 of its exact arguments; the service decides the tier itself
(`common/tiers_decide.py`) and answers `run`, or `park` with a request id. After a touch the executor writes a grant
for exactly that call; the door's `use` spends it once, through the executor. `reviews` are the cards the operator's
terminal shows: who asks (the door's user name, from the kernel), the rows and the door's own first summary line,
never the model's words. A secret-shaped summary line becomes `[redacted]` before it is stored, listed or signed (the
exact arguments stay bound by their hash). A call parked only for a closed window waits on the window-open request
(its `link`); it gets no touch of its own. While the window is open no window-open request is queued. `finish` takes
a key's proof only: the recovery phrase never travels over the socket. `cancel` needs no key; an approval already
being delivered wins over it.

**Signed Deny.** On the approval page a request can be denied with a phone passkey or a security key (never the
desk key): `deny {"request","assertion"}` signs `SHA-256("item17-deny/v1\n" + canonical(record))` over the live
begun record, so an approval assertion is never a Deny and a Deny is never an approval. A denied parked call ends
`refused` with result `operator_denied`, and the same call (the door user, the door, the argument hash and the
matched rows) stays refused for the rest of that request's life: a re-park answers
`{"verdict":"refused","reason":"operator_denied"}` even when its row has since moved to Window or Free, the window
is open, or the summary text differs; `status` answers `refused` and `use` is refused. Only the request's expiry
lifts it. Nothing goes to the executor: a Deny only removes power.

Cards are built from recorded facts. A summary line of the form `METHOD /path` is shown with every name in the
path masked (`/repos/*/*/pulls/*/merge`): owners, repositories, organisations, users, numbers and commit ids never
reach a card; the signed record keeps the full line.

A peer the service gives no role is closed at accept, before any worker reads from it; at most 16 connections are
served at once, and each request line must arrive within 10 seconds.

Every answer is one canonical JSON line; a refusal is `{"v":1,"ok":false,"reason":...}`.

The native installer stages the approval service and tier list. Set `[approve] rp_id` in `site.toml` and enable
`<prefix>-approve.service` to run it.

`tools/approve-enroll --desk LABEL` enrols a YubiKey plugged into the machine: one touch creates the key, a second
proves it before it is written to the enrolled list, and the TEST asks the service which keys it sees. `--list`, `--remove LABEL` and `--remove-all` (the last
key goes only with the recovery phrase) complete it.

## Desk touch

Read the approval card in Trailcam (or the circle) before touching the plugged-in YubiKey. There is no PIN prompt:
`fido2-assert` checks presence only. Not what you asked for? Cancel (Ctrl+Alt+X), don't touch.

The touch service (`adapt/approve_touch.py`, user `<prefix>-approve-touch`) asks the approval service once a second
for the circle's queue (`desk_queue`, signer role): every live request, oldest first, each with a text the service
composes from the request's recorded facts. The closed window's waiting Window items fold into ONE entry "Open the
8-hour window: <first item> (+k more)"; with the window open they run by themselves and are left out.

- **The circle file.** The service writes `/srv/pub/<prefix>-approve/indicator.json` (0644, by rename):
  `{"v":1,"state":"red"|"green"|"grey","text","more","request","since","window_until","touch":"desk"|"page","at",
  "waiting":[request ids]}`. Red: something waits for a touch (the oldest is shown; "One touch approves N: ..." when
  a batch waits). Green: nothing waits. Grey: the approval service does not answer. `at` is rewritten at least every
  10 s: a status light or kiosk shows grey when it is older than 60 s, and never green on a missing file.
  `touch` says whether a desk key is plugged in (`desk`) or the page has to approve (`page`).
- **One touch for a batch.** When the oldest entry is batchable (a window-open, or a parked Touch action whose matched
  rows all exist and none is fixed), one touch approves every batchable entry shown, at most 20: each record is
  begun, the key signs the batch challenge once, and `finish_batch` relays the one desk proof. An item that arrives
  later waits for the next touch. Anything else (a fixed or unknown row, a tier change, a key change, Sas On) gets a
  touch of its own first. If one member was cancelled while the key waited, the whole batch is refused and asked again.
- An empty queue never arms the key. A key timeout asks again for the same record; a record is begun again only near
  its end, so a phone ceremony on the page is not cut short. When the page took the record (`record_replaced`) the
  desk leaves that request to the page for 120 s.
- **Away reminder.** When the oldest entry has waited `[approve] away_reminder_s` (default 900; 0 = off) with no
  touch, the approval service sends ONE alert per red spell (kind `approve-away`, accepted from root only): when it
  started waiting, how many more wait, and a link `https://<rp_id>/r/<id>`. The request's own words never leave the
  machine. A failed send is tried again at the next tick.

The native installer stages the service and udev rule but does not activate them. To set up desk touch, run the
following as root after setting `[approve] rp_id` and starting the approval service. Use the site's prefix (`trailcam`
in a native install) and keep `<prefix>-approve-touch` in `[approve] signer_users`. Restart the approval service
after changing `site.toml`. With `fido2-tools` installed, run `python3 -IB tools/approve-enroll --desk LABEL` from
the installed framework tree. Then, substituting `PREFIX`:

```sh
install -d -m 0700 /etc/PREFIX/approve/desk
(umask 077; openssl genpkey -algorithm ED25519 -out /etc/PREFIX/approve/desk/key.pem)
openssl pkey -in /etc/PREFIX/approve/desk/key.pem -pubout -out /etc/PREFIX/approve/desk.pub
udevadm control --reload-rules
systemctl enable --now PREFIX-approve-touch.service
```

Generate the pair only once. The unit receives the private key via systemd credentials; the root approval service
reads `desk.pub`. Before native uninstall, disable and stop both approval services so their state can be saved.
Unplug and replug the key after setup or removal so the new device permissions apply.

### The YubiKey connector

When the agent runs on this host over SSH, the enrolled desk YubiKey can stay plugged into the operator's own
computer. A tap-only connector there (`connector/trailcam_connector.py`, a systemd user service; Trailcam installs it)
polls the approval page every 2 s (`/api/connector/poll`, from an `[approve] operator_devices` address only) and
says whether a key is plugged in. When the circle is red, the touch service offers it one job: the SHA-256 of the
client data it built and the enrolled credential ids. The key signs with presence only (`fido2-assert -G -t
up=true`, the same call as here), the connector returns the raw assertion (`/api/connector/answer`), and the touch
service checks it against the enrolled key before it co-signs. The executor sees the same desk proof as a touch on
this host. A key at the connector goes first; one plugged in here still works.

Each connector call is signed with the connector's own Ed25519 key. It authenticates the relay only: its holder can
say a key is there when it is not, or drop a touch, never approve. Enrol it once, as root, with the line
`trailcam_connector.py --keygen` printed on that computer, after comparing the fingerprints:

```sh
python3 -I /usr/local/lib/PREFIX-fw/adapt/approve_connector.py --enrol trailcam-connector-v1 NAME KEY
python3 -I /usr/local/lib/PREFIX-fw/adapt/approve_connector.py --remove NAME      # the undo
```

It writes `/etc/PREFIX/approve/connectors.json` (root 0644, at most 4 connectors) and keeps the previous file beside
it. The relay holds the offer and its answer in memory only.

## The approval page

A phone passkey or security key approves on the approval page: `adapt/approve_web.py`, its own user
(`[approve] web_user`), HTTPS on the site's private address (`[approve] listen`, port 443, with `rp_id` as its host
name), installable as an app (manifest, service worker, icons). It relays each `/api/*` call as one line to the approval
socket's `web` role and verifies nothing itself: the service and the root executor check every assertion, and the page
script checks that what it shows hashes to the signed record before it offers the button. Every POST needs the page's
own Origin and `application/json`; the Host must be `rp_id` exactly (else 421). The page adds the approvers list to a
begun record from the root-owned approvers file, never from the service's answer.

- **Home page** (`/`): what waits (Approve, Deny, cancel), the window, Lock up, the tier list (loosen with a touch,
  tighten free), the keys (add a passkey, remove one; another key approves), phone alerts.
- **A request** (`/r/<id>`): the signed record, then the fingerprint. A `#deny` link opens it as a Deny, without the
  approve controls. If the service does not answer after a signature, the page says nothing was approved or denied
  yet and asks for a reload; it never stays on "Verifying".
- **Batch** (`/b#<ids>`): one fingerprint for several waiting items (the batch challenge), as the desk does.
- **Cancel** from the page only from an operator device: an address listed in `[approve] operator_devices` (name ->
  private IPv4: RFC 1918 or 100.64.0.0/10), never the page's own `listen` address, which every local process shares.
  A malformed list refuses every page cancel. The operator's terminal cancels through the socket instead.
- **The certificate**: `tools/approve-cert` (`<prefix>-approve-cert.timer`, weekly) runs `[approve] cert_tool cert`
  (default `/usr/bin/tailscale`: a tailnet name gets its certificate from `tailscale cert`) for `rp_id`, checks the new
  pair (names `rp_id`, valid now, the key matches), moves it into `/etc/<prefix>/approve/tls/` and restarts the page.
  It alerts when fewer than 14 days remain. With `cert_tool = ""` install `cert.pem` and `key.pem` there by hand.

Setup, as root, after the approval service runs (substitute `PREFIX`; the templates render once `[approve] listen` is
set): install `sysusers-PREFIX-approve-web.conf` to `/etc/sysusers.d/` and run `systemd-sysusers`; set
`[approve] web_user = "PREFIX-approve-web"`, `listen`, `operator_devices` and restart the approval service; install the
web and cert units, run `tools/approve-cert` once, then `systemctl enable --now PREFIX-approve-web.socket
PREFIX-approve-cert.timer`. Enrol the first phone key with `tools/approve-enroll LABEL`: it opens a one-time link
`https://<rp_id>/e/<token>`, the phone creates the passkey there, and you type the 8-hex fingerprint the page shows.
On Android, open the page in Chrome and choose Install app.
In a native install, `tools/item17-native approve-page setup` runs the setup steps above
([trailcam-native.md](trailcam-native.md#approval-page)); enrol the phone key the same way.

## Phone alerts

A phone that opted in rings when something new waits for a touch. The push carries nothing: no request, no text, no
approval power. The phone's service worker asks the approval page what waits and shows one alert ("Approval
needed" with up to four titles); tapping it opens the batch view, where one fingerprint approves what is shown.
Phone alerts need the full install: native grants hold no raw credentials, so a native install has no push class.

- **Opt in** on the page (home page, Phone alerts, once per phone): the browser subscribes with the page's VAPID
  public key (`GET /api/push/key`), the approval service gives a one-time token (`push/begin`), the phone's own
  passkey (never the desk key) signs `SHA-256("item17-approve-push/v1\n" + canonical({"endpoint","token",
  "p256dh","auth"}))` and `push/finish` writes the subscription to `/srv/pub/<prefix>-approve-push/subscriptions.json`
  (root:job-<push class> 0640, at most 8). Turning one off (`push/off`) is free. Every change sends an alert
  (kind `approve-push`, root only), so a phone nobody added is seen. Chrome's push service only
  (`https://fcm.googleapis.com/...`).
- **The push class** (`jobs/approve_push/push.py`, example manifest `examples/classes/approve-push/job.toml`) reads
  the circle file and the subscriptions. When the circle is red and a request id is new for a phone, it waits 3 s (a
  burst gives one push) and sends ONE payload-free push to that phone, at most one per 20 s, through the gateway route
  `webpush`. The class signs its own VAPID token with its sealed `vapid-key`; the route is pass-through (agentgateway
  adds no credential) and the gate passes only `POST /webpush/(fcm/send|wp)/<token>` with no body, a `vapid t=, k=`
  Authorization, TTL, Urgency and Topic. A phone the push service calls gone (404/410) is never pushed again.
- The away reminder (Desk touch) stays the fallback.

Setup, as root: set `[approve] push_class = "approve-push"`, add `vapid-key` to `[credentials] raw`,
[render the example manifest](site-settings.md#render-an-example) and install the class (`item17 install-class`).
Then run `tools/approve-push-key` (makes the subscriptions folder, a new VAPID key sealed for the
class, and `/etc/<prefix>/approve/push.json` with its public half; replacing the key means every phone opts in
again). Restart the approval service and the class, then turn on Phone alerts on the page.

## The session hook

`hooks/session_gate.py` is the guard every tool call of the agent's session passes through (Trailcam's Item 17
extension runs it as its `guard`; a Claude Code site can run it as a managed `PreToolUse` hook). It is a tripwire, not
a door: it never parks. For the operator's account (`[operator] user`, enrolled by uid in the root-owned
`/etc/<prefix>/approve/session-gate.json`) it maps a call to the tier list's session rows (editing the harness's own
settings or hooks, a headless agent run, adding MCP servers, messages to another session, scheduled cloud agents, a
remote sub-agent, an unknown connector tool) and denies one that needs the window or a touch, with the way forward
in the reason. Other users pass untouched. Sas Mode only adds: in Sas Mode it refuses just what would outlive the hour,
scheduled tasks and background root commands; agents start as they do with it off. `--rules` prints those rules as
JSON (`{"v":1,"sas":{"adds","allows","blocks":[{"what","why"}]}}`) for Trailcam's access map. It reads the site config the framework's `SITE` file names, never the environment, and stays under 200 ms.
Trailcam's own shapes count the same: a `Write` to `agent://<id>` is a message to another session, and a `Bash` call
with a `name` (a supervised service) is a background launch. A file path is resolved against the call's working
directory, with `~` as the account's home from the password database, and checked both as named and where its
symlinks lead.
