# Approvals

A matching [door row](doors.md) sets the approval floor for the request:

| Tier | Requirement |
| --- | --- |
| Free | No approval after the caller and row checks pass. |
| Window | An active operator-approved window. |
| Touch | A signed approval for that request, even during a window. |

A pending request has not been sent upstream. Review the operation and caller before approving. Touch binds approval to the request, including its method, target, passed-on headers, and body; changing the request requires a new approval. A grant can be consumed once. Expiry or lock-up ends approval authority; lock-up closes the window.

An MCP or JSON-RPC client gives the same call a new `id` when it sends it again. For a door row with an `mcp` or `rpc` body the approval therefore does not cover the `id`, and for `mcp` also not `_meta` and `Mcp-Session-Id`. These can differ in the request that uses the approval, and the card does not show them. The tool or method and every argument stay covered, with their exact text. A signed Deny covers the same.

The card shows the row, the method and declared path, and the caller. When the row declares a prefix or a pattern, it also shows the exact path of the request. It also shows the tool, method or GraphQL fields, and the values a row names with [`show`](doors.md#the-approval-card).

A root service can ask for a Touch of its own on the approval socket. Only uid 0 may call these two operations:

| Operation | Body | Result |
| --- | --- | --- |
| `root/ask` | `action`, `args_sha256`, `summary` (1 to 12 lines; the first is the title), optional `text` | Parks one Touch and returns its `request` ID. |
| `root/use` | `request`, `args_sha256` | Spends the approved request once. Any other digest is refused. |

`status` tells whether the request was approved. An open window never covers it, and it always needs a touch of its own.

`text` is the exact document to approve, for example a script with its undo and its review. `args_sha256` must then be the SHA-256 of its UTF-8 bytes. The text may hold 256 KiB of printable characters, tabs and newlines; hidden and direction-changing characters are refused.

The approval page shows the text as plain characters under **Read exactly what you approve**. It hashes the text again and offers no Approve button when the hash is not the one to be signed. A signature is valid for five minutes after the page opens, so reload the page if you read for longer. The YubiKey can be touched without opening the page, so read the text there first.

The service keeps the text only while the request waits. Before you go back to an older version, cancel waiting requests: an older version refuses a state file that holds a request with `text` and does not start.

## Desk touch

A YubiKey approves with one touch. The touch service (`PREFIX-approve-touch.service`) shows what waits, asks the key, and adds its own signature. The approval service accepts a desk approval only with both signatures. There is no PIN prompt, so read the request before you touch the key.

The native install puts the service in place but does not start it. `PREFIX` is `trailcam` unless you chose another profile. To turn it on, set up the approval service first, install `fido2-tools`, plug the YubiKey into this host and run as root:

```sh
python3 -IB /usr/local/lib/PREFIX-fw/tools/approve-enroll --desk LABEL
install -d -m 0700 /etc/PREFIX/approve/desk
(umask 077; openssl genpkey -algorithm ED25519 -out /etc/PREFIX/approve/desk/key.pem)
openssl pkey -in /etc/PREFIX/approve/desk/key.pem -pubout -out /etc/PREFIX/approve/desk.pub
udevadm control --reload-rules
systemctl enable --now PREFIX-approve-touch.service
```

Make the `key.pem` pair only once. Unplug the YubiKey and plug it in again so the new device permissions apply.

### The YubiKey connector

The enrolled YubiKey can stay plugged into the operator's own computer. A small program there, `connector/trailcam_connector.py`, runs as a systemd user service and talks to the approval page:

1. Every 2 seconds it says whether a key is plugged in.
2. When a request waits, it gets a hash to sign and the IDs of the enrolled keys. It never gets the request's text.
3. The key blinks, one touch signs the hash, and the connector sends the signature back.
4. The touch service checks that signature against the enrolled key. Only then does it add its own. A signature from any other key is dropped.

A key at the connector is asked first. If that brings no valid signature, a key plugged into the host gets the next turn. With no key in the host, the connector is asked again. A key plugged into the host also works when no connector has one.

The connector signs each call with its own key, and the approval page answers it only from an address in `[approve] operator_devices`. That key cannot approve anything: whoever holds it can only claim a YubiKey is there or drop a touch.

To set it up:

1. Enrol the YubiKey on this host as shown above, then move it to your computer.
2. Add your computer's private address to `[approve] operator_devices` in `/etc/PREFIX/site.toml` and restart `PREFIX-approve-web.service`.
3. On your computer, install `fido2-tools` and `openssl`, and copy `connector/trailcam_connector.py` there. Write `~/.config/trailcam-connector/config.json` as `{"v": 1, "origin": "https://RP_ID", "name": "laptop"}`; add `"address"` with the page's IPv4 address if the name does not resolve there.
4. Run `python3 -I trailcam_connector.py --keygen`. It prints an enrolment line and a fingerprint.
5. On this host, run the first command below as root with that line, and compare the fingerprints before you answer `y`.
6. On your computer, run the program with `--check`, then keep it running as a user service.

```sh
python3 -I /usr/local/lib/PREFIX-fw/adapt/approve_connector.py --enrol trailcam-connector-v1 NAME KEY
python3 -I /usr/local/lib/PREFIX-fw/adapt/approve_connector.py --remove NAME
```

The second command removes a connector; it counts for nothing from its next call. The list is `/etc/PREFIX/approve/connectors.json` (at most 4), and each change keeps the previous file beside it. Uninstalling Item 17 removes both. The program and key on your own computer are yours to delete.

## Phone alerts

A phone that opted in gets an alert when something new waits. Tap it to open what waits at that moment, then approve with the phone's passkey. The tap opens the requests as one batch. When one of them needs its own approval, or when more than 20 wait, it opens the home page, which lists them all.

On the home page, **Approve N with one fingerprint** covers the requests that can share one approval, at most 20. The page says how many still wait after that. A request that needs its own approval has to be opened from the list.

- The push itself is empty. The push service learns that something waits, not what. The phone asks the approval page for the titles it shows.
- The sender is its own service with its own account. It can list the IDs of waiting requests and drop a phone that is gone. It cannot approve, cancel or read a request.
- While the window is open, a Window item does not ring, because it needs no approval. If the window closes while the item still waits, it rings again.
- Several requests at once give one alert. A phone gets at most one every 20 seconds.
- If the push service refuses one phone or cannot be reached, the others still get theirs, and that phone is tried again a minute later. A push that was sent but got no answer is not sent again, because it may have rung. A phone the push service reports as gone is removed.
- It works with Chrome's push service (`fcm.googleapis.com`). The sender connects to it directly over HTTPS, not through a door: a door does not pass on the sender's own authorization or the headers a push needs.

First set up the [approval page](trailcam-native.md#phone-approvals), enroll the phone's passkey and add the phone's private address to `[approve] operator_devices`. Then, on the host, where `PREFIX` is `trailcam` unless you chose another profile:

```sh
cd /usr/local/lib/PREFIX-fw
sudo ./tools/item17-native approve-push setup --operator "$(id -un)" --prefix PREFIX
```

It shows its plan, asks, saves an undo and ends with a TEST. It makes a new push key, sealed for the sender. On the phone, open the approval page in Chrome, choose **Turn on alerts on this phone** and confirm with your fingerprint.

The page shows the list of phones, and turns alerts on or off, only from an address in `[approve] operator_devices`. **Turn off** also asks for an enrolled passkey. Its signature covers that one phone and a one-time token, and counts for nothing else.

If you turn alerts on again and cancel the passkey question, the phone keeps its earlier alerts. The exception is a phone that opted in with an earlier push key: the browser has to give up the old address first. If the host still lists it, the page names the entry to turn off.

The undo removes the service, its account, the push key and the list of phones. After a new setup every phone has to opt in again. Uninstalling Item 17 removes the same things; stop and disable the service first, like the other approval services.

## Sas mode

[Sas mode](sas-mode.md) is separate. An active Sas lease does not satisfy a door's Window or Touch requirement.
