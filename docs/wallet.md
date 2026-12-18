# The wallet door

The wallet door lets the agent pay: x402 payments and sends to addresses you allowlisted, inside caps the chain
itself enforces. Anything bigger waits for your hardware wallet (Ledger, Trezor and the like). The money sits in a
[Safe](https://safe.global) that only the hardware wallet owns; the agent's key can never sign as the owner.

It is optional. A site without `[ports] wallet` renders no wallet unit and nothing here runs.

## Two levels

| Level | What | Who signs | What limits it |
| --- | --- | --- | --- |
| **Free** | sends to the allowlist up to `per_payment_cap`; x402 payments up to the cap and the pocket money; sweep; reads | the door key, by itself | the chain: allowlist, per-payment cap, `day_cap` a day for sends, `x402_daily` a day of pocket money |
| **Ledger** | everything else: over a cap, off the allowlist, a rule change, lockdown, a new door key | the hardware wallet | the Safe balance |

There is no window level for money. A Ledger request is written as a Safe transaction (EIP-712 typed data) under
the signer's state folder and answered with `202` and its id; you sign it on the device and submit the signature.
The chain checks that signature, so nothing on the box can stand in for the device.

**What a hacked box can lose at most:** the pocket money (≤ `x402_daily`), what is left of today's sends
(≤ `day_cap`, only to allowlisted addresses), one period of each subscription (only to its payee) and the door key's
gas ETH. Then it waits for tomorrow's refill. Signed x402 payments expire after `x402_valid_seconds`.

## The pieces

- **The Safe** (v1.5.0, threshold 1), owned by your hardware wallet (a second hardware wallet as a second owner is
  advised: without either device and its recovery phrase the Safe is locked forever).
- **Zodiac Roles v2**, a module on the Safe with one role for the door key. Its condition tree allows only token
  `transfer(to, amount)`: to an allowlisted address under the per-payment cap (allowance `KEY_SEND`, `day_cap` a
  day); to the door key itself (the pocket money, allowance `KEY_POCKET`, `x402_daily` a day); to each subscription's
  payee (its own allowance, `amount` per `period_days`). No `approve`, no delegatecall, no message signing.
- **The door key**: one secp256k1 key, sealed with `systemd-creds` (TPM when there is one) and opened only for the
  signer unit. It pays gas, is the Roles member and is the x402 payer. The agent never reads it.
- **The signer** (`<prefix>-wallet.service`, `wallet/server.py`): a loopback HTTP service on `[ports] wallet`. It
  refuses every request without the door's bearer secret, which agentgateway adds; so the agent reaches it only
  through mint → gate → agentgateway, like every door.
- **The door file** `examples/wallet/wallet.json`, with `"money": true` (below).

### `"money": true` in a door file

Normally a door row that allows a write is never Free ([doors.md](doors.md)). A door file marked `"money": true`
may have Free POST rows: there the chain, not the window, is the limit. The generator accepts the key only with a
plain-http loopback upstream (a local signer whose limits are on-chain). Only the wallet door uses it.

### Fallback: the Allowance Module

`item17-wallet setup` (default `--module auto`) first rehearses the Roles rules on a local anvil fork of the chain
with throwaway keys (Foundry's `anvil` on the box; without it, Roles is used without a rehearsal and setup says so).
If any rule is not enforced, it installs the Safe Allowance Module instead and says why. Then the chain caps only
the day (`day_cap + x402_daily`, one allowance); the allowlist and the per-payment cap are kept by the signer, and
subscriptions are off (the module cannot tie an allowance to a payee).

## Setup

As root on the box, from the installed framework (`/usr/local/lib/<prefix>-fw`):

1. Add `wallet = 15140` (any free port) to `[ports]` in `site.toml` and run the core install: it renders and installs
   `<prefix>-wallet.service` and its user.
2. Write `/etc/<prefix>/wallet.toml` (keys below; for a first run `chain_id = 84532`, Base Sepolia). The
   `[paths] wallet_config` and `wallet_credstore` settings override the config and sealed-credential paths.
3. `tools/item17-wallet init` mints the door key, seals it and
   the door's bearer secret, and prints the door key's address.
4. Send the door key a little ETH on the wallet's chain (it pays for the setup and for every Free payment).
5. Plug in the hardware wallet, open its Ethereum app, read its address (`cast wallet address --ledger`), then run
   setup with the sealed key opened for this one command:
   Set `wallet_credstore` to the configured path or its default. Run the commands from the installed framework.

   ```sh
   systemd-run --pipe --wait -p "LoadCredentialEncrypted=wallet-key:$wallet_credstore/wallet-key" \
     "$PWD/tools/item17-wallet" \
     setup --owner 0xYOUR_LEDGER_ADDRESS
   ```

   It deploys the Safe (and its Roles module), writes `safe`, `module`, `module_address` and `owners` into
   `wallet.toml`, and prepares the one transaction that writes the rules. It prints the pending id and the typed data
   file.
6. Sign it on the device: `cast wallet sign --ledger --data --from-file <typed data file>`. On the device check
   `to` (MultiSendCallOnly), operation `1` for setup (`0` for everything else) and the nonce. Not what you asked
   for? Cancel, don't sign.
7. Submit: the same `systemd-run` line with `submit <id> <signature>`. The rules are on-chain now.
8. Move funds (USDC) into the Safe address from setup's output.
9. Add the door, piping the sealed bearer secret, never printing it:

   ```sh
   systemd-creds decrypt --name=wallet-door-secret "$wallet_credstore/wallet-door-secret" - \
     | tools/item17-native door add examples/wallet/wallet.json
   systemctl enable --now <prefix>-wallet.service
   ```

   `door add` TESTs `GET /status` through the door.

## Using it

The agent's session uses the door (`item17-door wallet METHOD /PATH`):

| Call | What |
| --- | --- |
| `GET /status` | balances, caps, what is left today, subscriptions, pending Ledger signatures |
| `POST /send {to, amount}` | `to` = an allowlist name or a 0x address; Free inside the rules, else `202` with a pending id |
| `POST /x402 {url, method?, body?, headers?}` | fetch an x402 resource and pay it (x402 v2, `exact`, EIP-3009) |
| `POST /sweep` | pocket money back to the Safe |
| `POST /ledger/policy`, `/ledger/lockdown`, `/ledger/assign` | prepare a rule change for the hardware wallet |
| `POST /submit {id, signature}`, `POST /cancel {id}` | run or drop a pending Ledger transaction |
| `GET /subs`, `POST /subs/pay-due`, `/subs/skip`, `/subs/pause`, `/subs/resume {name}` | subscriptions |

An x402 payment over the cap or over today's pocket money follows `x402_over_cap`: `"ledger-topup"` (default)
prepares a one-off top-up of exactly that amount for the device; once it is submitted, ask again and that one payment
goes through. `"refuse"` refuses it. The signer pays only when the offer's EIP-712 domain matches the token's
on-chain `DOMAIN_SEPARATOR`.

**Changing a limit:** edit `wallet.toml`, then `POST /ledger/policy` (or `item17-wallet policy`) prepares the whole
policy (caps, allowlist, subscriptions) as one Safe transaction; sign and submit it. A new policy refills today's
allowances.

## `wallet.toml`

`/etc/<prefix>/wallet.toml` (root, 0644). Unknown keys are errors.

| Key | Default | |
| --- | --- | --- |
| `chain_id` | `8453` (Base) | `84532` = Base Sepolia |
| `rpc` | the chain's public RPC | an `https://` URL (or a loopback `http://` one) |
| `token`, `token_decimals` | USDC on the chain, `6` | |
| `safe`, `module`, `module_address`, `owners` | written by setup | `module` = `"roles"` or `"allowance"` |
| `per_payment_cap` | `"1"` | token units, Free per payment or send |
| `day_cap` | `"20"` | Free sends a day |
| `x402_daily` | `"5"` | pocket money a day |
| `x402_valid_seconds` | `600` | the longest `validBefore` the door key signs |
| `x402_over_cap` | `"ledger-topup"` | or `"refuse"` |
| `gas_floor_eth` | `"0.0005"` | `/status` says `gas_low` below this |
| `[allowlist]` | none | `name = "0x..."` |
| `[subscriptions.<name>]` | none | `payee`, `amount`, `period_days` (30), `first_due` (`YYYY-MM-DD`, default the setup day) |

The on-chain values change only through a Ledger-signed policy.

## Lock up and lockdown

- **Lock up** (the approval page's button) sweeps the pocket money back to the Safe: the signer watches
  `/var/lib/<prefix>-approve/gate/lockup.json` and sweeps once per lock up. The role stays; Free sends inside the
  caps keep working.
- **Lockdown** takes the role away on-chain: `POST /ledger/lockdown` (or `item17-wallet lockdown`), sign, submit.
  From another machine, without the box: `assignRoles(doorKey, roleKey, false)` on the Roles module, signed with the
  hardware wallet in any Safe client.

## Recovery

- Lost hardware wallet: restore its recovery phrase onto a new device; nothing on-chain changes.
- Lost or wiped box: `init` mints a new door key; with the existing `wallet.toml` (same `safe`), `item17-wallet assign`
  prepares one transaction giving the new key the role; sign and submit. The Safe and its funds never move.

## Subscriptions

Push payments only. Each `[subscriptions.<name>]` adds one branch to the Roles rules: `transfer(payee, ≤ amount)`,
refilled every `period_days`, never holding more than one period. Add, change or remove one by editing
`wallet.toml` and signing the policy.

Skip and pause need no signature (they only take power away): `item17-wallet sub skip|pause|resume <name>`, or the
door's `/subs/...` calls.

### Paying subscriptions automatically

With the wallet door installed, `[ports] wallet` set, and subscriptions configured in Roles, add a `wallet-subs`
destination under `[telegram.targets]`. [Render the example class](site-settings.md#render-an-example) from
`examples/classes/wallet-subs/job.toml` with your site file, then install it with `tools/item17 install-class`.
Its install TEST lists subscriptions without paying.

The agent-free job runs daily at 09:05 host time by default. Only the `wallet-subs` job identity can use its
route to the signer: `GET /subs`, followed by one `POST /subs/pay-due`. The signer still enforces the existing
payment rules. Each payment gets a Telegram receipt with the subscription name, amount, token and transaction
link. An empty batch sends nothing. A failed run reports the error in one job alert and never retries a payment.

## Tests

- `tests/test_wallet.py`: offline (EVM primitives against `cast` vectors, config, the Roles condition tree, typed
  data, x402 signing, the door file, the signer's door check, route `wallet-subs`).
- `tests/test_wallet_fork.py`: on an anvil fork of Base (skipped without `anvil`; CI's `fork` job installs Foundry):
  every rule, the hacked-box bound over several days, Ledger-signed changes, x402, lock up, lockdown and a new key,
  subscriptions, and the automatic fallback.
- `python3 -m tests.wallet_e2e_sepolia`: the testnet run on Base Sepolia with keys it makes itself; it waits for
  you to fund the printed door key from the public faucets, then runs every step. The one run with a real hardware
  wallet: the setup steps above with `chain_id = 84532`.

## Contract addresses

Checked live on Base and Base Sepolia on 2026-12-13 (`wallet/safe.py`):

| Contract | Address |
| --- | --- |
| Safe v1.5.0 L2 singleton | `0xEdd160fEBBD92E350D4D398fb636302fccd67C7e` |
| SafeProxyFactory v1.5.0 | `0x14F2982D601c9458F93bd70B218933A6f8165e7b` |
| MultiSendCallOnly v1.5.0 | `0xA83c336B20401Af773B6219BA5027174338D1836` |
| CompatibilityFallbackHandler v1.5.0 | `0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4` |
| Zodiac ModuleProxyFactory | `0x000000000000aDdB49795b0f9bA5BC298cDda236` |
| Zodiac Roles v2 mastercopy | `0xF2964CE6161ce0e75964Fe7927cE114cb0B283D5` |
| Safe Allowance Module v1.0.0 | `0x691f59471Bfd2B7d639DCF74671a2d648ED1E331` |
| USDC (Base) | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |
| USDC (Base Sepolia) | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` |

USDC is issued by Circle, which can freeze an address.
