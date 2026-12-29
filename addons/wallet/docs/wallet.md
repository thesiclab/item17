# The wallet door

The wallet door lets the agent pay: x402 payments and sends to addresses you allowlisted, inside caps the chain
itself enforces. Anything bigger waits for your hardware wallet (Ledger, Trezor and the like). The money sits in a
[Safe](https://safe.global) that only the hardware wallet owns; the agent's key can never sign as the owner.

The wallet is an opt-in add-on. Installing Item 17 alone does not install or run a signer.

## Two levels

| Level | What | Who signs | What limits it |
| --- | --- | --- | --- |
| **Free** | sends to the allowlist up to `per_payment_cap`; x402 payments up to the cap and the pocket money; sweep; reads | the door key, by itself | the chain: allowlist, per-payment cap, `day_cap` a day for sends, `x402_daily` a day of pocket money |
| **Ledger** | everything else: over a cap, off the allowlist, a rule change, lockdown, a new door key | the hardware wallet | the Safe balance |

These are signing levels, separate from Item 17's door tiers. A Ledger request is written as a Safe transaction (EIP-712 typed data) under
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
- **The signer** (`trailcam-wallet.service`): listens on a Unix socket accessible to agentgateway. It refuses
  requests without the separate bearer seal that agentgateway attaches.
- **The door file** (`wallet.json`): lists each allowed operation explicitly. Bounded sends and x402 payments are
  Free; signer management requires an Item 17 Window. A Window does not replace a hardware signature.

### Fallback: the Allowance Module

`item17-wallet setup` (default `--module auto`) first rehearses the Roles rules on a local anvil fork of the chain
with throwaway keys (Foundry's `anvil` on the box; without it, Roles is used without a rehearsal and setup says so).
Foundry v1.1.0 or newer is needed, because setup passes a negative `--fork-block-number`.
If any rule is not enforced, it installs the Safe Allowance Module instead and says why. Then the chain caps only
the day (`day_cap + x402_daily`, one allowance); the allowlist and the per-payment cap are kept by the signer, and
subscriptions are off (the module cannot tie an allowance to a payee).

If the fork itself does not start, setup stops before it deploys anything and shows what `anvil` said.

## Setup

Install Item 17 first. As root, extract its verified release archive under `/root` with
`umask 022` and `tar --no-same-owner --no-same-permissions -xf item17-native.tar`.
Use the `framework/addons/wallet` directory from that copy.
On the signer host, install Python's `cryptography` package for `/usr/bin/python3` if it is not already available.
Run these steps as root from `addons/wallet`:

1. Create `/etc/trailcam-wallet` (root, 0755) and write `/etc/trailcam-wallet/wallet.toml` (keys below;
   for a first run use `chain_id = 84532`, Base Sepolia).
2. Run `tools/item17-wallet init`. It seals a new signer key and a separate bearer, and prints the signer's
   public address. Send that address a little ETH on the configured chain for gas.
3. Plug in your hardware wallet, open its Ethereum app and read its address. Deploy the Safe and prepare
   its initial policy with the signer key opened for just this command:

   ```sh
   signer=/etc/credstore.encrypted/trailcam-wallet/wallet-key
   systemd-run --pipe --wait -p "LoadCredentialEncrypted=wallet-key:$signer" \
     "$PWD/tools/item17-wallet" setup --owner 0xYOUR_LEDGER_ADDRESS
   ```

4. Sign the printed typed data file (`cast wallet sign --ledger --data --from-file <file>`). Check the
   destination (MultiSendCallOnly), operation `1` for setup (`0` for everything else) and the nonce.
   Use the same `systemd-run` command with `submit <id> <signature>` instead of `setup`. Fund the Safe with USDC.
5. Run `./install.sh install --operator LOGIN` and confirm the plan. The signer is enabled at boot only after
   door enrollment and its `GET /status` test succeed.
   Add `--subscriptions` only to opt into daily payments. To remove in reverse order, run
   `./install.sh uninstall --operator LOGIN`. This retains the wallet configuration, signer seals and state;
   it does not revoke the signer on-chain.

### When Item 17 has another name

This guide uses the default name, `trailcam`. If you installed Item 17 with `--prefix example`, write `example-wallet`
instead of `trailcam-wallet` and `example-approve` instead of `trailcam-approve` in every path and unit name here,
and give the name to each command:

- Steps 2 to 4 run from the release copy, so tell `item17-wallet` where its files are:

  ```sh
  tools/item17-wallet init --credstore /etc/credstore.encrypted/example-wallet

  signer=/etc/credstore.encrypted/example-wallet/wallet-key
  systemd-run --pipe --wait -p "LoadCredentialEncrypted=wallet-key:$signer" \
    "$PWD/tools/item17-wallet" --conf /etc/example-wallet/wallet.toml --state /var/lib/example-wallet \
    setup --owner 0xYOUR_LEDGER_ADDRESS
  ```

- Add `--prefix example` to every `./install.sh install` and `./install.sh uninstall`.
- After the install, `/usr/local/lib/example-wallet/tools/item17-wallet` uses the right paths by itself.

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
| `GET /subs`, `POST /subs/skip`, `/subs/pause`, `/subs/resume {name}` | subscriptions |

An x402 payment over the cap or over today's pocket money follows `x402_over_cap`: `"ledger-topup"` (default)
prepares a one-off top-up of exactly that amount for the device; once it is submitted, ask again and that one payment
goes through. `"refuse"` refuses it. The signer pays only when the offer's EIP-712 domain matches the token's
on-chain `DOMAIN_SEPARATOR`. For each request it looks the seller's name up once, requires every address to be public
and not assigned to the machine itself, and connects to one of them. It returns redirects and does not follow them.
With `net.ipv4.ip_nonlocal_bind=1` every IPv4 address looks like the machine's own, so a seller that has one is
refused; `net.ipv6.ip_nonlocal_bind=1` does the same for IPv6. Both are off by default.

**Changing a limit:** edit `wallet.toml`, then `POST /ledger/policy` (or `item17-wallet policy`) prepares the whole
policy (caps, allowlist, subscriptions) as one Safe transaction; sign and submit it. A new policy refills today's
allowances.

## `wallet.toml`

`/etc/trailcam-wallet/wallet.toml` (root, 0644). Unknown keys are errors.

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
  `/var/lib/trailcam-approve/gate/lockup.json` and sweeps once per lock up. The role stays; Free sends inside the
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

With subscriptions configured in Roles, use `./install.sh install --operator LOGIN --subscriptions`.
The schedule runs daily at 09:05 host time. The `wallet-subs` job can list subscriptions and ask the signer
to pay what is due. Its TEST grant permits only the list request, even if payments are due.
Receipts and errors go to the job journal. An empty batch sends nothing, and a failed payment request is never retried.

## Tests

From `addons/wallet`, run tests with `PYTHONPATH=../..`.
- `python3 -m unittest tests.test_wallet`: offline (EVM primitives against `cast` vectors, config, Roles,
  typed data, x402, signer authentication and subscription job behavior).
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
