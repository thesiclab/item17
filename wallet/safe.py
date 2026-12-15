"""The on-chain side of the wallet door (docs/wallet.md): a Safe owned by the operator's hardware wallet, and one of
two audited, already-deployed modules that let the door key spend inside fixed limits:

- Zodiac Roles v2 (`module = "roles"`, the default): the door key may call the token's `transfer(to, amount)` only
  (a) to an allowlisted address, at most `per_payment_cap`, within the `day_cap` allowance, or
  (b) to its own address (the x402 pocket money), within the `x402_daily` allowance.
- Safe Allowance Module (`module = "allowance"`, the fallback): the door key may move `day_cap + x402_daily` a day,
  to any address; the allowlist and the per-payment cap are then kept by the door alone.

Nothing here deploys a contract of ours: the Safe is a proxy of the canonical Safe v1.5.0 (L2) singleton, the Roles
mod a proxy of the Roles v2 mastercopy, both made by their canonical factories. Addresses are the same on Base and
Base Sepolia (checked 2026-12-13, docs/wallet.md).
"""

from __future__ import annotations

import json

from wallet import evm

SAFE_L2 = "0xEdd160fEBBD92E350D4D398fb636302fccd67C7e"            # Safe v1.5.0 L2 singleton
SAFE_FACTORY = "0x14F2982D601c9458F93bd70B218933A6f8165e7b"       # SafeProxyFactory v1.5.0
MULTISEND_CALL_ONLY = "0xA83c336B20401Af773B6219BA5027174338D1836"  # MultiSendCallOnly v1.5.0
FALLBACK_HANDLER = "0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4"   # CompatibilityFallbackHandler v1.5.0
MODULE_FACTORY = "0x000000000000aDdB49795b0f9bA5BC298cDda236"     # Zodiac ModuleProxyFactory
ROLES_MASTERCOPY = "0xF2964CE6161ce0e75964Fe7927cE114cb0B283D5"   # Zodiac Roles v2
ALLOWANCE_MODULE = "0x691f59471Bfd2B7d639DCF74671a2d648ED1E331"   # Safe Allowance Module v1.0.0
ZERO = "0x0000000000000000000000000000000000000000"

ROLE = evm.keccak(b"item17/wallet-door")
KEY_SEND = evm.keccak(b"item17/wallet-door/send")
KEY_POCKET = evm.keccak(b"item17/wallet-door/pocket")
DAY = 86_400
TRANSFER = "transfer(address,uint256)"

# Roles v2 enums (contracts/Types.sol)
P_NONE, P_STATIC, P_CALLDATA = 0, 1, 5
OP_PASS, OP_AND, OP_OR, OP_MATCHES, OP_EQUAL, OP_LESS, OP_ALLOWANCE = 0, 1, 2, 5, 16, 18, 28

SAFE_TX_TYPE = ("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,"
                "uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")


# ---------------------------------------------------------------- deploy
def _simulate_then_send(rpc: evm.Rpc, key: evm.Key, to: str, data: bytes) -> str:
    """Run a factory call as eth_call to learn the address it returns, then send it once."""
    addr = evm.word_address(evm.words(rpc.eth_call(to, data, key.address))[0])
    evm.send_tx(rpc, key, to, data)
    if rpc.call("eth_getCode", addr, "latest") in ("0x", "0x0"):
        raise evm.TxFailed(f"no contract at {addr} after the factory call")
    return addr


def deploy_safe(rpc: evm.Rpc, payer: evm.Key, owners: list[str], salt: int) -> str:
    """A Safe v1.5.0 (L2) with `owners`, threshold 1, the canonical fallback handler. Paid by `payer`, which gets no
    power over it."""
    init = evm.calldata("setup(address[],uint256,address,bytes,address,address,uint256,address)",
                        owners, 1, ZERO, b"", FALLBACK_HANDLER, ZERO, 0, ZERO)
    return _simulate_then_send(rpc, payer, SAFE_FACTORY,
                               evm.calldata("createProxyWithNonce(address,bytes,uint256)", SAFE_L2, init, salt))


def deploy_roles(rpc: evm.Rpc, payer: evm.Key, safe: str, salt: int) -> str:
    """A Roles v2 proxy owned by the Safe, acting on the Safe (avatar = target = the Safe). Not yet enabled."""
    init = evm.calldata("setUp(bytes)", evm.abi_encode(["address", "address", "address"], [safe, safe, safe]))
    return _simulate_then_send(rpc, payer, MODULE_FACTORY,
                               evm.calldata("deployModule(address,bytes,uint256)", ROLES_MASTERCOPY, init, salt))


# ---------------------------------------------------------------- Safe transactions
def safe_nonce(rpc: evm.Rpc, safe: str) -> int:
    return evm.words(rpc.eth_call(safe, evm.calldata("nonce()")))[0]


def owners_of(rpc: evm.Rpc, safe: str) -> list[str]:
    out = rpc.eth_call(safe, evm.calldata("getOwners()"))
    w = evm.words(out)
    n = w[1]
    return [evm.word_address(x) for x in w[2:2 + n]]


def modules_of(rpc: evm.Rpc, safe: str) -> list[str]:
    out = rpc.eth_call(safe, evm.calldata("getModulesPaginated(address,uint256)", "0x" + "00" * 19 + "01", 10))
    w = evm.words(out)
    n = w[2]
    return [evm.word_address(x) for x in w[3:3 + n]]


def multisend(calls: list[tuple[str, bytes]]) -> dict:
    """One Safe transaction (delegatecall to MultiSendCallOnly) running `calls` in order, all plain calls."""
    packed = b"".join(b"\x00" + evm.unhex(evm.checksum(to)) + (0).to_bytes(32, "big") + len(d).to_bytes(32, "big") + d
                      for to, d in calls)
    return {"to": MULTISEND_CALL_ONLY, "value": 0, "data": evm.calldata("multiSend(bytes)", packed), "operation": 1}


def single(to: str, data: bytes) -> dict:
    return {"to": evm.checksum(to), "value": 0, "data": data, "operation": 0}


def safe_tx_digest(chain_id: int, safe: str, tx: dict, nonce: int) -> bytes:
    s = evm.struct_hash(SAFE_TX_TYPE, ["address", "uint256", "bytes32", "uint8", "uint256", "uint256", "uint256",
                                       "address", "address", "uint256"],
                        [tx["to"], tx["value"], evm.keccak(tx["data"]), tx["operation"], 0, 0, 0, ZERO, ZERO, nonce])
    return evm.eip712_digest(evm.domain_separator(None, None, chain_id, safe), s)


def typed_data(chain_id: int, safe: str, tx: dict, nonce: int) -> dict:
    """The Safe transaction as eth_signTypedData_v4 JSON: what the hardware wallet signs (`cast wallet sign --ledger
    --data --from-file`, or any EIP-712 signer), and what its screen shows field by field."""
    return {
        "types": {
            "EIP712Domain": [{"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
            "SafeTx": [{"name": n, "type": t} for t, n in
                       (x.split(" ") for x in SAFE_TX_TYPE[len("SafeTx("):-1].split(","))],
        },
        "primaryType": "SafeTx",
        "domain": {"chainId": chain_id, "verifyingContract": safe},
        "message": {"to": tx["to"], "value": str(tx["value"]), "data": evm.tohex(tx["data"]),
                    "operation": tx["operation"], "safeTxGas": "0", "baseGas": "0", "gasPrice": "0",
                    "gasToken": ZERO, "refundReceiver": ZERO, "nonce": str(nonce)},
    }


def from_typed_data(doc: dict) -> tuple[int, str, dict, int]:
    """Back from typed_data() (a file the operator carried to the signing machine and back)."""
    m, d = doc["message"], doc["domain"]
    tx = {"to": evm.checksum(m["to"]), "value": int(m["value"]), "data": evm.unhex(m["data"]),
          "operation": int(m["operation"])}
    for k in ("safeTxGas", "baseGas", "gasPrice"):
        if int(m[k]) != 0:
            raise ValueError(f"{k} must be 0")
    if m["gasToken"] != ZERO or m["refundReceiver"] != ZERO:
        raise ValueError("gasToken and refundReceiver must be zero")
    return int(d["chainId"]), evm.checksum(d["verifyingContract"]), tx, int(m["nonce"])


def exec_safe_tx(rpc: evm.Rpc, submitter: evm.Key, chain_id: int, safe: str, tx: dict, nonce: int,
                 signatures: list[bytes]) -> dict:
    """Submit an owner-signed Safe transaction. Each signature is checked against the digest and the owner list
    first; `submitter` (the door key) only pays gas."""
    digest = safe_tx_digest(chain_id, safe, tx, nonce)
    owners = set(owners_of(rpc, safe))
    by = {}
    for s in signatures:
        who = evm.recover(digest, s)
        if who not in owners:
            raise ValueError(f"signature by {who}, which is not an owner of {safe}")
        by[int(who, 16)] = s
    if not by:
        raise ValueError("no owner signature")
    sigs = b"".join(by[k] for k in sorted(by))
    data = evm.calldata("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
                        tx["to"], tx["value"], tx["data"], tx["operation"], 0, 0, 0, ZERO, ZERO, sigs)
    return evm.send_tx(rpc, submitter, safe, data)


# ---------------------------------------------------------------- Roles v2 policy
def _w(v: int) -> bytes:
    return v.to_bytes(32, "big")


def _addr(a: str) -> bytes:
    return b"\x00" * 12 + evm.unhex(evm.checksum(a))


def sub_key(name: str) -> bytes:
    return evm.keccak(b"item17/wallet-door/sub/" + name.encode())


def _flatten(root: tuple) -> list[tuple]:
    """(paramType, operator, compValue, children) tree -> Roles' breadth-first ConditionFlat list."""
    flat, queue = [], [(0, root)]
    while queue:
        parent, (pt, op, comp, kids) = queue.pop(0)
        idx = len(flat)
        flat.append((parent, pt, op, comp))
        queue += [(idx, k) for k in kids]
    return flat


def _leaf(pt: int, op: int, comp: bytes) -> tuple:
    return (pt, op, comp, [])


def roles_conditions(allowlist: list[str], per_payment_cap: int, door_key: str,
                     subs: list[tuple[str, str]] = ()) -> list[tuple]:
    """The condition tree for transfer(to, amount), one Matches branch per rule, joined by Or:

        Send      to in allowlist, amount < cap+1, amount within KEY_SEND           (only with an allowlist)
        Top-up    to == door key, amount within KEY_POCKET                          (the x402 pocket money)
        Sub <n>   to == payee, amount within sub_key(n)                             (one per subscription)
    """
    branches = []
    if allowlist:
        to = (_leaf(P_STATIC, OP_EQUAL, _addr(allowlist[0])) if len(allowlist) == 1 else
              (P_NONE, OP_OR, b"", [_leaf(P_STATIC, OP_EQUAL, _addr(a)) for a in allowlist]))
        amount = (P_NONE, OP_AND, b"", [_leaf(P_STATIC, OP_LESS, _w(per_payment_cap + 1)),
                                        _leaf(P_STATIC, OP_ALLOWANCE, KEY_SEND)])
        branches.append((P_CALLDATA, OP_MATCHES, b"", [to, amount]))
    branches.append((P_CALLDATA, OP_MATCHES, b"", [_leaf(P_STATIC, OP_EQUAL, _addr(door_key)),
                                                   _leaf(P_STATIC, OP_ALLOWANCE, KEY_POCKET)]))
    for name, payee in subs:
        branches.append((P_CALLDATA, OP_MATCHES, b"", [_leaf(P_STATIC, OP_EQUAL, _addr(payee)),
                                                       _leaf(P_STATIC, OP_ALLOWANCE, sub_key(name))]))
    return _flatten(branches[0] if len(branches) == 1 else (P_NONE, OP_OR, b"", branches))


def _set_allowance(roles: str, key: bytes, amount: int, period: int, balance: int, timestamp: int):
    return (roles, evm.calldata("setAllowance(bytes32,uint128,uint128,uint128,uint64,uint64)",
                                key, balance, amount, amount, period, timestamp))


def roles_policy_calls(roles: str, token: str, allowlist: list[str], per_payment_cap: int, day_cap: int,
                       x402_daily: int, door_key: str, now: int, subs: list = ()) -> list[tuple[str, bytes]]:
    """Calls (made by the Safe, the Roles owner) that write the whole policy; also used to change it. `subs` holds
    (name, payee, amount, period_seconds, first_due) tuples: a subscription not yet due starts empty and refills
    at `first_due`."""
    conds = roles_conditions(allowlist, per_payment_cap, door_key, [(n, p) for n, p, *_ in subs])
    calls = [
        (roles, evm.calldata("scopeTarget(bytes32,address)", ROLE, token)),
        (roles, evm.calldata("scopeFunction(bytes32,address,bytes4,(uint8,uint8,uint8,bytes)[],uint8)",
                             ROLE, token, evm.selector(TRANSFER), conds, 0)),
        _set_allowance(roles, KEY_SEND, day_cap, DAY, day_cap, now),
        _set_allowance(roles, KEY_POCKET, x402_daily, DAY, x402_daily, now),
    ]
    for name, _payee, amount, period, first_due in subs:
        if first_due <= now:
            calls.append(_set_allowance(roles, sub_key(name), amount, period, amount, now))
        else:
            calls.append(_set_allowance(roles, sub_key(name), amount, period, 0, first_due - period))
    return calls


def roles_setup_calls(safe: str, roles: str, token: str, allowlist: list[str], per_payment_cap: int, day_cap: int,
                      x402_daily: int, door_key: str, now: int, subs: list = ()) -> list[tuple[str, bytes]]:
    return ([(safe, evm.calldata("enableModule(address)", roles))]
            + roles_policy_calls(roles, token, allowlist, per_payment_cap, day_cap, x402_daily, door_key, now, subs)
            + [(roles, assign_call(door_key, True))])


def assign_call(door_key: str, member: bool) -> bytes:
    return evm.calldata("assignRoles(address,bytes32[],bool[])", door_key, [ROLE], [member])


def roles_transfer_data(token: str, to: str, amount: int) -> bytes:
    """execTransactionWithRole(token, 0, transfer(to, amount), Call, ROLE, shouldRevert=true)."""
    return evm.calldata("execTransactionWithRole(address,uint256,bytes,uint8,bytes32,bool)",
                        token, 0, evm.calldata(TRANSFER, to, amount), 0, ROLE, True)


def roles_allowance(rpc: evm.Rpc, roles: str, key: bytes) -> dict:
    w = evm.words(rpc.eth_call(roles, evm.calldata("allowances(bytes32)", key)))
    return {"refill": w[0], "maxRefill": w[1], "period": w[2], "balance": w[3], "timestamp": w[4]}


def roles_left(rpc: evm.Rpc, roles: str, key: bytes) -> int:
    """What the allowance has left now, counting refills the chain will add on the next use."""
    a = roles_allowance(rpc, roles, key)
    if a["period"] == 0:
        return a["balance"]
    now = rpc.block_time()
    periods = (now - a["timestamp"]) // a["period"] if now > a["timestamp"] else 0
    if periods and a["balance"] < a["maxRefill"]:
        return min(a["maxRefill"], a["balance"] + periods * a["refill"])
    return a["balance"]


def is_member(rpc: evm.Rpc, roles: str, token: str, door_key: str) -> bool:
    """Roles v2 keeps membership in private storage; a zero-amount top-up simulated as the door key tells: a
    non-member reverts (NoMembership), a member passes (0 is within any allowance)."""
    try:
        rpc.eth_call(roles, roles_transfer_data(token, door_key, 0), door_key)
        return True
    except evm.RpcError:
        return False


# ---------------------------------------------------------------- Allowance Module (fallback)
def allowance_setup_calls(safe: str, token: str, total_daily: int, door_key: str, now: int) -> list[tuple[str, bytes]]:
    return [
        (safe, evm.calldata("enableModule(address)", ALLOWANCE_MODULE)),
        (ALLOWANCE_MODULE, evm.calldata("addDelegate(address)", door_key)),
        (ALLOWANCE_MODULE, evm.calldata("setAllowance(address,address,uint96,uint16,uint32)",
                                        door_key, token, total_daily, DAY // 60, now // 60)),
    ]


def allowance_policy_calls(token: str, total_daily: int, door_key: str, now: int) -> list[tuple[str, bytes]]:
    return [(ALLOWANCE_MODULE, evm.calldata("setAllowance(address,address,uint96,uint16,uint32)",
                                            door_key, token, total_daily, DAY // 60, now // 60))]


def allowance_transfer_data(safe: str, token: str, to: str, amount: int, door_key: str) -> bytes:
    """executeAllowanceTransfer with an empty signature: the module then takes msg.sender (the door key) as the
    delegate."""
    return evm.calldata("executeAllowanceTransfer(address,address,address,uint96,address,uint96,address,bytes)",
                        safe, token, to, amount, ZERO, 0, door_key, b"")


def allowance_left(rpc: evm.Rpc, safe: str, token: str, door_key: str) -> int:
    w = evm.words(rpc.eth_call(ALLOWANCE_MODULE, evm.calldata("getTokenAllowance(address,address,address)",
                                                              safe, door_key, token)))
    amount, spent, reset_min, last_min = w[0], w[1], w[2], w[3]
    now_min = rpc.block_time() // 60
    if reset_min and now_min >= last_min + reset_min:
        spent = 0
    return max(0, amount - spent)


def remove_delegate_call(door_key: str) -> bytes:
    return evm.calldata("removeDelegate(address,bool)", door_key, True)


def dump_typed(doc: dict) -> str:
    return json.dumps(doc, indent=2) + "\n"
