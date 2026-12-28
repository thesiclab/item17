"""Setting the wallet up (docs/wallet.md): deploy the Safe (and the Roles proxy), choose the module, and prepare the
one Safe transaction the hardware wallet signs to write the rules.

The module choice (`--module auto`, the default) rehearses the whole Roles setup on a local anvil fork of the chain
with throwaway keys and checks that the chain enforces each rule. If any check fails, setup falls back to the
Allowance Module and says why. Without anvil on the box it keeps Roles and says that nothing was rehearsed.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse

from wallet import conf as confmod, evm, safe as S

TEST_AMOUNT = 1_000_000_000


def anvil() -> str | None:
    home = os.path.expanduser("~/.foundry/bin/anvil")
    return shutil.which("anvil") or (home if os.path.exists(home) else None)


class ForkError(RuntimeError):
    """anvil did not start; the message says why, without the RPC's address or a key in it."""


def _without_address(text: str, url: str) -> str:
    """anvil's output with every URL, and the parts of `url` that name the host or can hold a key, taken out."""
    text = re.sub(r"\w+://\S+", "<address>", text)
    u = urllib.parse.urlsplit(url)
    secrets = [u.hostname, u.username, u.password, *u.path.split("/"), *re.split("[&=]", u.query)]
    for s in sorted(filter(None, secrets), key=len, reverse=True):
        text = text.replace(s, "<hidden>").replace(urllib.parse.unquote(s), "<hidden>")
    return text


class ForkNode:
    """anvil forking `url`; every key used on it is made here and thrown away."""

    def __init__(self, url: str, chain_id: int):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.log = tempfile.TemporaryFile()
        # 10 blocks back: a public RPC can name its newest block and then answer "block not found" for its state (#287)
        self.proc = subprocess.Popen([anvil(), "--fork-url", url, "--fork-block-number=-10",
                                      "--port", str(self.port), "--silent", "--chain-id", str(chain_id),
                                      "--no-rate-limit"], stdout=self.log, stderr=subprocess.STDOUT)
        self.rpc = evm.Rpc(f"http://127.0.0.1:{self.port}", timeout=120)
        end = time.monotonic() + 90
        while True:
            try:
                self.rpc.chain_id()
                return
            except OSError:
                code = self.proc.poll()
                if time.monotonic() > end or code is not None:
                    self.proc.kill()
                    self.proc.wait()
                    self.log.seek(0)
                    out = _without_address(self.log.read().decode(errors="replace"), url)
                    self.log.close()
                    why = "no answer in 90 s" if code is None else f"exit code {code}"
                    raise ForkError(f"anvil fork did not start ({why}):\n{out}") from None
                time.sleep(0.3)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()

    def impersonate(self, sender: str, to: str, data: bytes) -> None:
        self.rpc.call("anvil_impersonateAccount", sender)
        self.rpc.call("anvil_setBalance", sender, hex(10**18))
        rc = self.rpc.receipt(self.rpc.call("eth_sendTransaction", {"from": sender, "to": to, "data": evm.tohex(data)}))
        self.rpc.call("anvil_stopImpersonatingAccount", sender)
        if int(rc["status"], 16) != 1:
            raise evm.TxFailed(f"fork setup call to {to} reverted")

    def fund_token(self, token: str, to: str, amount: int) -> None:
        """USDC-style tokens: the master minter configures a throwaway minter, which mints."""
        mm = evm.word_address(evm.words(self.rpc.eth_call(token, evm.calldata("masterMinter()")))[0])
        minter = evm.Key.new().address
        self.impersonate(mm, token, evm.calldata("configureMinter(address,uint256)", minter, amount))
        self.impersonate(minter, token, evm.calldata("mint(address,uint256)", to, amount))


def _try(rpc, key, to, data) -> bool:
    try:
        evm.send_tx(rpc, key, to, data)
        return True
    except evm.TxFailed:
        return False


def rehearse_roles(rpc: evm.Rpc, c: confmod.Conf, fund) -> list[str]:
    """Set the Roles wallet up on a fork and check the chain enforces each rule. Returns the failed checks."""
    owner, door = evm.Key.new(), evm.Key.new()
    rpc.call("anvil_setBalance", door.address, hex(10**18))
    allow = list(c.allowlist.values()) or [evm.Key.new().address]
    safe = S.deploy_safe(rpc, door, [owner.address], int.from_bytes(os.urandom(8), "big"))
    roles = S.deploy_roles(rpc, door, safe, int.from_bytes(os.urandom(8), "big"))
    calls = S.roles_setup_calls(safe, roles, c.token, allow, c.per_payment_cap, c.day_cap, c.x402_daily,
                                door.address, rpc.block_time())
    tx, n = S.multisend(calls), S.safe_nonce(rpc, safe)
    S.exec_safe_tx(rpc, door, c.chain_id, safe, tx, n, [owner.sign(S.safe_tx_digest(c.chain_id, safe, tx, n))])
    fund(c.token, safe, TEST_AMOUNT)
    t = lambda to, amt: _try(rpc, door, roles, S.roles_transfer_data(c.token, to, amt))  # noqa: E731
    stranger = evm.Key.new().address
    checks = [
        ("an allowlisted send within the cap passes", t(allow[0], c.per_payment_cap)),
        ("a send over the per-payment cap is refused", not t(allow[0], c.per_payment_cap + 1)),
        ("a send to an address off the allowlist is refused", not t(stranger, 1)),
        ("a pocket-money top-up within the day passes", t(door.address, c.x402_daily)),
        ("a top-up over the day is refused", not t(door.address, 1)),
        ("the owner can take the role back", _revoke_ok(rpc, c, safe, roles, owner, door)),
        ("a send after the role is taken back is refused", not t(allow[0], 1)),
    ]
    return [name for name, ok in checks if not ok]


def _revoke_ok(rpc, c, safe, roles, owner, door) -> bool:
    tx, n = S.single(roles, S.assign_call(door.address, False)), S.safe_nonce(rpc, safe)
    try:
        S.exec_safe_tx(rpc, door, c.chain_id, safe, tx, n, [owner.sign(S.safe_tx_digest(c.chain_id, safe, tx, n))])
        return True
    except evm.TxFailed:
        return False


def choose_module(c: confmod.Conf, say=print) -> str:
    if not anvil():
        say("anvil is not installed: Roles is used without a rehearsal (install Foundry to rehearse first).")
        return "roles"
    say("Rehearsing the Roles rules on a local fork of the chain (throwaway keys)...")
    node = ForkNode(c.rpc, c.chain_id)
    try:
        failed = rehearse_roles(node.rpc, c, node.fund_token)
    except (evm.RpcError, evm.TxFailed, RuntimeError) as e:
        failed = [f"the rehearsal itself failed: {_without_address(str(e), c.rpc)}"]
    finally:
        node.close()
    if failed:
        say("Roles failed: " + "; ".join(failed) + ". Falling back to the Allowance Module: the chain then caps the "
            "day only; the allowlist and the per-payment cap are kept by the door.")
        return "allowance"
    say("Roles passed every check.")
    return "roles"


def deploy(rpc: evm.Rpc, c: confmod.Conf, door: evm.Key, salt: int) -> tuple[str, str]:
    """Deploy the Safe (owners = the hardware wallet(s)) and, for Roles, its Roles proxy. Paid by the door key."""
    safe = S.deploy_safe(rpc, door, c.owners, salt)
    mod = S.deploy_roles(rpc, door, safe, salt) if c.module == "roles" else S.ALLOWANCE_MODULE
    return safe, mod


def setup_tx(c: confmod.Conf, door: str, now: int) -> tuple[dict, str]:
    """The one Safe transaction that turns the rules on, and its card."""
    if c.module == "roles":
        subs = [(n, s["payee"], s["amount"], s["period"], s["first_due"] or now) for n, s in sorted(c.subs.items())]
        calls = S.roles_setup_calls(c.safe, c.module_address, c.token, list(c.allowlist.values()), c.per_payment_cap,
                                    c.day_cap, c.x402_daily, door, now, subs)
    else:
        calls = S.allowance_setup_calls(c.safe, c.token, c.day_cap + c.x402_daily, door, now)
    card = (f"Turn the wallet on ({c.module}): door key {door} may spend {c.show(c.per_payment_cap)} per payment, "
            f"{c.show(c.day_cap)} a day to {len(c.allowlist)} allowlisted address(es), {c.show(c.x402_daily)} x402 "
            f"pocket money a day" + (f", {len(c.subs)} subscription(s)" if c.module == "roles" and c.subs else ""))
    return S.multisend(calls), card
