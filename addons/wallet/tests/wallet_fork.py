"""An anvil fork of Base for the wallet door's tests (tests/test_wallet_fork.py).

Runs only when `anvil` is on PATH; the fork URL is ITEM17_FORK_RPC (default: Base's public RPC). Every key is made
by the test (wallet.evm.Key.new) and lives only in this process; the fork never sends anything to a real chain.
"""

from __future__ import annotations

import os
import unittest

from wallet import evm, setup

FORK_RPC = os.environ.get("ITEM17_FORK_RPC", "https://mainnet.base.org")
USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


def needs_anvil(cls):
    # CI's fork job sets ITEM17_FORK_REQUIRED: there a missing anvil fails instead of skipping
    ok = setup.anvil() or os.environ.get("ITEM17_FORK_REQUIRED")
    return unittest.skipUnless(ok, "anvil not installed (fork tests)")(cls)


class Fork(setup.ForkNode):
    def __init__(self, fork_rpc: str = FORK_RPC):
        super().__init__(fork_rpc, 8453)
        self.url = f"http://127.0.0.1:{self.port}"

    def fund_eth(self, addr: str, wei: int = 10**18):
        self.rpc.call("anvil_setBalance", addr, hex(wei))

    def as_(self, sender: str, to: str, data: bytes):
        """Send a call from any address (impersonated): for test setup only."""
        self.rpc.call("anvil_impersonateAccount", sender)
        self.fund_eth(sender)
        h = self.rpc.call("eth_sendTransaction", {"from": sender, "to": to, "data": evm.tohex(data)})
        rc = self.rpc.receipt(h)
        self.rpc.call("anvil_stopImpersonatingAccount", sender)
        if int(rc["status"], 16) != 1:
            raise evm.TxFailed(f"setup call to {to} reverted")
        return rc

    def mint_usdc(self, to: str, amount: int):
        mm = evm.word_address(evm.words(self.rpc.eth_call(USDC, evm.calldata("masterMinter()")))[0])
        minter = evm.Key.new().address
        self.as_(mm, USDC, evm.calldata("configureMinter(address,uint256)", minter, amount))
        self.as_(minter, USDC, evm.calldata("mint(address,uint256)", to, amount))

    def usdc(self, addr: str) -> int:
        return self.rpc.token_balance(USDC, addr)

    def warp(self, seconds: int):
        self.rpc.call("evm_increaseTime", seconds)
        self.rpc.call("evm_mine")
