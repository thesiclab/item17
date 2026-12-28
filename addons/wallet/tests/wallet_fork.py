"""An anvil fork of Base for the wallet door's tests (tests/test_wallet_fork.py).

Runs only when `anvil` is on PATH; the fork URL is ITEM17_FORK_RPC (default: Base's public RPC). Every key is made
by the test (wallet.evm.Key.new) and lives only in this process; the fork never sends anything to a real chain.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.parse

from wallet import evm

FORK_RPC = os.environ.get("ITEM17_FORK_RPC", "https://mainnet.base.org")
USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


def anvil_bin() -> str | None:
    return shutil.which("anvil") or (os.path.expanduser("~/.foundry/bin/anvil")
                                     if os.path.exists(os.path.expanduser("~/.foundry/bin/anvil")) else None)


def needs_anvil(cls):
    # CI's fork job sets ITEM17_FORK_REQUIRED: there a missing anvil fails instead of skipping
    ok = anvil_bin() or os.environ.get("ITEM17_FORK_REQUIRED")
    return unittest.skipUnless(ok, "anvil not installed (fork tests)")(cls)


def _port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _without_address(text: str, url: str) -> str:
    """anvil's output with every URL, and the parts of `url` that can hold a key, taken out."""
    text = re.sub(r"\w+://\S+", "<address>", text)
    u = urllib.parse.urlsplit(url)
    secrets = [u.username, u.password, *u.path.split("/"), *re.split("[&=]", u.query)]
    for s in sorted(filter(None, secrets), key=len, reverse=True):
        text = text.replace(s, "<hidden>").replace(urllib.parse.unquote(s), "<hidden>")
    return text


class Fork:
    def __init__(self, fork_rpc: str = FORK_RPC):
        self.port = _port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log = tempfile.TemporaryFile()
        # 10 blocks back: a public RPC can name its newest block and then answer "block not found" for its state (#287)
        self.proc = subprocess.Popen([anvil_bin(), "--fork-url", fork_rpc, "--fork-block-number=-10",
                                      "--port", str(self.port), "--silent", "--chain-id", "8453", "--no-rate-limit"],
                                     stdout=self.log, stderr=subprocess.STDOUT)
        self.rpc = evm.Rpc(self.url, timeout=120)
        end = time.monotonic() + 90
        while True:
            try:
                self.rpc.chain_id()
                break
            except OSError:
                code = self.proc.poll()
                if time.monotonic() > end or code is not None:
                    self.proc.kill()
                    self.proc.wait()
                    self.log.seek(0)
                    out = _without_address(self.log.read().decode(errors="replace"), fork_rpc)
                    self.log.close()
                    why = "no answer in 90 s" if code is None else f"exit code {code}"
                    raise RuntimeError(f"anvil fork did not start ({why}):\n{out}") from None
                time.sleep(0.3)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()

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
