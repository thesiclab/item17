# SPDX-License-Identifier: Apache-2.0
"""List and pay due subscriptions once, then send Telegram receipts and at most one failure alert."""

from __future__ import annotations

import argparse
import http.client
import os
import sys

FW_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (FW_ROOT, os.path.join(FW_ROOT, "client")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from item17_client import gw  # noqa: E402
from wallet.conf import USDC  # noqa: E402

EXPLORERS = {8453: "https://basescan.org", 84532: "https://sepolia.basescan.org"}
WALLET_ERRORS = (gw.AdapterError, gw.Refused, OSError, http.client.HTTPException, KeyError)
TELEGRAM_ERRORS = (gw.Refused, RuntimeError, OSError, http.client.HTTPException)


def _alert(error: str) -> int:
    # The class's Telegram route accepts 1000 bytes. Keep batch errors to one message.
    text = f"wallet-subs failed: {error}"
    print(text, file=sys.stderr)
    try:
        gw.telegram_send(text.encode()[:1000].decode(errors="ignore"))
    except TELEGRAM_ERRORS as exc:
        print(f"wallet-subs: could not send Telegram alert: {exc}", file=sys.stderr)
    return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Pay the wallet door's due subscriptions (job class wallet-subs)")
    ap.add_argument("--test", action="store_true", help="list only, pay nothing")
    a = ap.parse_args(argv)
    try:
        listing = gw.wallet_subs("list")
        chain, token = listing["chain_id"], listing["token"]
    except WALLET_ERRORS as exc:
        return _alert(f"could not list subscriptions: {exc}")
    if a.test:
        print(f"TEST: {len(listing['subscriptions'])} subscriptions, {len(listing['due'])} due; nothing paid")
        return 0

    try:
        results = gw.wallet_subs("pay-due", timeout=540)["results"]
    except WALLET_ERRORS as exc:
        return _alert(f"pay-due did not return results; check the signer before paying again: {exc}")

    asset = "USDC" if token == USDC.get(chain) else token
    explorer = EXPLORERS.get(chain, "https://blockscan.com")
    failures = []
    for result in results:
        if not result["ok"]:
            failures.append(f"{result['name']}: {result['error']}")
            continue
        try:
            gw.telegram_send(f"Paid subscription {result['paid']}: {result['amount']} {asset}\n"
                             f"{explorer}/tx/{result['tx']}")
        except TELEGRAM_ERRORS as exc:
            failures.append(f"{result['paid']}: payment sent, receipt failed: {exc}")
    return _alert("; ".join(failures)) if failures else 0


if __name__ == "__main__":
    sys.exit(main())
