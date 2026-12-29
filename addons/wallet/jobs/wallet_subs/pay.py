# SPDX-License-Identifier: Apache-2.0
"""List subscriptions and pay the due batch once. Receipts go to the journal."""

from __future__ import annotations

import argparse
import http.client
import json
import sys
from pathlib import Path

ADDON = Path(__file__).resolve().parents[2]
CORE = (ADDON.parents[1] if ADDON.parent.name == "addons"
        else ADDON.with_name(ADDON.name.removesuffix("-wallet") + "-fw"))
sys.path[:0] = [str(ADDON), str(CORE), str(CORE / "client")]

from item17_client import gw  # noqa: E402
from wallet.conf import USDC  # noqa: E402

EXPLORERS = {8453: "https://basescan.org", 84532: "https://sepolia.basescan.org"}


def _request(method, path, **kw):
    status, _, body = gw.request("wallet", method, path, **kw)
    if status != 200:
        raise ValueError(f"wallet answered HTTP {status}: {body[:1024].decode(errors='replace')}")
    return json.loads(body)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--test", action="store_true", help="list only, pay nothing")
    a = ap.parse_args(argv)
    stage = "could not list subscriptions"
    try:
        listing = _request("GET", "/subs")
        chain, token = listing["chain_id"], listing["token"]
        if a.test:
            print(f"TEST: {len(listing['subscriptions'])} subscriptions, {len(listing['due'])} due; nothing paid")
            return 0
        if not listing["due"]:
            return 0
        stage = "pay-due did not return results; check the signer before paying again"
        results = _request("POST", "/subs/pay-due", timeout=540)["results"]
    except (gw.Refused, OSError, http.client.HTTPException, ValueError, KeyError) as exc:
        print(f"wallet-subs: {stage}: {exc}", file=sys.stderr)
        return 1

    asset = "USDC" if token == USDC.get(chain) else token
    explorer = EXPLORERS.get(chain, "https://blockscan.com")
    failed = False
    for result in results:
        if result["ok"]:
            print(f"Paid subscription {result['paid']}: {result['amount']} {asset}\n{explorer}/tx/{result['tx']}")
        else:
            failed = True
            print(f"wallet-subs: {result['name']}: {result['error']}", file=sys.stderr)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
