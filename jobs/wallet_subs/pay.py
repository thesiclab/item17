# SPDX-License-Identifier: Apache-2.0
"""wallet-subs: pay the wallet door's due subscriptions, one Telegram line each (docs/wallet.md, Subscriptions).

The job class wallet-subs (examples/classes/wallet-subs/job.toml), agent-free, once a day on its timer. It makes one
call through route wallet-subs, POST /wallet-subs/pay-due: the wallet signer pays every subscription that is due (not
paused, not skipped) through the Roles module, and the chain's per-payee allowance is the limit. Then one Telegram
line per result: a receipt (name, amount, payee, transaction) or the reason it was not paid. Nothing due: nothing is
sent.

  pay.py          pay what is due, post the receipts; exit 1 when a payment failed or the signer could not be reached
  pay.py --test   list the subscriptions (pays nothing) and post one line with the counts
"""

from __future__ import annotations

import argparse
import os
import socket
import sys

FW_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (FW_ROOT, os.path.join(FW_ROOT, "client")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from item17_client import gw  # noqa: E402


def lines(results: list) -> list[str]:
    """One line per payment result (the signer's /subs/pay-due answer)."""
    out = []
    for r in results:
        if r.get("ok"):
            out.append(f"Paid subscription {r.get('paid')}: {r.get('amount')} to {r.get('payee')}, tx {r.get('tx')}")
        else:
            out.append(f"Subscription {r.get('name')} NOT paid: {r.get('error')}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Pay the wallet door's due subscriptions (job class wallet-subs)")
    ap.add_argument("--test", action="store_true", help="list only, pay nothing")
    a = ap.parse_args(argv)
    host = socket.gethostname().split(".")[0]
    if a.test:
        d = gw.wallet_subs("list")
        gw.telegram_send(f"wallet-subs test {host}: {len(d.get('subscriptions') or {})} subscriptions, "
                         f"{len(d.get('due') or [])} due; nothing paid")
        return 0
    try:
        results = gw.wallet_subs("pay-due").get("results") or []
    except (gw.AdapterError, gw.Refused, OSError) as e:
        gw.telegram_send(f"wallet-subs {host}: could not reach the wallet signer, nothing paid ({e})")
        return 1
    for line in lines(results):
        gw.telegram_send(line)
    return 0 if all(r.get("ok") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
