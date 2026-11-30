#!/usr/bin/env python3
"""The rule check of agw-negtest.sh, on the table nft really loaded (`nft -j list table inet <prefix>_agw`).

A port counts as protected only when a rule in a chain hooked on output drops it, so a rule in a chain nothing jumps
to, or a port that only appears as part of a longer number, does not count. Every rule in a hooked output chain must
be one of the two drop shapes the framework writes:

  [oifname "lo"] tcp dport <port or set> meta skuid != <user or uid> [counter] drop

Anything else in such a chain (an accept, a jump, a rule with more conditions) fails the check: an earlier accept would
let traffic past the drops, and a narrower rule would drop less than it seems to.

  nft -j list table inet tbx_agw | python3 -I negtest_rules.py --gate tbx-gate:992 --agw tbx-agw:990 \\
      --gate-port 15100 --agw-port 15110 --agw-port 15130

Prints one line per problem and exits 1, or prints "ok" and exits 0.
"""

from __future__ import annotations

import argparse
import json
import sys


def _ports(right) -> set[int] | None:
    if isinstance(right, int) and not isinstance(right, bool):
        return {right}
    if isinstance(right, dict) and isinstance(right.get("set"), list):
        out = set()
        for p in right["set"]:
            if not isinstance(p, int) or isinstance(p, bool):
                return None          # a range or a named set: not a shape the framework writes
            out.add(p)
        return out
    return None


def drop_rule(expr: list) -> tuple[set[int], object] | None:
    """(ports, exempt owner) for a rule of the framework's drop shape, else None."""
    ports = owner = None
    verdict = False
    for e in expr:
        if not isinstance(e, dict) or len(e) != 1:
            return None
        (k, v), = e.items()
        if verdict:
            return None                                     # nothing may follow the verdict
        if k == "counter":
            continue
        if k == "drop":
            verdict = True
            continue
        if k != "match" or not isinstance(v, dict):
            return None
        left, op, right = v.get("left"), v.get("op"), v.get("right")
        if left == {"meta": {"key": "oifname"}} and op == "==" and right == "lo":
            continue
        if left == {"payload": {"protocol": "tcp", "field": "dport"}} and op in ("==", "in") and ports is None:
            ports = _ports(right)
            if ports is None:
                return None
            continue
        if left == {"meta": {"key": "skuid"}} and op == "!=" and owner is None:
            owner = right
            continue
        return None
    if not verdict or ports is None or owner is None:
        return None
    return ports, owner


def _owner_is(owner, user: str, uid: int) -> bool:
    return owner == user or (isinstance(owner, int) and not isinstance(owner, bool) and owner == uid)


def check(doc: dict, gate: tuple[str, int], agw: tuple[str, int], gate_port: int, agw_ports: list[int]) -> list[str]:
    items = doc.get("nftables") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        return ["nft -j printed no nftables list"]
    hooked = {c["name"] for c in (i.get("chain") for i in items if isinstance(i, dict))
              if isinstance(c, dict) and c.get("hook") == "output" and c.get("type") == "filter"}
    if not hooked:
        return ["no filter chain is hooked on output"]
    probs = []
    gate_ok = False
    agw_cover: set[int] = set()
    for i in items:
        r = i.get("rule") if isinstance(i, dict) else None
        if not isinstance(r, dict) or r.get("chain") not in hooked:
            continue
        d = drop_rule(r.get("expr") or [])
        if d is None:
            probs.append(f"unexpected rule in hooked chain {r.get('chain')} (handle {r.get('handle')})")
            continue
        ports, owner = d
        if _owner_is(owner, *gate) and ports == {gate_port}:
            gate_ok = True
        elif _owner_is(owner, *agw) and gate_port not in ports:
            agw_cover |= ports
        else:
            probs.append(f"drop rule with an unexpected exempt owner or port set (handle {r.get('handle')})")
    if not gate_ok:
        probs.append(f"gate-only drop rule for port {gate_port} missing")
    for p in agw_ports:
        if p not in agw_cover:
            probs.append(f"port {p} not in an agw-only drop rule of a hooked output chain")
    return probs


def _pair(s: str) -> tuple[str, int]:
    user, uid = s.rsplit(":", 1)
    return user, int(uid)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="negtest_rules")
    ap.add_argument("--gate", type=_pair, required=True, help="user:uid exempt from the gate-port drop")
    ap.add_argument("--agw", type=_pair, required=True, help="user:uid exempt from the shim-port drop")
    ap.add_argument("--gate-port", type=int, required=True)
    ap.add_argument("--agw-port", type=int, action="append", default=[])
    a = ap.parse_args(argv)
    try:
        doc = json.load(sys.stdin)
    except ValueError:
        print("nft -j output is not JSON")
        return 1
    probs = check(doc, a.gate, a.agw, a.gate_port, a.agw_port)
    for p in probs:
        print(p)
    if not probs:
        print("ok")
    return 1 if probs else 0


if __name__ == "__main__":
    sys.exit(main())
