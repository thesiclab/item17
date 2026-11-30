"""The TEST compare engine: a class's TEST run against the last runs of the job it replaces.

A migrate step runs `<prefix>-job-<class>-test.service` once, then compares two journal exports (`journalctl -o json`):
the TEST unit's run and the old unit's recent runs. It prints both outputs side by side (job lines only: the
framework's JSON log lines are dropped) and decides PASS or FAIL by the class's rule. Rules test what a move can break
(the gateway routes, the state copied forward); they do not demand equal numbers where the world moved on.

Rules are plugins: the site package's compare_rules entry point defines RULES = {class: Rule(...)} (common/registry.py).
A rule is `fn(test_lines, old_runs, result) -> the old run it compared with`, using the helpers below.

  python3 -I compare.py <class> --test T.json --old O.json [--old-unit U] [--test-unit U] [--rc N]

--old is the old unit's journal export (`journalctl -o json`).

Exit 0 = PASS, 1 = FAIL, 2 = usage. Reads only the two files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@dataclass(frozen=True)
class Rule:
    """One class's compare rule. `old_units`: the old unit(s) whose journal holds the comparable runs (the first is the
    default --old-unit). `holds_token`: False for a class that holds no run token (then the bridge check is skipped)."""

    fn: Callable
    old_units: tuple[str, ...] = field(default_factory=tuple)
    holds_token: bool = True


def journal_runs(text: str, unit: str | None = None) -> list[list[str]]:
    """Messages grouped by invocation (_SYSTEMD_INVOCATION_ID, else one group), oldest run first.
    JSON log lines of the framework (bridge, gate clients) and systemd's own lines are dropped."""
    runs: dict[str, list[str]] = {}
    order: list[str] = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        if unit and unit not in (e.get("_SYSTEMD_USER_UNIT"), e.get("_SYSTEMD_UNIT"), e.get("USER_UNIT"), e.get("UNIT")):
            continue
        if e.get("_PID") == "1" or e.get("SYSLOG_IDENTIFIER") == "systemd":
            continue
        msg = e.get("MESSAGE")
        if isinstance(msg, list):  # journald exports non-UTF-8 messages as byte arrays
            msg = bytes(b for b in msg if isinstance(b, int) and 0 <= b < 256).decode("utf-8", "replace")
        if not isinstance(msg, str) or msg.lstrip().startswith("{"):
            continue
        inv = e.get("_SYSTEMD_INVOCATION_ID") or e.get("INVOCATION_ID") or "-"
        if inv not in runs:
            runs[inv] = []
            order.append(inv)
        runs[inv].append(msg)
    return [runs[i] for i in order]


def find(lines: list[str], pattern: str):
    rx = re.compile(pattern)
    for line in lines:
        m = rx.search(line)
        if m:
            return m
    return None


def last_run_with(runs: list[list[str]], pattern: str) -> list[str]:
    for run in reversed(runs):
        if find(run, pattern):
            return run
    return runs[-1] if runs else []


class Result:
    def __init__(self):
        self.ok = True
        self.notes: list[str] = []

    def need(self, cond: bool, what: str) -> None:
        self.notes.append(("ok   " if cond else "FAIL ") + what)
        if not cond:
            self.ok = False

    def info(self, what: str) -> None:
        self.notes.append("info " + what)


# older names of find and last_run_with that site rules may still use
_find, _last_run_with = find, last_run_with


def done_zero(test: list[str], name: str, r: Result) -> None:
    """The common last line of a TEST: '<name> test: done, 0 failed'."""
    r.need(bool(find(test, rf"^{name} test: done, 0 failed$")), "the TEST says 0 failed")


def rules() -> dict[str, Rule]:
    from common import registry
    return registry.compare_rules()


def compare(cls: str, test_json: str, old_json: str, rc: int, old_unit: str | None = None,
            test_unit: str | None = None, rule_table: dict | None = None) -> tuple[bool, list[str]]:
    from common import config
    table = rules() if rule_table is None else rule_table
    if cls not in table:
        return False, [f"TEST FAIL: {cls}: no compare rule for this class (the site package's compare_rules)"]
    rule = table[cls]
    test_runs = journal_runs(test_json, test_unit)
    test = test_runs[-1] if test_runs else []
    old_runs = journal_runs(old_json, old_unit)
    r = Result()
    r.need(rc == 0, f"TEST unit exit code {rc}")
    if rule.holds_token:
        r.need(not find(test, rf"{config.site().prefix}-bridge: no run token"), "the mint gave the TEST unit a run token")
    old = rule.fn(test, old_runs, r)
    out = [f"--- the old unit's last run ({len(old)} lines) ---"] + [f"  {x}" for x in old[-40:]]
    out += [f"--- TEST run ({len(test)} lines) ---"] + [f"  {x}" for x in test[-40:]]
    out += ["--- checks ---"] + [f"  {n}" for n in r.notes]
    out.append(f"TEST {'PASS' if r.ok else 'FAIL'}: {cls}")
    return r.ok, out


def main(argv=None, prog: str = "compare") -> int:
    table = rules()
    ap = argparse.ArgumentParser(prog=prog)
    ap.add_argument("cls", choices=sorted(table))
    ap.add_argument("--test", required=True)
    ap.add_argument("--old", dest="old")
    ap.add_argument("--old-unit", dest="old_unit")
    ap.add_argument("--test-unit")
    ap.add_argument("--rc", type=int, default=0)
    a = ap.parse_args(argv)
    if a.old is None:
        ap.error("the following arguments are required: --old")
    try:
        with open(a.test, errors="replace") as f:
            tj = f.read()
        with open(a.old, errors="replace") as f:
            aj = f.read()
    except OSError as e:
        print(f"{prog}: {e}", file=sys.stderr)
        return 2
    ok, out = compare(a.cls, tj, aj, a.rc, a.old_unit, a.test_unit, table)
    print("\n".join(out))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
