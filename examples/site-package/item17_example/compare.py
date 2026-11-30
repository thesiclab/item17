"""Two TEST compare rules for the example classes (framework migrate/compare.py; the compare_rules entry point).

A rule gets the TEST run's lines and the old job's recent runs, records what it checked, and returns the old run it
compared with. It checks what a move can break (the routes, the state carried over), never content.
"""

from __future__ import annotations

import json

from migrate.compare import Result, Rule, done_zero, find, last_run_with


def rule_daily_score(test: list[str], old_runs: list[list[str]], r: Result) -> list[str]:
    """TEST = the job's --test: one fetch through the gateway and a dry run of the post."""
    old = last_run_with(old_runs, r"^daily-score: posted ")
    r.need(bool(find(test, r"^daily-score test: fetch ok$")), "the fetch route answers")
    r.need(bool(find(test, r"^daily-score test: would post \d+ lines$")), "a post was built (not sent)")
    done_zero(test, "daily-score", r)
    return old


def dry_run_result(lines: list[str]) -> dict | None:
    """The JSON object the backup's --dry-run prints (backup/run.py dry_run: indent 2, sorted keys), read back from
    the run's journal lines. The compare engine drops a line that starts with "{" as a framework log line, so the
    object's opening brace is missing from `lines`: the longest block that ends in a "}" line and parses with the
    brace put back is the result. None when the run printed no such object."""
    for end in range(len(lines) - 1, -1, -1):
        if lines[end] != "}":
            continue
        for start in range(end):
            if not lines[start].startswith('  "'):
                continue
            try:
                obj = json.loads("{\n" + "\n".join(lines[start:end + 1]))
            except ValueError:
                continue
            if isinstance(obj, dict) and "sources" in obj and "uncovered" in obj:
                return obj
    return None


def rule_backup(test: list[str], old_runs: list[list[str]], r: Result) -> list[str]:
    """TEST = the shipped runner's --dry-run (its JSON result): a clean dry run over at least one source with every
    path decided. The old job's source count is compared when its last run states one (a "backup: sources=N" line,
    or the same JSON); the dry run itself already checks its file count against the newest snapshot."""
    res = dry_run_result(test)
    r.need(res is not None, "the dry run printed its result")
    res = res or {}
    r.need(res.get("ok") is True, "the dry run says ok" + (f" (problems: {res.get('problems')})" if res else ""))
    sources = res.get("sources") or []
    r.need(isinstance(sources, list) and len(sources) > 0, "at least one source")
    r.need(res.get("uncovered") == [], "every path has a backup decision (0 uncovered)")
    old = last_run_with(old_runs, r"^backup: sources=\d+")
    m = find(old, r"^backup: sources=(\d+)")
    old_count = int(m.group(1)) if m else len((dry_run_result(old) or {}).get("sources") or []) or None
    if old_count is None:
        r.info("the old job's last run states no source count; not compared")
    else:
        r.need(old_count == len(sources), f"the same number of sources as the old job ({old_count})")
    return old


RULES = {"daily-score": Rule(rule_daily_score, ("daily-score.service",)),
         "backup": Rule(rule_backup, ("backup.service",))}
