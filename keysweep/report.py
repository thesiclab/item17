#!/usr/bin/python3 -I
"""Key sweep, the report: job class key-sweep reads the scan's lines and publishes what the operator can still read.

Started by <prefix>-key-sweep-scan.service when the scan ends (OnSuccess= and OnFailure=), as the class's user: no
network but the gateway, no read of the operator's files. Its only input is the scan's output file, which root
opened and the operator cannot write.

  report.py --findings <file> --out <publish folder>          the weekly report and the Telegram summary
  report.py --findings <test file> --out <folder> --test      TEST: the scan's self test passed (when it has run:
                                                              the class is installed before the scan's units); one
                                                              Telegram line, no report

The report (report-<date>.md, latest.md, latest.json in --out): the counts, then one section per secret (findings
grouped by kind and fingerprint, every place it was found: path, line, and the commit for history), each with what
to do; then the allowed findings with their reasons, and the roots or repositories the scan could not read. Telegram
gets the counts and the report's path. Neither ever holds a value: the scan only wrote fingerprints.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import socket
import sys

ACTION = "Move it into a vault behind a door, or delete it."
KEEP = 12


def load(path: str) -> dict:
    """The scan's lines by kind. A line that is not JSON is an error (a truncated file)."""
    r = {"finding": [], "error": [], "check": [], "done": None, "bad": 0}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if r["done"]:
                r["bad"] += 1         # nothing may follow the done line
            try:
                d = json.loads(line)
            except ValueError:
                r["bad"] += 1
                continue
            k = d.get("kind")
            if k == "done":
                r["done"] = d
            elif k in r:
                r[k].append(d)
    return r


def fresh(done: dict | None, max_age_h: float, now: datetime.datetime) -> bool:
    if not done:
        return False
    try:
        t = datetime.datetime.fromisoformat(done["finished"])
    except (KeyError, TypeError, ValueError):
        return False
    return now - t <= datetime.timedelta(hours=max_age_h)


def summary(r: dict) -> dict:
    open_ = [f for f in r["finding"] if "allowed" not in f]
    by_kind = collections.Counter(f["rule"] for f in open_)
    distinct = {(f["rule"], f["fp"]) for f in open_}
    return {"findings": len(open_), "distinct": len(distinct), "allowed": len(r["finding"]) - len(open_),
            "errors": len(r["error"]), "by_kind": dict(by_kind.most_common()),
            "distinct_by_kind": dict(collections.Counter(k for k, _ in distinct).most_common())}


def place(f: dict) -> str:
    """For a Markdown code span: a backtick or line break in a path (names other users choose) cannot end it."""
    s = f"{f['path']}:{f['line']}".replace("`", "'").replace("\n", " ")
    return s + (f" (commit {f['commit']})" if f.get("commit") else "")


def markdown(r: dict, s: dict, host: str, date: str) -> str:
    d = r["done"]
    L = [f"# Key sweep, {host}, {date}", "",
         f"**{s['findings']} findings, {s['distinct']} distinct secrets** readable by {d['user']} outside the doors. "
         f"Allowed by design: {s['allowed']}. Could not scan: {s['errors']}.", "",
         f"Scan {d['started']} to {d['finished']}, gitleaks {d['gitleaks']}, roots {', '.join(d['roots'])}, "
         f"{d['repos']} git repositories (all refs).", ""]
    if s["by_kind"]:
        L += ["| Kind | Findings | Distinct |", "| --- | ---: | ---: |"]
        L += [f"| {k} | {n} | {s['distinct_by_kind'][k]} |" for k, n in s["by_kind"].items()]
        L.append("")
    groups: dict[tuple, list] = collections.defaultdict(list)
    for f in r["finding"]:
        if "allowed" not in f:
            groups[(f["rule"], f["fp"])].append(f)
    if groups:
        L += ["## Findings", "", f"Each secret below: {ACTION}", ""]
    for (rule, fp), fs in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        L += [f"### {rule} `{fp}`, {len(fs)} place{'s' if len(fs) != 1 else ''}", "", f"{ACTION}", ""]
        L += [f"- `{place(f)}` ({f['source']})" for f in sorted(fs, key=lambda f: (f["path"], f["line"]))]
        L.append("")
    allowed = collections.Counter((f["allowed"], f["rule"]) for f in r["finding"] if "allowed" in f)
    if allowed:
        L += ["## Allowed by design (site config)", ""]
        L += [f"- {rule}, {n}: {why}" for (why, rule), n in sorted(allowed.items())]
        L.append("")
    if r["error"]:
        L += ["## Not scanned", ""]
        L += [f"- {e['source']} `{e['path']}`: {e['why']}" for e in r["error"]]
        L.append("")
    return "\n".join(L)


def write(path: str, text: str) -> None:
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def prune(out: str, keep: int) -> None:
    old = sorted(n for n in os.listdir(out) if n.startswith("report-") and n.endswith(".md"))
    for n in old[:-keep] if keep else old:
        os.unlink(os.path.join(out, n))


def telegram_line(s: dict, host: str, report: str) -> str:
    kinds = ", ".join(f"{k} {n}" for k, n in list(s["distinct_by_kind"].items())[:8])
    line = (f"key-sweep {host}: {s['findings']} findings, {s['distinct']} distinct secrets readable outside the "
            f"doors (allowed {s['allowed']}, not scanned {s['errors']}).")
    if kinds:
        line += f" Distinct by kind: {kinds}."
    return line + f" Report: {report}"


def send(client: str, text: str) -> None:
    """Through the framework's job-side client (the folder holding item17_client); printed as well."""
    sys.path.insert(0, client)
    from item17_client import gw
    if gw.active():
        gw.telegram_send(text)
    print(text)


def main(argv=None) -> int:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="Key sweep report (job class key-sweep)")
    ap.add_argument("--findings", required=True, help="the scan's output file")
    ap.add_argument("--out", required=True, help="the class's publish folder")
    ap.add_argument("--client", default=os.path.join(here, "client"), help="the folder holding item17_client")
    ap.add_argument("--host", default=socket.gethostname().split(".")[0])
    ap.add_argument("--scan-unit", default="<prefix>-key-sweep-scan.service", help="named when the scan failed")
    ap.add_argument("--max-age-hours", type=float, default=12)
    ap.add_argument("--keep", type=int, default=KEEP, help="reports kept in --out")
    ap.add_argument("--test", action="store_true")
    a = ap.parse_args(argv)
    now = datetime.datetime.now(datetime.timezone.utc)
    missing = False
    try:
        r = load(a.findings)
    except OSError as e:
        missing = isinstance(e, FileNotFoundError)
        r = {"finding": [], "error": [], "check": [], "done": None, "bad": 0}
    if a.test and missing:
        # installed before the scan's units (the class's user and group come first): the route alone is tested
        send(a.client, f"key-sweep test {a.host}: report class ok; the scan's self test has not run yet")
        return 0
    if a.test:
        d = r["done"]
        ok = bool(d and d.get("test") and not r["bad"] and r["check"] and all(c.get("ok") for c in r["check"]) and fresh(d, 1, now))
        for c in r["check"]:
            print(f"key-sweep test: {c.get('check')}: {'ok' if c.get('ok') else 'FAIL'} ({c.get('detail')})")
        send(a.client, f"key-sweep test {a.host}: scan as {d['user'] if d else '?'} read-only, no network, "
             f"scanner {'works' if ok else 'FAILED'}")
        return 0 if ok else 1
    if not fresh(r["done"], a.max_age_hours, now) or r["bad"] or r["done"].get("test"):
        send(a.client, f"key-sweep {a.host}: the scan did not finish, no report this week. See the journal of "
             f"{a.scan_unit}.")
        return 1
    s = summary(r)
    date = r["done"]["finished"][:10]
    report = os.path.join(a.out, f"report-{date}.md")
    text = markdown(r, s, a.host, date)
    write(report, text)
    write(os.path.join(a.out, "latest.md"), text)
    write(os.path.join(a.out, "latest.json"), json.dumps({"date": date, "host": a.host, **s}, indent=1) + "\n")
    prune(a.out, a.keep)
    send(a.client, telegram_line(s, a.host, report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
