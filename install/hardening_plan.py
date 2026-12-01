#!/usr/bin/env python3
"""What the default hardening (manifest/generate.py EXTRA_HARDENING) does to every installed class.
Read-only: reads a manifests folder (default <etc>/jobs) and the installed unit files, prints the plan.

For each manifest:
  - the opt-outs it needs before the new generator takes it (a Claude class: MemoryDenyWriteExecute, refused by the
    schema without one), plus the site's KNOWN_NEEDS below (found by reading the job code), each with its reason
  - with those opt-outs, every unit file of the class rendered by the new generator and the lines that change against
    the installed copy (added and removed)
  --write-manifests DIR writes each manifest with its opt-outs appended (a [sandbox.hardening_opt_out] table) for the
  install script; nothing else is written. Exit 1 when a manifest does not parse even with its opt-outs.
"""
from __future__ import annotations

import argparse
import difflib
import os
import re
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from manifest import generate  # noqa: E402
from manifest.schema import ManifestError, parse  # noqa: E402

CLAUDE_REASON = ("Claude Code (the pinned Bun/JavaScriptCore binary) maps writable+executable memory at startup for "
                 "its JIT; measured with strace on claude --version")
# Opt-outs a site found by reading its job code, class -> {name: reason}. Empty here: a site fills it (or writes the
# table into its manifests). Example: a class whose code chowns a socket to its group needs SystemCallFilterPrivileged.
KNOWN_NEEDS: dict[str, dict[str, str]] = {}


def needs(data: dict) -> dict[str, str]:
    out = dict(KNOWN_NEEDS.get(data.get("class", ""), {}))
    if "anthropic" in (data.get("routes") or {}):
        out.setdefault("MemoryDenyWriteExecute", CLAUDE_REASON)
    have = ((data.get("sandbox") or {}).get("hardening_opt_out") or {})
    return {k: v for k, v in out.items() if k not in have}


def toml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


TABLE_RE = re.compile(r"""^\s*\[\s*(sandbox|"sandbox"|'sandbox')\s*\.\s*"""
                      r"""(hardening_opt_out|"hardening_opt_out"|'hardening_opt_out')\s*\]\s*(#.*)?$""")


def with_opt_outs(text: str, outs: dict[str, str]) -> str:
    """The manifest text with the opt-outs added: into its [sandbox.hardening_opt_out] table when it has one (keys
    right below the header), else a new table appended (valid TOML: a sub-table may follow the other tables). Nothing
    changed when outs is empty. ValueError when the manifest holds the table in a form this cannot extend (inline,
    or dotted keys under [sandbox]): add the keys by hand."""
    if not outs:
        return text
    keys = [f"{k} = {toml_str(v)}" for k, v in sorted(outs.items())]
    lines = text.split("\n")     # LF only: str.splitlines() also breaks inside a comment at U+2028
    at = [i for i, x in enumerate(lines) if TABLE_RE.match(x)]
    if at:
        out = lines[:at[0] + 1] + keys + lines[at[0] + 1:]
        return "\n".join(out).rstrip("\n") + "\n"
    if "hardening_opt_out" in ((tomllib.loads(text).get("sandbox") or {})):
        raise ValueError("[sandbox] holds hardening_opt_out inline or as dotted keys: add the opt-outs by hand")
    add = ["", "# item 17c: default hardening this class drops, each with its reason (newjob --check lists them)",
           "[sandbox.hardening_opt_out]"] + keys
    return text.rstrip("\n") + "\n" + "\n".join(add) + "\n"


def plan(manifests_dir: str, root: str = "/", write_dir: str | None = None, out=print) -> int:
    bad = 0
    total_outs = 0
    for name in sorted(os.listdir(manifests_dir)):
        if not name.endswith(".toml"):
            continue
        path = os.path.join(manifests_dir, name)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        try:
            outs = needs(tomllib.loads(text))
        except tomllib.TOMLDecodeError as e:
            out(f"{name}: DOES NOT PARSE (not TOML): {e}")
            bad += 1
            continue
        try:
            new_text = with_opt_outs(text, outs)
            m = parse(tomllib.loads(new_text), path)
        except (ManifestError, ValueError) as e:      # TOMLDecodeError is a ValueError
            out(f"{name}: DOES NOT PARSE with its opt-outs: {e}")
            bad += 1
            continue
        if write_dir:
            with open(os.path.join(write_dir, name), "w", encoding="utf-8") as f:
                f.write(new_text)
        cls = m.job_class
        opt = m.hardening_opt_out
        total_outs += len(opt)
        out(f"== {cls}")
        for k, why in sorted(opt.items()):
            out(f"   opt-out {k}{' (new)' if k in outs else ''}: {why}")
        for p, want in sorted(generate.files_for(m).items()):
            if not p.endswith(".service") or "-job-" not in p:
                continue
            try:
                with open(os.path.join(root, p.lstrip("/")), encoding="utf-8") as f:
                    have = f.read()
            except FileNotFoundError:
                out(f"   {os.path.basename(p)}: not installed")
                continue
            except PermissionError:
                out(f"   {os.path.basename(p)}: not readable (run as root)")
                continue
            if have == want:
                continue
            d = [x for x in difflib.unified_diff(have.splitlines(), want.splitlines(), lineterm="", n=0)
                 if x[:1] in "+-" and not x.startswith(("+++", "---"))]
            out(f"   {os.path.basename(p)}: " + "; ".join(d))
    out(f"summary: {total_outs} opt-out(s), {bad} manifest(s) that do not parse")
    return 1 if bad else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hardening_plan", description=__doc__.splitlines()[0])
    ap.add_argument("--manifests", default=None, help="default <etc>/jobs")
    ap.add_argument("--root", default="/")
    ap.add_argument("--write-manifests", default=None, metavar="DIR")
    a = ap.parse_args(argv)
    from common import config
    return plan(a.manifests or f"{config.site().etc}/jobs", a.root, a.write_manifests)


if __name__ == "__main__":
    sys.exit(main())
