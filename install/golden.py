#!/usr/bin/env python3
"""Golden compare: every file the generators write for a site, against what is installed. Read-only.

What is compared (each generator's own file list, nothing else in /etc/<prefix>):
  - per class (manifest/generate.py files_for): sysusers, tmpfiles, units, timers, path and socket units, gate policy,
    a plugin's drop-ins
  - the agentgateway config (agentgateway/gen.py, from the installed manifests)
  - the rendered templates (install/render.py): core units, nft, sysusers, tmpfiles
  - the jread policy's job entries (install/jread_policy.py differences)

Comment lines (# and //) are dropped before the compare when `comments=False` (the default): the release scrubs
comments, and the scrub wins over byte identity for them. Everything else must be byte-identical.

  python3 -I golden.py [--root /] [--manifests DIR] [--exact] [--json]     (exit 0: identical, 1: differences)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from common import config, paths  # noqa: E402


def strip_comments(text: str) -> str:
    return "".join(ln for ln in text.splitlines(keepends=True) if not ln.lstrip().startswith(("#", "//")))


def expected(site: "config.Site | None" = None, manifests_dir: str | None = None, root: str = "/") -> dict[str, str]:
    """installed path -> the content the generators would write for this site and these manifests."""
    from agentgateway import gen
    from install import render
    from manifest import generate
    from manifest.schema import load_dir
    s = site or config.site()
    with config.using(s):
        mdir = manifests_dir or os.path.join(root, paths.MANIFEST_DIR.lstrip("/"))
        ms = load_dir(mdir)
        out: dict[str, str] = {}
        for _cls, m in sorted(ms.items()):
            out.update(generate.files_for(m))
        out[f"{s.etc}/agentgateway/config.yaml"] = gen.render(gen.generate(ms))
        for rel, text in render.render(s).items():
            dest = render.installed_path(rel, s)
            if dest:
                out[dest] = text
        return out


def _read(root: str, path: str) -> str | None:
    p = os.path.join(root, path.lstrip("/"))
    try:
        with open(p, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def compare(site: "config.Site | None" = None, root: str = "/", manifests_dir: str | None = None,
            comments: bool = False, only_installed_templates: bool = True) -> dict:
    """{"same": [...], "differ": [...], "missing": [...], "unreadable": [...], "jread": [...]}.
    only_installed_templates: a rendered template whose target does not exist is not a finding (a site service that
    this box never installed); a generated class file that is missing is."""
    from install import jread_policy, render
    from manifest.schema import load_dir
    s = site or config.site()
    res: dict[str, list] = {"same": [], "differ": [], "missing": [], "unreadable": [], "jread": []}
    with config.using(s):
        want = expected(s, manifests_dir, root)
        template_targets = {render.installed_path(rel, s) for rel in render.render(s)}
        for path, text in sorted(want.items()):
            try:
                have = _read(root, path)
            except PermissionError:
                res["unreadable"].append(path)
                continue
            if have is None:
                if only_installed_templates and path in template_targets:
                    continue
                res["missing"].append(path)
                continue
            a, b = (have, text) if comments else (strip_comments(have), strip_comments(text))
            (res["same"] if a == b else res["differ"]).append(path)
        try:
            pol = _read(root, f"{s.etc}/jread.json")
        except PermissionError:
            pol = None
            res["unreadable"].append(f"{s.etc}/jread.json")
        if pol is not None:
            mdir = manifests_dir or os.path.join(root, paths.MANIFEST_DIR.lstrip("/"))
            res["jread"] = jread_policy.differences(json.loads(pol), load_dir(mdir))
    return res


def manifest_digests(site: "config.Site | None" = None, root: str = "/", manifests_dir: str | None = None) -> dict:
    """name -> sha256 of each installed manifest (<etc>/jobs/*.toml): the identity check across a swap."""
    s = site or config.site()
    mdir = manifests_dir or os.path.join(root, f"{s.etc}/jobs".lstrip("/"))
    out = {}
    for n in sorted(os.listdir(mdir)):
        if n.endswith(".toml"):
            with open(os.path.join(mdir, n), "rb") as f:
                out[n] = hashlib.sha256(f.read()).hexdigest()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="golden")
    ap.add_argument("--root", default="/")
    ap.add_argument("--manifests")
    ap.add_argument("--site", help="site.toml (default: the site this tree is configured for)")
    ap.add_argument("--exact", action="store_true", help="compare comment lines too")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    s = config.load(a.site) if a.site else config.site()
    res = compare(s, a.root, a.manifests, comments=a.exact)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for k in ("differ", "missing", "unreadable", "jread"):
            for x in res[k]:
                print(f"{k.upper():11} {x}")
        print(f"summary: {len(res['same'])} same, {len(res['differ'])} differ, {len(res['missing'])} missing, "
              f"{len(res['unreadable'])} unreadable, {len(res['jread'])} jread differences")
    return 1 if res["differ"] or res["missing"] or res["jread"] else 0


if __name__ == "__main__":
    sys.exit(main())
