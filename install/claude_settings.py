"""The job settings every Claude class loads (install/claude/job-settings.json and job-settings-edit.json), for a site.

The files in this repository are the core's: hooks off, claude.ai connectors off, the core's deny rules. A site package
adds deny rules of its own (registry entry point claude_settings, DENY: an MCP tool of a service the site uses, for
example); they go after the core's tool rules and before its path rules (the first `Read(` rule). install-core and
upgrade write the result into the installed tree; for a site without that entry point it is the repository's file,
byte for byte.

  python3 -I install/claude_settings.py [--site FILE] --print [--edit]      the settings text for the site

Read-only. Deterministic: the same site gives the same bytes.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

FW = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if FW not in sys.path:
    sys.path.insert(0, FW)

from common import config, registry  # noqa: E402

SETTINGS = {False: os.path.join(FW, "install", "claude", "job-settings.json"),
            True: os.path.join(FW, "install", "claude", "job-settings-edit.json")}


def render(s: "config.Site | None" = None, edit: bool = False) -> str:
    """job-settings.json (edit=False) or job-settings-edit.json (edit=True) with the site's deny rules merged in."""
    s = s or config.site()
    with open(SETTINGS[edit], encoding="utf-8") as f:
        core_text = f.read()
    extra = registry.claude_deny(s)
    if not extra:
        return core_text
    doc = json.loads(core_text)
    deny = doc["permissions"]["deny"]
    taken = [d for d in extra if d in deny]
    if taken:
        raise registry.RegistryError(f"claude_settings DENY repeats a core rule: {', '.join(taken)}")
    at = next((i for i, d in enumerate(deny) if d.startswith("Read(")), len(deny))
    doc["permissions"]["deny"] = deny[:at] + list(extra) + deny[at:]
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--site", help="site.toml (default: $ITEM17_SITE, else <framework>/SITE)")
    ap.add_argument("--print", action="store_true", dest="do_print", required=True)
    ap.add_argument("--edit", action="store_true", help="job-settings-edit.json instead of job-settings.json")
    a = ap.parse_args(argv)
    try:
        s = config.load(a.site) if a.site else config.site()
        sys.stdout.write(render(s, a.edit))
    except (config.SiteError, registry.RegistryError, OSError, ValueError) as e:
        print(f"claude_settings: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
