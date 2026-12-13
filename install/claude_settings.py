"""The job settings every Claude class loads, for a site.

The files in this repository are the core's: hooks off, claude.ai connectors off, the core's deny rules. A site package
adds deny rules of its own (registry entry point claude_settings, DENY: an MCP tool of a service the site uses, for
example); they go after the core's tool rules and before its path rules (the first `Read(` rule). install-core and
upgrade write the result into the installed tree; for a site without that entry point it is the repository's file,
byte for byte.

  python3 -I install/claude_settings.py [--site FILE] --print [--edit | --agent]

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

SETTINGS = {"plain": "job-settings.json", "edit": "job-settings-edit.json", "agent": "job-settings-agent.json"}


def render(s: "config.Site | None" = None, edit: bool = False, *, agent: bool = False) -> str:
    """The selected job settings file with the site's deny rules merged in."""
    s = s or config.site()
    name = SETTINGS["agent" if agent else "edit" if edit else "plain"]
    with open(os.path.join(FW, "install", "claude", name), encoding="utf-8") as f:
        core_text = f.read()
    extra = registry.claude_deny(s)
    if not extra:
        return core_text
    doc = json.loads(core_text)
    deny = doc["permissions"]["deny"]
    taken = [d for d in extra if d in deny]
    if taken and not agent:
        raise registry.RegistryError(f"claude_settings DENY repeats a core rule: {', '.join(taken)}")
    at = next((i for i, d in enumerate(deny) if d.startswith("Read(")), len(deny))
    # A site's existing settings may already deny a tool that only the agent profile denies by default.
    doc["permissions"]["deny"] = deny[:at] + [d for d in extra if d not in deny] + deny[at:]
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--site", help="site.toml (default: $ITEM17_SITE, else <framework>/SITE)")
    ap.add_argument("--print", action="store_true", dest="do_print", required=True)
    kind = ap.add_mutually_exclusive_group()
    kind.add_argument("--edit", action="store_true", help="job-settings-edit.json instead of job-settings.json")
    kind.add_argument("--agent", action="store_true", help="job-settings-agent.json instead of job-settings.json")
    a = ap.parse_args(argv)
    try:
        s = config.load(a.site) if a.site else config.site()
        sys.stdout.write(render(s, a.edit, agent=a.agent))
    except (config.SiteError, registry.RegistryError, OSError, ValueError) as e:
        print(f"claude_settings: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
