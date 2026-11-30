"""Stamp the job-side client (client/item17_client) with a site's values.

Jobs never read the site config (it is root's, and a class must not depend on anything outside its sandbox), so the
few site values the client needs are written into `client/item17_client/_stamp.py` of the installed framework tree:
the prefix (environment names <PREFIX>_*, header names X-<Prefix>-*, unit names <prefix>-job-*), the bridge port, the
framework and Claude paths, the site's adapter routes (from the site package's registry), the values the site
package's gateway routes give their client module (registry entry point gateway_routes, client_stamp(site)) and the
site's extra secret shapes for the client's scrub (registry entry point secret_patterns). The site package's client
module (CLIENT_SOURCE) is copied in as item17_client/site_gw.py. install-core and upgrade write both; nothing else
changes the tree.

  python3 -I install/client_stamp.py [--site FILE] --print           the stamp text for the site
  python3 -I install/client_stamp.py [--site FILE] --out DIR         copy client/ to DIR/client with the stamp

Read-only on the running system. The stamp is deterministic: the same site gives the same bytes.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys

FW = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if FW not in sys.path:
    sys.path.insert(0, FW)

from common import config, registry  # noqa: E402

CLIENT_SRC = os.path.join(FW, "client")
STAMP_REL = os.path.join("item17_client", "_stamp.py")
SITE_GW_REL = os.path.join("item17_client", "site_gw.py")


def values(s: "config.Site") -> dict:
    """The stamped values for site s, in a fixed order: the core's, the site's gateway route values, the shapes."""
    out = {
        "PREFIX": s.prefix,
        "BRIDGE_PORT": int(s.v("gateway", "bridge_port")),
        "FW_LIB": s.fw_lib,
        "CLAUDE_BIN": s.v("claude", "bin"),
        "ADAPTER_ROUTES": tuple(registry.route_adapters(s)),
    }
    for k, v in registry.client_stamp_values(s).items():
        if k in out or k == "SECRET_SHAPES":
            raise registry.RegistryError(f"client_stamp: {k} is a core stamp value")
        out[k] = v
    out["SECRET_SHAPES"] = tuple(rx.pattern for rx, _ in registry.secret_patterns(s, use="scrub"))
    return out


def site_gw(s: "config.Site | None" = None) -> str:
    """The job client's site_gw.py for site s: the site package's client module, or the repository's empty one."""
    s = s or config.site()
    src = registry.client_source(s) or os.path.join(CLIENT_SRC, SITE_GW_REL)
    with open(src, encoding="utf-8") as f:
        return f.read()


def render(s: "config.Site | None" = None) -> str:
    s = s or config.site()
    lines = [f"# Stamped by item17 for site {s.name} (prefix {s.prefix}) from its site config. Do not edit: install-core",
             "# and upgrade rewrite it (install/client_stamp.py)."]
    for k, v in values(s).items():
        lines.append(f"{k} = {v!r}")
    return "\n".join(lines) + "\n"


def stamp_tree(dest_client: str, s: "config.Site | None" = None) -> str:
    """Write the stamp into an existing copy of client/ at dest_client. Returns the stamp's path."""
    path = os.path.join(dest_client, STAMP_REL)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"{path}: not a copy of the framework's client/")
    with open(path, "w", encoding="utf-8") as f:
        f.write(render(s))
    with open(os.path.join(dest_client, SITE_GW_REL), "w", encoding="utf-8") as f:
        f.write(site_gw(s))
    return path


def build(out_dir: str, s: "config.Site | None" = None) -> str:
    """Copy client/ to <out_dir>/client and stamp it. Returns the copy's path (put it on a job's sys.path)."""
    dest = os.path.join(out_dir, "client")
    if os.path.exists(dest):
        raise FileExistsError(f"{dest} exists; not overwriting")
    shutil.copytree(CLIENT_SRC, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    stamp_tree(dest, s)
    return dest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--site", help="site.toml (default: $ITEM17_SITE, else <framework>/SITE)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--print", action="store_true", dest="do_print")
    g.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        s = config.load(a.site) if a.site else config.site()
        if a.do_print:
            sys.stdout.write(render(s))
        else:
            print(build(a.out, s))
    except (config.SiteError, registry.RegistryError, OSError) as e:
        print(f"client_stamp: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
