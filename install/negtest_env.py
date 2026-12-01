#!/usr/bin/env python3
"""Shell assignments for agw-negtest.sh, from the site config.

  eval "$(python3 -I negtest_env.py)"

PREFIX       the site prefix
PORT         agentgateway's port (gate only)
FETCH_PORT   the fetch shim's port (must sit in the agw-only drop rule)
LISTENERS    port:user:unit for every other [ports] entry: who must own each listener. The telegram shim's port is held
             by systemd itself (<prefix>-adapt.socket passes it to the shim), so its listener is root's in that socket
             unit's own cgroup (systemd 255 binds an inet socket inside the unit's cgroup; ss shows
             /system.slice/<prefix>-adapt.socket). That whole path is given, so only that unit passes, as the one
             listener on the port: root in init.scope, in another unit, or in a same-named cgroup elsewhere is someone
             else's socket on the token's port;
             the fetch shim runs as <prefix>-adapt; the shared adapter port belongs to <prefix>-login (the login
             adapters' service); every other name <n> (a site adapter's own service or a loopback MCP server) to
             <prefix>-<n>.
STOP_UNITS   what `periodic` stops when the gate-only join is not proven: agentgateway, the shims and every listener's
             unit (one by one; a unit that is not installed does not keep the others up)
"""

from __future__ import annotations

import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import config  # noqa: E402

SHARED = "login"   # common/registry.py SHARED_SERVICE (not imported: the registry may load a site package)


def listeners(s: "config.Site") -> list[tuple[int, str, str]]:
    p = s.prefix
    out = []
    for name, port in sorted(s.data["ports"].items(), key=lambda kv: kv[1]):
        if name == "agw":
            continue
        if name == "telegram_shim":
            out.append((port, "root", f"/system.slice/{p}-adapt.socket"))   # the socket unit's own cgroup, exactly
        elif name == "fetch_shim":
            out.append((port, f"{p}-adapt", f"{p}-fetch.service"))
        elif name == "adapt":
            out.append((port, f"{p}-{SHARED}", f"{p}-{SHARED}.service"))
        else:
            out.append((port, f"{p}-{name}", f"{p}-{name}.service"))
    return out


def env(s: "config.Site | None" = None) -> str:
    s = s or config.site()
    lst = listeners(s)
    # the socket unit first: with it active, a connection would start the shim again
    stop = [f"{s.prefix}-agw.service", f"{s.prefix}-adapt.socket", f"{s.prefix}-adapt.service",
            f"{s.prefix}-fetch.service"]
    for _port, _user, unit in lst:
        if unit not in stop and unit.endswith(".service"):
            stop.append(unit)
    q = shlex.quote
    return "\n".join([
        f"PREFIX={q(s.prefix)}",
        f"PORT={int(s.data['ports']['agw'])}",
        f"FETCH_PORT={int(s.data['ports']['fetch_shim'])}",
        "LISTENERS=(" + " ".join(q(f"{port}:{user}:{unit}") for port, user, unit in lst) + ")",
        "STOP_UNITS=(" + " ".join(q(u) for u in stop) + ")",
    ]) + "\n"


if __name__ == "__main__":
    try:
        sys.stdout.write(env())
    except config.SiteError as e:
        print(f"negtest_env: {e}", file=sys.stderr)
        sys.exit(1)
