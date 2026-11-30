"""item17_client: the job-side library of the Item 17 Framework (standard library only).

A job class has no network but its own loopback. The framework's bridge listens there; every call goes
job -> bridge -> gate -> agentgateway -> upstream, and the gate builds the upstream request from a fixed verb. These
modules are what a job imports to make those calls without ever holding a credential:

  gw          the gateway: fetch, telegram_send/react, adapter verbs (call), the site's own verbs (site_gw)
  gwhttp      urllib.request.urlopen over the fetch route, for code written against urllib
  alert       the operator's alert socket (fixed templates only, no free text)
  claude      a headless `claude -p` child under a Claude class (pinned binary, job settings, token in the child only)
  claude_gw   `claude` for engines that build the child's environment themselves (run as a script)
  claude_token  print the class's Claude token for an engine's token command (run as a script)
  heartbeat   the heartbeat file of a long-running class
  journal     journal reads through the framework's jread socket
  forward     connections through a class's forwarder socket (one fixed upstream)
  units       unit status across the user scope (old jobs) and the system scope (job classes)
  scrub       remove secret-shaped text before it is saved or printed
  site_gw     the site package's client module for its gateway routes (copied in at install; empty here)

Environment names are <PREFIX>_* (PREFIX_GW, PREFIX_HEARTBEAT, ...), with the site's prefix upper-cased. The prefix
and the few other site values are stamped into `_stamp.py` when the framework is installed; under an unstamped tree
the prefix is the default "i17". Outside a job class (no <PREFIX>_GW) every module keeps the caller's old path, so the
same job code runs before and after it is moved into a class.

Use from a job:

    import sys; sys.path.insert(0, "/usr/local/lib/<prefix>-fw/client")
    from item17_client import gw
    if gw.active():
        status, body = gw.fetch("https://example.com/feed.xml")
"""

from item17_client import _stamp

__version__ = "0.1.0"


def prefix() -> str:
    return _stamp.PREFIX


def env_name(suffix: str) -> str:
    """`GW` -> `I17_GW` for prefix i17 (`LAB_GW` for prefix lab)."""
    return f"{_stamp.PREFIX.upper()}_{suffix}"


def header_name(suffix: str) -> str:
    """`Hop` -> `X-I17-Hop` for prefix i17 (`X-Lab-Hop` for prefix lab): the gate's spelling."""
    p = _stamp.PREFIX
    return f"X-{p[:1].upper() + p[1:]}-{suffix}"
