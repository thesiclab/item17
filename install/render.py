#!/usr/bin/env python3
"""Render the unit, nft, sysusers and tmpfiles templates (templates/) for a site.

templates/ mirrors the repository layout; file names and contents hold placeholders. A site package may add its own
templates folder (common/registry.py, the templates entry point: TEMPLATES_DIR, same layout, rendered after the core's;
a name both render is an error), an installed_path(rel, site) of its own for its files and values(site) for
placeholders of its own (upper-case names the core does not use; a template that uses a value of None is not
rendered: a site service the site does not configure).

  @PREFIX@         site prefix                       i17-mint.service <- @PREFIX@-mint.service
  @PREFIX_TITLE@   the prefix with a capital letter  (unit descriptions)
  @ETC@            /etc/<prefix>
  @FW_LIB@         /usr/local/lib/<prefix>-fw
  @PY@             [python] bin
  @OPERATOR@       [operator] user
  @TZ_SUFFIX@      " <zone>" for OnCalendar=, empty when [site] timezone is empty (the host's zone)
  @PORT_<NAME>@    [ports] <name> (upper case), e.g. @PORT_AGW@
  @PROBE_HHMM@     [probe] schedule (the chain probe's daily time, in the site zone)
  @PROBE_UID@      job_uid_min + 1 (the chain probe class's uid)
  @AGW_ONLY_PORTS@ every [ports] entry except agw, comma-separated (the nft agw-only set)
  @ADAPTER:<name>:<key>@   a value from [adapters.<name>] (site adapters' own units)
  @CORE:<name>@    alone on a line: a line the core decides from the site config (render.core_snippets), or nothing;
                   e.g. the alert unit's credential line, only with the telegram sender
  @SITE:<name>@    alone on a line: the site package's snippet <name> (its templates module's SNIPPETS), or nothing
                   (the line is dropped) when the site has none; e.g. the service users of the site's own adapters

An unknown placeholder is an error: nothing half-rendered is ever written.

  python3 -I render.py --out DIR            write the rendered tree under DIR (same layout, names filled in)
  python3 -I render.py --list               print  <rendered repo path>  <installed path>
"""

from __future__ import annotations

import argparse
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from common import config, paths  # noqa: E402

TEMPLATES = os.path.join(REPO, "templates")
PLACEHOLDER_RE = re.compile(r"@([A-Z][A-Z0-9_]*(?::[a-z0-9_.-]+:[a-z0-9_]+)?)@")
SNIPPET_RE = re.compile(r"^@SITE:([a-z0-9_]+)@\n", re.MULTILINE)
CORE_RE = re.compile(r"^@CORE:([a-z0-9_]+)@\n", re.MULTILINE)


def core_snippets(s: config.Site) -> dict[str, str]:
    """Whole-line snippets the core decides from the site config (a line dropped when its value is empty)."""
    telegram = s.v("alert", "sender") == "telegram"
    # the operator's own queue folder, unless a class took it over ([classes] queue_names): then that class's
    # generated tmpfiles line owns the folder
    op_queue = s.operator not in s.v("classes", "queue_names").values()
    vault = bool(s.v("sas", "vault_provider"))
    names = paths.table(s)
    timer = f"{s.prefix}-sas-stop.timer"
    lease = names["SAS_UNIT"]
    public = os.path.dirname(names["SAS_STATUS"])
    if vault:
        run = names["SAS_RUN_DIR"]
        sweep = names["SAS_SWEEP_DIR"]
        report = os.path.dirname(names["SAS_SWEEP_REPORT"])
        tpm = (
            "PrivateDevices=no\nDevicePolicy=closed\nDeviceAllow=/dev/tpmrm0 rw\nDeviceAllow=/dev/tpm0 rw\n"
            if s.v("sas", "tpm_pcrs") else "PrivateDevices=yes\n"
        )
        sas_service = (
            "TimeoutStartSec=230s\nTimeoutStopSec=20s\n"
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n"
            + tpm +
            "ProtectControlGroups=no\nReadOnlyPaths=/sys/fs/cgroup\n"
            f"RuntimeDirectory={s.prefix}-sas-approval {s.prefix}-mode {os.path.basename(run)} {os.path.basename(run)}/provider\n"
            f"TemporaryFileSystem={run}/provider:rw,nosuid,nodev,noexec,noswap,mode=0700\n"
            "MemorySwapMax=0\nKillMode=control-group\nKillSignal=SIGKILL\nOOMPolicy=stop\n"
            f"ReadWritePaths={public} {names['SAS_AUDIT_DIR']} {sweep} {report} -/sys/fs/cgroup/user.slice\n"
        )
    else:
        sas_service = (
            f"RuntimeDirectory={s.prefix}-sas-approval {s.prefix}-mode\n"
            f"ReadWritePaths={public}\n"
            "TimeoutStartSec=10s\nTimeoutStopSec=5s\nRestrictAddressFamilies=AF_UNIX\n"
            "PrivateDevices=yes\nProtectControlGroups=yes\n"
        )
    return {
        "operator_queue": (f"d /srv/queue/{s.operator} 3770 {s.operator} q-{s.operator} -\n"
                           f"a+ /srv/queue/{s.operator} - - - - d:u::rw-,d:g::---,d:o::---,d:u:{s.operator}:r--,"
                           f"d:m::r--\n" if op_queue else ""),
        # the alert sender's own bot: only with [alert] sender = "telegram"; the journal sender loads no credential
        "alert_credential": (f"LoadCredentialEncrypted=bot:/etc/credstore.encrypted/{s.prefix}-alert-bot\n"
                             if telegram else ""),
        "sas_vault_order": f"BindsTo={timer}\nAfter={timer}\n" if vault else "",
        "sas_stop_order": "StopWhenUnneeded=yes\n" if vault else f"After={lease}\nBindsTo={lease}\n",
        "sas_stop_wake": "WakeSystem=yes\n" if vault else "",
        "sas_service": sas_service,
    }


class RenderError(Exception):
    pass


def values(s: config.Site) -> dict[str, str]:
    ports = s.data["ports"]
    tz = s.v("site", "timezone")
    v = {
        "PREFIX": s.prefix,
        "PREFIX_TITLE": s.prefix[:1].upper() + s.prefix[1:],
        "ETC": s.etc,
        "FW_LIB": s.fw_lib,
        "PY": s.python,
        "OPERATOR": s.operator,
        "TZ_SUFFIX": f" {tz}" if tz else "",
        "PROBE_HHMM": s.v("probe", "schedule"),
        "PROBE_UID": str(s.uid_min + 1),
        "AGW_ONLY_PORTS": ", ".join(str(p) for k, p in sorted(ports.items(), key=lambda kv: kv[1]) if k != "agw"),
    }
    names = paths.table(s)
    for key in ("SAS_AUDIT_DIR", "SAS_EVENTS", "SAS_SWEEP_DIR", "SAS_UNIT"):
        v[key] = names[key]
    v["SAS_SWEEP_PUB"] = os.path.dirname(names["SAS_SWEEP_REPORT"])
    for k, p in ports.items():
        v[f"PORT_{k.upper()}"] = str(p)
    return v


def site_values(s: config.Site) -> dict[str, str | None]:
    """The site package's own placeholders (its templates module's values(site)); None = the site does not have it."""
    from common import registry
    mod = registry.templates(s)
    fn = getattr(mod, "values", None) if mod is not None else None
    if fn is None:
        return {}
    core = values(s)
    out = {}
    for k, val in dict(fn(s)).items():
        if not isinstance(k, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", k) or k in core or k.startswith(
                ("PORT_", "ADAPTER", "CORE", "SITE")):
            raise RenderError(f"site template value {k!r}: an upper-case name the core does not use")
        if val is not None and not isinstance(val, str):
            raise RenderError(f"site template value {k}: a string or None")
        out[k] = val
    return out


def snippets(text: str, s: config.Site, where: str = "") -> str:
    """Replace each whole-line @SITE:<name>@ with the site package's snippet (rendered like the template)."""
    from common import registry

    def one(m: re.Match) -> str:
        mod = registry.templates(s)
        snip = (getattr(mod, "SNIPPETS", {}) if mod is not None else {}).get(m.group(1), "")
        if snip and not snip.endswith("\n"):
            raise RenderError(f"{where}: snippet {m.group(1)} must end with a newline")
        return snip

    text = SNIPPET_RE.sub(one, text)
    core = core_snippets(s)

    def one_core(m: re.Match) -> str:
        if m.group(1) not in core:
            raise RenderError(f"{where}: unknown core snippet @CORE:{m.group(1)}@")
        return core[m.group(1)]

    return CORE_RE.sub(one_core, text)


def fill(text: str, s: config.Site, where: str = "") -> str:
    text = snippets(text, s, where)
    vals = values(s)
    vals.update({k: v for k, v in site_values(s).items() if v is not None})

    def one(m: re.Match) -> str:
        key = m.group(1)
        if key.startswith("ADAPTER:"):
            _, name, k = key.split(":")
            ad = s.data.get("adapters", {}).get(name, {})
            if k not in ad or not isinstance(ad[k], (str, int)):
                raise RenderError(f"{where}: @{key}@ needs [adapters.{name}] {k} in the site config")
            return str(ad[k])
        if key not in vals:
            raise RenderError(f"{where}: unknown placeholder @{key}@")
        return vals[key]

    return PLACEHOLDER_RE.sub(one, text)


def _walk(base: str) -> list[str]:
    out = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for n in sorted(filenames):
            out.append(os.path.relpath(os.path.join(dirpath, n), base))
    return out


def sources(s: "config.Site | None" = None) -> list[tuple[str, str]]:
    """(template folder, relative path) of every template: the core's, then the site package's."""
    from common import registry
    out = [(TEMPLATES, rel) for rel in _walk(TEMPLATES)]
    site_dir = registry.templates_dir(s)
    if site_dir:
        out += [(site_dir, rel) for rel in _walk(site_dir)]
    return out


def templates() -> list[str]:
    return [rel for _base, rel in sources()]


def installed_path(rel: str, s: config.Site) -> str | None:
    """Where install-core puts a rendered file (rel: the rendered repo path), or None when it is not installed as a
    file of its own (a site adapter's file that its own install step places)."""
    from common import registry
    mod = registry.templates(s)
    own = getattr(mod, "installed_path", None) if mod is not None else None
    if own is not None:
        p = own(rel, s)
        if p:
            return p
    d, n = os.path.split(rel)
    if d in ("install/units", "alert/units", "jread/units"):
        return f"/etc/systemd/system/{n}"
    if d == "install/nft":
        return f"{s.etc}/nft/{n}"
    if d == "install/sysusers":
        return f"/etc/sysusers.d/{n}"
    if d == "jread" and n.startswith("sysusers-"):
        return f"/etc/sysusers.d/{n.removeprefix('sysusers-')}"
    if d == "install/queues":
        base, kind, _ = n.rsplit(".", 2)          # <operator>-queues.sysusers.conf
        return f"/etc/{kind}.d/{s.prefix}-{base}.conf"
    return None


def render(s: config.Site | None = None) -> dict[str, str]:
    """rendered repo path -> content."""
    s = s or config.site()
    out = {}
    for base, rel in sources(s):
        with open(os.path.join(base, rel), encoding="utf-8") as f:
            text = f.read()
        # a site service's file renders only on a site that has it: its adapter table ([adapters.<name>]) or its port
        # ([ports] <name>) is configured
        keys = [m.group(1) for m in PLACEHOLDER_RE.finditer(text)]
        unset = {k for k, v in site_values(s).items() if v is None}
        if any(k.startswith("ADAPTER:") and k.split(":")[1] not in s.data.get("adapters", {}) for k in keys) or \
                any(k.startswith("PORT_") and k[5:].lower() not in s.data["ports"] for k in keys) or \
                any(k in unset for k in keys):
            continue
        name = fill(rel, s, rel)
        if name in out:
            raise RenderError(f"{rel}: renders to {name} twice")
        out[name] = fill(text, s, rel)
    return out


def write(out_dir: str, s: config.Site | None = None) -> list[str]:
    written = []
    for rel, text in sorted(render(s).items()):
        p = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(p, 0o644)
        written.append(p)
    return written


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="render")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--out")
    g.add_argument("--list", action="store_true")
    ap.add_argument("--site", help="site.toml (default: the site this tree is configured for)")
    a = ap.parse_args(argv)
    try:
        s = config.load(a.site) if a.site else config.site()
        if a.list:
            for rel in sorted(render(s)):
                print(f"{rel}\t{installed_path(rel, s) or '-'}")
            return 0
        for p in write(a.out, s):
            print(f"wrote {p}")
    except (config.SiteError, RenderError) as e:
        print(f"render: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
