"""Fixed names, ports and paths (docs/contracts.md), derived from the site config (common/config.py).

Read as attributes (`paths.MINT_SOCKET`); every value is computed when it is asked for, never at import, so the site
config can change between tests. Environment overrides `<PREFIX>_MINT_SOCKET` etc. exist only for tests.
"""

from __future__ import annotations

import os

from common import config

# names a test may override through the environment, as <PREFIX>_<NAME> (I17_MINT_SOCKET for prefix i17)
_ENV_OVERRIDES = {
    "MINT_SOCKET": "MINT_SOCKET", "REFRESH_SOCKET": "REFRESH_SOCKET", "JWKS_PATH": "JWKS",
    "GATE_SOCKET": "GATE_SOCKET", "AGW_PORT": "AGW_PORT",
    "ALERT_SOCKET": "ALERT_SOCKET", "MANIFEST_DIR": "MANIFEST_DIR",
    "DOORS_DIR": "DOORS_DIR", "TIERS": "TIERS", "AGW_CONFIG": "AGW_CONFIG", "CREDSTORE": "CREDSTORE",
    "APPROVE_STATE": "APPROVE_STATE",
}


def table(s: "config.Site | None" = None) -> dict:
    """Every name for site s (default: the current site), without environment overrides."""
    s = s or config.site()
    p, ports = s.prefix, s.data["ports"]
    return {
        "MINT_SOCKET": f"/run/{p}-mint/mint.sock",
        "REFRESH_SOCKET": f"/run/{p}-mint/refresh.sock",
        "MINT_KEY_DIR": f"/var/lib/{p}-mint/keys",
        "JWKS_PATH": f"/var/lib/{p}-mint/pub/jwks.json",
        "GATE_SOCKET": f"/run/{p}-gate/api.sock",
        "AGW_HOST": "127.0.0.1",
        "AGW_PORT": ports["agw"],
        "AGW_READY": f"unix:/run/{p}-agw/ready.sock",
        "TG_SHIM_PORT": ports["telegram_shim"],
        "ADAPT_PORT": ports["adapt"],
        "FETCH_SHIM_PORT": ports["fetch_shim"],
        # site adapters and loopback MCP servers read their own [ports] entries (config.Site.port)
        "ALERT_SOCKET": f"/run/{p}-alert/alert.sock",
        "BRIDGE_PORT": s.v("gateway", "bridge_port"),
        "MANIFEST_DIR": f"{s.etc}/jobs",
        "ETC": s.etc,
        "FW_LIB": s.fw_lib,
        "APPROVE_ETC": f"{s.etc}/approve",                     # approvers, recovery phrase hash, tier list (root)
        "TIERS": s.v("approve", "tiers"),                      # the tier list (common/tiers.py)
        "DOORS_DIR": f"{s.etc}/doors",                         # one description per door (common/doors.py)
        "AGW_CONFIG": f"{s.etc}/agentgateway/config.yaml",     # the generated agentgateway config
        "APPROVE_STATE": f"/var/lib/{p}-approve",              # exec/ (0700) and gate/ (0755, read by the doors)
        "APPROVE_SOCKET": f"/run/{p}-approve/approve.sock",    # the approval service's one Unix socket
        "SAS_APPROVAL_SOCKET": f"/run/{p}-sas-approval/approval.sock",
        "SAS_STATUS": f"/srv/pub/{p}-mode/status.json",       # the root-published Sas lease
        "SAS_BOOT_ID": f"/run/{p}-mode/boot-id",              # for readers with ProcSubset=pid
        "SAS_COMMAND_SOCKET": f"/run/{p}-sas-elevate/command.sock",
        "SAS_COMMAND_LOG": f"/var/log/{p}-elevate/root-commands.jsonl",
        "SAS_ROOT_COMMAND": f"/usr/local/bin/{p}-sas-root",
        "SAS_UNIT": f"{p}-sas.service",
        "SAS_ELEVATE_UNIT": f"{p}-sas-elevate.service",
        "SITE_LIB": s.site_lib,
        "CREDSTORE": "/etc/credstore.encrypted",
        "TOKEN_HEADER": f"x-{p}-token",
        # the same names as sent on the wire (header names are case-insensitive; these keep today's spelling)
        "TOKEN_HEADER_NAME": f"X-{p[:1].upper() + p[1:]}-Token",
        "HOP_HEADER_NAME": f"X-{p[:1].upper() + p[1:]}-Hop",
        "FINAL_URL_HEADER_NAME": f"X-{p[:1].upper() + p[1:]}-Final-Url",
        "FETCH_HOST_HEADER": f"x-{p}-fetch-host",
        "PREFIX": p,
        "PY": s.python,
        "VAULT_USER": f"{p}-vault",                           # the vault door's service user (docs/vault.md)
        "VAULT_SOCKET": f"/run/{p}-vault/door.sock",
        "VAULT_ETC": f"{s.etc}/vault",                         # auth.json and keep.json, root-owned
        "VAULT_STATE": f"/var/lib/{p}-vault",
        "VAULT_LOG": f"/var/log/{p}-vault/reads.jsonl",
        "SAS_READ_SOCKET": f"/run/{p}-sas/read.sock",          # the Sas broker's vault reads (only while On)
        "SAS_RUN_DIR": f"/run/{p}-sas",
        "SAS_CONTROL_SOCKET": f"/run/{p}-sas/control.sock",
        "SAS_AUDIT_DIR": f"/var/lib/{p}-sas",
        "SAS_SWEEP_DIR": f"/run/{p}-sas-sweep",
        "SAS_SWEEP_REPORT": f"/srv/pub/{p}-sas-sweep/report.json",
        "SAS_SWEEP_UNIT": f"{p}-sas-sweep.service",
        "SAS_ENVELOPES": f"{s.etc}/approve/sas-envelopes",
        "SAS_DEVICES": f"{s.etc}/approve/sas-devices.json",
        "SAS_TPM_SHARE": f"/etc/credstore.encrypted/{p}-sas/{p}-sas-tpm-share",
        "SAS_EVENTS": f"/srv/pub/{p}-mode/events",
        "SAS_STOP_TIMER": f"{p}-sas-stop.timer",
    }


def get(name: str):
    s = config.site()
    t = table(s)
    if name not in t:
        raise AttributeError(f"common.paths has no {name}")
    env = _ENV_OVERRIDES.get(name)
    if env:
        val = os.environ.get(f"{s.env_prefix}_{env}")
        if val is not None:
            return int(val) if isinstance(t[name], int) else val
    return t[name]


def __getattr__(name: str):
    if name.startswith("__"):
        raise AttributeError(name)
    return get(name)
