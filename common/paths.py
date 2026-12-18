"""Derive the mechanism paths and wire names from the installed profile."""
from __future__ import annotations

import os
from common import config

_ENV_OVERRIDES = {"MINT_SOCKET": "MINT_SOCKET", "REFRESH_SOCKET": "REFRESH_SOCKET", "JWKS_PATH": "JWKS",
                  "GATE_SOCKET": "GATE_SOCKET", "AGW_PORT": "AGW_PORT", "MANIFEST_DIR": "MANIFEST_DIR",
                  "DOORS_DIR": "DOORS_DIR", "TIERS": "TIERS", "AGW_CONFIG": "AGW_CONFIG",
                  "CREDSTORE": "CREDSTORE", "APPROVE_STATE": "APPROVE_STATE"}


def table(s: config.Site | None = None) -> dict:
    s = s or config.site()
    p, etc = s.prefix, s.etc
    jobs = f"/usr/local/lib/{p}-jobs"
    door_dir = f"{etc}/doors"
    return {
        "PREFIX": p, "ETC": etc, "FW_LIB": s.fw_lib, "PY": s.python,
        "MINT_SOCKET": f"/run/{p}-mint/mint.sock",
        "REFRESH_SOCKET": f"/run/{p}-mint/refresh.sock",
        "MINT_KEY_DIR": f"/var/lib/{p}-mint/keys",
        "JWKS_PATH": f"/var/lib/{p}-mint/pub/jwks.json",
        "GATE_SOCKET": f"/run/{p}-gate/api.sock",
        "AGW_HOST": "127.0.0.1",
        "AGW_PORT": s.port("agw"),
        "AGW_READY": f"unix:/run/{p}-agw/ready.sock",
        "AGW_CONFIG": f"{etc}/agentgateway/config.yaml",
        "BRIDGE_PORT": s.v("gateway", "bridge_port"),
        "MANIFEST_DIR": f"{etc}/jobs",
        "DOORS_DIR": door_dir, "DOORS": door_dir,
        "CREDSTORE": "/etc/credstore.encrypted",
        "TOKEN_HEADER": f"x-{p}-token",
        "TOKEN_HEADER_NAME": f"X-{p.capitalize()}-Token",
        "HOP_HEADER_NAME": f"X-{p.capitalize()}-Hop",
        "APPROVE_ETC": f"{etc}/approve",
        "TIERS": s.v("approve", "tiers"),
        "APPROVE_STATE": f"/var/lib/{p}-approve",
        "APPROVE_GATE_STATE": f"/var/lib/{p}-approve/gate",
        "APPROVE_SOCKET": f"/run/{p}-approve/approve.sock",
        "APPROVE_ENROLL": f"/run/{p}-approve-enroll",
        "APPROVE_INDICATOR": f"/srv/pub/{p}-approve/indicator.json",
        "SAS_APPROVAL_SOCKET": f"/run/{p}-sas-approval/approval.sock",
        "SAS_STATUS": f"/srv/pub/{p}-mode/status.json",
        "SAS_BOOT_ID": f"/run/{p}-mode/boot-id",
        "SAS_COMMAND_SOCKET": f"/run/{p}-sas-elevate/command.sock",
        "SAS_COMMAND_LOG": f"/var/lib/{p}-elevate/root-commands.jsonl",
        "SAS_ROOT_COMMAND": f"/usr/local/bin/{p}-sas-root",
        "SAS_UNIT": f"{p}-sas.service",
        "SAS_ELEVATE_UNIT": f"{p}-sas-elevate.service",
        "SAS_RUN_DIR": f"/run/{p}-sas",
        "SAS_AUDIT_DIR": f"/var/lib/{p}-sas",
        "SAS_EVENTS": f"/srv/pub/{p}-mode/events",
        "JOBS_STORE": jobs,
        "JOBS_PRIVATE_STORE": jobs + "-private",
        "JOBS_RUN": jobs + "/run",
        "JOBS_CURRENT": jobs + "/current",
        "JOBS_CANDIDATE": jobs + "/candidate",
        "ROTATING_RUNTIME": f"/run/{p}-cred",
        "ROTATING_STATE": f"/run/{p}-reseal",
    }


def __getattr__(name: str):
    if name.startswith("__"):
        raise AttributeError(name)
    site = config.site()
    values = table(site)
    if name not in values:
        raise AttributeError(f"common.paths has no {name}")
    default = values[name]
    env = _ENV_OVERRIDES.get(name)
    if env and (override := os.environ.get(f"{site.env_prefix}_{env}")) is not None:
        return int(override) if isinstance(default, int) else override
    return default
