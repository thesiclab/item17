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
        "APPROVE_ENROLL": f"/run/{p}-approve-enroll",          # open only while approve-enroll adds a first browser key
        "APPROVE_PUSH_SUBS": f"/srv/pub/{p}-approve-push/subscriptions.json",  # phones that opted in (push class reads)
        "APPROVE_INDICATOR": f"/srv/pub/{p}-approve/indicator.json",  # the touch circle's state (desk touch service)
        "SAS_APPROVAL_SOCKET": f"/run/{p}-sas-approval/approval.sock",
        "SAS_STATUS": f"/srv/pub/{p}-mode/status.json",       # the root-published Sas lease
        "SAS_BOOT_ID": f"/run/{p}-mode/boot-id",              # for readers with ProcSubset=pid
        "SAS_COMMAND_SOCKET": f"/run/{p}-sas-elevate/command.sock",
        "SAS_COMMAND_LOG": f"/var/lib/{p}-elevate/root-commands.jsonl",
        "SAS_ROOT_COMMAND": f"/usr/local/bin/{p}-sas-root",
        "SAS_UNIT": f"{p}-sas.service",
        "SAS_ELEVATE_UNIT": f"{p}-sas-elevate.service",
        "SAS_SSH_CONFIG": f"/run/{p}-sas-elevate/ssh/ssh_config",
        "SAS_SSH_ETC": f"{s.etc}/sas-ssh",
        "SAS_SSH_SEAL": f"/etc/credstore.encrypted/{p}-sas-ssh/ssh-user-ca",
        "SAS_SSH_STATE": f"/var/lib/{p}-elevate",
        "SAS_SSH_ENV": f"{s.env_prefix}_SAS_SSH_CONFIG",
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
        "OAUTH_ETC": f"{s.etc}/mcp-oauth",
        "OAUTH_CREDSTORE": f"/etc/credstore.encrypted/{p}-agw",          # the gateway's credstore: oauth-<server>/ grants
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
        "UPGRADE_CONFIG": f"{s.etc}/upgrade/config.json",
        "UPGRADE_STATE": f"/var/lib/{p}-upgrade",
        "REMOTE_CONFIG": f"{s.etc}/remote/config.json",
        "REMOTE_STATE": f"/var/lib/{p}-remote",
        "REMOTE_RUNTIME": f"/run/{p}-remote",
        "REMOTE_SOCKET": f"/run/{p}-remote/remote.sock",
        "APPROVE_GATE_STATE": f"/var/lib/{p}-approve/gate",
        "JOBS_STORE": f"/usr/local/lib/{p}-jobs",
        "JOBS_PRIVATE_STORE": f"/usr/local/lib/{p}-jobs-private",
        "JOBS_RUN": f"/usr/local/lib/{p}-jobs/run",
        "JOBS_CURRENT": f"/usr/local/lib/{p}-jobs/current",
        "JOBS_CANDIDATE": f"/usr/local/lib/{p}-jobs/candidate",
        "JOBS_INSTALL_USER": f"{p}-jobs-install",
        "JOBS_INSTALL_QUEUE": f"/srv/queue/{p}-jobs-install",
        "JOBS_INSTALL_STATE": f"/var/lib/{p}-jobs-install",
        "JOBS_REVIEW_IN": f"/srv/queue/{p}-jobs-install-review",
        "JOBS_REVIEW_OUT": "/srv/pub/script-review/jobs",
        "JOBS_REVIEW_PRIVATE_OUT": "/var/lib/script-review/state/jobs-private",
        "JOBS_RELEASE_SPOOL": "/var/lib/jobs-release/state",
        "INSTALL_LOCK": f"/run/{p}-lock/install.lock",
        "RUN_STATE": f"/var/lib/{p}-run",
        "RUN_LOCAL_SOCKET": f"/run/{p}-run/exec.sock",
        "RUN_PEER_USER": f"{p}-scripts",
        "RUN_PLAN_USER": f"{p}-run-plan",
        "RUN_PUB": f"/srv/pub/{p}-scripts",
        "RUN_INBOX": f"/srv/queue/{p}-scripts",
        "RUN_REVIEW_PUB": f"/srv/pub/{s.v('scripts', 'review_class')}",
        "RUN_REVIEW_QUEUE": "/srv/queue/" + s.v("classes", "queue_names").get(
            s.v("scripts", "review_class"), s.v("scripts", "review_class")),
        "RUN_REVIEW_USER": f"job-{s.v('scripts', 'review_class')}",
        "RUN_JOBS_REVIEW_QUEUE": f"/srv/queue/{p}-jobs-install-review",
        "RUN_INSTALL_DIR": f"/usr/local/lib/{p}-fw-install",
        "RUN_ETC": f"{s.etc}/scripts",
        "RUN_REQUESTS": f"/srv/pub/{p}-scripts/requests",
        "OPS_SOCKET": f"/run/{p}-ops/ops.sock",
        "OPS_RUNTIME": f"/run/{p}-ops",
        "OPS_STATE": f"/var/lib/{p}-ops",
        "OPS_LOG": f"/var/log/{p}-ops",
        "JREAD_SOCKET": f"/run/{p}-jread/read.sock",
        "HEAL_CASE_QUEUE": "/srv/queue/" + s.v("classes", "queue_names").get("heal-agent", "heal-agent"),
        "HEAL_VERDICT_QUEUE": f"/srv/queue/{p}-heal",
        "HEAL_CASES_LOG": f"/srv/pub/{p}-heal/cases.jsonl",
        "DOCKER_UNIT": f"{p}-rootless-docker.service",
        "DOCKER_SLICE": f"{p}docker.slice",
        "DOCKER_RUNTIME_DIR": f"/run/{p}-rootless-docker",
        "DOCKER_LIB": f"/usr/local/lib/{p}-rootless-docker",
        "DOCKER_ETC": f"{s.etc}-rootless-docker",
        "DOCKER_DATA": f"/var/lib/{p}-rootless-docker",
        "DOCKER_UNIT_FILE": f"/etc/systemd/system/{p}-rootless-docker.service",
        "DOCKER_SLICE_FILE": f"/etc/systemd/system/{p}docker.slice",
        "EGRESS_LOADER": f"{p}-{s.operator}-egress.service",
        "GITHUB_IDENTITIES": s.v("github", "identities"),
        "GITHUB_GH_SOCKET": f"/run/{p}-gate/github.sock",
        "GITHUB_GIT_PORT": s.v("github", "git_port"),
        "GITHUB_BASIC": f"/run/{p}-agw/github/basic",
        "GITHUB_MACHINE_BASIC": f"/run/{p}-agw/github/machine-basic",
        "GITHUB_GH_CONFIG": f"{s.etc}/github/gh",
        "GITHUB_NFT_UNIT": f"{p}-github-nft.service",
        "GITHUB_NFT_CONFIG": f"{s.etc}/github/git.nft",
        "GITHUB_NFT_TABLE": f"{p}_github",
        "ROTATING_RUNTIME": f"/run/{p}-cred",
        "ROTATING_STATE": f"/run/{p}-reseal",
        "KEY_SWEEP_CONFIG": s.v("paths", "key_sweep_config"),
        "WALLET_CONFIG": s.v("paths", "wallet_config"),
        "WALLET_CREDSTORE": s.v("paths", "wallet_credstore"),
        "WALLET_STATE": f"/var/lib/{p}-wallet",
        "HEAL_VERDICT_QUEUE_NAME": f"{p}-heal",
        "AWS_EBS_SOCKET": f"/run/{p}-aws-ebs/agent.sock",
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
