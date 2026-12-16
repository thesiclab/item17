"""Site configuration: one root-owned site.toml holds every value that names a site.

Finding the file (no config argument: units run `python3 -I <script>`):

  1. an in-process override set with `use()` (tests),
  2. the environment variable ITEM17_SITE (tests and `--simulate` runs; only root sets a unit's environment),
  3. the file SITE at the top of the framework tree (`<FW_LIB>/SITE`, written root-owned by install-core): one line,
     the absolute path of site.toml (default /etc/<prefix>/site.toml).

Nothing is read at import time. Code asks `site()` when it needs a value, so a test can load two different site files
in one process (`use()` drops the cache). `from <module> import <site constant>` is not allowed in framework code: the
value would be frozen at import.

Validation is strict, like manifests: an unknown section or key is an error, except inside `[adapters.<name>]`, which
its adapter validates itself, and inside `[mcp.servers.<name>]`, whose keys are checked here.
"""

from __future__ import annotations

import copy
import ipaddress
import os
import re
import stat
import threading
import tomllib
from typing import Any
from urllib.parse import urlsplit

FW_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE_POINTER = os.path.join(FW_ROOT, "SITE")
ENV = "ITEM17_SITE"
SCHEMA_VERSION = 1

UNIT_CREDENTIAL_BYTES = 1 << 20  # systemd's aggregate plaintext budget per unit
RUN_TOKEN_BYTES = 32 << 10  # reserve for a fresh token, not just this invocation's token

PREFIX_RE = re.compile(r"^[a-z][a-z0-9]{0,14}$")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
CRED_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
WORD_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,40}$")
TZ_RE = re.compile(r"^$|^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$")
HHMM_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
UNIT_GLOB_RE = re.compile(r"^[A-Za-z0-9@._:*-]{1,128}$")
HOSTPORT_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$")
ABS_RE = re.compile(r"^/[A-Za-z0-9._/@+*-]*$")   # "*": a glob in protected_paths


class SiteError(Exception):
    """site.toml is missing, unreadable or invalid. The message names the key, never a secret (there are none)."""


# ---------------------------------------------------------------- schema
DEFAULT_SECRET_PATHS = ("~/.ssh", "~/.gnupg", "~/.claude/.credentials.json", "~/.config/gh", "~/.kube", "~/.aws",
                        "~/.docker/config.json", "~/.netrc", "~/.password-store", "~/.local/share/keyrings")

# section -> key -> (kind, default). "<prefix>" in a default string is replaced by [site] prefix after loading.
# Kinds: str, int, bool, strlist, path, pathlist ("~" expands against operator.home), table (free-form dict).

SCHEMA: dict[str, dict[str, tuple[str, Any]]] = {
    "site": {
        "name": ("name", None),                 # required: the trust domain (sub = spiffe://<name>/job/<class>)
        "prefix": ("prefix", "i17"),            # unit, user, path, header and env prefix
        "job_uid_min": ("int", 20000),
        "job_uid_max": ("int", 29999),
        "timezone": ("tz", ""),                 # empty = the host's zone
    },
    "operator": {
        "user": ("user", "operator"),
        "home": ("path", "/home/operator"),
        "session_units": ("unitlist", ["session-*.scope", "tmux-spawn-*.scope"]),
        "allowed_user_units": ("unitlist", []),
        "protected_paths": ("pathlist", ["~/.claude/settings.json", "~/.claude/hooks", "~/.ssh", "~/bin"]),
        "protected_parents": ("pathlist", ["~", "~/.claude", "~/.config"]),
        "job_code_dirs": ("pathlist", ["/srv/jobs"]),
        "host_label": ("word", None),           # default: [site] name
        # made inaccessible to a read_everything (backup) class: the usual credential files of common tools, no
        # one vendor's; a site adds its own vault CLI's folder. A missing path is fine (InaccessiblePaths=-).
        "secret_paths": ("pathlist", list(DEFAULT_SECRET_PATHS)),
        "forbidden_bind_paths": ("pathlist", ["~/.claude", "~/.config", "~/.ssh", "~/.local", "~/.gnupg"]),
        # folders under /srv/pub/<operator> the operator itself writes (the nightly check accepts its named entry there)
        "export_writes": ("wordlist", []),
    },
    "python": {
        "bin": ("path", "/usr/bin/python3"),
    },
    "gateway": {
        "agentgateway": ("path", "/usr/local/lib/<prefix>-agw/current/agentgateway"),
        "bridge_port": ("port", 8088),
        "ollama_port": ("port", None),         # opt-in: point at loopback Ollama with cloud disabled
                                              # (OLLAMA_NO_CLOUD=1) and the granted models installed locally
    },
    "ports": {
        "agw": ("port", 15100),
        "telegram_shim": ("port", 15110),
        "adapt": ("port", 15120),
        "fetch_shim": ("port", 15130),
        # adapters and loopback MCP servers of a site add entries here (validated as ports)
    },
    "network": {
        "ingress_cidrs": ("cidrlist", ["127.0.0.1/32"]),
        "lan_cidrs": ("cidrlist", []),
    },
    "fetch": {
        "user_agent": ("ua", "item17/0.1"),   # never "fetch": some sites answer 403 to it
    },
    "classes": {
        "read_everything": ("wordlist", []),
        # host paths (beyond the fixed list) a read_everything class must never see; /root is always added
        "read_everything_hidden": ("pathlist", []),
        # classes allowed routes.anthropic.edit_tool (the Edit-allowing job settings)
        "edit_tool": ("wordlist", []),
        # class -> the name of its own queue (/srv/queue/<name>, group q-<name>) when it is not the class name: a class
        # that took over a queue its writers already submit to (for example the operator's own queue)
        "queue_names": ("wordtable", {}),
        # class -> state folders outside /var/lib it owns and binds, which the operator's session also writes
        "state_binds": ("pathtable", {}),
    },
    "claude": {
        "bin": ("path", "/usr/local/lib/<prefix>-claude/current/claude"),
        "betas": ("strlist", []),
    },
    "codex": {
        "bin": ("path", "/usr/local/lib/<prefix>-codex/current/codex"),
    },
    "alert": {
        "sender": ("sender", "journal"),
        "telegram": ("table", {}),
    },
    "probe": {
        "schedule": ("hhmm", "05:30"),
        "telegram": ("table", {}),
    },
    "credentials": {
        "raw": ("credtable", {}),               # name -> what it is; a list of names is accepted too
        "rotating": ("table", {}),             # raw credential name -> the class that can re-seal it
    },
    "secret_guard": {
        "wrappers": ("wordlist", []),
        "allow": ("table", {}),
    },
    "backup": {                                 # the backup class (examples/classes/backup): restic to a rest-server
        "restic": ("path", "/usr/local/lib/<prefix>-restic/restic"),
        "repository": ("str", ""),              # "rest:https://<host>:<port>/<path>/"; empty = the class refuses to run
        "rest_user": ("str", ""),
        "cacert": ("path", ""),                 # the rest-server's certificate (pinned), root-owned
        "host": ("str", ""),                    # restic --host; empty = [operator] host_label
        "excludes_owner": ("str", ""),          # the user whose excludes file is honoured; empty = [operator] user
    },
    "approve": {                                # the approval service (docs/approve.md)
        "rp_id": ("str", ""),                   # WebAuthn relying party (host name); empty: no service
        "tiers": ("path", "/etc/<prefix>/approve/tiers.json"),  # the tier list every door and the gate read
        "window_s": ("int", 28800),             # how long one touch opens the window
        "grant_life_s": ("int", 7200),          # how long a touch's single-use grant waits for its door
        "request_life_s": ("int", 7200),        # how long a parked request waits for a touch
        "max_pending": ("int", 50),             # waiting requests at most
        "door_users": ("wordlist", []),         # system users whose processes may park actions (the doors)
        "signer_users": ("wordlist", []),       # system users that may deliver a proof (a touch service); root always
        "away_reminder_s": ("int", 900),        # one alert when a touch has waited this long (0 = off)
        "web_user": ("str", ""),
        "listen": ("str", ""),                  # the approval page's own private IPv4 address (port 443); empty: no page
        "operator_devices": ("table", {}),
        "cert_tool": ("path", "/usr/bin/tailscale"),
        "push_class": ("str", ""),             # the job class that sends phone alerts (approve-push); empty: no push   # tools/approve-cert: issues the page's certificate; empty: by hand      # name -> private IPv4 of a device that may cancel from the page                # the approval page's service user (docs/approve.md); empty: no page
    },
    "site_package": {
        "path": ("path", ""),
        "entry_points": ("table", {}),
    },
    "github": {
        "identities": ("path", ""),            # root-owned GitHub grant file; empty = off
        "git_port": ("port", 15181),
    },
    "paths": {
        "key_sweep_config": ("path", "/etc/<prefix>/key-sweep.toml"),
        "wallet_config": ("path", "/etc/<prefix>/wallet.toml"),
        "wallet_credstore": ("path", "/etc/credstore.encrypted/<prefix>-wallet"),
    },
    "telegram": {                              # named destinations for job-class routes (docs/site-settings.md)
        "targets": ("table", {}),
    },
    "tiers": {
        "answers": ("table", {}),              # optional changes to the initial approval tier list
    },
    "jobs_store": {                             # reviewed releases for job classes (docs/jobs-store.md)
        "enabled": ("bool", False),
        "repository": ("str", ""),
        "release_tag_re": ("str", "r-[0-9a-f]{7}"),
        "watch_classes": ("wordlist", []),
        "private_parts": ("wordlist", []),
        "review": ("bool", False),
    },
    "scripts": {                                # approve to run (docs/approve-to-run.md)
        "enabled": ("bool", False),
        "review_class": ("name", "script-review"),
        "max_run_s": ("int", 3600),
        "wait_human_s": ("int", 900),
        "test_credentials": ("strlist", []),
    },
    "egress": {
        "proxy": ("str", ""),
        "allow_dns": ("bool", False),
        "dns_address": ("str", "127.0.0.53"),   # local stub used only with allow_dns
        "docker": ("bool", False),
        "docker_archive_url": ("str", ""),
    },
    "slack_socket": {                           # the Slack Socket Mode door (docs/slack-socket.md); on with [ports] slack_socket
        "class": ("str", ""),                   # the one job class whose queue gets the events; empty = off
        "events": ("wordlist", ["app_mention"]),   # Events API event types written to the queue; the rest are acked and dropped
    },
    "heal": {                                   # the healer (docs/heal.md)
        "enabled": ("bool", False),
        "daily": ("hhmm", "07:05"),             # the daily summary line, in the site zone
        "restart": ("unitlist", []),            # always-on units it may restart; empty = the framework's services
        "scope": ("wordlist", []),              # more unit-name prefixes whose failures the heal agent looks at
        "never": ("unitlist", []),              # unit patterns the healer and its agent never touch
        "repos": ("strlist", []),               # repositories allowed in a fixed verdict; the public agent opens no PRs
    },
    "vault": {                                  # the vault front and door (docs/vault.md); no provider is required
        # name -> "<provider>:<vault id>", provider "pass" (Proton Pass, pass-cli) or "op" (1Password, op).
        # Example: { personal = "pass:AbC123", work = "op:xyz789" }. Empty: `item17 vault` has nothing to read.
        "vaults": ("table", {}),
        "default": ("str", ""),                 # the vault a read uses when it names none; empty = it must name one
        "pass_cli": ("path", "/usr/local/bin/pass-cli"),
        "op": ("path", "/usr/bin/op"),
    },
    "sas": {                                    # Sas Mode (docs/sas-mode.md)
        "ssh_certificates": ("bool", False),
        # "" = Sas Mode is root only (no vault). "pass" or "op": Sas On also unseals that provider's credential
        # (TPM share + the operator's key) and a root broker serves reads of `vaults` during the lease.
        "vault_provider": ("str", ""),
        "default_minutes": ("int", 60),
        "max_minutes": ("int", 240),
        "vaults": ("wordlist", []),             # names from [vault] vaults that the broker reads
        "provider_sha256": ("str", ""),         # the provider executable's pinned SHA-256 (required with a provider)
        "tpm_pcrs": ("str", "7"),               # PCRs the TPM share is sealed to ("" = host key only, no TPM)
        # the fixed WebAuthn PRF / hmac-secret input of the operator's keys; changing it invalidates every enrolled key
        "prf_input": ("str", "item17/sas-factor/v1"),
    },
    "upgrade": {
        "enabled": ("bool", False),
    },
    "remote": {
        "enabled": ("bool", False),
    },
    "ops": {
        "enabled": ("bool", False),
        "callers": ("table", {}),              # Unix account -> agent or requester table
        "data_roots": ("pathlist", []),
        "private_roots": ("pathlist", []),
        "protected_users": ("strlist", []),
        "firewall_cidrs": ("cidrlist", []),
        "network_interfaces": ("strlist", []),
        "apt_guarded_packages": ("strlist", []),
        "reboot_busy_units": ("unitlist", []),
    },
}
FREE_SECTIONS = ("adapters", "mcp")   # adapters.<name>: the adapter validates; mcp.servers.<name>: checked below
MCP_KEYS = {"url", "host", "tls", "path", "credential", "read_tools", "create_tools", "oauth"}
REQUIRED_PORTS = ("agw", "telegram_shim", "adapt", "fetch_shim")


def _expand(p: str, home: str) -> str:
    if p == "~":
        return home
    if p.startswith("~/"):
        return home.rstrip("/") + p[1:]
    return p


def _check(kind: str, v: Any, where: str) -> Any:
    def bad(why: str):
        raise SiteError(f"{where}: {why}")

    if kind == "bool":
        if not isinstance(v, bool):
            bad("must be a boolean")
        return v
    if kind == "ua":
        if not isinstance(v, str) or not re.fullmatch(r"[ -~]{1,80}", v) or "fetch" in v.lower():
            bad("1-80 printable characters, without the word fetch (some sites refuse such agents)")
        return v
    if kind in ("str", "tz", "hhmm", "sender", "name", "prefix", "user", "word", "path"):
        if not isinstance(v, str):
            bad("must be a string")
        if kind == "tz" and not TZ_RE.fullmatch(v):
            bad("not a time zone name")
        if kind == "hhmm" and not HHMM_RE.fullmatch(v):
            bad("must be HH:MM")
        if kind == "sender" and v not in ("journal", "telegram"):
            bad('must be "journal" or "telegram"')
        if kind == "name" and not NAME_RE.fullmatch(v):
            bad("must be lower-case letters, digits and dashes")
        if kind == "prefix" and not PREFIX_RE.fullmatch(v):
            bad("must be 1-15 lower-case letters and digits, starting with a letter")
        if kind == "user" and not USER_RE.fullmatch(v):
            bad("not a user name")
        if kind == "word" and not WORD_RE.fullmatch(v):
            bad("must be a short lower-case word")
        if kind == "path" and v and not (ABS_RE.fullmatch(v) or (v.startswith("~") and ABS_RE.fullmatch(v[1:] or "/"))):
            bad("must be an absolute path (or start with ~)")
        return v
    if kind == "bool":
        if not isinstance(v, bool):
            bad("must be true or false")
        return v
    if kind in ("int", "port"):
        if not isinstance(v, int) or isinstance(v, bool):
            bad("must be an integer")
        if kind == "port" and not 1 <= v <= 65535:
            bad("not a port")
        return v
    if kind in ("strlist", "wordlist", "pathlist", "unitlist", "cidrlist"):
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            bad("must be a list of strings")
        for x in v:
            if kind == "wordlist" and not WORD_RE.fullmatch(x):
                bad(f"{x!r} is not a short lower-case word")
            if kind == "pathlist":
                _check("path", x, where)
            if kind == "unitlist" and not UNIT_GLOB_RE.fullmatch(x):
                bad(f"{x!r} is not a unit name or glob")
            if kind == "cidrlist":
                try:
                    ipaddress.ip_network(x)
                except ValueError:
                    bad(f"{x!r} is not a CIDR")
        return list(v)
    if kind == "table":
        if not isinstance(v, dict):
            bad("must be a table")
        return copy.deepcopy(v)
    if kind in ("wordtable", "pathtable"):
        if not isinstance(v, dict):
            bad("must be a table")
        for k, d in v.items():
            if not WORD_RE.fullmatch(k):
                bad(f"{k!r} is not a class name")
            if kind == "wordtable" and (not isinstance(d, str) or not WORD_RE.fullmatch(d)):
                bad(f"{k}: a short lower-case name")
            if kind == "pathtable":
                if not isinstance(d, list) or not all(isinstance(x, str) and x.startswith("/") and ABS_RE.fullmatch(x)
                                                      and "*" not in x and ".." not in x.split("/") for x in d):
                    bad(f"{k}: a list of absolute paths")
        return copy.deepcopy(v)
    if kind == "credtable":
        if isinstance(v, list):
            v = {x: "" for x in v}
        if not isinstance(v, dict):
            bad("must be a table or a list of names")
        for k, d in v.items():
            if not CRED_RE.fullmatch(k) or not isinstance(d, str):
                bad(f"{k!r}: a credential name with a string description")
        return dict(v)
    raise AssertionError(kind)


def parse(doc: dict, source: str = "site.toml") -> "Site":
    if not isinstance(doc, dict):
        raise SiteError(f"{source}: not a table")
    if doc.get("schema") != SCHEMA_VERSION:
        raise SiteError(f"{source}: schema must be {SCHEMA_VERSION}")
    for k in doc:
        if k != "schema" and k not in SCHEMA and k not in FREE_SECTIONS:
            raise SiteError(f"{source}: unknown section [{k}]")
    raw_site = doc.get("site")
    if not isinstance(raw_site, dict) or "name" not in raw_site:
        raise SiteError(f"{source}: [site] name is required")
    prefix = raw_site.get("prefix", SCHEMA["site"]["prefix"][1])
    _check("prefix", prefix, f"{source}: site.prefix")
    out: dict[str, dict[str, Any]] = {}
    for sec, keys in SCHEMA.items():
        given = doc.get(sec, {})
        if not isinstance(given, dict):
            raise SiteError(f"{source}: [{sec}] must be a table")
        vals: dict[str, Any] = {}
        for k, v in given.items():
            if k not in keys:
                if sec == "ports":
                    vals[k] = _check("port", v, f"{source}: ports.{k}")
                    continue
                raise SiteError(f"{source}: unknown key {sec}.{k}")
            vals[k] = _check(keys[k][0], v, f"{source}: {sec}.{k}")
        for k, (kind, default) in keys.items():
            if k not in vals:
                if isinstance(default, str):
                    default = default.replace("<prefix>", prefix)
                vals[k] = copy.deepcopy(default)
        out[sec] = vals
    creds = out["credentials"]
    for name, owner in creds["rotating"].items():
        where = f"{source}: credentials.rotating"
        if name not in creds["raw"] or name in (".", "..", "run-token"):
            raise SiteError(f"{where}: use a name from credentials.raw, not a reserved name")
        if not isinstance(owner, str) or len(owner) < 3 or not NAME_RE.fullmatch(owner):
            raise SiteError(f"{where}: each credential must name a job class")
    s = out["site"]
    if not (0 < s["job_uid_min"] <= s["job_uid_max"] < 2 ** 31) or s["job_uid_min"] < 1000:
        raise SiteError(f"{source}: site.job_uid_min..job_uid_max must be a range at or above 1000")
    # the alert and probe chat targets: install-core writes them into alert.json and the probe class, so a missing or
    # malformed chat id is a one-line error here, not a traceback (or broken JSON) later
    if out["alert"]["sender"] == "telegram":
        _telegram_target(out["alert"]["telegram"], f"{source}: alert.telegram", 'with sender = "telegram"',
                         topics=True)
    if out["probe"]["telegram"]:
        _telegram_target(out["probe"]["telegram"], f"{source}: probe.telegram", "when given")
    for name, target in out["telegram"]["targets"].items():
        where = f"{source}: telegram.targets.{name}"
        _check("name", name, where)
        if not isinstance(target, dict):
            raise SiteError(f"{where}: must be a table")
        if set(target) - {"chat_id", "topic"}:
            raise SiteError(f"{where}: only chat_id and topic are allowed")
        _telegram_target(target, where, "for a named target")
        if target.get("topic", 0) >= 2 ** 31:
            raise SiteError(f"{where}.topic: must be below {2 ** 31}")
    op = out["operator"]
    home = op["home"]
    if not home.startswith("/"):
        raise SiteError(f"{source}: operator.home must be absolute")
    for key, path in out["paths"].items():
        if not path.startswith("/") or path.startswith("//") or path == "/" or "*" in path or "@" in path or \
                os.path.normpath(path) != path:
            raise SiteError(f"{source}: paths.{key}: use a normalized absolute path below / without globs or @")
        if key == "wallet_config" and any(path == folder or path.startswith(folder + "/") for folder in
                                          ("/home", "/root", "/run/user", "/tmp", "/var/tmp", "/dev")):
            raise SiteError(f"{source}: paths.{key}: choose a path visible to the wallet service (for example, under /etc)")
    ops = out["ops"]
    for user, lane in ops["callers"].items():
        _check("user", user, f"{source}: ops.callers")
        if user in ("root", f"{prefix}-ops") or lane not in ("agent", "requester"):
            raise SiteError(f"{source}: ops.callers: use non-root caller accounts and agent or requester tables")
    for user in ops["protected_users"]:
        _check("user", user, f"{source}: ops.protected_users")
    for key in ("data_roots", "private_roots"):
        ops[key] = [_expand(p, home) for p in ops[key]]
        if any(not p.startswith("/") or p.startswith("//") or p == "/" or "*" in p or
               os.path.normpath(p) != p for p in ops[key]):
            raise SiteError(f"{source}: ops.{key}: use normalized paths below / without globs")
    for k in ("protected_paths", "protected_parents", "job_code_dirs", "secret_paths", "forbidden_bind_paths"):
        op[k] = [_expand(p, home) for p in op[k]]
    if op["host_label"] is None:
        op["host_label"] = s["name"]
    for p in REQUIRED_PORTS:
        out["ports"].setdefault(p, SCHEMA["ports"][p][1])
    ss = out["slack_socket"]
    if ss["class"] and not NAME_RE.fullmatch(ss["class"]):
        raise SiteError(f"{source}: slack_socket.class must be a class name (or empty: the door is off)")
    if bool(ss["class"]) != ("slack_socket" in out["ports"]):
        raise SiteError(f"{source}: the Slack Socket Mode door needs both [slack_socket] class and [ports] slack_socket")
    _vault_and_sas(out["vault"], out["sas"], source)
    github = out["github"]
    identity_path = github["identities"]
    if identity_path and (not identity_path.startswith("/") or identity_path.startswith("//")
                          or os.path.normpath(identity_path) != identity_path or "*" in identity_path):
        raise SiteError(f"{source}: github.identities must be a normalized absolute file path")
    jobs = out["jobs_store"]
    if jobs["repository"] and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}",
                                               jobs["repository"]):
        raise SiteError(f"{source}: jobs_store.repository must be owner/name or empty")
    for key in ("watch_classes", "private_parts"):
        names = jobs[key]
        if len(set(names)) != len(names) or not all(NAME_RE.fullmatch(name) for name in names):
            raise SiteError(f"{source}: jobs_store.{key} must contain distinct class names")
    try:
        re.compile(jobs["release_tag_re"])
    except re.error as e:
        raise SiteError(f"{source}: jobs_store.release_tag_re is not a regular expression") from e
    scripts = out["scripts"]
    for name, lo, hi in (("max_run_s", 60, 3600), ("wait_human_s", 0, 900)):
        if not lo <= scripts[name] <= hi:
            raise SiteError(f"{source}: scripts.{name}: must be {lo}..{hi}")
    if any(not CRED_RE.fullmatch(n) or n in (".", "..") for n in scripts["test_credentials"]):
        raise SiteError(f"{source}: scripts.test_credentials: must contain credential names")
    egress = out["egress"]
    if egress["proxy"]:
        proxy = egress["proxy"]
        host, _, port = proxy.partition(":")
        try:
            valid = HOSTPORT_RE.fullmatch(proxy) and ipaddress.IPv4Address(host).is_loopback and 0 < int(port) <= 65535
        except ValueError:
            valid = False
        if not valid:
            raise SiteError(f"{source}: egress.proxy must be an IPv4 loopback address and port, or empty")
        egress["proxy"] = f"{host}:{int(port)}"
    if egress["docker"] and not egress["proxy"]:
        raise SiteError(f"{source}: egress.docker needs egress.proxy")
    where = f"{source}: egress.dns_address must be an IPv4 loopback address"
    try:
        dns = ipaddress.IPv4Address(egress["dns_address"])
    except ValueError as e:
        raise SiteError(where) from e
    if not dns.is_loopback:
        raise SiteError(where)
    if archive_url := egress["docker_archive_url"]:
        where = f"{source}: egress.docker_archive_url"
        _oauth_url(archive_url, where)
        if "?" in archive_url:
            raise SiteError(f"{where}: the archive directory URL must not have a query")
        egress["docker_archive_url"] = archive_url.rstrip("/")
    mcp = doc.get("mcp", {})
    if not isinstance(mcp, dict) or set(mcp) - {"servers"}:
        raise SiteError(f"{source}: [mcp] holds only [mcp.servers.<name>]")
    servers = {}
    relay_ports = set(out["ports"].values()) | {out["gateway"]["bridge_port"]}
    ollama_port = out["gateway"]["ollama_port"]
    if ollama_port is not None:
        if ollama_port in relay_ports:
            raise SiteError(f"{source}: gateway.ollama_port: port already in use")
        relay_ports.add(ollama_port)
    if identity_path:
        if github["git_port"] in relay_ports:
            raise SiteError(f"{source}: github.git_port: port already in use")
        relay_ports.add(github["git_port"])
    callback_ports = set()
    for name, spec in (mcp.get("servers") or {}).items():
        servers[name] = _mcp_server(name, spec, source, out["network"]["lan_cidrs"])
        oauth = servers[name].get("oauth")
        if oauth is not None:
            if oauth["port"] in relay_ports:
                raise SiteError(f"{source}: mcp.servers.{name}.oauth.port: port already in use")
            relay_ports.add(oauth["port"])
            callback_ports.add(oauth["callback_port"])
    if relay_ports & callback_ports:
        raise SiteError(f"{source}: mcp.servers: an OAuth callback port overlaps a service port")
    out["mcp"] = {"servers": servers}
    adapters = doc.get("adapters", {})
    if not isinstance(adapters, dict) or not all(isinstance(v, dict) for v in adapters.values()):
        raise SiteError(f"{source}: [adapters.<name>] must be tables")
    out["adapters"] = copy.deepcopy(adapters)
    return Site(out, source)


VAULT_PROVIDERS = ("pass", "op")
VAULT_REF_RE = re.compile(r"^(pass|op):([A-Za-z0-9_+=.-]{1,256})$")


def _vault_and_sas(vault: dict, sas: dict, source: str) -> None:
    from sasmode.lease import Policy

    try:
        Policy(sas["default_minutes"], sas["max_minutes"])
    except ValueError as e:
        raise SiteError(f"{source}: sas duration: {e}") from None
    for name, ref in vault["vaults"].items():
        if not WORD_RE.fullmatch(name) or not isinstance(ref, str) or not VAULT_REF_RE.fullmatch(ref):
            raise SiteError(f'{source}: vault.vaults.{name}: a short lower-case name = "pass:<id>" or "op:<id>"')
    if vault["default"] and vault["default"] not in vault["vaults"]:
        raise SiteError(f"{source}: vault.default: not a name in vault.vaults")
    provider = sas["vault_provider"]
    if provider and provider not in VAULT_PROVIDERS:
        raise SiteError(f'{source}: sas.vault_provider: "", "pass" or "op"')
    if not re.fullmatch(r"(|[0-9]{1,2}(\+[0-9]{1,2})*)", sas["tpm_pcrs"]):
        raise SiteError(f'{source}: sas.tpm_pcrs: PCR numbers joined by "+" (e.g. "7" or "7+14"), or ""')
    if not re.fullmatch(r"[ -~]{1,64}", sas["prf_input"]):
        raise SiteError(f"{source}: sas.prf_input: 1-64 printable ASCII characters")
    if not provider:
        if sas["vaults"] or sas["provider_sha256"]:
            raise SiteError(f"{source}: sas.vaults and sas.provider_sha256 need sas.vault_provider")
        return
    if not re.fullmatch(r"[0-9a-f]{64}", sas["provider_sha256"]):
        raise SiteError(f"{source}: sas.provider_sha256: the provider executable's SHA-256 (64 hex digits)")
    if not sas["vaults"]:
        raise SiteError(f"{source}: sas.vaults: at least one vault for the broker")
    for name in sas["vaults"]:
        ref = vault["vaults"].get(name)
        if ref is None or not ref.startswith(provider + ":"):
            raise SiteError(f"{source}: sas.vaults: {name} is not a {provider} vault in vault.vaults")


def _telegram_target(t: dict, where: str, when: str, *, topics: bool = False) -> None:
    """topics: the alert target may also route kinds to their own topics (`topics = { <alert kind> = <topic id> }`)."""
    extra = set(t) - {"chat_id", "topic", "credential"} - ({"topics"} if topics else set())
    if extra:
        raise SiteError(f"{where}: unknown key(s) {', '.join(sorted(extra))}")
    chat = t.get("chat_id")
    if isinstance(chat, bool) or not isinstance(chat, (str, int)) or not re.fullmatch(r"-?[0-9]{1,20}", str(chat)):
        raise SiteError(f"{where}.chat_id: a numeric chat id is required {when} (e.g. \"-1001234567890\")")
    topic = t.get("topic", 0)
    if isinstance(topic, bool) or not isinstance(topic, int) or topic < 0:
        raise SiteError(f"{where}.topic: a topic id (an integer, 0 for none)")
    cred = t.get("credential")
    if cred is not None and (not isinstance(cred, str) or not CRED_RE.fullmatch(cred)):
        raise SiteError(f"{where}.credential: a credential name")
    per_kind = t.get("topics", {})
    if not isinstance(per_kind, dict) or not all(
            isinstance(k, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", k) and isinstance(v, int)
            and not isinstance(v, bool) and 0 < v < 2 ** 31 for k, v in per_kind.items()):
        raise SiteError(f"{where}.topics: alert kind -> a positive topic id (e.g. {{ check = 101 }})")


def check_mcp_credential(cred: Any, where: str) -> None:
    """MCP credentials must never reuse the keys reserved for GitHub's constrained lanes."""
    from common import github_identities

    if cred is not None and (not isinstance(cred, str) or not CRED_RE.fullmatch(cred)):
        raise SiteError(f"{where}: a credential name")
    if cred in (github_identities.CLASSIC_CREDENTIAL, github_identities.MACHINE_CREDENTIAL):
        raise SiteError(f"{where}: credential name is reserved for a GitHub lane")


def _mcp_server(name: str, spec: Any, source: str, lan_cidrs: list[str]) -> dict:
    w = f"{source}: mcp.servers.{name}"
    if not WORD_RE.fullmatch(name) or not isinstance(spec, dict):
        raise SiteError(f"{w}: a short lower-case name with a table")
    extra = set(spec) - MCP_KEYS
    if extra:
        raise SiteError(f"{w}: unknown key(s) {', '.join(sorted(extra))}")
    if "url" in spec:
        m = re.fullmatch(r"(https?)://([A-Za-z0-9.-]+(?::[0-9]{1,5})?)(/[A-Za-z0-9._/-]*)?", str(spec["url"]))
        if not m:
            raise SiteError(f"{w}.url: an http(s) URL")
        scheme, hostport, path = m.group(1), m.group(2), m.group(3) or "/"
        host = hostport.rsplit(":", 1)[0]
        if ":" not in hostport:
            hostport += ":443" if scheme == "https" else ":80"
        tls = scheme == "https"
    else:
        hostport, tls, path = spec.get("host"), spec.get("tls", True), spec.get("path", "/mcp")
        if not isinstance(hostport, str) or not HOSTPORT_RE.fullmatch(hostport) or not isinstance(tls, bool):
            raise SiteError(f"{w}: give url, or host (host:port) with tls")
        host = hostport.rsplit(":", 1)[0]
    if not tls and not _plain_http_ok(host, lan_cidrs):
        raise SiteError(f"{w}: plain http only to loopback or a [network] lan_cidrs address")
    cred = spec.get("credential")
    check_mcp_credential(cred, f"{w}.credential")
    tools = spec.get("read_tools", [])
    if not isinstance(tools, list) or not all(isinstance(t, str) and WORD_RE.fullmatch(t) for t in tools):
        raise SiteError(f"{w}.read_tools: a list of tool names")
    create = spec.get("create_tools", {})
    if not isinstance(create, dict):
        raise SiteError(f"{w}.create_tools: a table tool -> {{forbid, allow}}")
    ct = {}
    for t, rule in create.items():
        if not isinstance(rule, dict) or set(rule) - {"forbid", "allow"}:
            raise SiteError(f"{w}.create_tools.{t}: a table with forbid and allow lists")
        ct[t] = {"forbid": tuple(rule.get("forbid", ())), "allow": tuple(rule.get("allow", ()))}
    out = {"host": hostport, "tls": tls, "path": path, "cred": cred, "read_tools": tuple(tools)}
    if ct:
        out["create_tools"] = ct
    if "oauth" in spec:
        if "credential" in spec or ct:
            raise SiteError(f"{w}.oauth: cannot use credential or create_tools")
        if not re.fullmatch(r"[a-z0-9-]{1,40}", name) or "url" not in spec or not tls:
            raise SiteError(f"{w}.oauth: requires a service instance name and an HTTPS server url")
        _oauth_url(spec["url"], f"{w}.url")
        out["oauth"] = _mcp_oauth(spec["oauth"], spec["url"], f"{w}.oauth")
    return out


def _oauth_url(value: Any, where: str) -> str:
    try:
        if isinstance(value, str) and re.fullmatch(r"https://[!-~]+", value) and not re.search(r"[\\#]", value):
            parts = urlsplit(value)
            if parts.hostname and parts.username is None and (parts.port is None or parts.port > 0):
                return value
    except ValueError:
        pass
    raise SiteError(f"{where}: an HTTPS URL without user info or a fragment")


def _mcp_oauth(spec: Any, url: str, where: str) -> dict:
    endpoints = {"authorize", "token", "register"}
    if not isinstance(spec, dict) or set(spec) - (endpoints | {"issuer", "scope", "resource", "port", "callback_port"}):
        raise SiteError(f"{where}: an OAuth table with known keys")
    issuer = _oauth_url(spec.get("issuer"), f"{where}.issuer")
    if "?" in issuer:
        raise SiteError(f"{where}.issuer: no query")
    scope = _check("str", spec.get("scope", ""), f"{where}.scope")
    if scope and not re.fullmatch(r"[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*", scope):
        raise SiteError(f"{where}.scope: space-separated OAuth scopes")
    resource = spec.get("resource", "")
    out = {"issuer": issuer, "scope": scope, "resource": _oauth_url(url if resource == "" else resource,
                                                                  f"{where}.resource"),
           "port": _check("port", spec.get("port"), f"{where}.port"),
           "callback_port": _check("port", spec.get("callback_port", 18647), f"{where}.callback_port")}
    if out["port"] == out["callback_port"]:
        raise SiteError(f"{where}.callback_port: must differ from the relay port")
    out.update({key: _oauth_url(spec[key], f"{where}.{key}") for key in endpoints if key in spec})
    return out


def _plain_http_ok(host: str, lan_cidrs: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost"
    return ip.is_loopback or any(ip in ipaddress.ip_network(c) for c in lan_cidrs)


class Site:
    """A validated site config. `s.v("operator", "home")` reads a key; the properties are the derived names."""

    def __init__(self, data: dict, source: str):
        self.data = data
        self.source = source

    def v(self, section: str, key: str) -> Any:
        return self.data[section][key]

    # --- names derived from [site]
    @property
    def name(self) -> str:
        return self.data["site"]["name"]

    @property
    def prefix(self) -> str:
        return self.data["site"]["prefix"]

    @property
    def env_prefix(self) -> str:
        """Prefix of environment variable names (I17_GW for prefix i17)."""
        return self.prefix.upper()

    @property
    def issuer(self) -> str:
        return f"{self.prefix}-mint/{self.name}"

    @property
    def audience(self) -> str:
        return f"{self.prefix}-gw"

    @property
    def sub_prefix(self) -> str:
        return f"spiffe://{self.name}/job/"

    @property
    def etc(self) -> str:
        return f"/etc/{self.prefix}"

    @property
    def fw_lib(self) -> str:
        return f"/usr/local/lib/{self.prefix}-fw"

    @property
    def site_lib(self) -> str:
        return f"/usr/local/lib/{self.prefix}-site"

    @property
    def uid_min(self) -> int:
        return self.data["site"]["job_uid_min"]

    @property
    def uid_max(self) -> int:
        return self.data["site"]["job_uid_max"]

    @property
    def operator(self) -> str:
        return self.data["operator"]["user"]

    @property
    def operator_home(self) -> str:
        return self.data["operator"]["home"]

    @property
    def python(self) -> str:
        return self.data["python"]["bin"]

    def port(self, name: str) -> int:
        return self.data["ports"][name]

    def lan_ok(self, addr: str) -> bool:
        """addr (an IP) is inside one of [network] lan_cidrs."""
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(c) for c in self.data["network"]["lan_cidrs"])

    def ingress_ok(self, addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(c) for c in self.data["network"]["ingress_cidrs"])

    def __repr__(self) -> str:
        return f"Site({self.name!r}, prefix={self.prefix!r}, from {self.source})"


# ---------------------------------------------------------------- loading


def load(path: str) -> Site:
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except FileNotFoundError:
        raise SiteError(f"site config {path} not found") from None
    except tomllib.TOMLDecodeError as e:
        raise SiteError(f"{path}: {e}") from None
    return parse(doc, path)


def read_trusted(path: str | os.PathLike[str]) -> str:
    """Read site text owned by the effective user through trusted directories."""
    source = os.fspath(path)
    absolute = source if os.path.isabs(source) else os.path.join(os.getcwd(), source)
    parts = [p for p in absolute.split("/") if p and p != "."]
    if ".." in parts or not parts or source.endswith(("/", "/.")):
        raise SiteError(f"untrusted site path: {source}")
    owner = os.geteuid()
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        parent = os.open("/", dir_flags)
        try:
            for i, part in enumerate(parts):
                st = os.fstat(parent)
                if st.st_uid not in (0, owner) or st.st_mode & 0o022:
                    raise SiteError(f"untrusted site directory: {source}")
                if i == len(parts) - 1:
                    fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                    break
                child = os.open(part, dir_flags, dir_fd=parent)
                os.close(parent)
                parent = child
        finally:
            os.close(parent)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
                raise SiteError(f"untrusted site file: {source}")
            return f.read().decode("utf-8")
    except OSError as e:
        raise SiteError(f"untrusted site path {source}: {e.strerror}") from None
    except UnicodeDecodeError as e:
        raise SiteError(f"{source}: {e}") from None


def load_trusted(path: str | os.PathLike[str]) -> Site:
    return loads(read_trusted(path), os.fspath(path))


def loads(text: str, source: str = "<string>") -> Site:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise SiteError(f"{source}: {e}") from None
    return parse(doc, source)


def pointer_path(fw_root: str = FW_ROOT) -> str | None:
    """The site.toml path named by <fw_root>/SITE, or None when there is no SITE file."""
    p = os.path.join(fw_root, "SITE")
    try:
        with open(p) as f:
            text = f.read().strip()
    except FileNotFoundError:
        return None
    if not text or "\n" in text or not text.startswith("/"):
        raise SiteError(f"{p}: must hold one absolute path")
    return text


_lock = threading.Lock()
_override: Site | None = None
_cache: dict[str, Site] = {}


def locate() -> str:
    env = os.environ.get(ENV)
    if env:
        return env
    p = pointer_path()
    if p:
        return p
    raise SiteError(f"no site config: {SITE_POINTER} is missing and {ENV} is not set "
                    "(install-core writes SITE; in a checkout pass --site FILE; tests set ITEM17_SITE)")


def site() -> Site:
    """The site config for this process (lazy, cached per path)."""
    if _override is not None:
        return _override
    path = locate()
    with _lock:
        s = _cache.get(path)
        if s is None:
            s = _cache[path] = load(path)
        return s


def use(s: "Site | str | None") -> None:
    """Tests: use this Site (or the site.toml at this path) for every later site() call; None clears it."""
    global _override
    with _lock:
        _cache.clear()
        _override = load(s) if isinstance(s, str) else s


class using:
    """Context manager: `with config.using(site): ...` restores the previous override afterwards."""

    def __init__(self, s: "Site | str"):
        self.new = load(s) if isinstance(s, str) else s

    def __enter__(self) -> Site:
        global _override
        self.old = _override
        _override = self.new
        return self.new

    def __exit__(self, *exc) -> None:
        global _override
        _override = self.old
