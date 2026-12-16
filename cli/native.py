"""Install and manage the separate Trailcam native pipe profile."""
import argparse
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

from cli import credential_status, ops, preflight
from cli.script import Bundle
from common import config, paths, tiers
from install import client_stamp, native_runtime, render
from manifest import schema

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
UNIT_DIR = "/etc/systemd/system"
PY = "/usr/bin/python3"
TMPFILES_DIR = "/etc/tmpfiles.d"
TG = "telegram-bot-token"

ABSENCE = credential_status.SAFE_PATHS + r'''
no_account() { ! getent passwd "$1" >/dev/null && ! getent group "$1" >/dev/null; }
'''

# The operation stores only its own files. A half-written snapshot is never used.
SNAPSHOT = r'''
save() {
    mkdir -m 0700 -- "$SAVE"
    for p in "${COPY[@]}"; do
        if ! absent "$ROOT$p"; then
            mkdir -p -- "$SAVE/$(dirname "$p")"
            cp -a -- "$ROOT$p" "$SAVE$p"
        fi
    done
}
restore() {
    for p in "${COPY[@]}"; do
        rm -rf -- "$ROOT$p"
        if ! absent "$SAVE$p"; then
            mkdir -p -- "$ROOT/$(dirname "$p")"
            cp -a -- "$SAVE$p" "$ROOT$p"
        fi
    done
}
'''


def runtime(s):
    return f"{s.fw_lib}/install/native_runtime.py"


def site_text(repo, operator):
    template = repo / "templates/install/trailcam-native.toml"
    return template.read_text(encoding="utf-8").replace("@OPERATOR@", operator)


def install_site(repo, operator, source):
    default = site_text(repo, operator)
    expected = config.loads(default)
    if source is None:
        return expected, None, expected.v("tiers", "answers")
    text = config.read_trusted(source)
    site = config.loads(text, str(source))
    answers = site.v("tiers", "answers")
    if all(site.data[key] == expected.data[key] for key in expected.data
           if key not in {"approve", "vault", "sas", "tiers"}):
        return site, text, answers
    # A policy-only site seeds the native profile without replacing it.
    if site.v("sas", "vault_provider") == expected.v("sas", "vault_provider"):
        return expected, None, answers
    raise ValueError("native --site must match the native site template outside [approve], [vault], [sas] and [tiers]")


def layout(s):
    p = s.prefix
    return (
        [f"{p}-{suffix}" for suffix in ("mint", "gate", "agw", "adapt", "approve-touch", "approve-web")],
        [f"{p}-{suffix}" for suffix in ("nft.service", "mint.service", "agw.service", "gate.service")],
        [f"{p}-adapt.socket", f"{p}-adapt.service"],
        [s.etc, s.fw_lib, f"/var/lib/{p}-mint", f"/var/lib/{p}-approve", f"/etc/credstore.encrypted/{p}-agw"],
    )


# Rendered by `approve-page setup`: it needs [approve] listen, which the install leaves empty.
PAGE_SOCKET = "@PREFIX@-approve-web.socket"


def _approval_paths(b, s):
    """Approval assets are staged on the empty profile, but not enabled before setup."""
    units = [f"@PREFIX@-{suffix}" for suffix in ("approve.service", "approve-touch.service", "approve-web.service",
                                                 "approve-cert.service", "approve-cert.timer")] + [PAGE_SOCKET]
    paths_by_template = {u: f"{UNIT_DIR}/{render.fill(u, s)}" for u in units}
    rule = "72-@PREFIX@-approve-touch.rules"
    paths_by_template[rule] = f"/etc/udev/rules.d/{render.fill(rule, s)}"
    b.array("APPROVAL_FILES", paths_by_template.values())
    units = [render.fill(u, s) for u in units]
    b.array("APPROVAL_UNITS", units)
    return paths_by_template, units


def _sas_paths(b, s):
    names = paths.table(s)
    units = {
        "sas.service": names["SAS_UNIT"],
        "sas-elevate.service": names["SAS_ELEVATE_UNIT"],
        "sas-stop.timer": f"{s.prefix}-sas-stop.timer",
        "sas-stop.service": f"{s.prefix}-sas-stop.service",
    }
    vault = bool(s.v("sas", "vault_provider"))
    if vault:
        units["sas-sweep.service"] = names["SAS_SWEEP_UNIT"]
    assets = {f"templates/sas/@PREFIX@-{name}": f"{UNIT_DIR}/{unit}" for name, unit in units.items()}
    assets["tools/@PREFIX@-sas-root"] = names["SAS_ROOT_COMMAND"]
    tmpfiles = ""
    if vault:
        tmpfiles = f"{TMPFILES_DIR}/{s.prefix}-sas.conf"
        assets["templates/sas/@PREFIX@-sas.conf"] = tmpfiles
    public = Path(names["SAS_STATUS"]).parent
    logs = str(Path(names["SAS_COMMAND_LOG"]).parent)
    b.array("SAS_UNITS", units.values())
    b.array("SAS_FILES", assets.values())
    lease_dirs = [public, *(Path(names[key]).parent for key in ("SAS_APPROVAL_SOCKET", "SAS_COMMAND_SOCKET", "SAS_BOOT_ID"))]
    b.array("SAS_LEASE_DIRS", lease_dirs + ([names["SAS_RUN_DIR"], names["SAS_SWEEP_DIR"]] if vault else []))
    retained = [names["SAS_AUDIT_DIR"], Path(names["SAS_SWEEP_REPORT"]).parent] if vault else []
    b.array("SAS_RETAINED_DIRS", retained)
    b.array("SAS_ENROLLMENT", [names[key] for key in ("SAS_DEVICES", "SAS_ENVELOPES", "SAS_TPM_SHARE")] if vault else [])
    b.var("SAS_TMPFILES", tmpfiles)
    b.var("SAS_SWEEP_UNIT", names["SAS_SWEEP_UNIT"] if vault else "")
    b.var("SAS_PUBLIC", public)
    b.var("SAS_LOGS", logs)
    return assets, [logs, *retained]


def native_state(s):
    return f"/usr/local/lib/{s.prefix}-native-install"


def profile_bundle(action, title, s):
    b = Bundle(f"native-{action}", title, s)
    b.rollback_on_failure = True
    b.state_path = native_state(s)
    b.var("PREFIX", s.prefix)
    b.var("ETC", s.etc)
    b.var("SITE_CONFIG", f"{s.etc}/site.toml")
    b.var("APPROVE_ETC", paths.table(s)["APPROVE_ETC"])
    b.var("APPROVE_STATE", paths.table(s)["APPROVE_STATE"])
    b.var("LIB_NATIVE", s.fw_lib)
    b.var("NATIVE_PY", PY)
    b.var("AGW_CONFIG", f"{s.etc}/agentgateway/config.yaml")
    b.var("AGW_BIN", f"{s.fw_lib}/agentgateway/agentgateway")
    b.var("SEAL", f"/etc/credstore.encrypted/{s.prefix}-agw/{TG}")
    b.var("CREDS_DROPIN", f"{UNIT_DIR}/{s.prefix}-agw.service.d")
    b.var("JOBS", f"{s.etc}/jobs")
    b.var("DOORS", f"{s.etc}/doors")
    b.var("RUNTIME", runtime(s))
    b.var("OPERATOR", s.operator)
    b.var("NATIVE_MARK", f"{s.etc}/native-owner")
    b.var("UNIT_DIR", UNIT_DIR)
    b.checks = ABSENCE + r'''
check 'trusted undo directory' safe_parent "$STATE"
check 'fresh undo path' absent "$UNDO"
if [[ "$SIMULATE" != 1 ]]; then
    [[ -t 0 ]] || die 'confirmation requires a terminal'
fi
'''
    b.undo_prelude = ABSENCE + r'''
check 'trusted undo directory' safe_parent "$STATE"
((FAILS == 0)) || die 'unsafe undo directory'
if [[ "$SIMULATE" != 1 ]]; then
    [[ $(id -u) == 0 && ( -t 0 || ${ITEM17_ROLLBACK:-} == 1 ) ]] || die 'undo needs root and a terminal'
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
fi
if [[ ${ITEM17_CONFIRMED:-} != 1 ]]; then
    lock=/root
    if [[ "$SIMULATE" == 1 ]]; then lock=$ROOT; else
        [[ ! -L "$lock" && $(stat -c '%u:%a' "$lock") == 0:700 ]] || die 'expected private /root for the native operation lock'
    fi
    exec {native_lock}<"$lock"
    flock -n "$native_lock" || die 'another native operation is running'
fi
'''
    return b


def framework_files(repo):
    for dirname in ("common", "manifest", "mint", "gate", "bridge", "agentgateway", "client/item17_client", "sasmode",
                    "sasmode/providers", "alert", "keysweep"):
        yield from sorted((repo / dirname).glob("*.py"))
    yield repo / "adapt/telegram_shim.py"
    yield repo / "heal/__init__.py"
    yield repo / "heal/names.py"      # manifest/schema.py: the heal-agent class name
    for name in ("approve_connector", "approve_gate", "approve_exec", "approve_gate_exec", "approve_operator_wire",
                 "approve_touch", "approve_web", "door_wire", "sas_exec", "vault_door", "vault_front", "vault_policy",
                 "vault_providers", "vault_types"):
        yield repo / f"adapt/{name}.py"
    yield from sorted((repo / "adapt/static").iterdir())
    for name in ("tiers-seed", "approve-enroll", "approve-master-set", "approve-cert", "item17-operator-shell"):
        yield repo / f"tools/{name}"
    yield repo / "hooks/session_gate.py"
    yield repo / "common/wordlist_eff_large.txt"
    yield from sorted((repo / "templates/approve").glob("*.json"))
    yield repo / "install/native_runtime.py"
    yield repo / "install/negtest_rules.py"
    yield repo / "install/secret_guard.py"   # the vault door's caller check
    for name in ("tools/item17-native", "tools/item17-door", "tools/door.py", "cli/door.py", "cli/native.py",
                 "cli/ops.py", "cli/script.py", "cli/preflight.py", "cli/credential_status.py",
                 "install/client_stamp.py", "install/render.py", "templates/install/trailcam-native.toml"):
        yield repo / name


def unit_text(repo, s, suffix):
    p = s.prefix
    source = repo / f"templates/install/units/@PREFIX@-{suffix}"
    text = render.fill(source.read_text(), s)
    text = text.replace("RuntimeDirectoryPreserve=yes", "RuntimeDirectoryPreserve=restart")
    if suffix in ("agw.service", "adapt.service", "mint.service", "gate.service"):
        text = text.replace("[Service]\n", "[Service]\nLimitCORE=0\n")
    if suffix == "gate.service":
        text = text.replace(f"Wants={p}-agw.service", f"Requires={p}-mint.service {p}-agw.service")
        text = text.replace(next(x for x in text.splitlines() if x.startswith("ExecStart=")),
                            f"ExecStart={PY} -IB {runtime(s)} gate")
        # Gate's existing TCP peer-UID check needs /proc/self/net/tcp.
        text = text.replace("ProcSubset=pid\n", "")
    elif suffix == "agw.service":
        text = text.replace(f"/usr/local/lib/{p}-agw/current/agentgateway", f"{s.fw_lib}/agentgateway/agentgateway")
        text = text.replace(f"+{s.fw_lib}/install/agw-negtest.sh", f"+{s.fw_lib}/install/native-isolation")
        text = text.replace(f"Requires={p}-nft.service", f"Requires={p}-nft.service {p}-mint.service")
    elif suffix == "nft.service":
        text = text.replace("WantedBy=multi-user.target", "WantedBy=multi-user.target nftables.service")
        text = text.replace(f"ExecStop=/usr/sbin/nft delete table inet {p}_agw",
                            f"ExecStop={s.fw_lib}/install/native-isolation remove")
    elif suffix == "adapt.service":
        text = text.replace("/adapt/telegram_shim.py\n", "/adapt/telegram_shim.py --direct\n")
    return text


ISOLATION_TEST = r'''#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "$1" in
remove) printf 'table inet TABLE_NAME\ndelete table inet TABLE_NAME\n' | /usr/sbin/nft -f -; exit ;;
pre)
    /usr/sbin/nft -j list table inet TABLE_NAME | /usr/bin/python3 -IB RULE_CHECK \
        --gate "GATE_USER:$(id -u GATE_USER)" --agw "AGW_USER:$(id -u AGW_USER)" \
        --gate-port AGW_PORT --agw-port ADAPT_PORT
    exit ;;
post) ;;
*) exit 2 ;;
esac
connect() {
    setpriv --reuid="$1" --regid="$(id -g "$1")" --clear-groups --no-new-privs -- \
        timeout 1 bash -c 'exec 3<>/dev/tcp/127.0.0.1/AGW_PORT'
}
for ((i=0; i<40; ++i)); do
    if ss -Hltn 'sport = :AGW_PORT' | grep -q .; then break; fi
    sleep .1
done
connect GATE_USER
rc=0
connect nobody || rc=$?
[[ "$rc" == 124 ]] || { echo 'TEST: direct gateway access was not dropped' >&2; exit 1; }
'''


def delegated_ids(etc=Path("/etc")):
    for line in (etc / "nsswitch.conf").read_text().splitlines():
        source, sep, backend = line.partition("#")[0].partition(":")
        if sep and source.strip() == "subid" and backend.split() != ["files"]:
            raise ValueError("cannot establish exclusive service identities with a non-file subordinate ID backend")
    ranges = []
    for name in ("subuid", "subgid"):
        path = etc / name
        if path.exists():
            for line in path.read_text().splitlines():
                if line and not line.startswith("#"):
                    _, start, count = line.split(":")
                    ranges.append(range(int(start), int(start) + int(count)))
    return ranges


def service_ids(count, etc=Path("/etc")):
    limits = {}
    for line in (etc / "login.defs").read_text().splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) == 2 and fields[0] in ("UID_MIN", "GID_MIN", "SYS_UID_MIN", "SYS_UID_MAX", "SYS_GID_MIN", "SYS_GID_MAX"):
            limits[fields[0]] = int(fields[1])
    reserved = delegated_ids(etc)
    low = max(limits.get(f"SYS_{k}_MIN", 101) for k in ("UID", "GID"))
    high = min(limits.get(f"SYS_{k}_MAX", limits.get(f"{k}_MIN", 1000) - 1) for k in ("UID", "GID"))
    ids = []
    for candidate in range(high, max(low, 1) - 1, -1):
        if any(candidate in block for block in reserved):
            continue
        for lookup in (pwd.getpwuid, grp.getgrgid):
            try:
                lookup(candidate)
            except KeyError:
                continue
            break
        else:
            ids.append(candidate)
            if len(ids) == count:
                return ids
    raise ValueError("insufficient unused, non-delegated system account IDs")


def build_install(s, repo, gid, gateway, ids=(), *, site_config=None, site_answers=None):
    b = profile_bundle("install", "install empty Trailcam pipe", s)
    source = repo / "install/credential-status/provider.py"
    site_paths = paths.table(s)
    provider = source.read_bytes().replace(b"@SAS_STATUS@", os.fsencode(site_paths["SAS_STATUS"]))
    status = credential_status.build(s, repo, provider=provider, gid=gid)
    for p, data in status.files.items():
        b.add(p, data, status.modes[p])
    b.vars.extend(status.vars)
    b.arrays.extend(status.arrays)
    users, core_units, adapter, trees = layout(s)
    approvals, approval_units = _approval_paths(b, s)
    sas, _ = _sas_paths(b, s)
    b.array("USERS", users)
    b.array("IDS", ids)
    b.array("CORE_UNITS", core_units)
    b.array("ALL_UNITS", core_units + adapter + approval_units)
    b.array("TREES", trees)
    b.array("CORE_PATHS", [f"{UNIT_DIR}/{u}" for u in core_units])
    b.array("RUNTIME_DIRS", [f"/run/{u}" for u in [*users, f"{s.prefix}-approve"]])
    b.var("AGW_PORT", s.port("agw"))
    b.var("ADAPT_PORT", s.port("telegram_shim"))
    b.var("TABLE", f"{s.prefix}_agw")
    b.var("GW_SHA", hashlib.sha256(gateway).hexdigest())
    for source in framework_files(repo):
        rel = source.relative_to(repo).as_posix()
        if rel == "client/item17_client/_stamp.py":
            b.add(f"{s.fw_lib}/{rel}", client_stamp.render(s))
        else:
            executable = rel.startswith(("tools/", "hooks/")) and os.access(source, os.X_OK)
            mode = 0o755 if executable else 0o644
            b.add(f"{s.fw_lib}/{rel}", source.read_bytes(), mode)
    if s.v("sas", "vault_provider"):
        for rel in ("tools/item17", "cli/main.py"):
            b.add(f"{s.fw_lib}/{rel}", (repo / rel).read_bytes(), 0o755 if rel.startswith("tools/") else 0o644)
    b.add(f"{s.fw_lib}/SITE", f"{s.etc}/site.toml\n")
    b.add(f"{s.etc}/site.toml", site_config if site_config is not None else site_text(repo, s.operator))
    if site_config is not None:
        b.add(f"{s.fw_lib}/install/native-site.toml", site_config)
    b.add(f"{s.etc}/native-owner", s.operator + "\n")
    for name, path in approvals.items():
        if name != PAGE_SOCKET:
            b.add(path, render.fill((repo / "templates/approve" / name).read_text(), s, name))
    for name, path in sas.items():
        text = render.fill((repo / name).read_text(), s, name)
        if path == site_paths["SAS_ROOT_COMMAND"]:
            b.add(f"{s.fw_lib}/tools/{Path(path).name}", text, 0o755)
            b.add(path, text, 0o755)
        else:
            b.add(path, text)
    tiers_path = Path(site_paths["TIERS"])
    if not tiers_path.is_relative_to(site_paths["APPROVE_ETC"]) or ".." in tiers_path.parts:
        raise ValueError("native tier list must be under the approval configuration directory")
    policy = repo / "templates/approve"
    catalog = json.loads((policy / "tiers-catalog.json").read_bytes())
    answers = json.loads((policy / "tiers-answers.json").read_bytes())
    if site_answers:
        answers = tiers.with_site_answers(answers, site_answers)
    b.add(str(tiers_path), tiers.dumps(tiers.seed(catalog, answers)))
    cfg, record = native_runtime.gateway_config({})
    b.add(f"{s.etc}/agentgateway/config.yaml", cfg)
    b.add(f"{s.etc}/agentgateway/config.yaml.sha256", record)
    b.add(f"{s.fw_lib}/agentgateway/agentgateway", gateway, 0o755)
    p = s.prefix
    iso = (ISOLATION_TEST.replace("TABLE_NAME", f"{p}_agw")
           .replace("RULE_CHECK", f"{s.fw_lib}/install/negtest_rules.py")
           .replace("ADAPT_PORT", str(s.port("telegram_shim"))).replace("AGW_PORT", str(s.port("agw")))
           .replace("GATE_USER", f"{p}-gate").replace("AGW_USER", f"{p}-agw"))
    b.add(f"{s.fw_lib}/install/native-isolation", iso, 0o755)
    nft = (f'table inet {p}_agw\ndelete table inet {p}_agw\ntable inet {p}_agw {{\n'
           ' chain output {\n  type filter hook output priority filter; policy accept;\n'
           f'  oifname "lo" tcp dport {s.port("agw")} meta skuid != "{p}-gate" counter drop\n'
           f'  oifname "lo" tcp dport {s.port("telegram_shim")} meta skuid != "{p}-agw" counter drop\n }}\n}}\n')
    b.add(f"{s.etc}/nft/{p}_agw.nft", nft)
    for unit in core_units:
        b.add(f"{UNIT_DIR}/{unit}", unit_text(repo, s, unit.removeprefix(f"{p}-")))
    for unit in adapter:
        text = unit_text(repo, s, unit.removeprefix(f"{p}-"))
        if unit.endswith(".socket"):
            text = text.replace("[Socket]", f"DefaultDependencies=no\nAfter={p}-nft.service\n"
                                f"BindsTo={p}-nft.service\nPartOf={p}-nft.service\n"
                                "Conflicts=shutdown.target\nBefore=shutdown.target\n\n[Socket]")
        b.add(f"{s.fw_lib}/install/{unit}", text)
    files = [p for p in b.files if p not in status.files]
    b.array("NFILES", files)
    b.array("NMODES", [f"{b.modes[p]:04o}" for p in files])
    mutable = {f"{s.etc}/site.toml", str(tiers_path)}
    b.array("NIMMUTABLE", [p for p in files if p not in mutable])
    b.checks += status.checks + r'''
check 'no active install record' absent "$STATE/current"
for p in "$LIB_NATIVE.d" "/usr/local/lib/$PREFIX-fw-install" "/usr/local/lib/$PREFIX-agw"; do
    check "no full-core footprint $p" absent "$ROOT$p"
done
for p in "${TREES[@]}" "${CORE_PATHS[@]}" "${APPROVAL_FILES[@]}" "${RUNTIME_DIRS[@]}" "$CREDS_DROPIN" \
         "${SAS_FILES[@]}" "${SAS_LEASE_DIRS[@]}" "${SAS_RETAINED_DIRS[@]}" "${SAS_ENROLLMENT[@]}" "$SAS_LOGS"; do
    check "fresh native destination $p" absent "$ROOT$p"
    check "trusted parent of $p" safe_parent "$(dirname "$ROOT$p")"
done
if [[ "$SIMULATE" != 1 ]]; then
    for name in "${USERS[@]}"; do check "fresh account $name" no_account "$name"; done
    check 'dedicated IDs reserved for all service accounts' test "${#IDS[@]}" = "${#USERS[@]}"
    for uid in "${IDS[@]}"; do check "unused account ID $uid" no_account "$uid"; done
    check 'no competing notifier account' no_account "job-$PREFIX-notifier"
    for u in "${ALL_UNITS[@]}" "${SAS_UNITS[@]}"; do check "fresh unit $u" no_unit "$u"; done
    check 'no competing notifier unit' no_unit "$PREFIX-job-$PREFIX-notifier.service"
    check 'no competing firewall table' absent_table
    for port in "$AGW_PORT" "$ADAPT_PORT"; do
        check "port $port is unused" port_unused "$port"
    done
fi
'''
    b.checks = ABS_TABLE + b.checks
    b.plan = ["Install an empty Trailcam mint, gate and pinned standalone agentgateway; install the job client/bridge.",
              "Install framework and config under $LIB_NATIVE and $ETC; add units under $UNIT_DIR.",
              "Generate a local mint signing key and enable ${CORE_UNITS[*]}.",
              "Stage local approvals (not enabled): ${APPROVAL_FILES[*]}; seed the approval tier list.",
              "Stage Sas Mode units and install its root command; leave Sas Mode Off.",
              "Create dedicated accounts and restrict local gateway access to the gate; no job, route, or seal is installed.",
              *status.plan]
    if s.v("sas", "vault_provider"):
        b.plan.insert(5, "Stage the Sas vault sandbox, wake timer and end-of-lease sweep; enroll separately.")
    b.apply = SAS_VAULT_TMPFILES + r'''
printf '%s\n%s\n' "$OPERATOR" "$(basename "$UNDO")" >"$STATE/current"
for i in "${!USERS[@]}"; do
    u=${USERS[i]}
    if [[ "$SIMULATE" == 1 ]]; then uid=0; else uid=${IDS[i]}; fi
    printf '%s %s %s\n' "$u" "$uid" "$uid" >>"$STATE/accounts-$TS"
    root_cmd groupadd --system --gid "$uid" "$u"
    root_cmd useradd --system --uid "$uid" --gid "$uid" --no-create-home --shell /usr/sbin/nologin "$u"
done
for i in "${!NFILES[@]}"; do
    p=${NFILES[i]}
    install -D -m "${NMODES[i]}" -- "$HERE/payload$p" "$ROOT$p"
done
install -d -m 0755 "$ROOT$JOBS" "$ROOT$DOORS" "$ROOT/var/lib/$PREFIX-mint" "$ROOT/var/lib/$PREFIX-mint/pub"
install -d -m 0700 "$ROOT/var/lib/$PREFIX-mint/keys" "$(dirname "$ROOT$SEAL")"
if [[ "$SIMULATE" != 1 ]]; then chown -R "$PREFIX-mint:$PREFIX-mint" "/var/lib/$PREFIX-mint"; fi
install -d -m 0755 "$ROOT$APPROVE_ETC" "$ROOT$APPROVE_STATE"
install -d -m 0700 "$ROOT$APPROVE_STATE/exec"
install -d -m 0755 -- "$ROOT$SAS_PUBLIC"
create_sas_vault_dirs
if [[ "$SIMULATE" == 1 ]]; then
    ITEM17_SITE="$ROOT$ETC/site.toml" "${NATIVE_SIM_PY:-$NATIVE_PY}" -IB "$ROOT$LIB_NATIVE/mint/server.py" keygen \
        --key-dir "$ROOT/var/lib/$PREFIX-mint/keys" --jwks "$ROOT/var/lib/$PREFIX-mint/pub/jwks.json"
else
    runuser -u "$PREFIX-mint" -- "$NATIVE_PY" -IB "$LIB_NATIVE/mint/server.py" keygen
fi
root_cmd systemctl daemon-reload
if [[ "$SIMULATE" == 1 ]] || systemctl is-active --quiet systemd-udevd.service; then
    root_cmd udevadm control --reload-rules
fi
root_cmd systemctl enable --now "${CORE_UNITS[@]}"
''' + status.apply + PROFILE_PATHS + r'''
profile_paths >"$STATE/paths-$TS"
sha256sum -- "${NIMMUTABLE[@]/#/$ROOT}" >"$STATE/payload-$TS.sha256"
'''
    b.verify = status.verify + r'''
info 'TEST: empty policy, verified binary payload and no enrollment material'
check_empty_config() {
    "${NATIVE_SIM_PY:-$NATIVE_PY}" -IB -c 'import json,sys; d=json.loads(open(sys.argv[1]).read().split("\n",1)[1]); assert d["routes"] == [] and len(d["gateways"]) == 1' "$ROOT$AGW_CONFIG"
}
v 'no gateway routes' check_empty_config
v 'no classes' test -z "$(ls -A -- "$ROOT$JOBS")"
v 'no seals' test -z "$(ls -A -- "$(dirname "$ROOT$SEAL")")"
v 'gateway has the staged digest' test "$(sha256sum <"$ROOT$AGW_BIN" | cut -d' ' -f1)" = "$GW_SHA"
v 'mint public keys exist' test -s "$ROOT/var/lib/$PREFIX-mint/pub/jwks.json"
if [[ "$SIMULATE" != 1 ]]; then
    "$NATIVE_PY" -IB "$RUNTIME" test
fi
'''
    b.undo_prelude += REMOVAL_PATHS + SAS_ENROLLMENT_ABSENCE
    b.undo_prelude += r'''
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    [[ $(sed -n '2p' "$STATE/current") == "undo-native-install-$TS.sh" ]] || die 'not the active install undo'
fi
for p in "${FILES[@]}" "$LIB" "$RUNDIR"; do
    safe_parent "$(dirname "$ROOT$p")" || die "unsafe status parent: $p"
done
'''
    b.undo = ('say "Remove the empty native pipe: ${CORE_UNITS[*]}, $LIB_NATIVE, $ETC and its mint keys."\n'
              + status.undo + '\n' + REMOVE_CORE)
    return b


ABS_TABLE = '''absent_table() {
    local tables
    tables=$(nft list tables) || return 1
    ! grep -Fxq "table inet $TABLE" <<<"$tables"
}
port_unused() {
    local sockets
    sockets=$(ss -Htan "sport = :$1") || return 1
    [[ -z "$sockets" ]]
}
'''


PROFILE_PATHS = r'''
profile_paths() {
    # Approval enrolment, tiers and runtime records are intentionally mutable.
    find "${TREES[@]/#/$ROOT}" \( -path "$ROOT$APPROVE_ETC/*" -o -path "$ROOT$APPROVE_STATE/*" \) -prune \
        -o -printf '%y:%m:%p\0' | LC_ALL=C sort -z
}
'''


REMOVAL_PATHS = PROFILE_PATHS + r'''
for p in "${TREES[@]}" "${CORE_PATHS[@]}" "${APPROVAL_FILES[@]}" "$CREDS_DROPIN" \
         "${SAS_FILES[@]}" "${SAS_LEASE_DIRS[@]}" "${SAS_RETAINED_DIRS[@]}" "$SAS_LOGS"; do
    safe_parent "$(dirname "$ROOT$p")" || die "unsafe parent of $p"
    [[ ! -L "$ROOT$p" ]] || die "replaced path: $p"
done
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    [[ $(cat "$ROOT$NATIVE_MARK") == "$OPERATOR" ]] || die 'native install does not belong to this operator'
    absent "$STATE/enrollment" || die 'finish the outstanding enrollment undo first'
    for p in "$JOBS" "$DOORS" "$(dirname "$SEAL")"; do
        safe_parent "$ROOT$p" || die "unsafe directory: $p"
        [[ -d "$ROOT$p" && -z $(ls -A -- "$ROOT$p") ]] || die "remove classes, doors and seals first: $p"
    done
    absent "$ROOT$CREDS_DROPIN" || die 'gateway credential override still present'
    installation=$(sed -n '2p' "$STATE/current")
    installation=${installation#undo-native-install-}
    profile_paths | cmp -s -- "$STATE/paths-${installation%.sh}" - || die 'installed paths changed; preserve local changes before removal'
    sha256sum --check --quiet -- "$STATE/payload-${installation%.sh}.sha256" || die 'preserve changed native files before removal'
    safe_parent "$ROOT$APPROVE_ETC" && safe_parent "$ROOT$APPROVE_STATE" || die 'unsafe approval directory'
    [[ -f "$ROOT$SITE_CONFIG" && ! -L "$ROOT$SITE_CONFIG" && -O "$ROOT$SITE_CONFIG" ]] || die 'unsafe site config'
    (( (8#$(stat -c %a "$ROOT$SITE_CONFIG") & 022) == 0 )) || die 'unsafe site config mode'
    "${NATIVE_SIM_PY:-$NATIVE_PY}" -IB "$ROOT$RUNTIME" check-site "$ROOT$SITE_CONFIG" "$OPERATOR" \
        || die 'preserve changed native site settings outside [approve] before removal'
    if [[ "$SIMULATE" != 1 ]]; then
        while read -r u uid gid; do
            [[ $(id -u "$u") == "$uid" && $(id -g "$u") == "$gid" ]] || die "service identity changed: $u"
            [[ $(getent group "$u" | cut -d: -f3) == "$gid" ]] || die "service group changed: $u"
        done <"$STATE/accounts-${installation%.sh}"
    fi
fi
'''

SAS_ENROLLMENT_ABSENCE = r'''
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    for p in "${SAS_ENROLLMENT[@]}"; do
        absent "$ROOT$p" || die 'undo Sas enrollment before removing the native profile'
    done
fi
'''


STOP_SAS = r'''
stop_sas() {
    local u
    local -a installed_units=()
    for u in "${SAS_UNITS[@]}"; do
        [[ "$u" != "$SAS_SWEEP_UNIT" ]] || continue
        if [[ -f "$ROOT$UNIT_DIR/$u" ]]; then installed_units+=("$u"); fi
    done
    if ((${#installed_units[@]})); then root_cmd systemctl stop -- "${installed_units[@]}"; fi
    # Lease teardown may enqueue a sweep. Stop the sweep only after the lease is down.
    if [[ -n "$SAS_SWEEP_UNIT" && -f "$ROOT$UNIT_DIR/$SAS_SWEEP_UNIT" ]]; then
        root_cmd systemctl stop -- "$SAS_SWEEP_UNIT"
    fi
}
'''


SAS_VAULT_TMPFILES = r'''
create_sas_vault_dirs() {
    [[ -n "$SAS_TMPFILES" ]] || return 0
    if [[ "$SIMULATE" == 1 ]]; then
        local kind directory mode
        while read -r kind directory mode _; do
            if [[ "$kind" == d ]]; then install -d -m "$mode" -- "$ROOT$directory"; fi
        done <"$ROOT$SAS_TMPFILES"
    else
        systemd-tmpfiles --create "$SAS_TMPFILES"
    fi
}
'''


SAS_STATE = r'''
clear_sas_state() {
    rm -rf -- "${SAS_LEASE_DIRS[@]/#/$ROOT}"
}
'''


REMOVE_CORE = STOP_SAS + SAS_STATE + r'''
stop_sas
for ((i=${#APPROVAL_UNITS[@]}-1; i>=0; --i)); do
    u=${APPROVAL_UNITS[i]}
    if [[ -f "$ROOT$UNIT_DIR/$u" ]]; then root_cmd systemctl disable --now "$u"; fi
done
for ((i=${#CORE_UNITS[@]}-1; i>=0; --i)); do
    u=${CORE_UNITS[i]}
    if [[ -f "$ROOT$UNIT_DIR/$u" ]]; then root_cmd systemctl disable --now "$u"; fi
done
rm -f -- "${CORE_PATHS[@]/#/$ROOT}" "${APPROVAL_FILES[@]/#/$ROOT}" "${SAS_FILES[@]/#/$ROOT}"
clear_sas_state
rm -rf -- "$ROOT$SAS_LOGS" "${SAS_RETAINED_DIRS[@]/#/$ROOT}"
for p in "${TREES[@]}"; do rm -rf -- "$ROOT$p"; done
root_cmd systemctl daemon-reload
if [[ "$SIMULATE" == 1 ]] || systemctl is-active --quiet systemd-udevd.service; then
    root_cmd udevadm control --reload-rules
fi
if [[ -f "$STATE/accounts-$TS" ]]; then
    while read -r u uid gid; do
        if [[ "$SIMULATE" == 1 ]]; then
            root_cmd userdel "$u"
        else
            if getent passwd "$u" >/dev/null; then
                [[ $(id -u "$u") == "$uid" && $(id -g "$u") == "$gid" ]] || die "account changed: $u"
                userdel "$u"
            fi
            if group=$(getent group "$u"); then
                [[ $(cut -d: -f3 <<<"$group") == "$gid" ]] || die "group changed: $u"
                groupdel "$u"
            fi
        fi
    done <"$STATE/accounts-$TS"
fi
rm -f -- "$STATE/current"
for p in "${CORE_PATHS[@]}" "${APPROVAL_FILES[@]}" "${TREES[@]}" "${SAS_FILES[@]}" \
         "${SAS_LEASE_DIRS[@]}" "${SAS_RETAINED_DIRS[@]}" "$SAS_LOGS" "$STATE/current"; do
    absent "$ROOT${p#"$ROOT"}" || die "native path still present: $p"
done
info 'TEST: native pipe removed.'
'''


def profile_paths(b, s):
    users, core, adapter, trees = layout(s)
    b.array("USERS", users)
    b.array("CORE_UNITS", core)
    b.array("ALL_UNITS", core + adapter)
    b.array("TREES", trees)
    b.array("CORE_PATHS", [f"{UNIT_DIR}/{u}" for u in core])
    approvals, _ = _approval_paths(b, s)
    sas, sas_data = _sas_paths(b, s)
    return core, trees, approvals, sas, sas_data


def owned_profile(root, s):
    p = root / s.etc.lstrip("/") / "native-owner"
    for d in (p.parent, *p.parent.parents):
        if d == root:
            break
        secure(d, os.geteuid(), directory=True)
    secure(p, os.geteuid())
    if p.read_text() != s.operator + "\n":
        raise ValueError("native install does not belong to this operator")


def build_uninstall(s, root):
    owned_profile(root, s)
    state = root / native_state(s).lstrip("/")
    for d in state.parents:
        if d == root:
            break
        secure(d, os.geteuid(), directory=True)
    secure(state, os.geteuid(), directory=True)
    current = state / "current"
    secure(current, os.geteuid())
    operator, filename = current.read_text().splitlines()
    if operator != s.operator or not re.fullmatch(r"undo-native-install-[0-9T]+\.sh", filename):
        raise ValueError("invalid native install record")
    installed = state / filename
    secure(installed, os.geteuid())
    b = profile_bundle("uninstall", "uninstall empty Trailcam pipe", s)
    status_unit = credential_status.UNIT
    units = [f"{status_unit}.socket", f"{status_unit}.service"]
    core, trees, approvals, sas, sas_data = profile_paths(b, s)
    b.var("INSTALL_UNDO", installed.name)
    b.var("STATUS_DIR", f"/run/{status_unit}")
    b.array("COPY", [*trees, credential_status.LIB, *(f"{UNIT_DIR}/{u}" for u in core + units),
                     *approvals.values(), *sas.values(), *sas_data])
    b.array("ENABLE", core + units[:1])
    b.var("STATUS_SERVICE", units[1])
    b.checks += REMOVAL_PATHS + SAS_ENROLLMENT_ABSENCE
    b.checks += r'''
for p in "${COPY[@]}" "$STATUS_DIR"; do
    check "trusted parent of $p" safe_parent "$(dirname "$ROOT$p")"
    [[ ! -L "$ROOT$p" ]] || die "replaced path: $p"
done
if [[ "$SIMULATE" != 1 ]]; then
    for u in "${APPROVAL_UNITS[@]}"; do
        if systemctl is-active --quiet "$u" || systemctl is-enabled --quiet "$u"; then
            die "disable and stop $u before taking the approval-state snapshot"
        fi
    done
fi
'''
    b.plan = ["Remove only this profile using its install undo; no job classes or seals may remain.",
              "Remove local approval assets: ${APPROVAL_FILES[*]}.",
              "Stop Sas Mode and remove its units, command and lease state; do not save the lease.",
              "Save the empty profile and service account IDs privately so a failed removal can be reversed."]
    b.apply = SNAPSHOT + STOP_SAS + r'''
stop_sas
SAVE="$STATE/uninstall-$TS.before"
save
cp -- "$STATE/current" "$SAVE/current"
cp -- "$STATE/accounts-${installation%.sh}" "$SAVE/accounts"
touch -- "$SAVE/removing"
ITEM17_CONFIRMED=1 bash "$STATE/$INSTALL_UNDO" --yes
'''
    b.var("TABLE", f"{s.prefix}_agw")
    b.verify = ABS_TABLE + r'''
info 'TEST: native payload and active services removed'
v 'removed active profile record' absent "$STATE/current"
for p in "${COPY[@]}"; do v "removed $p" absent "$ROOT$p"; done
for p in "${SAS_LEASE_DIRS[@]}"; do v "removed $p" absent "$ROOT$p"; done
v 'removed status runtime directory' absent "$ROOT$STATUS_DIR"
v 'removed approval runtime directory' absent "$ROOT/run/$PREFIX-approve"
for u in "${USERS[@]}"; do v "removed runtime directory $u" absent "$ROOT/run/$u"; done
if [[ "$SIMULATE" != 1 ]]; then
    v 'native firewall table removed' absent_table
    for u in "${USERS[@]}"; do v "removed account $u" no_account "$u"; done
    inactive() { ! systemctl is-active --quiet "$1"; }
    for u in "${ENABLE[@]}" "${APPROVAL_UNITS[@]}" "${SAS_UNITS[@]}" "$STATUS_SERVICE"; do v "inactive $u" inactive "$u"; done
fi
'''
    b.undo = SNAPSHOT + SAS_STATE + SAS_VAULT_TMPFILES + r'''
SAVE="$STATE/uninstall-$TS.before"
[[ -f "$SAVE/removing" ]] || exit 0
say 'Restore the saved empty native pipe (including its original mint keys)'
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    absent "$STATE/current" || die 'another native install is active'
    for p in "${COPY[@]}" "${SAS_LEASE_DIRS[@]}"; do absent "$ROOT$p" || die "refusing to replace $p"; done
    confirm
fi
for p in "${COPY[@]}" "${SAS_LEASE_DIRS[@]}"; do
    safe_parent "$(dirname "$ROOT$p")" || die "unsafe restore parent: $p"
done
if [[ "$SIMULATE" != 1 ]]; then
    while read -r name uid gid; do
        if ! getent group "$name" >/dev/null; then groupadd --system --gid "$gid" "$name"; fi
        if ! getent passwd "$name" >/dev/null; then
            useradd --system --uid "$uid" --gid "$gid" --no-create-home --shell /usr/sbin/nologin "$name"
        fi
        [[ $(id -u "$name") == "$uid" && $(id -g "$name") == "$gid" ]] || die "account collision: $name"
    done <"$SAVE/accounts"
fi
restore
clear_sas_state
install -d -m 0755 -- "$ROOT$SAS_PUBLIC"
create_sas_vault_dirs
cp -- "$SAVE/current" "$STATE/current"
root_cmd systemctl daemon-reload
if [[ "$SIMULATE" == 1 ]] || systemctl is-active --quiet systemd-udevd.service; then
    root_cmd udevadm control --reload-rules
fi
root_cmd systemctl enable --now "${ENABLE[@]}"
root_cmd systemctl start "$STATUS_SERVICE"
if [[ "$SIMULATE" != 1 ]]; then "$NATIVE_PY" -IB "$RUNTIME" test; fi
rm -f -- "$SAVE/removing"
info 'TEST: empty native pipe restored'
'''
    return b


NOTIFIER = "trailcam-notifier"


def notifier(s, uid, chat, topic):
    command = [PY, "-IB", runtime(s), "notify"]
    return (f'schema = 1\nclass = "{NOTIFIER}"\nuid = {uid}\ncommand = {json.dumps(command)}\n'
            f'[token]\nttl_seconds = {native_runtime.MAX_TTL}\nmax_lifetime_seconds = {native_runtime.MAX_TTL}\n'
            '[routes.telegram]\nverbs = ["sendMessage"]\ncontent = "restricted"\nwords = ["test", "ready"]\n'
            f'chat_id = "{chat}"\ntopic = {topic}\nmax_bytes = 256\n')


def notifier_unit(s, m, *, offline=False):
    p = s.prefix
    return f'''[Unit]
Description=Trailcam Telegram notifier (one fixed destination)
Requires={p}-gate.service {p}-adapt.socket
After={p}-gate.service {p}-adapt.socket

[Service]
Type=oneshot
User={m.user}
Group={m.user}
LoadCredential=run-token:{paths.MINT_SOCKET}
RuntimeDirectory={p}-notifier
RuntimeDirectoryMode=0700
TemporaryFileSystem=/run:ro
BindReadOnlyPaths=/run/{p}-mint /run/{p}-gate
BindPaths=/run/{p}-notifier
LimitCORE=0
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
TimeoutStartSec=45s
ExecStart={PY} -IB {s.fw_lib}/bridge/bridge.py --listen-unix /run/{p}-notifier/bridge.sock -- {" ".join([*m.command[:-1], "test-notifier"] if offline else m.command)}
'''


def build_enroll(s, uid, chat, topic, root=""):
    b = profile_bundle("enroll-telegram", "enroll first Trailcam Telegram notifier", s)
    b.undo_prelude = """[[ "$SIMULATE" != 1 ]] || die 'Telegram enrollment undo cannot run in simulation'\n""" + b.undo_prelude
    if not (chat and -10**20 < chat < 10**20 and 0 <= topic < 10**9):
        raise ValueError("expected a nonzero numeric Telegram chat and a nonnegative topic ID below 1000000000")
    spec = notifier(s, uid, chat, topic)
    m = schema.parse(tomllib.loads(spec))
    cfg, record = native_runtime.gateway_config({m.job_class: m}, root)
    p = s.prefix
    adapter = layout(s)[2]
    job = f"{UNIT_DIR}/{m.unit}"
    cfg_path = f"{s.etc}/agentgateway/config.yaml"
    manifest = f"{s.etc}/jobs/{m.job_class}.toml"
    paths_ = [f"{UNIT_DIR}/{u}" for u in adapter]
    b.var("CLASS_USER", m.user)
    b.var("CLASS_UID", uid)
    b.var("JOB_UNIT", m.unit)
    b.var("MANIFEST", manifest)
    b.var("SOCKET_UNIT", adapter[0])
    b.var("SHIM_UNIT", adapter[1])
    b.var("JOB_PATH", job)
    b.array("ADAPTER_PATHS", paths_)
    b.array("COPY", [cfg_path, cfg_path + ".sha256", manifest, job, *paths_, f"/etc/credstore.encrypted/{p}-agw/{TG}",
                     f"{UNIT_DIR}/{p}-agw.service.d/10-native.conf"])
    b.add(manifest, spec)
    b.add(cfg_path, cfg)
    b.add(cfg_path + ".sha256", record)
    b.add(job, notifier_unit(s, m))
    b.add(f"{s.etc}/staging/test-notifier.service", notifier_unit(s, m, offline=True))
    b.add(f"{s.etc}/staging/credentials.conf", f"[Unit]\nBindsTo={adapter[0]}\nAfter={adapter[0]}\n\n"
          f"[Service]\nLoadCredentialEncrypted={TG}:/etc/credstore.encrypted/{p}-agw/{TG}\n")
    profile_paths(b, s)
    b.var("ADAPT_PORT", s.port("telegram_shim"))
    b.checks = ABS_TABLE + b.checks + REMOVAL_PATHS + r'''
for unit in "$JOB_UNIT" "$SOCKET_UNIT" "$SHIM_UNIT"; do
    check "fresh unit $unit" no_unit "$unit"
    check "fresh file $unit" absent "$ROOT$UNIT_DIR/$unit"
done
check 'fresh class account' no_account "$CLASS_USER"
check 'unused class uid' no_account "$CLASS_UID"
check 'fresh notifier runtime directory' absent "/run/$PREFIX-notifier"
check 'unused Telegram shim port' port_unused "$ADAPT_PORT"
test -s /var/lib/systemd/credential.secret || die 'host credential key is required; see the enrollment guide'
'''
    b.plan = [f"Grant {m.user} (uid {uid}) POST /telegram/send for exactly chat {chat}, topic {topic} (0 means none).",
              "Read the bot credential from the terminal without echo; seal it for this host and load it only in agentgateway.",
              "Verify the local pipe and notifier grant offline. No message is sent and no timer is enabled."]
    b.apply = SNAPSHOT + r'''
SAVE="$STATE/enroll-$TS.before"
save
cp -- "$STATE/current" "$SAVE/current"
read -r -s -p 'Telegram bot token (hidden): ' secret
printf '\n'
[[ "$secret" =~ ^[0-9]{5,16}:[A-Za-z0-9_-]{6,64}$ ]] || die 'not a Telegram bot token'
printf '%s\n' "$TS" >"$STATE/enrollment"
printf '%s\n' "$CLASS_UID" >"$SAVE/class-gid"
groupadd --system --gid "$CLASS_UID" "$CLASS_USER"
useradd --system --uid "$CLASS_UID" --gid "$CLASS_UID" --no-create-home --shell /usr/sbin/nologin "$CLASS_USER"
printf '%s' "$secret" | systemd-creds encrypt --with-key=host --name=telegram-bot-token - "$SEAL"
unset secret
chmod 0600 "$SEAL"
for p in "$MANIFEST" "$AGW_CONFIG" "$AGW_CONFIG.sha256"; do install -m 0644 -- "$HERE/payload$p" "$p"; done
install -m 0644 -- "$HERE/payload$ETC/staging/test-notifier.service" "$JOB_PATH"
for p in "${ADAPTER_PATHS[@]}"; do install -m 0644 -- "$LIB_NATIVE/install/$(basename "$p")" "$p"; done
install -D -m 0644 -- "$HERE/payload$ETC/staging/credentials.conf" "$CREDS_DROPIN/10-native.conf"
systemctl daemon-reload
systemctl restart "$PREFIX-mint.service" "$PREFIX-agw.service" "$PREFIX-gate.service"
'''
    b.verify = r'''
info 'TEST: check local services, isolation, unit and installed notifier policy without sending to Telegram'
"$NATIVE_PY" -IB "$RUNTIME" test
"$LIB_NATIVE/install/native-isolation" pre
systemd-analyze verify "$JOB_PATH"
systemctl start "$JOB_UNIT"
install -m 0644 -- "$HERE/payload$JOB_PATH" "$JOB_PATH"
systemctl daemon-reload
sha256sum -- "${COPY[@]}" >"$SAVE/enrolled.sha256"
'''
    b.undo = SNAPSHOT + r'''
SAVE="$STATE/enroll-$TS.before"
[[ -f "$STATE/enrollment" && $(cat "$STATE/enrollment") == "$TS" ]] || exit 0
say 'Withdraw the notifier grant and remove its seal, job and Telegram shim'
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    [[ $(cat "$NATIVE_MARK") == "$OPERATOR" ]] || die 'native install does not belong to this operator'
    cmp -s -- "$STATE/current" "$SAVE/current" || die 'not the active installation'
    for path in "${COPY[@]}"; do
        safe_parent "$(dirname "$path")" && [[ ! -L "$path" && -f "$path" ]] || die "replaced enrollment file: $path"
    done
    sha256sum --check --quiet -- "$SAVE/enrolled.sha256" || die 'preserve modified enrollment files before undo'
    [[ -z $(find "$CREDS_DROPIN" -mindepth 1 -maxdepth 1 ! -name 10-native.conf -print -quit) ]] || die 'preserve other gateway drop-ins before undo'
    [[ $(id -u "$CLASS_USER") == "$CLASS_UID" && $(id -g "$CLASS_USER") == "$CLASS_UID" ]] || die 'class identity changed'
    confirm
fi
if [[ $(systemctl show -p LoadState --value "$JOB_UNIT") == loaded ]]; then systemctl stop "$JOB_UNIT"; fi
systemctl stop "$PREFIX-gate.service" "$PREFIX-agw.service" "$PREFIX-mint.service"
for u in "$SOCKET_UNIT" "$SHIM_UNIT"; do
    if [[ $(systemctl show -p LoadState --value "$u") == loaded ]]; then systemctl stop "$u"; fi
done
restore
if [[ -d "$CREDS_DROPIN" ]]; then rmdir -- "$CREDS_DROPIN" || die 'preserve other gateway drop-ins before undo'; fi
if [[ -s "$SAVE/class-gid" ]]; then
    gid=$(cat "$SAVE/class-gid")
    if getent passwd "$CLASS_USER" >/dev/null; then
        [[ $(id -u "$CLASS_USER") == "$CLASS_UID" && $(id -g "$CLASS_USER") == "$gid" ]] || die 'notifier account changed'
        userdel "$CLASS_USER"
    fi
    if group=$(getent group "$CLASS_USER"); then
        [[ $(cut -d: -f3 <<<"$group") == "$gid" ]] || die 'notifier group changed'
        groupdel "$CLASS_USER"
    fi
fi
systemctl daemon-reload
systemctl start "$PREFIX-mint.service" "$PREFIX-agw.service" "$PREFIX-gate.service"
"$NATIVE_PY" -IB "$RUNTIME" test
rm -f -- "$STATE/enrollment"
info 'TEST: empty native pipe restored'
'''
    return b


def with_approve(text, values):
    """site.toml text with these [approve] keys set (each replaced in place or added under the header)."""
    lines, out, section = text.splitlines(), [], None
    for line in lines:
        head = line.strip()
        if head.startswith("["):
            section = head.partition("]")[0].lstrip("[").strip()
            out.append(line)
            if section == "approve":
                out.extend(f"{k} = {v}" for k, v in values.items())
            continue
        if section == "approve" and line.partition("=")[0].strip() in values:
            continue
        out.append(line)
    if "approve" not in {l.strip().partition("]")[0].lstrip("[").strip() for l in lines if l.strip().startswith("[")}:
        raise ValueError("the site config has no [approve] table")
    return "\n".join(out) + "\n"


def build_approve_page(s, repo, root):
    """Turn on the staged approval page using the installed [approve] settings (docs/approve.md)."""
    from adapt import approve_web
    owned_profile(root, s)
    site_path = root / s.etc.lstrip("/") / "site.toml"
    secure(site_path, os.geteuid())
    current = site_path.read_text(encoding="utf-8")
    live = config.loads(current)
    if live.prefix != s.prefix:
        raise ValueError("the installed site prefix does not match the native profile")
    socket_unit = render.fill(PAGE_SOCKET, s)
    socket_path = f"{UNIT_DIR}/{socket_unit}"
    staged_socket = root / socket_path.lstrip("/")
    if staged_socket.is_symlink() or staged_socket.exists():
        raise ValueError("the approval page is already set up; run its undo first")
    try:
        page = approve_web.site_config(live)
    except approve_web.StartError as e:
        raise ValueError(str(e)) from e
    if page.listen is None:
        raise ValueError("set [approve] listen (the page's private IPv4) in site.toml first")
    table = live.v("approve", "operator_devices")
    if len(page.devices) != len(table):
        raise ValueError("[approve] operator_devices: at most 32 lowercase names with distinct private IPv4s, not listen")
    rp_id, listen = page.rp_id, str(page.listen)
    web_user = f"{s.prefix}-approve-web"
    text = with_approve(current, {"web_user": json.dumps(web_user)})
    config.loads(text)
    b = profile_bundle("approve-page", "set up the approval page", s)
    tls = f"{paths.table(s)['APPROVE_ETC']}/tls"
    p = s.prefix
    cert_tool = live.v("approve", "cert_tool")
    b.add(f"{s.etc}/site.toml", text)
    b.add(socket_path, render.fill((repo / "templates/approve" / PAGE_SOCKET).read_text(), live, PAGE_SOCKET))
    b.var("SITE_SHA", hashlib.sha256(current.encode()).hexdigest())
    b.var("PAGE_SOCKET", socket_path)
    b.var("TLS", tls)
    b.var("RP_ID", rp_id)
    b.var("LISTEN", listen)
    b.var("CERT_TOOL", cert_tool)
    b.var("APPROVE_UNIT", f"{p}-approve.service")
    b.var("WEB_UNIT", f"{p}-approve-web.service")
    b.var("SOCKET_UNIT", socket_unit)
    b.var("TIMER_UNIT", f"{p}-approve-cert.timer")
    b.array("COPY", [f"{s.etc}/site.toml", socket_path, tls])
    b.checks += r'''
check 'site config unchanged since this plan was built' test "$(sha256sum <"$ROOT$SITE_CONFIG" | cut -d' ' -f1)" = "$SITE_SHA"
check 'fresh page listener unit' absent "$ROOT$PAGE_SOCKET"
check 'staged page service' test -f "$ROOT$UNIT_DIR/$WEB_UNIT"
if [[ -n "$CERT_TOOL" ]]; then
    check "certificate tool $CERT_TOOL" test -x "$CERT_TOOL"
else
    check 'certificate installed by hand' test -s "$ROOT$TLS/cert.pem" -a -s "$ROOT$TLS/key.pem"
fi
if [[ "$SIMULATE" != 1 ]]; then
    check 'page user exists' getent passwd "$PREFIX-approve-web"
    check "approval service $APPROVE_UNIT runs" systemctl is-active --quiet "$APPROVE_UNIT"
    check "port 443 on $LISTEN is unused" bash -c "[[ -z \$(ss -Htln 'src $LISTEN:443') ]]"
fi
'''
    who = ", ".join(f"{k} ({v})" for k, v in table.items()) or "none (cancel from the terminal only)"
    b.plan = [f"Set [approve] web_user = {web_user}; use configured operator devices: {who}.",
              f"Install the page listener $PAGE_SOCKET (HTTPS on {listen}:443) and restart $APPROVE_UNIT.",
              (f"Get the page's certificate for {rp_id} now ($CERT_TOOL) and renew it weekly ($TIMER_UNIT)."
               if cert_tool else f"Use the certificate pair installed by hand in $TLS."),
              f"Start the listener. TEST: https://{rp_id}/healthz answers over TLS on {listen}."]
    b.apply = SNAPSHOT + r'''
SAVE="$STATE/approve-page-$TS.before"
save
cp -- "$STATE/current" "$SAVE/current"
printf '%s\n' "$TS" >"$STATE/approve-page"
install -m 0644 -- "$HERE/payload$SITE_CONFIG" "$ROOT$SITE_CONFIG"
install -m 0644 -- "$HERE/payload$PAGE_SOCKET" "$ROOT$PAGE_SOCKET"
install -d -m 0700 -- "$ROOT$TLS"
root_cmd systemctl daemon-reload
root_cmd systemctl restart "$APPROVE_UNIT"
if [[ -n "$CERT_TOOL" ]]; then
    root_cmd "$NATIVE_PY" -I "$LIB_NATIVE/tools/approve-cert"
    root_cmd systemctl enable --now "$TIMER_UNIT"
fi
root_cmd systemctl enable --now "$SOCKET_UNIT"
'''
    b.verify = r'''
info "TEST: https://$RP_ID/healthz over TLS on $LISTEN"
page_answers() {
    "$NATIVE_PY" -IB - "$LISTEN" "$RP_ID" "$TLS/cert.pem" <<'PY'
import socket, ssl, sys
listen, rp_id, cert = sys.argv[1:]
ctx = ssl.create_default_context()
ctx.load_verify_locations(cert)
for _ in range(20):
    try:
        with socket.create_connection((listen, 443), timeout=3) as raw, ctx.wrap_socket(raw, server_hostname=rp_id) as s:
            s.sendall(f"GET /healthz HTTP/1.1\r\nHost: {rp_id}\r\nConnection: close\r\n\r\n".encode())
            sys.exit(0 if s.recv(64).startswith(b"HTTP/1.1 200") else 1)
    except OSError:
        __import__("time").sleep(.5)
sys.exit(1)
PY
}
if [[ "$SIMULATE" != 1 ]]; then
    v 'the page answers /healthz with Host = rp_id' page_answers
    v "$WEB_UNIT is active" systemctl is-active --quiet "$WEB_UNIT"
fi
'''
    b.undo = SNAPSHOT + r'''
SAVE="$STATE/approve-page-$TS.before"
[[ -f "$STATE/approve-page" && $(cat "$STATE/approve-page") == "$TS" ]] || exit 0
say 'Turn the approval page off: stop its listener and timer, restore the site config'
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    [[ $(cat "$ROOT$NATIVE_MARK") == "$OPERATOR" ]] || die 'native install does not belong to this operator'
    cmp -s -- "$STATE/current" "$SAVE/current" || die 'not the active installation'
    confirm
fi
for u in "$SOCKET_UNIT" "$WEB_UNIT" "$TIMER_UNIT"; do
    if [[ "$SIMULATE" == 1 ]] || systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u"; then
        root_cmd systemctl disable --now "$u"
    fi
done
restore
root_cmd systemctl daemon-reload
root_cmd systemctl try-restart "$APPROVE_UNIT"
rm -f -- "$STATE/approve-page"
absent "$ROOT$PAGE_SOCKET" || die 'page listener still present'
info 'TEST: approval page off, site config restored'
'''
    return b


def build_seal(s, name, root):
    """Seal a standalone gateway credential for the active native profile."""
    b = ops.build_seal(s, name, "gateway", native=True)
    b.state_path = native_state(s)
    current = root / b.state_path.lstrip("/") / "current"
    secure(current, os.geteuid())
    b.var("INSTALL_RECORD", hashlib.sha256(current.read_bytes()).hexdigest())
    b.checks += r'''
no_managed_dropins() {
    local d="$ROOT/etc/systemd/system/$SERVICE.service.d"
    [[ ! -L "$d" ]] &&
        { [[ ! -e "$d" ]] || [[ -d "$d" && -z $(find "$d" -mindepth 1 -maxdepth 1 ! -name 10-credentials.conf -print -quit) ]]; }
}
check 'no gateway door or enrollment drop-ins' no_managed_dropins
'''
    b.undo_prelude += r'''
[[ -f "$STATE/current" && $(sha256sum <"$STATE/current" | cut -d' ' -f1) == "$INSTALL_RECORD" ]] || die 'not the active installation'
'''
    return b


def secure(path, owner, directory=False):
    st = path.lstat()
    if (path.is_symlink() or st.st_uid != owner or st.st_mode & 0o022
            or not (path.is_dir() if directory else path.is_file())):
        raise ValueError(f"untrusted {'directory' if directory else 'file'}: {path}")


def prerequisites(action, *, sas_vault=False):
    if action == "uninstall":
        if not Path("/run/systemd/system").is_dir():
            raise ValueError("uninstall needs the host systemd manager; installed undo records are retained")
        return
    if action == "enroll-telegram" or sas_vault:
        safe, requirement, detail, *_ = preflight.core_pattern_check(preflight.Host())
        if not safe:
            raise ValueError(f"{requirement}: {detail}")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Linux x86-64 is required")
    if preflight.version_tuple(platform.release()) < preflight.version_tuple(preflight.MIN_KERNEL):
        raise ValueError(f"kernel >= {preflight.MIN_KERNEL} is required")
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise ValueError("cgroup v2 is required")
    for name in ("bash", "systemctl", "systemd-analyze", "nft", "ss", "setpriv", "runuser", "useradd", "userdel",
                 "groupadd", "groupdel", "getent", "timeout", "systemd-creds", "flock"):
        if not shutil.which(name, path=ENV["PATH"]):
            raise ValueError(f"missing prerequisite: {name}")
    if sas_vault and not shutil.which("systemd-tmpfiles", path=ENV["PATH"]):
        raise ValueError("missing prerequisite: systemd-tmpfiles")
    if sys.version_info < preflight.MIN_PYTHON:
        raise ValueError(f"{PY} must be Python {'.'.join(map(str, preflight.MIN_PYTHON))} or newer")
    version = subprocess.check_output(["systemctl", "--version"], env=ENV, text=True).split()[1]
    if preflight.version_tuple(version) < (preflight.MIN_SYSTEMD,):
        raise ValueError(f"systemd >= {preflight.MIN_SYSTEMD} is required")
    state = subprocess.run(["systemctl", "is-system-running"], env=ENV, capture_output=True, text=True, timeout=10)
    if state.stdout.strip() not in {"running", "degraded"} or not Path("/run/systemd/system").is_dir():
        raise ValueError("the host systemd manager must be running")
    if action != "uninstall" and not os.access("/usr/sbin/nologin", os.X_OK):
        raise ValueError("missing /usr/sbin/nologin")


def read_gateway(path, simulate=False):
    path = Path(os.path.abspath(path))
    if not simulate:
        for parent in path.parents:
            secure(parent, 0, directory=True)
        secure(path, 0)
    elif not path.is_file():
        raise ValueError("gateway must be a regular file")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != preflight.AGW_SHA256:
        raise ValueError("gateway does not match the agentgateway v1.7.0 linux-amd64 SHA-256 in VENDOR.md")
    return data


def parser():
    ap = argparse.ArgumentParser(description=__doc__)
    subs = ap.add_subparsers(dest="action", required=True)
    for action in ("install", "uninstall", "enroll-telegram"):
        p = subs.add_parser(action, allow_abbrev=False)
        p.add_argument("--operator", required=True)
        if action != "enroll-telegram":
            p.add_argument("--simulate", action="store_true")
            p.add_argument("--root", type=Path)
        if action == "install":
            p.add_argument("--site", type=Path, help="trusted native site.toml or a site to seed tier answers from")
            p.add_argument("--gateway", required=True, type=Path)
        elif action == "enroll-telegram":
            p.add_argument("--uid", required=True, type=int)
            p.add_argument("--chat", required=True, type=int)
            p.add_argument("--topic", type=int, default=0)
    page = subs.add_parser("approve-page", allow_abbrev=False, help="the approval page (docs/approve.md)")
    setup = page.add_subparsers(dest="page", required=True).add_parser("setup", allow_abbrev=False)
    setup.add_argument("--operator", required=True)
    setup.add_argument("--simulate", action="store_true")
    setup.add_argument("--root", type=Path)
    door = subs.add_parser("door", allow_abbrev=False, help="add, remove or check a door (docs/doors.md)")
    ds = door.add_subparsers(dest="door", required=True)
    add = ds.add_parser("add", allow_abbrev=False)
    add.add_argument("file", help="the door file, or - to read it from stdin (the key is then read from the terminal)")
    rm = ds.add_parser("remove", allow_abbrev=False)
    rm.add_argument("name")
    rm.add_argument("--description", type=Path, help="the door file kept by `door add` (its undo passes it)")
    ds.add_parser("doctor", allow_abbrev=False)
    seal = subs.add_parser("seal", allow_abbrev=False, help="seal a standalone key or create a generic door")
    seal.add_argument("name")
    seal.add_argument("--for", dest="host", help="create a generic door for this HTTPS host")
    seal.add_argument("--test", help="the generic door's read path that answers 200 with the key, e.g. /user")
    seal.add_argument("--header", help="generic door's credential header (default: Authorization)")
    seal.add_argument("--operator", help="required for a standalone seal; ignored for a generic door")
    seal.add_argument("--simulate", action="store_true")
    seal.add_argument("--root", type=Path)
    sweep = subs.add_parser("sweep", allow_abbrev=False,
                            help="the secret sweep with you: keys your user can read, group by group (docs/key-sweep.md)")
    sweep.add_argument("--config", help="key-sweep.toml (default: [paths] key_sweep_config)")
    for p in (door, sweep):
        p.add_argument("--operator", help="ignored: the door belongs to the installed profile's operator")
    return ap


def confirm(question):
    with open("/dev/tty", "r+") as tty:
        tty.write(f"{question} [y/N] ")
        tty.flush()
        return tty.readline().strip() == "y"


def door_main(a, stdin=sys.stdin):
    """door add | remove | doctor, seal: the one way a door is made (cli/door.py). Root, the installed profile."""
    from cli import door as dm
    from common import doors
    if os.geteuid():
        raise ValueError("doors are changed by root: sudo")
    s = config.site()
    with config.using(s):
        p = dm.Pipeline(dm.Host(s))
        if a.action == "door" and a.door == "doctor":
            lines, probs = p.doctor()
            for line in lines or ["no doors"]:
                print(line)
            for line in probs:
                print(f"PROBLEM: {line}")
            return 1 if probs else 0
        if not os.isatty(0) and not Path("/dev/tty").exists():
            raise ValueError("a terminal is required")
        fd = os.open("/root", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if a.action == "door" and a.door == "remove":
                d = doors.load(str(a.description)) if a.description else doors.load_door(a.name)
                if d.name != a.name:
                    raise ValueError(f"{a.description} describes door {d.name}, not {a.name}")
                print(f"Remove door {d.name}: route door-{d.name}, then tier rows {', '.join(d.row_ids())}, "
                      f"then the sealed key {d.cred}.")
                if os.environ.get("ITEM17_CONFIRMED") != "1" and not confirm("Go ahead?"):
                    print("Stopped. Nothing was changed.")
                    return 0
                return p.remove(d)
            if os.path.lexists(f"{UNIT_DIR}/{s.prefix}-agw.service.d/10-credentials.conf"):
                raise ValueError("undo standalone gateway seals before adding a door")
            from_stdin = a.action == "door" and a.file == "-"
            if a.action == "seal":
                d = doors.generic(a.name, a.host, a.test, a.header if a.header is not None else "Authorization")
            elif from_stdin:
                d = doors.loads(stdin.buffer.read(doors.FILE_MAX + 1), "stdin")
            else:
                d = doors.load(a.file)
            try:
                p.check_add(d)
            except dm.StepFailed as e:
                raise ValueError(str(e)) from None
            for line in p.plan(d):
                print(line)
            if not confirm("Go ahead?"):
                print("Stopped. Nothing was changed.")
                return 0
            if from_stdin or stdin.isatty():
                import getpass
                value = getpass.getpass(f"key for {d.name} (not shown): ").strip().encode()
            else:
                value = dm.read_value(stdin)
            return p.add(d, value)
        finally:
            os.close(fd)


def run_bundle(bundle, root, simulate, lock_fd):
    env = ENV.copy()
    if simulate:
        env.update(SIMULATE="1", ROOT=str(root), NATIVE_SIM_PY=sys.executable)
    with tempfile.TemporaryDirectory(prefix=".native-", dir=root if simulate else "/run") as staging:
        dest = bundle.write(staging)
        return subprocess.run(["bash", f"{dest}/run.sh"], env=env, pass_fds=(lock_fd,)).returncode


def main(argv=None, *, repo):
    ap = parser()
    a = ap.parse_args(argv)
    if a.action == "sweep":
        from keysweep import sweep
        try:
            return sweep.main(["--config", a.config] if a.config else [])
        except (OSError, ValueError, KeyError, config.SiteError) as e:
            print(f"item17-native: {e}", file=sys.stderr)
            return 1
    generic_seal = a.action == "seal" and a.host is not None
    if a.action == "seal":
        if generic_seal:
            if a.test is None or a.simulate or a.root is not None:
                ap.error("a generic door seal requires --for HOST and --test PATH and cannot be simulated")
        elif a.operator is None or a.test is not None or a.header is not None:
            ap.error("a standalone seal requires --operator USER without --test or --header")
    if a.action == "door" or generic_seal:
        try:
            return door_main(a)
        except (OSError, ValueError, KeyError, config.SiteError) as e:
            print(f"item17-native: {e}", file=sys.stderr)
            return 1
    simulate = getattr(a, "simulate", False)
    supplied_root = getattr(a, "root", None)
    if simulate != (supplied_root is not None):
        ap.error("--simulate and --root DIR are required together")
    if not config.USER_RE.fullmatch(a.operator):
        ap.error("--operator must be a Unix login name")
    try:
        gateway = read_gateway(a.gateway, simulate) if a.action == "install" else None
        root = supplied_root.resolve(strict=True) if simulate else Path("/")
        if simulate:
            if root == Path("/"):
                raise ValueError("simulation cannot use the live root")
            secure(root, os.geteuid(), directory=True)
        else:
            if os.geteuid() or not sys.stdin.isatty():
                raise ValueError("real changes require root and a terminal")
        operator = pwd.getpwnam(a.operator)
        if not operator.pw_uid or not operator.pw_gid:
            raise ValueError("operator must have a non-root uid and primary gid")
        grp.getgrgid(operator.pw_gid)
        if not simulate and (Path("/root").is_symlink() or Path("/root").stat().st_mode & 0o077):
            raise ValueError("expected private /root for the native operation lock")
        # Lock an existing directory: the plan and checks create no lock file or other host state.
        fd = os.open(root if simulate else "/root", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if a.action == "install":
                s, site_config, site_answers = install_site(repo, a.operator, a.site)
            else:
                s = config.loads(site_text(repo, a.operator))
                owned_profile(root, s)
                # Select staged assets from the install config rather than mutable live settings.
                baseline = root / s.fw_lib.lstrip("/") / "install/native-site.toml"
                if os.path.lexists(baseline):
                    for directory in (baseline.parent, *baseline.parent.parents):
                        if directory == root:
                            break
                        secure(directory, os.geteuid(), directory=True)
                    secure(baseline, os.geteuid())
                    s = config.load(baseline)
            if not simulate:
                prerequisites(a.action, sas_vault=a.action == "install" and bool(s.v("sas", "vault_provider")))
            with config.using(s):
                if a.action == "install":
                    ids = () if simulate else service_ids(len(layout(s)[0]))
                    b = build_install(s, repo, operator.pw_gid, gateway, ids,
                                      site_config=site_config, site_answers=site_answers)
                elif a.action == "uninstall":
                    b = build_uninstall(s, root)
                elif a.action == "approve-page":
                    b = build_approve_page(s, repo, root)
                elif a.action == "seal":
                    b = build_seal(s, a.name, root)
                else:
                    if any(a.uid in block for block in delegated_ids()):
                        raise ValueError("notifier UID or GID is delegated to another user")
                    b = build_enroll(s, a.uid, a.chat, a.topic, str(root) if simulate else "")
                rc = run_bundle(b, root, simulate, fd)
        finally:
            os.close(fd)
        if a.action == "install" and rc == 0 and not simulate and Path(s.etc, "site.toml").exists():
            # The install ends with the secret sweep, now or later (until it has run once, Trailcam reminds).
            from keysweep import sweep
            return sweep.offer(s, s.fw_lib, command=f"sudo {s.fw_lib}/tools/item17-native sweep "
                                                    "(with Trailcam: trailcam item17 sweep)")
        return rc
    except (OSError, ValueError, KeyError, config.SiteError, tiers.TierError,
            schema.ManifestError, subprocess.SubprocessError, ops.OpError) as e:
        print(f"item17-native: {e}", file=sys.stderr)
        return 1
