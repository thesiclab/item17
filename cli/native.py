"""Install and manage the separate Trailcam native pipe profile."""
import argparse
import fcntl
import grp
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

from cli import credential_status, notice, preflight
from cli import layout as profile
from cli.script import Bundle
from common import config, paths
from install import client_stamp, native_runtime, render
from manifest import schema

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
UNIT_DIR = "/etc/systemd/system"
PY = "/usr/bin/python3"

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


def install_site(repo, operator, source, prefix=profile.DEFAULT_PROFILE):
    default = profile.site_text(repo, operator, prefix)
    expected = config.loads(default)
    if source is None:
        return expected, None
    text = config.read_trusted(source)
    site = config.loads(text, str(source))
    if changed := profile.installer_changes(site, expected):
        raise ValueError(f"{source}: the installer sets {', '.join(changed)}; a site file can change only "
                         f"{', '.join(sorted(profile.SITE_SETTINGS))}")
    return site, text


def helper_units(s):
    """Installed with the core units but never enabled: other units start them."""
    return [f"{s.prefix}-{suffix}" for suffix in ("agw-check.socket", "agw-check@.service", "provider-relay.service")]


def layout(s):
    p = s.prefix
    return (
        [f"{p}-{suffix}" for suffix in ("mint", "gate", "agw", "approve-touch", "approve-web")],
        [f"{p}-{suffix}" for suffix in ("nft.service", "mint.service", "agw.service", "gate.service")],
        [s.etc, s.fw_lib, f"/var/lib/{p}-mint", f"/var/lib/{p}-approve", f"/etc/credstore.encrypted/{p}-agw"],
    )


# Rendered by `approve-page setup`: it needs [approve] listen, which the install leaves empty.
PAGE_SOCKET = "@PREFIX@-approve-web.socket"
# Installed by `approve-push setup`.
PUSH_UNIT = "@PREFIX@-approve-push.service"


def _approval_paths(b, s):
    """Approval assets are staged on the empty profile, but not enabled before setup."""
    units = [f"@PREFIX@-{suffix}" for suffix in ("approve.service", "approve-touch.service", "approve-web.service",
                                                 "approve-cert.service", "approve-cert.timer")] + [PAGE_SOCKET, PUSH_UNIT]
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
        "sas-stop.service": f"{s.prefix}-sas-stop.service",
    }
    assets = {f"templates/sas/@PREFIX@-{name}": f"{UNIT_DIR}/{unit}" for name, unit in units.items()}
    assets["tools/@PREFIX@-sas-root"] = names["SAS_ROOT_COMMAND"]
    public = Path(names["SAS_STATUS"]).parent
    logs = str(Path(names["SAS_COMMAND_LOG"]).parent)
    b.array("SAS_UNITS", units.values())
    b.array("SAS_FILES", assets.values())
    b.array("SAS_LEASE_DIRS", [public, *(Path(names[key]).parent for key in
                                       ("SAS_APPROVAL_SOCKET", "SAS_COMMAND_SOCKET", "SAS_BOOT_ID"))])
    b.var("SAS_PUBLIC", public)
    b.var("SAS_LOGS", logs)
    return assets, [logs]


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
    b.var("APPROVE_CIRCLE", Path(paths.table(s)["APPROVE_INDICATOR"]).parent)
    b.var("LIB_NATIVE", s.fw_lib)
    b.var("NATIVE_PY", PY)
    b.var("AGW_CONFIG", f"{s.etc}/agentgateway/config.yaml")
    b.var("AGW_BIN", f"{s.fw_lib}/agentgateway/agentgateway")
    b.var("SEALS", f"/etc/credstore.encrypted/{s.prefix}-agw")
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
if [[ "$SIMULATE" != 1 && ${ITEM17_CONFIRMED:-} != 1 ]]; then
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
    catalog = repo / "catalog"
    if catalog.is_dir():
        yield catalog / "catalog.json"
        yield catalog / "LICENSE"
        yield from sorted((catalog / "doors").glob("*/*"))
    for dirname in ("common", "manifest", "mint", "gate", "bridge", "agentgateway", "client/item17_client", "sasmode",
                    "agent_mail"):
        yield from sorted((repo / dirname).glob("*.py"))
    yield from sorted((repo / "agent_mail/templates").iterdir())
    yield repo / "connector/trailcam_connector.py"
    yield repo / "adapt/approve_connector.py"
    for name in ("approve_gate", "approve_exec", "approve_gate_exec", "approve_operator_wire",
                 "approve_push", "approve_touch", "approve_web", "door_wire"):
        yield repo / f"adapt/{name}.py"
    yield from sorted((repo / "adapt/static").iterdir())
    yield repo / "templates/approve" / PAGE_SOCKET
    yield repo / "templates/approve" / PUSH_UNIT
    for name in ("approve-enroll", "approve-master-set", "approve-cert", "item17-operator-shell"):
        yield repo / f"tools/{name}"
    yield repo / "common/wordlist_eff_large.txt"
    for name in ("tools/item17-native", "tools/item17", "tools/item17-door", "tools/door.py", "tools/gw", "tools/gw.py",
                 "tools/item17-agent-mail",
                 "tools/newjob", "tools/jobctl", "tools/jobctl.py", "cli/door.py", "cli/native.py", "cli/klass.py",
                 "cli/script.py", "cli/preflight.py", "cli/credential_status.py",
                 "cli/installer.py", "cli/install_host.py", "cli/key_scan.py", "cli/key_migrate.py", "cli/remote.py",
                 "cli/layout.py", "cli/connections.py", "cli/notice.py",
                 "install/client_stamp.py", "install/native_runtime.py", "install/negtest_rules.py",
                 "install/reseal_credential.py", "install/render.py", "templates/install/trailcam-native.toml"):
        yield repo / name


def unit_text(repo, s, suffix):
    p = s.prefix
    source = repo / f"templates/install/units/@PREFIX@-{suffix}"
    text = render.fill(source.read_text(), s)
    text = text.replace("RuntimeDirectoryPreserve=yes", "RuntimeDirectoryPreserve=restart")
    if suffix in ("agw.service", "mint.service", "gate.service"):
        text = text.replace("[Service]\n", "[Service]\nLimitCORE=0\n")
    if suffix == "gate.service":
        text = text.replace(f"Wants={p}-agw.service", f"Requires={p}-mint.service {p}-agw.service")
        # Gate's existing TCP peer-UID check needs /proc/self/net/tcp.
        text = text.replace("ProcSubset=pid\n", "")
    elif suffix == "agw.service":
        text = text.replace(f"/usr/local/lib/{p}-agw/current/agentgateway", f"{s.fw_lib}/agentgateway/agentgateway")
        text = text.replace(f"Requires={p}-nft.service", f"Requires={p}-nft.service {p}-mint.service")
    elif suffix == "nft.service":
        text = text.replace("WantedBy=multi-user.target", "WantedBy=multi-user.target nftables.service")
        text = text.replace(f"ExecStop=/usr/sbin/nft delete table inet {p}_agw",
                            f"ExecStop={s.fw_lib}/install/native-isolation remove")
    return text


ISOLATION_TEST = r'''#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "$1" in
serve)  # one check for the gateway's launcher, over the socket on stdin and stdout
    read -r phase
    [[ "$phase" == pre || "$phase" == post ]]
    "$0" "$phase" >&2
    echo ok
    exit ;;
remove) printf 'table inet TABLE_NAME\ndelete table inet TABLE_NAME\n' | /usr/sbin/nft -f -; exit ;;
pre)
    /usr/sbin/nft -j list table inet TABLE_NAME | /usr/bin/python3 -IB RULE_CHECK \
        --gate "GATE_USER:$(id -u GATE_USER)" --gate-port AGW_PORT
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


def build_install(s, repo, gid, gateway, ids=(), *, site_config=None, release_version=None):
    b = profile_bundle("install", "install Item 17", s)
    if release_version:
        b.add(f"{s.etc}/release-version", release_version + "\n")
    source = repo / "install/credential-status/provider.py"
    site_paths = paths.table(s)
    provider = source.read_bytes().replace(b"@SAS_STATUS@", os.fsencode(site_paths["SAS_STATUS"]))
    status = credential_status.build(s, repo, provider=provider, gid=gid)
    for p, data in status.files.items():
        b.add(p, data, status.modes[p])
    b.vars.extend(status.vars)
    b.arrays.extend(status.arrays)
    users, core_units, trees = layout(s)
    approvals, approval_units = _approval_paths(b, s)
    sas, _ = _sas_paths(b, s)
    b.array("USERS", users)
    b.array("IDS", ids)
    b.array("CORE_UNITS", core_units)
    # systemctl shows an instance of a template unit, never the bare template
    b.array("ALL_UNITS", core_units + approval_units + [u.replace("@.", "@0.") for u in helper_units(s)])
    b.array("TREES", trees)
    relay = f"{s.prefix}-provider-relay.service"
    b.var("PROVIDER_RELAY", relay)
    b.array("CORE_PATHS", [f"{UNIT_DIR}/{u}" for u in (*core_units, *helper_units(s))])
    b.array("RUNTIME_DIRS", [f"/run/{u}" for u in [*users, f"{s.prefix}-approve"]])
    b.var("AGW_PORT", s.port("agw"))
    b.var("TABLE", f"{s.prefix}_agw")
    b.var("APPROVAL_CONFIGURED", int(bool(s.v("approve", "rp_id"))))
    for source in framework_files(repo):
        rel = source.relative_to(repo).as_posix()
        if rel == "client/item17_client/_stamp.py":
            b.add(f"{s.fw_lib}/{rel}", client_stamp.render(s))
        else:
            executable = rel.startswith("tools/") and os.access(source, os.X_OK)
            mode = 0o755 if executable else 0o644
            b.add(f"{s.fw_lib}/{rel}", source.read_bytes(), mode)
    b.add(f"{s.fw_lib}/SITE", f"{s.etc}/site.toml\n")
    b.add(f"{s.etc}/site.toml", site_config if site_config is not None else profile.site_text(repo, s.operator, s.prefix))
    if site_config is not None:
        b.add(f"{s.fw_lib}/install/native-site.toml", site_config)
    b.add(f"{s.etc}/native-owner", s.operator + "\n")
    for name, path in approvals.items():
        if name not in (PAGE_SOCKET, PUSH_UNIT):
            b.add(path, render.fill((repo / "templates/approve" / name).read_text(), s, name))
    for name, path in sas.items():
        text = render.fill((repo / name).read_text(), s, name)
        if path == site_paths["SAS_ROOT_COMMAND"]:
            b.add(f"{s.fw_lib}/tools/{Path(path).name}", text, 0o755)
            b.add(path, text, 0o755)
        else:
            b.add(path, text)
    cfg, record = native_runtime.gateway_config({}, {})
    b.add(f"{s.etc}/agentgateway/config.yaml", cfg)
    b.add(f"{s.etc}/agentgateway/config.yaml.sha256", record)
    b.add(f"{s.fw_lib}/agentgateway/agentgateway", gateway, 0o755)
    p = s.prefix
    iso = (ISOLATION_TEST.replace("TABLE_NAME", f"{p}_agw")
           .replace("RULE_CHECK", f"{s.fw_lib}/install/negtest_rules.py")
           .replace("AGW_PORT", str(s.port("agw")))
           .replace("GATE_USER", f"{p}-gate"))
    b.add(f"{s.fw_lib}/install/native-isolation", iso, 0o755)
    nft = (f'table inet {p}_agw\ndelete table inet {p}_agw\ntable inet {p}_agw {{\n'
           ' chain output {\n  type filter hook output priority filter; policy accept;\n'
           f'  oifname "lo" tcp dport {s.port("agw")} meta skuid != "{p}-gate" counter drop\n }}\n}}\n')
    b.add(f"{s.etc}/nft/{p}_agw.nft", nft)
    for unit in (*core_units, *helper_units(s)):
        b.add(f"{UNIT_DIR}/{unit}", unit_text(repo, s, unit.removeprefix(f"{p}-")))
    files = [p for p in b.files if p not in status.files]
    b.array("NFILES", files)
    b.array("NMODES", [f"{b.modes[p]:04o}" for p in files])
    mutable = {f"{s.etc}/site.toml", paths.AGW_CONFIG, paths.AGW_CONFIG + ".sha256"}
    b.array("NIMMUTABLE", [p for p in files if p not in mutable])
    b.checks += status.checks + r'''
check 'no active install record' absent "$STATE/current"
for p in "$LIB_NATIVE.d" "/usr/local/lib/$PREFIX-fw-install" "/usr/local/lib/$PREFIX-agw"; do
    check "no full-core footprint $p" absent "$ROOT$p"
done
for p in "${TREES[@]}" "${CORE_PATHS[@]}" "${APPROVAL_FILES[@]}" "${RUNTIME_DIRS[@]}" "$CREDS_DROPIN" \
         "${SAS_FILES[@]}" "${SAS_LEASE_DIRS[@]}" "$SAS_LOGS" "$APPROVE_CIRCLE"; do
    check "fresh native destination $p" absent "$ROOT$p"
    check "trusted parent of $p" safe_parent "$(dirname "$ROOT$p")"
done
if [[ "$SIMULATE" != 1 ]]; then
    for name in "${USERS[@]}"; do check "fresh account $name" no_account "$name"; done
    check 'dedicated IDs reserved for all service accounts' test "${#IDS[@]}" = "${#USERS[@]}"
    for uid in "${IDS[@]}"; do check "unused account ID $uid" no_account "$uid"; done
    for u in "${ALL_UNITS[@]}" "${SAS_UNITS[@]}"; do check "fresh unit $u" no_unit "$u"; done
    check 'no competing firewall table' absent_table
    check "port $AGW_PORT is unused" port_unused "$AGW_PORT"
fi
'''
    if s.prefix not in profile.NATIVE_PROFILES:
        b.checks += """check "no account or group is named $PREFIX" no_account "$PREFIX"\n"""
    b.checks = ABS_TABLE + b.checks
    b.plan = ["Install the Item 17 mint, gate, pinned agentgateway, encrypted credential store and per-job identity tools.",
              "Install framework and config under $LIB_NATIVE and $ETC; add units under $UNIT_DIR.",
              "Generate a local mint signing key and enable ${CORE_UNITS[*]}.",
              "Stage local approvals for separate enrollment: ${APPROVAL_FILES[*]}.",
              "Stage Sas Mode units and install its root command; leave Sas Mode Off.",
              "Create dedicated accounts and restrict local gateway access to the gate; no job, route, or seal is installed.",
              *status.plan]
    b.apply = r'''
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
install -d -m 0700 "$ROOT/var/lib/$PREFIX-mint/keys" "$ROOT$SEALS"
if [[ "$SIMULATE" != 1 ]]; then chown -R "$PREFIX-mint:$PREFIX-mint" "/var/lib/$PREFIX-mint"; fi
install -d -m 0755 "$ROOT$APPROVE_ETC" "$ROOT$APPROVE_STATE"
install -d -m 0700 "$ROOT$APPROVE_STATE/exec"
install -d -m 0755 -- "$ROOT$SAS_PUBLIC"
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
if [[ "$APPROVAL_CONFIGURED" == 1 ]]; then root_cmd systemctl enable --now "$PREFIX-approve.service"; fi
''' + status.apply + PROFILE_PATHS + r'''
sha256sum -- "${NIMMUTABLE[@]/#/$ROOT}" >"$STATE/payload-$TS.sha256"
'''
    b.verify = status.verify + r'''
info 'TEST: empty policy, verified binary payload and no enrollment material'
check_empty_config() {
    "${NATIVE_SIM_PY:-$NATIVE_PY}" -IB -c 'import json,sys; d=json.loads(open(sys.argv[1]).read().split("\n",1)[1]); assert d["routes"] == [] and len(d["gateways"]) == 1' "$ROOT$AGW_CONFIG"
}
v 'no gateway routes' check_empty_config
v 'no classes' test -z "$(ls -A -- "$ROOT$JOBS")"
v 'no doors' test -z "$(ls -A -- "$ROOT$DOORS")"
v 'no seals' test -z "$(ls -A -- "$ROOT$SEALS")"
v 'mint public keys exist' test -s "$ROOT/var/lib/$PREFIX-mint/pub/jwks.json"
if [[ "$SIMULATE" != 1 ]]; then
    "$NATIVE_PY" -IB "$RUNTIME" test
fi
'''
    if release_version:
        b.verify = r'''
if [[ "$SIMULATE" != 1 ]]; then
    info 'TEST: mint, gate and agentgateway answer through the installed pipe'
    "$NATIVE_PY" -IB "$RUNTIME" test
fi
'''
    b.verify += r'''
printf '%s\n' 'native pipe installed and tested' >"$ROOT$ETC/stage1-signoff"
profile_paths >"$STATE/paths-$TS"
'''
    b.undo_prelude += REMOVAL_PATHS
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
         "${SAS_FILES[@]}" "${SAS_LEASE_DIRS[@]}" "$SAS_LOGS"; do
    safe_parent "$(dirname "$ROOT$p")" || die "unsafe parent of $p"
    [[ ! -L "$ROOT$p" ]] || die "replaced path: $p"
done
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    [[ $(cat "$ROOT$NATIVE_MARK") == "$OPERATOR" ]] || die 'native install does not belong to this operator'
    for p in "$JOBS" "$DOORS" "$SEALS"; do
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
        || die 'preserve changed native site settings before removal'
    if [[ "$SIMULATE" != 1 ]]; then
        while read -r u uid gid; do
            [[ $(id -u "$u") == "$uid" && $(id -g "$u") == "$gid" ]] || die "service identity changed: $u"
            [[ $(getent group "$u" | cut -d: -f3) == "$gid" ]] || die "service group changed: $u"
        done <"$STATE/accounts-${installation%.sh}"
    fi
fi
'''

STOP_SAS = r'''
stop_sas() {
    local u
    for u in "${SAS_UNITS[@]}"; do
        if [[ -f "$ROOT$UNIT_DIR/$u" ]]; then root_cmd systemctl stop "$u"; fi
    done
}
'''


SAS_STATE = r'''
clear_sas_state() {
    rm -rf -- "${SAS_LEASE_DIRS[@]/#/$ROOT}"
}
'''


REMOVE_CORE = STOP_SAS + SAS_STATE + r'''
stop_sas
if [[ -f "$ROOT$UNIT_DIR/$PROVIDER_RELAY" ]]; then
    root_cmd systemctl disable --now "$PROVIDER_RELAY"
fi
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
rm -rf -- "$ROOT$SAS_LOGS" "$ROOT$APPROVE_CIRCLE"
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
         "${SAS_LEASE_DIRS[@]}" "$SAS_LOGS" "$APPROVE_CIRCLE" "$STATE/current"; do
    absent "$ROOT${p#"$ROOT"}" || die "native path still present: $p"
done
info 'TEST: native pipe removed.'
'''


def profile_paths(b, s):
    users, core, trees = layout(s)
    b.array("USERS", users)
    b.array("CORE_UNITS", core)
    b.array("ALL_UNITS", core)
    b.array("TREES", trees)
    relay = f"{s.prefix}-provider-relay.service"
    b.var("PROVIDER_RELAY", relay)
    b.array("CORE_PATHS", [f"{UNIT_DIR}/{u}" for u in (*core, *helper_units(s))])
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


APPROVAL_SNAPSHOT_CHECK = r'''
if [[ "$SIMULATE" != 1 ]]; then
    for u in "${APPROVAL_UNITS[@]}"; do
        # An inactive static unit is not enabled, even though is-enabled exits successfully.
        if systemctl is-active --quiet "$u" || [[ $(systemctl is-enabled "$u" 2>/dev/null) == enabled* ]]; then
            die "disable and stop $u before taking the approval-state snapshot"
        fi
    done
fi
'''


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
    b.array("COPY", [*trees, credential_status.LIB,
                     *(f"{UNIT_DIR}/{u}" for u in core + helper_units(s) + units),
                     *approvals.values(), *sas.values(), *sas_data])
    b.array("ENABLE", core + units[:1])
    b.var("STATUS_SERVICE", units[1])
    b.checks += REMOVAL_PATHS
    b.checks += r'''
for p in "${COPY[@]}" "$STATUS_DIR"; do
    check "trusted parent of $p" safe_parent "$(dirname "$ROOT$p")"
    [[ ! -L "$ROOT$p" ]] || die "replaced path: $p"
done
'''
    b.checks += APPROVAL_SNAPSHOT_CHECK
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
    b.undo = SNAPSHOT + SAS_STATE + r'''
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


# Lists the installed jobs and doors that the code in folder $1 cannot read, with each reason on stderr. One such file
# stops every door. Jobs come first: a door cannot be removed while a job uses it.
UNREADABLE = r'''
unreadable() {
    ITEM17_SITE="$ROOT$SITE_CONFIG" "${NATIVE_SIM_PY:-$NATIVE_PY}" -IB -c '
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from common import config, doors
from manifest import schema
try:
    config.site()
except config.SiteError as e:
    sys.exit(str(e))
def refused(kind, path, error):
    print(kind, path.stem)
    print(f"{kind} {path.stem}: {error}", file=sys.stderr)
for path in sorted(Path(sys.argv[2]).glob("*.toml")):
    try:
        schema.load(path)
    except schema.ManifestError as e:
        refused("job", path, e)
for path in sorted(Path(sys.argv[3]).glob("*.json")):
    if not path.name.endswith(".probe.json"):
        try:
            doors.loads(path.read_bytes(), installed=True)
        except doors.DoorError as e:
            refused("door", path, e)
' "$1" "$ROOT$JOBS" "$ROOT$DOORS"
}
'''


def build_refresh(s, repo, root, gid, release_version):
    """Replace the host software of an installed profile in place; doors, seals, classes and settings stay."""
    state = root / native_state(s).lstrip("/")
    operator, filename = (state / "current").read_text().splitlines()
    match = re.fullmatch(r"undo-native-install-([0-9T]+)\.sh", filename)
    if operator != s.operator or not match:
        raise ValueError("invalid native install record")
    try:
        old = (root / s.etc.lstrip("/") / "release-version").read_text().strip()
    except FileNotFoundError:
        old = "an unnumbered build"
    b = profile_bundle("refresh", f"refresh Item 17 to {release_version}", s)
    relay = f"{s.prefix}-provider-relay.service"
    b.var("PROVIDER_RELAY", relay)
    b.var("INSTALL_TS", match[1])
    b.var("NEW_VERSION", release_version)
    b.array("TREES", layout(s)[2])
    for source in framework_files(repo):
        rel = source.relative_to(repo).as_posix()
        if rel == "client/item17_client/_stamp.py":
            b.add(f"{s.fw_lib}/{rel}", client_stamp.render(s))
        else:
            b.add(f"{s.fw_lib}/{rel}", source.read_bytes(),
                  0o755 if rel.startswith("tools/") and os.access(source, os.X_OK) else 0o644)
    b.add(f"{UNIT_DIR}/{relay}", unit_text(repo, s, "provider-relay.service"))
    files = list(b.files)
    b.array("NFILES", files)
    b.array("NMODES", [f"{b.modes[p]:04o}" for p in files])
    # The install undo is rewritten too, so a later uninstall also removes what this release added.
    undo = build_install(s, repo, gid, b"", site_config=None, release_version=release_version)
    b.var("INSTALL_UNDO_TEXT", undo.undo_script().replace("@TS@", match[1]))
    b.checks += UNREADABLE + r'''
check 'active install record' test -f "$STATE/current"
check 'install undo record' test -f "$STATE/undo-native-install-$INSTALL_TS.sh"
unread=$(unreadable "$HERE/payload$LIB_NATIVE") || die 'could not check the site settings, jobs and doors with the new version; nothing was changed'
[[ -z "$unread" ]] || die "the new version cannot read these jobs or doors; remove them first: ${unread//$'\n'/, } (nothing was changed)"
'''
    b.undo_prelude += UNREADABLE
    b.plan = [f"Refresh the Item 17 host software in $LIB_NATIVE from {old} to $NEW_VERSION.",
              "Keep doors, seals, job classes, moved keys, approvals and settings as they are.",
              "Add $UNIT_DIR/$PROVIDER_RELAY (started only when a provider door is added).",
              "Restart $PREFIX-mint.service, $PREFIX-agw.service and $PREFIX-gate.service, and "
              "$PREFIX-approve.service if it runs; agent tool calls pause for a moment.",
              "Update the install undo so a later uninstall removes the new files too."]
    b.apply = r'''
SAVE="$STATE/refresh-$TS.before"
mkdir -m 0700 -- "$SAVE"
cp -a -- "$ROOT$LIB_NATIVE" "$SAVE/fw"
if [[ -f "$ROOT$ETC/release-version" ]]; then cp -a -- "$ROOT$ETC/release-version" "$SAVE/release-version"; fi
if [[ -f "$ROOT$UNIT_DIR/$PROVIDER_RELAY" ]]; then touch -- "$SAVE/had-relay"; fi
for f in "paths-$INSTALL_TS" "payload-$INSTALL_TS.sha256" "undo-native-install-$INSTALL_TS.sh"; do
    cp -a -- "$STATE/$f" "$SAVE/$f"
done
touch -- "$SAVE/applied"
for i in "${!NFILES[@]}"; do
    install -D -m "${NMODES[i]}" -- "$HERE/payload${NFILES[i]}" "$ROOT${NFILES[i]}"
done
(umask 077; printf '%s' "$INSTALL_UNDO_TEXT" >"$STATE/undo-native-install-$INSTALL_TS.sh")
root_cmd systemctl daemon-reload
root_cmd systemctl restart "$PREFIX-mint.service" "$PREFIX-agw.service" "$PREFIX-gate.service"
root_cmd systemctl try-restart "$PREFIX-approve.service" "$PROVIDER_RELAY"
printf '%s\n' "$NEW_VERSION" >"$ROOT$ETC/release-version"
# The uninstall compares these records: replace only what this update wrote, the framework and the version file.
{ tr '\0' '\n' <"$STATE/paths-$INSTALL_TS" | awk -v lib="$ROOT$LIB_NATIVE" -v version="$ROOT$ETC/release-version" \
      '{ p = $0; sub(/^[^:]*:[^:]*:/, "", p); if (p != lib && p != version && index(p, lib "/") != 1) print }'
  printf 'f:644:%s\n' "$ROOT$ETC/release-version"
  find "$ROOT$LIB_NATIVE" -printf '%y:%m:%p\n'; } | LC_ALL=C sort | tr '\n' '\0' >"$STATE/paths-$INSTALL_TS.new"
mv -- "$STATE/paths-$INSTALL_TS.new" "$STATE/paths-$INSTALL_TS"
{ awk '{print $2}' "$STATE/payload-$INSTALL_TS.sha256"; printf "$ROOT%s\n" "${NFILES[@]}" "$ETC/release-version"; } | LC_ALL=C sort -u \
    | xargs -d '\n' sha256sum -- >"$STATE/payload-$INSTALL_TS.sha256.new"
mv -- "$STATE/payload-$INSTALL_TS.sha256.new" "$STATE/payload-$INSTALL_TS.sha256"
'''
    b.verify = r'''
v 'host release is the new version' grep -qx "$NEW_VERSION" "$ROOT$ETC/release-version"
if [[ "$SIMULATE" != 1 ]]; then
    info 'TEST: mint, gate and agentgateway answer through the installed pipe'
    "$NATIVE_PY" -IB "$RUNTIME" test
fi
'''
    b.undo = r'''
SAVE="$STATE/refresh-$TS.before"
[[ -f "$SAVE/applied" ]] || exit 0
say "Return the Item 17 host software to the copy saved before the refresh."
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    unread=$(unreadable "$SAVE/fw") || die 'could not check the site settings, jobs and doors with the saved version; nothing was changed'
    [[ -z "$unread" ]] || die "the saved version cannot read these jobs or doors; remove them first: ${unread//$'\n'/, } (nothing was changed)"
    confirm
fi
rm -rf -- "$ROOT$LIB_NATIVE"
cp -a -- "$SAVE/fw" "$ROOT$LIB_NATIVE"
if [[ -f "$SAVE/release-version" ]]; then
    cp -a -- "$SAVE/release-version" "$ROOT$ETC/release-version"
else
    rm -f -- "$ROOT$ETC/release-version"
fi
for f in "paths-$INSTALL_TS" "payload-$INSTALL_TS.sha256" "undo-native-install-$INSTALL_TS.sh"; do
    cp -a -- "$SAVE/$f" "$STATE/$f"
done
if [[ ! -f "$SAVE/had-relay" && -f "$ROOT$UNIT_DIR/$PROVIDER_RELAY" ]]; then
    root_cmd systemctl disable --now "$PROVIDER_RELAY"
    rm -f -- "$ROOT$UNIT_DIR/$PROVIDER_RELAY"
fi
root_cmd systemctl daemon-reload
root_cmd systemctl restart "$PREFIX-mint.service" "$PREFIX-agw.service" "$PREFIX-gate.service"
root_cmd systemctl try-restart "$PREFIX-approve.service"
if [[ "$SIMULATE" != 1 ]]; then "$NATIVE_PY" -IB "$RUNTIME" test; fi
rm -f -- "$SAVE/applied"
info 'TEST: host software restored and the pipe answers'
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


def build_approve_page(s, repo, root, phone=None):
    """Turn on the staged approval page using the installed [approve] settings (docs/approve.md)."""
    from adapt import approve_web
    owned_profile(root, s)
    site_path = root / s.etc.lstrip("/") / "site.toml"
    secure(site_path, os.geteuid())
    current = site_path.read_text(encoding="utf-8")
    original = config.loads(current)
    text = current
    if phone:
        if original.v("approve", "rp_id") and original.v("approve", "rp_id") != phone.phone_hostname:
            raise ValueError("do not change the hostname of an existing approval service")
        devices = {}
        for spec in phone.device:
            name, sep, ip = spec.partition("=")
            if not sep or not approve_web.DEVICE_NAME_RE.fullmatch(name) or name in devices:
                raise ValueError("--device requires a distinct NAME=IPv4")
            devices[name] = ip
        values = {"rp_id": json.dumps(phone.phone_hostname), "listen": json.dumps(phone.listen)}
        if devices:
            if original.v("approve", "operator_devices"):
                raise ValueError("existing operator devices must be configured in site.toml")
            values["operator_devices"] = "{ " + ", ".join(f"{k} = {json.dumps(v)}" for k, v in devices.items()) + " }"
        text = with_approve(current, values)
    live = config.loads(text)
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
    text = with_approve(text, {"web_user": json.dumps(web_user)})
    config.loads(text)
    b = profile_bundle("approve-page", "set up the approval page", s)
    tls = f"{paths.table(s)['APPROVE_ETC']}/tls"
    p = s.prefix
    cert_tool = live.v("approve", "cert_tool")
    b.add(f"{s.etc}/site.toml", text)
    b.add(socket_path, render.fill((repo / "templates/approve" / PAGE_SOCKET).read_text(), live, PAGE_SOCKET))
    b.var("PAGE_SOCKET", socket_path)
    b.var("TLS", tls)
    b.var("RP_ID", rp_id)
    b.var("LISTEN", listen)
    b.var("CERT_TOOL", cert_tool)
    b.var("APPROVE_UNIT", f"{p}-approve.service")
    b.var("WEB_UNIT", f"{p}-approve-web.service")
    b.var("SOCKET_UNIT", socket_unit)
    b.var("TIMER_UNIT", f"{p}-approve-cert.timer")
    b.var("PHONE_SETUP", int(phone is not None))
    b.var("START_APPROVAL", int(phone is not None and not original.v("approve", "rp_id")))
    b.array("COPY", [f"{s.etc}/site.toml", socket_path, tls])
    b.checks += r'''
check 'fresh page listener unit' absent "$ROOT$PAGE_SOCKET"
check 'staged page service' test -f "$ROOT$UNIT_DIR/$WEB_UNIT"
if [[ -n "$CERT_TOOL" ]]; then
    check "certificate tool $CERT_TOOL" test -x "$CERT_TOOL"
else
    check 'certificate installed by hand' test -s "$ROOT$TLS/cert.pem" -a -s "$ROOT$TLS/key.pem"
fi
if [[ "$SIMULATE" != 1 ]]; then
    check 'page user exists' getent passwd "$PREFIX-approve-web"
    if [[ "$START_APPROVAL" == 0 ]]; then
        check "approval service $APPROVE_UNIT runs" systemctl is-active --quiet "$APPROVE_UNIT"
    fi
    check "port 443 on $LISTEN is unused" bash -c "[[ -z \$(ss -Htln 'src $LISTEN:443') ]]"
fi
'''
    who = ", ".join(f"{k} ({v})" for k, v in table.items()) or "none (cancel from the terminal only)"
    b.plan = [f"Set [approve] web_user = {web_user}; use configured operator devices: {who}.",
              f"Install the page listener $PAGE_SOCKET (HTTPS on {listen}:443) and restart $APPROVE_UNIT.",
              (f"Get the page's certificate for {rp_id} now ($CERT_TOOL)."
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
if [[ "$START_APPROVAL" == 1 ]]; then
    root_cmd systemctl enable --now "$APPROVE_UNIT"
else
    root_cmd systemctl restart "$APPROVE_UNIT"
fi
if [[ -n "$CERT_TOOL" ]]; then
    root_cmd "$NATIVE_PY" -I "$LIB_NATIVE/tools/approve-cert"
    if [[ "$PHONE_SETUP" == 0 ]]; then root_cmd systemctl enable --now "$TIMER_UNIT"; fi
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
    if [[ "$SIMULATE" == 1 ]] || [[ $(systemctl is-enabled "$u" 2>/dev/null) == enabled* ]]; then
        root_cmd systemctl disable --now "$u"
    elif systemctl is-active --quiet "$u"; then
        root_cmd systemctl stop "$u"
    fi
done
if [[ "$START_APPROVAL" == 1 ]]; then root_cmd systemctl disable --now "$APPROVE_UNIT"; fi
restore
root_cmd systemctl daemon-reload
if [[ "$START_APPROVAL" == 0 ]]; then root_cmd systemctl try-restart "$APPROVE_UNIT"; fi
rm -f -- "$STATE/approve-page"
absent "$ROOT$PAGE_SOCKET" || die 'page listener still present'
info 'TEST: approval page off, site config restored'
'''
    return b


def build_approve_push(s, repo, root, uid):
    """Turn on phone alerts: the sender's account, its sealed VAPID key and its service (docs/approve.md)."""
    owned_profile(root, s)
    unit = render.fill(PUSH_UNIT, s)
    unit_path = f"{UNIT_DIR}/{unit}"
    if os.path.lexists(root / unit_path.lstrip("/")):
        raise ValueError("phone alerts are already set up; run their undo first")
    b = profile_bundle("approve-push", "set up phone alerts", s)
    b.add(unit_path, render.fill((repo / "templates/approve" / PUSH_UNIT).read_text(), s, PUSH_UNIT))
    b.var("UNIT", unit)
    b.var("UNIT_PATH", unit_path)
    b.var("PAGE_UNIT", f"{UNIT_DIR}/{render.fill(PAGE_SOCKET, s)}")
    b.var("PUSH_USER", f"{s.prefix}-approve-push")
    b.var("PUSH_UID", uid)
    account = r'''
installation=$(sed -n '2p' "$STATE/current")
installation=${installation#undo-native-install-}
ACCOUNTS="$STATE/accounts-${installation%.sh}"
'''
    b.checks += r'''
check 'the approval page is set up' test -f "$ROOT$PAGE_UNIT"
check 'openssl' command -v openssl
if [[ "$SIMULATE" != 1 ]]; then
    check "fresh account $PUSH_USER" no_account "$PUSH_USER"
    check "unused account ID $PUSH_UID" no_account "$PUSH_UID"
fi
'''
    b.plan = ["Add the account $PUSH_USER and its service $UNIT. It can list what waits; it cannot approve.",
              "Make a new push key, sealed for that service; the page gets its public half ($APPROVE_ETC/push.json).",
              "Restart $PREFIX-approve.service. The service sends empty pushes to fcm.googleapis.com over HTTPS.",
              "TEST: the service runs and the approval service answers it. Then turn alerts on from the phone."]
    b.apply = account + r'''
install -d -m 0700 -- "$ROOT$APPROVE_ETC/push"
printf '%s\n' "$TS" >"$ROOT$APPROVE_ETC/push/setup"
printf '%s %s %s\n' "$PUSH_USER" "$PUSH_UID" "$PUSH_UID" >>"$ACCOUNTS"
root_cmd groupadd --system --gid "$PUSH_UID" "$PUSH_USER"
root_cmd useradd --system --uid "$PUSH_UID" --gid "$PUSH_UID" --no-create-home --shell /usr/sbin/nologin "$PUSH_USER"
pem=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256)
public=$(printf '%s\n' "$pem" | openssl pkey -pubout -outform DER | tail -c 65 | base64 -w0 | tr '+/' '-_' | tr -d '=')
if [[ "$SIMULATE" == 1 ]]; then
    echo 'simulated encrypted seal' >"$ROOT$APPROVE_ETC/push/vapid-key"
else
    with=host
    if systemd-creds has-tpm2 >/dev/null 2>&1; then with=host+tpm2; fi
    printf '%s\n' "$pem" | systemd-creds --quiet encrypt "--with-key=$with" --name=vapid-key - "$APPROVE_ETC/push/vapid-key"
fi
unset pem
chmod 0600 -- "$ROOT$APPROVE_ETC/push/vapid-key"
printf '{"v":1,"vapid_public":"%s"}\n' "$public" >"$ROOT$APPROVE_ETC/push.json"
install -m 0644 -- "$HERE/payload$UNIT_PATH" "$ROOT$UNIT_PATH"
root_cmd systemctl daemon-reload
root_cmd systemctl restart "$PREFIX-approve.service"
root_cmd systemctl enable --now "$UNIT"
'''
    b.verify = r'''
if [[ "$SIMULATE" != 1 ]]; then
    info 'TEST: the alert service runs and the approval service answers it'
    sleep 2
    v 'the alert service runs' systemctl is-active --quiet "$UNIT"
    v 'the approval service answers it' runuser -u "$PUSH_USER" -- "$NATIVE_PY" -IB "$LIB_NATIVE/adapt/approve_push.py" --check
fi
'''
    b.undo = r'''
[[ $(cat "$ROOT$APPROVE_ETC/push/setup" 2>/dev/null) == "$TS" ]] || exit 0
''' + account + r'''
say 'Turn phone alerts off: remove their service, account, push key and the list of phones'
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    [[ $(cat "$ROOT$NATIVE_MARK") == "$OPERATOR" ]] || die 'native install does not belong to this operator'
    confirm
fi
if [[ -f "$ROOT$UNIT_PATH" ]]; then root_cmd systemctl disable --now "$UNIT"; fi
rm -f -- "$ROOT$UNIT_PATH" "$ROOT$APPROVE_ETC/push.json" "$ROOT$APPROVE_STATE/push-subscriptions.json"
root_cmd systemctl daemon-reload
if [[ "$SIMULATE" == 1 ]]; then
    root_cmd userdel "$PUSH_USER"
else
    if getent passwd "$PUSH_USER" >/dev/null; then
        [[ $(id -u "$PUSH_USER") == "$PUSH_UID" ]] || die "account changed: $PUSH_USER"
        userdel "$PUSH_USER"
    fi
    if getent group "$PUSH_USER" >/dev/null; then groupdel "$PUSH_USER"; fi
fi
sed -i "/^$PUSH_USER /d" "$ACCOUNTS"
rm -rf -- "$ROOT$APPROVE_ETC/push"
root_cmd systemctl try-restart "$PREFIX-approve.service"
info 'TEST: phone alerts removed'
'''
    return b


def secure(path, owner, directory=False):
    st = path.lstat()
    if (path.is_symlink() or st.st_uid != owner or st.st_mode & 0o022
            or not (path.is_dir() if directory else path.is_file())):
        raise ValueError(f"untrusted {'directory' if directory else 'file'}: {path}")


def _open_lock_directory(path, owner, group):
    """Open the directory used for the operation lock without letting untrusted users take the lock."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    st = os.fstat(fd)
    # Some distros grant the root group read/search access to /root.
    if st.st_uid != owner or st.st_mode & 0o027 or (st.st_gid != group and st.st_mode & 0o050):
        os.close(fd)
        raise ValueError(f"expected private {path} for the native operation lock")
    return fd


def prerequisites(action):
    if action == "uninstall":
        if not Path("/run/systemd/system").is_dir():
            raise ValueError("uninstall needs the host systemd manager; installed undo records are retained")
        return
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Linux x86-64 is required")
    if preflight.version_tuple(platform.release()) < preflight.version_tuple(preflight.MIN_KERNEL):
        raise ValueError(f"kernel >= {preflight.MIN_KERNEL} is required")
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise ValueError("cgroup v2 is required")
    for name in ("bash", "systemctl", "systemd-analyze", "nft", "ss", "setpriv", "runuser", "useradd", "userdel",
                 "groupadd", "groupdel", "getent", "timeout", "systemd-creds", "systemd-sysusers", "systemd-tmpfiles", "flock"):
        if not shutil.which(name, path=ENV["PATH"]):
            raise ValueError(f"missing prerequisite: {name}")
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
    return path.read_bytes()


def parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)

    def profile_args(sub):
        sub.add_argument("--operator", required=True)
        sub.add_argument("--prefix", metavar="NAME", default=profile.DEFAULT_PROFILE,
                         help="the install's name in its folders, units and accounts (default: %(default)s)")
        sub.add_argument("--decline-code", type=int, choices=(0, 3), default=0, help=argparse.SUPPRESS)
        sub.add_argument("--simulate", action="store_true")
        sub.add_argument("--root", type=Path)

    install = commands.add_parser("install", allow_abbrev=False)
    profile_args(install)
    install.add_argument("--site", type=Path)
    install.add_argument("--gateway", required=True, type=Path)
    install.add_argument("--release-version", help=argparse.SUPPRESS)
    profile_args(commands.add_parser("uninstall", allow_abbrev=False))
    refresh = commands.add_parser("refresh", allow_abbrev=False)
    profile_args(refresh)
    refresh.add_argument("--release-version", required=True)
    page = commands.add_parser("approve-page", allow_abbrev=False)
    setup = page.add_subparsers(dest="page", required=True).add_parser("setup", allow_abbrev=False)
    profile_args(setup)
    setup.add_argument("--phone-hostname", help=argparse.SUPPRESS)
    setup.add_argument("--listen")
    setup.add_argument("--device", action="append", default=[])
    push = commands.add_parser("approve-push", allow_abbrev=False)
    profile_args(push.add_subparsers(dest="push", required=True).add_parser("setup", allow_abbrev=False))
    for name in ("door", "klass"):
        entries = commands.add_parser(name, allow_abbrev=False).add_subparsers(dest="operation", required=True)
        add = entries.add_parser("add", allow_abbrev=False)
        add.add_argument("file", type=Path)
        profile_args(add)
        remove = entries.add_parser("remove", allow_abbrev=False)
        remove.add_argument("name")
        profile_args(remove)
        if name == "door":
            profile_args(entries.add_parser("list", allow_abbrev=False))
            undo = entries.add_parser("restore", allow_abbrev=False)
            undo.add_argument("record", type=Path)
            profile_args(undo)
            add.add_argument("--template", help=argparse.SUPPRESS)
            add.add_argument("--secret-fd", type=int, help="read the credential from this inherited descriptor")
            add.add_argument("--new-seal", action="store_true", help=argparse.SUPPRESS)
            add.add_argument("--source-undo-id", help=argparse.SUPPRESS)
            add.add_argument("--source-undo-fd", type=int, help=argparse.SUPPRESS)
    return parser


def confirm(simulate=False):
    if simulate:
        return input("Go ahead? [y/N] ").strip().lower() == "y"
    if confirmed():
        return True
    # A terminal is not seekable, so use distinct input and output streams.
    with open("/dev/tty", "r") as reader, open("/dev/tty", "w") as writer:
        print("Go ahead? [y/N] ", end="", file=writer, flush=True)
        return reader.readline().strip().lower() == "y"


def door_main(args, site, root, simulate):
    from cli import door as dm
    from common import doors
    pipe = dm.Pipeline(dm.Host(site, str(root) if simulate else ""), native_state(site))
    if args.operation == "list":
        from cli.connections import list_doors
        print(json.dumps(list_doors(root, site.prefix)))
        return 0
    if args.operation == "restore":
        pipe.restore(args.record)
        return 0
    if args.operation == "add":
        with args.file.open("rb") as f:
            door = doors.loads(f.read(doors.FILE_MAX + 1), str(args.file))
        template = getattr(args, "template", None)
        new_seal = pipe.check_add(door)
        if template:
            if template != door.name:
                raise ValueError("Catalog template name mismatch")
            if door.auth.credential and not new_seal:
                raise ValueError("Choose an unused seal name")
            door = doors.parse({**door.doc, "template": template}, installed=True)
        if getattr(args, "new_seal", False) and not new_seal:
            raise ValueError("migration requires an authenticated door with an unused seal name")
        pipe.plan(door, new_seal)
        if not confirm(simulate):
            return getattr(args, "decline_code", 0)
        value = None
        if new_seal and not simulate:
            if args.secret_fd is not None:
                with os.fdopen(args.secret_fd, "rb", closefd=False) as f:
                    value = f.read(dm.SECRET_MAX + 3)
                if value.endswith(b"\r\n"):
                    value = value[:-2]
                else:
                    value = value.removesuffix(b"\n")
            else:
                import getpass
                import warnings
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    try:
                        value = getpass.getpass(f"Credential for {door.auth.credential} (hidden): ").encode()
                    except getpass.GetPassWarning:
                        raise ValueError("Credential entry requires a terminal that can hide input") from None
            if len(value) > dm.SECRET_MAX:
                raise ValueError("credential too large")
        tag = getattr(args, "source_undo_id", None)
        source_fd = getattr(args, "source_undo_fd", None)
        if tag is not None or source_fd is not None:
            if not tag or not re.fullmatch(r"[a-f0-9]{32}", tag) or not value or source_fd is None:
                raise ValueError("invalid migration undo input")
            undo = Path(native_state(site), f"secure-{tag}.cred")
            if os.path.lexists(undo):
                raise ValueError("migration undo already exists")
            with os.fdopen(source_fd, "rb", closefd=False) as source:
                tpm = subprocess.run(["systemd-creds", "has-tpm2"], env=ENV, capture_output=True).returncode == 0
                key = "host+tpm2" if tpm else "host"
                subprocess.run(["systemd-creds", "--quiet", f"--name=item17-undo-{tag}", f"--with-key={key}",
                                "encrypt", "-", str(undo)], stdin=source, env=ENV, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            undo.chmod(0o600)
        try:
            pipe.add(door, value, confirmed_new_seal=new_seal)
        except (OSError, ValueError, subprocess.SubprocessError, schema.ManifestError):
            if tag:
                undo.unlink(missing_ok=True)
            raise
    else:
        door = pipe.check_remove(args.name)
        print(f"Remove door {door.name}, its gateway routes and any seal no other door uses.")
        if not confirm(simulate):
            return getattr(args, "decline_code", 0)
        pipe.remove(door)
    return 0


def confirmed():
    # Set by a root caller whose plan was confirmed already, such as the setup page's root stage. main() refuses
    # real changes by any other user.
    return os.environ.get("ITEM17_CONFIRMED") == "1"


def run_bundle(bundle, root, simulate, lock_fd):
    env = ENV.copy()
    yes = []
    if simulate:
        env.update(SIMULATE="1", ROOT=str(root), NATIVE_SIM_PY=sys.executable)
    elif confirmed():
        env["ITEM17_CONFIRMED"] = "1"
        yes = ["--yes"]
    with tempfile.TemporaryDirectory(prefix=".native-", dir=root if simulate else "/run") as staging:
        dest = bundle.write(staging)
        return subprocess.run(["bash", f"{dest}/run.sh", *yes], env=env, pass_fds=(lock_fd,)).returncode


def main(argv=None, *, repo):
    ap = parser()
    a = ap.parse_args(argv)
    simulate = a.simulate
    supplied_root = a.root
    if simulate != (supplied_root is not None):
        ap.error("--simulate and --root DIR are required together")
    if not config.USER_RE.fullmatch(a.operator):
        ap.error("--operator must be a Unix login name")
    try:
        profile.check_name(a.prefix)
    except ValueError as e:
        ap.error(f"--prefix: {e}")
    try:
        gateway = read_gateway(a.gateway, simulate) if a.action == "install" else None
        root = supplied_root.resolve(strict=True) if simulate else Path("/")
        if simulate:
            if root == Path("/"):
                raise ValueError("simulation cannot use the live root")
            secure(root, os.geteuid(), directory=True)
        else:
            if os.geteuid() or (not (sys.stdin.isatty() or confirmed()) and
                                (a.action, getattr(a, "operation", None)) != ("door", "list")):
                raise ValueError("real changes require root and a terminal")
        operator = pwd.getpwnam(a.operator)
        if not operator.pw_uid or not operator.pw_gid:
            raise ValueError("operator must have a non-root uid and primary gid")
        grp.getgrgid(operator.pw_gid)
        # Lock an existing directory: the plan and checks create no lock file or other host state.
        if simulate:
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        else:
            fd = _open_lock_directory("/root", 0, 0)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if a.action == "install":
                if not a.release_version:  # item17 install passes it and has already shown the notice
                    notice.show()
                s, site_config = install_site(repo, a.operator, a.site, a.prefix)
            else:
                s = config.loads(profile.site_text(repo, a.operator, a.prefix))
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
                prerequisites(a.action)
            if a.action in {"door", "klass", "refresh"}:
                site_path = root / s.etc.lstrip("/") / "site.toml"
                secure(site_path, os.geteuid())
                live = config.load(site_path)
                if live.operator != a.operator or live.prefix != a.prefix:
                    raise ValueError("native site configuration does not belong to this profile")
                if a.action != "refresh":
                    s = live
            with config.using(s):
                if a.action == "install":
                    ids = () if simulate else service_ids(len(layout(s)[0]))
                    if a.release_version and not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", a.release_version):
                        raise ValueError("expected a numbered release version")
                    b = build_install(s, repo, operator.pw_gid, gateway, ids, site_config=site_config,
                                      release_version=a.release_version)
                elif a.action == "uninstall":
                    b = build_uninstall(s, root)
                elif a.action == "refresh":
                    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", a.release_version):
                        raise ValueError("expected a numbered release version")
                    b = build_refresh(s, repo, root, operator.pw_gid, a.release_version)
                elif a.action == "approve-page":
                    if bool(a.phone_hostname) != bool(a.listen) or (a.device and not a.listen):
                        raise ValueError("phone setup needs both hostname and listen address")
                    b = build_approve_page(s, repo, root, phone=a if a.phone_hostname else None)
                elif a.action == "approve-push":
                    b = build_approve_push(s, repo, root, 0 if simulate else service_ids(1)[0])
                elif a.action == "door":
                    return door_main(a, s, root, simulate)
                else:
                    from cli import klass
                    from manifest.newjob import System
                    sysv = System(str(root))
                    if a.operation == "add":
                        b = klass.build_install_class(s, a.file, sysv)
                    else:
                        b = klass.build_remove_class(s, a.name, sysv)
                b.var("DECLINE_CODE", a.decline_code)
                rc = run_bundle(b, root, simulate, fd)
        finally:
            os.close(fd)
        return rc
    except (OSError, ValueError, KeyError, config.SiteError, schema.ManifestError,
            subprocess.SubprocessError, EOFError) as e:
        print(f"item17-native: {e}", file=sys.stderr)
        return 1
