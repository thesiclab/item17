# SPDX-License-Identifier: Apache-2.0
"""`item17 install-vault`: the vault door's units, user, log and empty registry (docs/vault.md).

The framework (adapt/vault_door.py) is already installed by install-core or the laptop install; this adds what runs
it. Provider credentials are sealed afterwards, one `item17 seal NAME --for adapter:vault` each (that command writes
the unit's credential drop-in and restarts the door). The registry and keep list are written only when absent: they
are the site's, and the undo leaves an edited one in place.
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path

from cli.script import Bundle
from common import approve_canon as canon, paths
from install import render

UNITS = "/etc/systemd/system"
AUTH = {"v": 1, "key_provider": "env", "protected": [], "retired": []}
KEEP = {"v": 1, "items": []}


def build(s, repo) -> Bundle:
    if not s.v("vault", "vaults"):
        raise ValueError("no vaults in site.toml [vault] vaults: nothing for a vault door to read")
    p = s.prefix
    names = paths.table(s)
    tdir = Path(repo) / "templates/vault"
    dest = {
        f"@PREFIX@-vault.service": f"{UNITS}/{p}-vault.service",
        f"@PREFIX@-vault.socket": f"{UNITS}/{p}-vault.socket",
        f"@PREFIX@-vault-keep-check.service": f"{UNITS}/{p}-vault-keep-check.service",
        f"@PREFIX@-vault-keep-check.timer": f"{UNITS}/{p}-vault-keep-check.timer",
        f"@PREFIX@-vault.sysusers.conf": f"/etc/sysusers.d/{p}-vault.conf",
        f"@PREFIX@-vault.tmpfiles.conf": f"/etc/tmpfiles.d/{p}-vault.conf",
        f"@PREFIX@-vault.logrotate": f"/etc/logrotate.d/{p}-vault",
    }
    b = Bundle("install-vault", "install the vault door", s)
    b.rollback_on_failure = True
    for name, path in dest.items():
        b.add(path, render.fill((tdir / name).read_text(), s, name))
    etc = names["VAULT_ETC"]
    # exactly the canonical bytes the door's readers accept (adapt/vault_policy.py): no trailing newline
    seeds = {f"{etc}/auth.json": canon.canonical(AUTH), f"{etc}/keep.json": canon.canonical(KEEP)}
    for path, data in seeds.items():
        b.add(path, data)
    b.array("FILES", dest.values())
    b.array("SUMS", [sha256(b.files[x].encode()).hexdigest() for x in dest.values()])
    b.array("SEEDS", seeds)
    b.array("SEED_SUMS", [sha256(x).hexdigest() for x in seeds.values()])
    b.var("VAULT_ETC", etc)
    b.var("SERVICE", f"{p}-vault")
    b.var("USER", names["VAULT_USER"])
    b.var("OPERATOR", s.operator)
    b.var("FW_LIB", s.fw_lib)
    b.var("PY", s.python)
    door_users = s.v("approve", "door_users")
    b.var("DOOR_USER_LISTED", int(names["VAULT_USER"] in door_users))
    b.checks = r'''
for f in adapt/vault_door.py adapt/vault_front.py install/secret_guard.py; do
    check "framework has $f" test -f "$ROOT$FW_LIB/$f"
done
for path in "${FILES[@]}"; do check "fresh destination $path" test ! -e "$ROOT$path"; done
if [[ "$SIMULATE" != 1 ]]; then check "operator $OPERATOR exists" id -u "$OPERATOR"; fi
if [[ "$DOOR_USER_LISTED" != 1 ]]; then
    warn "$USER is not in [approve] door_users: reads that need an approval are refused until it is"
fi
for path in "${SEEDS[@]}"; do
    if [[ -e "$ROOT$path" ]]; then info "note $path exists and is kept"; fi
done
'''
    b.plan = [
        "install the vault door units, sysusers, tmpfiles and logrotate files:",
        *(f"  {x}" for x in dest.values()),
        "create the user $USER and the group $USER-clients (with $OPERATOR in it), the log folder",
        "write $VAULT_ETC/auth.json and keep.json (empty) when absent",
        "enable $SERVICE.socket and $SERVICE-keep-check.timer; TEST: the door starts",
        "then seal the provider credentials: item17 seal vault-op-token --for adapter:vault (and/or vault-pass-token,",
        "vault-pass-key); list readable items in keep.json (docs/vault.md)",
    ]
    b.apply = r'''
for path in "${FILES[@]}"; do
    info "Installing $path"
    install -D -m 0644 -- "$HERE/payload$path" "$ROOT$path"
done
root_cmd systemd-sysusers "/etc/sysusers.d/$SERVICE.conf"
# identifiers only, but an inventory: root and the door's group read it, nobody else
install -d -m 0750 "$ROOT$VAULT_ETC"
chgrp "$USER" "$ROOT$VAULT_ETC"
for path in "${SEEDS[@]}"; do
    if [[ ! -e "$ROOT$path" ]]; then
        info "Writing $path"
        install -m 0640 -- "$HERE/payload$path" "$ROOT$path"
        chgrp "$USER" "$ROOT$path"
        : >"$STATE/install-vault-$TS.$(basename "$path").new"
    fi
done
root_cmd systemd-tmpfiles --create "/etc/tmpfiles.d/$SERVICE.conf"
root_cmd systemctl daemon-reload
root_cmd systemctl enable --now "$SERVICE.socket" "$SERVICE-keep-check.timer"
'''
    b.verify = r'''
for i in "${!FILES[@]}"; do
    v "installed ${FILES[i]}" test "$(sha256sum <"$ROOT${FILES[i]}" | cut -d' ' -f1)" = "${SUMS[i]}"
done
if [[ "$SIMULATE" == 1 ]]; then
    info 'TEST: files installed in the temp root; no units started'
else
    v "$SERVICE.socket active" systemctl is-active --quiet "$SERVICE.socket"
    info "TEST: the door starts and loads its registry and keep list"
    v "$SERVICE.service starts" systemctl start "$SERVICE.service"
    v "$SERVICE.service running" systemctl is-active --quiet "$SERVICE.service"
    info "Then, from the operator's session (a new login picks up the group): item17 vault status"
fi
'''
    b.undo = r'''
say "Stop and disable $SERVICE, remove its units and files (the user, group, log and an edited registry stay)"
printf '    %s\n' "${FILES[@]}"
confirm
root_cmd systemctl disable --now "$SERVICE.socket" "$SERVICE-keep-check.timer" || true
root_cmd systemctl stop "$SERVICE.service" || true
for path in "${FILES[@]}"; do rm -fv -- "$ROOT$path"; done
for i in "${!SEEDS[@]}"; do
    path="${SEEDS[i]}"
    marker="$STATE/install-vault-@TS@.$(basename "$path").new"
    if [[ -e "$marker" && -e "$ROOT$path" && $(sha256sum <"$ROOT$path" | cut -d' ' -f1) == "${SEED_SUMS[i]}" ]]; then
        rm -fv -- "$ROOT$path"
    fi
    rm -f -- "$marker"
done
root_cmd systemctl daemon-reload
say 'Removed the vault door.' '''
    return b
