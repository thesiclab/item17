"""Build the opt-in ops socket and runner installer."""
from hashlib import sha256
from pathlib import Path

from cli.script import Bundle
from common import config, paths
from install import render


DEST = {"sysusers": "/etc/sysusers.d", "tmpfiles": "/etc/tmpfiles.d", "unit": "/etc/systemd/system"}
SAFE = r'''
absent() { [[ ! -e "$1" && ! -L "$1" ]]; }
trusted_dir() {
    local p=$1 uid=0
    if [[ "$SIMULATE" == 1 ]]; then uid=$(id -u); fi
    while [[ "$p" != "$ROOT" && -n "$p" ]]; do
        if ! absent "$p"; then
            [[ -d "$p" && ! -L "$p" && $(stat -c %u "$p") == "$uid" ]] || return 1
            (( (8#$(stat -c %a "$p") & 022) == 0 )) || return 1
        fi
        [[ "$p" != / ]] || break
        p=$(dirname "$p")
    done
}
'''


def build(site, repo):
    if not site.v("ops", "enabled") or not site.v("ops", "callers"):
        raise config.SiteError("set [ops] enabled and configure at least one caller before installing the ops door")
    bundle = Bundle("install-ops", "install the ops door", site)
    bundle.rollback_on_failure = True
    name = f"{site.prefix}-ops"
    names = paths.table(site)
    assets = Path(repo) / "templates" / "ops"
    for src in sorted(assets.iterdir()):
        filename = render.fill(src.name, site)
        kind = "unit"
        for conf in ("sysusers", "tmpfiles"):
            if filename.startswith(conf + "-"):
                kind, filename = conf, filename.removeprefix(conf + "-")
                break
        bundle.add(f"{DEST[kind]}/{filename}", render.fill(src.read_text(), site, str(src)))
    bundle.var("OPS", name)
    bundle.var("FW_LIB", site.fw_lib)
    bundle.var("PY", site.python)
    bundle.var("SOCKET", names["OPS_SOCKET"])
    bundle.array("CALLERS", site.v("ops", "callers"))
    bundle.array("FILES", bundle.files)
    bundle.array("SUMS", [sha256(content.encode()).hexdigest() for content in bundle.files.values()])
    bundle.checks = SAFE + r'''
check 'trusted undo directory' trusted_dir "$STATE"
check 'fresh undo path' absent "$UNDO"
for p in "${FILES[@]}"; do
    check "fresh destination $p" absent "$ROOT$p"
    check "trusted parents of $p" trusted_dir "$(dirname "$ROOT$p")"
done
if [[ "$SIMULATE" != 1 ]]; then
    check 'reviewed bundle is in a trusted directory' trusted_dir "$HERE"
    check 'only trusted files in bundle' test -z "$(find "$HERE" \( ! -user root -o -perm /022 -o \( ! -type d ! -type f \) \) -print -quit)"
    check 'ops runtime is installed' test -f "$FW_LIB/adapt/ops.py" -a -x "$FW_LIB/tools/item17-ops"
    for user in "${CALLERS[@]}"; do
        check "non-root caller $user exists" test "$(id -u "$user")" -gt 0
    done
fi'''
    bundle.plan = ["Install the root ops socket and runner without replacing existing units.",
                   "Create a dedicated, non-login approval client and the root-only state directories.",
                   "Test the caller tables on the socket. Approval policy and retained state stay in place on undo."]
    bundle.apply = r'''
for path in "${FILES[@]}"; do
    install -D -m 0644 -- "$HERE/payload$path" "$ROOT$path"
done
root_cmd systemd-sysusers "/etc/sysusers.d/$OPS.conf"
root_cmd systemd-tmpfiles --create "/etc/tmpfiles.d/$OPS.conf"
root_cmd systemctl daemon-reload
root_cmd systemctl enable --now "$OPS-runner.service"
root_cmd systemctl enable --now "$OPS.socket"'''
    bundle.verify = r'''
for i in "${!FILES[@]}"; do
    v "installed ${FILES[i]}" test "$(sha256sum <"$ROOT${FILES[i]}" | cut -d' ' -f1)" = "${SUMS[i]}"
done
if [[ "$SIMULATE" != 1 ]]; then
    v 'runner is active' systemctl is-active "$OPS-runner.service"
    v 'socket is bound' test -S "$SOCKET"
    for user in "${CALLERS[@]}"; do
        v "verb list for $user" runuser -u "$user" -- "$PY" -IB "$FW_LIB/tools/item17-ops" verbs
    done
fi'''
    bundle.undo_prelude = SAFE
    bundle.undo = r'''
[[ "$SIMULATE" == 1 || $(id -u) == 0 ]] || die 'undo requires root'
for i in "${!FILES[@]}"; do
    p="$ROOT${FILES[i]}"
    trusted_dir "$(dirname "$p")" || die "unsafe parent for $p"
    [[ ! -L "$p" ]] || die "replaced path: $p"
    [[ ! -e "$p" || $(sha256sum <"$p" | cut -d' ' -f1) == "${SUMS[i]}" ]] || die "changed file: $p"
done
say "Stop the ops socket and runner, and remove the installed unit and config files. Keep state and logs."
confirm
if [[ -e "$ROOT/etc/systemd/system/$OPS.socket" ]]; then root_cmd systemctl disable --now "$OPS.socket"; fi
if [[ -e "$ROOT/etc/systemd/system/$OPS-runner.service" ]]; then root_cmd systemctl disable --now "$OPS-runner.service"; fi
for p in "${FILES[@]}"; do rm -f -- "$ROOT$p"; done
root_cmd systemctl daemon-reload'''
    return bundle
