"""Generate the optional, fresh-install-only credential indicator bundle."""
from hashlib import sha256
from pathlib import Path
import re

from cli.script import Bundle

UNIT = 'trailcam-credential-status'
LIB = '/usr/local/lib/item17-credential-status'
UNITS = '/etc/systemd/system'


SAFE_PATHS = r'''
absent() { [[ ! -e "$1" && ! -L "$1" ]]; }
safe_parent() {
    local p="$1" owner=0
    [[ "$SIMULATE" != 1 ]] || owner=$(id -u)
    while [[ "$p" != "$ROOT" && -n "$p" ]]; do
        if ! absent "$p"; then
            [[ ! -L "$p" && -d "$p" && $(stat -c %u "$p") == "$owner" ]] || return 1
            (( (8#$(stat -c %a "$p") & 022) == 0 )) || return 1
        fi
        [[ "$p" != / ]] || break
        p=$(dirname "$p")
    done
}
no_unit() {
    [[ $(systemctl show -p LoadState --value -- "$1") == not-found ]] || return 1
    no_override "$1"
}
no_override() {
    local u="$1" ext="${1##*.}" name d dirs
    dirs=$(systemd-analyze unit-paths) || return 1
    while IFS= read -r d; do
        absent "$d/$u.d" || return 1
        name=${u%.*}
        while [[ "$name" == *-* ]]; do
            name=${name%-*}
            compgen -G "$d/$name-.$ext.d/*.conf" >/dev/null && return 1
        done
        case "$d/" in /etc/*|/run/*|/usr/local/*)
            compgen -G "$d/$ext.d/*.conf" >/dev/null && return 1 ;;
        esac
    done <<<"$dirs"
    return 0
}
'''


def build(site, repo, provider, gid):
    if not 0 < gid < 2**32 - 1 or not re.fullmatch('[a-z_][a-z0-9_-]*[$]?', site.operator):
        raise ValueError('a non-root primary gid and a client login name are required')
    bundle = Bundle('install-credential-status', 'install credential indicator', site)
    source = Path(repo)
    assets = source / 'install/credential-status'
    bundle.add(f'{LIB}/reader.py', (source / 'client/credential_status.py').read_bytes())
    if provider is not None:
        adapter = provider if isinstance(provider, bytes) else Path(provider).read_bytes()
        compile(adapter, '<site status provider>', 'exec')
        bundle.add(f'{LIB}/provider.py', adapter)
    bundle.var('HAS_PROVIDER', int(provider is not None))
    bundle.add(f'{LIB}/verify.py', (assets / 'verify.py').read_bytes())
    for ext in ('service', 'socket'):
        name = f'{UNIT}.{ext}'
        bundle.add(f'{UNITS}/{name}', (assets / name).read_text().replace('@PRIMARY_GID@', str(gid)))
    bundle.var('CLIENT', site.operator)
    bundle.var('GID', gid)
    bundle.var('LIB', LIB)
    bundle.var('UNIT', UNIT)
    bundle.var('RUNDIR', f'/run/{UNIT}')
    bundle.array('FILES', bundle.files)
    bundle.array('SUMS', [sha256(v if isinstance(v, bytes) else v.encode()).hexdigest() for v in bundle.files.values()])
    bundle.rollback_on_failure = True
    bundle.undo_prelude = SAFE_PATHS + r'''
[[ "$SIMULATE" == 1 || $(id -u) == 0 ]] || die 'undo requires root'
for p in "$LIB" "$RUNDIR" "${FILES[@]}"; do
    safe_parent "$(dirname "$ROOT$p")" || die "unsafe status parent: $p"
    [[ ! -L "$ROOT$p" ]] || die "replaced path: $p"
done
'''
    bundle.checks = SAFE_PATHS + r'''
for p in "$LIB" "$RUNDIR" "${FILES[@]}"; do
    check "fresh destination $p" absent "$ROOT$p"
    check "trusted parents of $p" safe_parent "$(dirname "$ROOT$p")"
done
check 'trusted undo directory' safe_parent "$STATE"
check 'fresh undo path' absent "$UNDO"
if [[ "$SIMULATE" != 1 ]]; then
    check 'root-controlled staging directory and ancestors' safe_parent "$HERE"
    check 'all staged files and directories root-controlled' \
        test -z "$(find "$HERE" \( ! -user root -o -perm /022 -o \( ! -type f ! -type d \) \) -print -quit)"
    check 'client has expected non-root primary group' test "$(id -g "$CLIENT")" = "$GID"
    check 'client is unprivileged' test "$(id -u "$CLIENT")" -gt 0
    for cmd in systemctl runuser /usr/bin/python3; do check "available: $cmd" command -v "$cmd"; done
    for ext in socket service; do
        check "no competing $ext unit or site override" no_unit "$UNIT.$ext"
    done
    # Feed source over stdin because a verified install bundle can be in a root-private directory.
    # Never import or execute site provider code as root.
    if [[ "$HAS_PROVIDER" == 1 ]]; then
    check 'authority can be sampled without privilege' runuser -u nobody -- /usr/bin/python3 -ISB -c \
        'import sys; d={}; exec(compile(sys.stdin.buffer.read(), "<provider>", "exec"),d); assert callable(d["read_observation"]); d["read_observation"]()' <"$HERE/payload$LIB/provider.py"
    fi
fi'''
    bundle.plan = ['Install the read-only credential indicator and two systemd units. No existing files are replaced.',
                   'Enable the socket for $CLIENT (primary group $GID).',
                   'Compare its reply with the live authority.' if provider else 'No authority configured: verify an empty reply.']
    bundle.apply = r'''
for path in "${FILES[@]}"; do
    info "Installing $path"
    install -D -m 0644 -- "$HERE/payload$path" "$ROOT$path"
done
info "Enabling $UNIT.socket"
root_cmd systemctl daemon-reload
root_cmd systemctl enable --now "$UNIT.socket"
root_cmd systemctl start "$UNIT.service"'''
    bundle.verify = r'''
for i in "${!FILES[@]}"; do
    v "installed ${FILES[i]}" test "$(sha256sum <"$ROOT${FILES[i]}" | cut -d' ' -f1)" = "${SUMS[i]}"
done
if [[ "$SIMULATE" == 1 ]]; then
    info 'TEST: payload installed in temp root; no host units started'
else
    info "TEST: connecting without sending data as $CLIENT"
    expected=unconfigured
    if [[ "$HAS_PROVIDER" == 1 ]]; then
        expected=$(runuser -u nobody -- /usr/bin/python3 -ISB "$LIB/verify.py" --observe "$LIB/reader.py" "$LIB/provider.py")
    fi
    runuser -u "$CLIENT" -- /usr/bin/python3 -ISB "$LIB/verify.py" "$LIB/reader.py" "$expected" || VFAIL=$((VFAIL+1))
fi'''
    bundle.undo = r'''
say "Stop and disable $UNIT, remove its socket and the following installed files:"
printf '    %s\n' "${FILES[@]}"
for i in "${!FILES[@]}"; do
    p="$ROOT${FILES[i]}"
    [[ ! -L "$p" ]] || die "refusing a replaced path: $p"
    [[ ${ITEM17_ROLLBACK:-} == 1 || ! -e "$p" || $(sha256sum <"$p" | cut -d' ' -f1) == "${SUMS[i]}" ]] || die "installed file changed: $p"
done
if [[ "$HAS_PROVIDER" == 0 && ( -e "$ROOT$LIB/provider.py" || -L "$ROOT$LIB/provider.py" ) ]]; then
    die "remove the site-managed provider before undo"
fi
confirm
if [[ -e "$ROOT/etc/systemd/system/$UNIT.socket" ]]; then root_cmd systemctl disable --now "$UNIT.socket"; fi
if [[ -e "$ROOT/etc/systemd/system/$UNIT.service" ]]; then root_cmd systemctl stop "$UNIT.service"; fi
for p in "${FILES[@]}"; do rm -fv -- "$ROOT$p"; done
for p in "$ROOT$LIB" "$ROOT$RUNDIR"; do if [[ -d "$p" ]]; then rmdir -- "$p"; fi; done
root_cmd systemctl daemon-reload
say 'Removed the credential indicator. No authority state was changed.' '''
    return bundle
