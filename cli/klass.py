"""Install and remove job classes on the native profile."""
import os

from common import doors, paths
from manifest import generate, schema

SYSTEM_UNIT_DIR = "/etc/systemd/system/"


def class_files(m, site):
    files = generate.files_for(m)
    files[f"{site.etc}/jobs/{m.job_class}.toml"] = schema.installed_manifest(m)
    return files


def class_units(files):
    return sorted(p.removeprefix(SYSTEM_UNIT_DIR) for p in files if p.startswith(SYSTEM_UNIT_DIR))


def activators(files):
    order = {".socket": 0, ".service": 1, ".path": 2, ".timer": 3}
    return sorted((u for u in class_units(files) if "\n[Install]\n" in files[SYSTEM_UNIT_DIR + u]),
                  key=lambda u: (order[os.path.splitext(u)[1]], u))


def retired_path(site):
    from cli.native import native_state
    return f"{native_state(site)}/retired-uids"


RUNTIME = r'''
refresh() {
    ITEM17_SITE="$ROOT$SITE_CONFIG" "${NATIVE_SIM_PY:-$NATIVE_PY}" -IB "$ROOT$RUNTIME" render --root "$ROOT"
    root_cmd systemctl daemon-reload
    root_cmd systemctl restart "$PREFIX-mint.service" "$PREFIX-agw.service" "$PREFIX-gate.service"
    root_cmd "$NATIVE_PY" -IB "$RUNTIME" test
}
create_class() {
    root_cmd systemd-sysusers "/etc/sysusers.d/$PREFIX-job-$CLS.conf"
    root_cmd systemd-tmpfiles --create "/etc/tmpfiles.d/$PREFIX-job-$CLS.conf"
    if [[ "$SIMULATE" != 1 ]]; then [[ $(id -u "$JOB_USER") == "$UID_WANT" ]]; fi
}
stop_class() {
    if ((${#ACTIVE[@]})); then root_cmd systemctl disable --now "${ACTIVE[@]}"; fi
    root_cmd systemctl stop "${UNITS[@]}"
}
retire_uid() {
    printf '%s %s\n' "$UID_WANT" "$CLS" >>"$RETIRED"
}
remove_account() {
    if [[ "$SIMULATE" == 1 ]] || getent passwd "$JOB_USER" >/dev/null; then
        if [[ "$SIMULATE" != 1 ]]; then [[ $(id -u "$JOB_USER") == "$UID_WANT" ]] || die 'job UID changed'; fi
        root_cmd userdel "$JOB_USER"
    fi
    for group in "${OWN_GROUPS[@]}"; do
        if [[ "$SIMULATE" == 1 ]] || getent group "$group" >/dev/null; then root_cmd groupdel "$group"; fi
    done
}
'''


def sysusers_path(site, m):
    return f"/etc/sysusers.d/{site.prefix}-job-{m.job_class}.conf"


def _bundle(site, action, m, files, sysusers):
    """sysusers: the text of the class's sysusers file, which names the groups that belong to the class."""
    from cli.native import profile_bundle
    bundle = profile_bundle(f"klass-{action}-{m.job_class}", f"{action} class {m.job_class}", site)
    bundle.var("CLS", m.job_class)
    bundle.var("JOB_USER", m.user)
    bundle.var("UID_WANT", m.uid)
    bundle.var("SYSUSERS", sysusers_path(site, m))
    bundle.var("RETIRED_PATH", retired_path(site))
    bundle.array("CLASS_FILES", sorted(files))
    bundle.array("UNITS", class_units(files))
    bundle.array("ACTIVE", activators(files))
    bundle.array("OWN_GROUPS", [line.split()[1] for line in sysusers.splitlines() if line.startswith("g ")])
    bundle.checks += RUNTIME + 'RETIRED="$ROOT$RETIRED_PATH"\n'
    bundle.undo_prelude += RUNTIME + 'RETIRED="$ROOT$RETIRED_PATH"\n'
    return bundle


def check_grants(manifest, catalog, *, install=False):
    schema.door_context(manifest, manifest.unit, catalog)
    if "test" in manifest.helpers:
        safe_context = schema.door_context(manifest, manifest.test_unit, catalog)
        if install:
            for name, grant in safe_context.items():
                allowed = catalog[name].allowed_rows(manifest.job_class, grant["rows"])
                if any(row.tier != "free" or not set(row.methods) <= set(doors.READS) for row in allowed):
                    raise schema.ManifestError(f"{manifest.job_class}: TEST for {name} may grant only free read rows")
    elif install and manifest.routes:
        raise schema.ManifestError(f"{manifest.job_class}: door grants require a safe helpers.test command")


def build_install_class(site, file, sysv):
    m = schema.load(file, named=False)
    m.require_core_generation()
    manifests = schema.load_dir(sysv.p(paths.MANIFEST_DIR))
    if m.job_class in manifests:
        raise schema.ManifestError(f"class {m.job_class} is already installed; remove it before installing a replacement")
    if any(other.uid == m.uid for other in manifests.values()):
        raise schema.ManifestError(f"uid {m.uid} is already assigned")
    schema.check_units(dict(manifests, **{m.job_class: m}))
    catalog = doors.load_dir(sysv.p(paths.DOORS_DIR), trusted=sysv.root == "/")
    check_grants(m, catalog, install=True)
    schema.check_privileged_code(m, sysv.root)
    files = class_files(m, site)
    b = _bundle(site, "add", m, files, files[sysusers_path(site, m)])
    for path, content in files.items():
        b.add(path, content)
    b.var("TEST_UNIT", m.test_unit if "test" in m.helpers else "" if m.long_running else m.unit)
    b.var("TEST_TIMEOUT", m.runtime_max_sec + 60)
    b.var("START", int(m.enabled))
    b.array("RAW_CREDS", m.raw_credentials)
    b.checks += r'''
check 'core pipe signed off' test -f "$ROOT$ETC/stage1-signoff"
for f in "${CLASS_FILES[@]}"; do
    check "fresh class file $f" absent "$ROOT$f"
    check "trusted parent for $f" safe_parent "$(dirname "$ROOT$f")"
done
if [[ "$SIMULATE" != 1 ]]; then
    for u in "${UNITS[@]}"; do check "fresh unit $u" no_unit "$u"; done
    check 'unused job account' no_account "$JOB_USER"
    check 'unused numeric UID/GID' no_account "$UID_WANT"
    for group in "${OWN_GROUPS[@]}"; do check "unused group $group" no_account "$group"; done
fi
if [[ -f "$RETIRED" ]]; then
    awk -v uid="$UID_WANT" -v cls="$CLS" '$1==uid && $2!=cls {exit 1}' "$RETIRED" || bad 'UID belongs to another retired class'
fi
for c in "${RAW_CREDS[@]}"; do check "raw class seal $c present" test -s "$ROOT/etc/credstore.encrypted/$JOB_USER/$c"; done
'''
    b.plan = ["Install the manifest, sandbox units and the dedicated UID $UID_WANT for $CLS.",
              "Render the gateway from the installed doors and manifests, reload, and TEST $TEST_UNIT.",
              "Enable the class schedule only after TEST succeeds (and only when enabled = true)."]
    b.apply = r'''
for f in "${CLASS_FILES[@]}"; do install -D -m 0644 -- "$HERE/payload$f" "$ROOT$f"; done
create_class
refresh
if [[ -n "$TEST_UNIT" ]]; then
    info "TEST: $TEST_UNIT"
    root_cmd timeout "$TEST_TIMEOUT" systemctl start --wait "$TEST_UNIT"
fi
if [[ "$START" == 1 && ${#ACTIVE[@]} -gt 0 ]]; then root_cmd systemctl enable --now "${ACTIVE[@]}"; fi
'''
    b.verify = r'''
for f in "${CLASS_FILES[@]}"; do v "installed $f" cmp -s "$HERE/payload$f" "$ROOT$f"; done
'''
    b.undo = r'''
say "Undo class $CLS: stop its units and remove the files and identity; retain its state and reserved UID"
confirm
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then stop_class; else stop_class || true; fi
rm -f -- "${CLASS_FILES[@]/#/$ROOT}"
refresh
retire_uid
remove_account
'''
    return b


def build_remove_class(site, name, sysv):
    manifests = schema.load_dir(sysv.p(paths.MANIFEST_DIR))
    if name not in manifests:
        raise schema.ManifestError(f"class {name} is not installed")
    m = manifests[name]
    files = class_files(m, site)
    with open(sysv.p(sysusers_path(site, m)), encoding="utf-8") as f:    # queue_names may have changed since the install
        b = _bundle(site, "remove", m, files, f.read())
    b.var("START", int(m.enabled))
    b.plan = ["Stop $CLS, remove its units and manifest, then render and test the remaining profile.",
              "Keep the class's data, recorded UID, and copies of its installed files for undo."]
    b.apply = r'''
backup="$STATE/removed-$CLS-$TS"
mkdir -m 0700 -- "$backup"
for f in "${CLASS_FILES[@]}"; do install -D -m 0600 -- "$ROOT$f" "$backup$f"; done
touch -- "$backup/.saved"
stop_class
rm -- "${CLASS_FILES[@]/#/$ROOT}"
refresh
retire_uid
remove_account
'''
    b.verify = r'''
for f in "${CLASS_FILES[@]}"; do v "removed $f" absent "$ROOT$f"; done
'''
    b.undo = r'''
backup="$STATE/removed-$CLS-$TS"
[[ -f "$backup/.saved" ]] || exit 0
say "Restore class $CLS's saved files and identity"
confirm
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    for f in "${CLASS_FILES[@]}"; do absent "$ROOT$f" || die "refusing to replace $f"; done
    if [[ "$SIMULATE" != 1 ]]; then no_account "$JOB_USER" && no_account "$UID_WANT" || die 'class identity is in use'; fi
fi
for f in "${CLASS_FILES[@]}"; do install -D -m 0644 -- "$backup$f" "$ROOT$f"; done
create_class
refresh
if [[ "$START" == 1 && ${#ACTIVE[@]} -gt 0 ]]; then root_cmd systemctl enable --now "${ACTIVE[@]}"; fi
'''
    return b
