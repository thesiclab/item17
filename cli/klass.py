"""Install, replace and remove job classes on the native profile, and install or replace doors with them."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import re
import uuid

from cli.script import q, words
from common import doors, paths
from install import native_runtime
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
runtime() { ITEM17_SITE="$ROOT$SITE_CONFIG" "${NATIVE_SIM_PY:-$NATIVE_PY}" -IB "$ROOT$RUNTIME" "$@"; }
reload() {
    runtime render --root "$ROOT" "$@"
    root_cmd systemctl daemon-reload
    root_cmd systemctl restart "${SERVICES[@]}"
}
pipe_test() { root_cmd "$NATIVE_PY" -IB "$RUNTIME" test; }
refresh() { reload; pipe_test; }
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
    drop_groups "${OWN_GROUPS[@]}"
}
drop_groups() {
    for group in "$@"; do
        if [[ "$SIMULATE" == 1 ]] || getent group "$group" >/dev/null; then root_cmd groupdel "$group"; fi
    done
}
'''


def sysusers_path(site, m):
    return f"/etc/sysusers.d/{site.prefix}-job-{m.job_class}.conf"


def _names(sysusers, kind, field):
    """The names in one column of a class's sysusers file: its own groups (g) or its memberships (m)."""
    return [line.split()[field] for line in sysusers.splitlines() if line.startswith(kind + " ")]


def _values(site, m, files, sysusers):
    """The shell values of one class. sysusers: the text of its sysusers file, which names the groups that belong to it."""
    return {"CLS": m.job_class, "JOB_USER": m.user, "UID_WANT": m.uid, "SYSUSERS": sysusers_path(site, m),
            "START": int(m.enabled), "CLASS_FILES": sorted(files), "UNITS": class_units(files),
            "ACTIVE": activators(files), "OWN_GROUPS": _names(sysusers, "g", 1)}


def _bundle(site, action, title):
    from cli.native import profile_bundle
    bundle = profile_bundle(action, title, site)
    bundle.var("RETIRED_PATH", retired_path(site))
    bundle.checks += RUNTIME + 'RETIRED="$ROOT$RETIRED_PATH"\n'
    bundle.undo_prelude += RUNTIME + 'RETIRED="$ROOT$RETIRED_PATH"\n'
    return bundle


def _services(site, *names):
    return [f"{site.prefix}-{name}.service" for name in names]


def _use(function, values):
    """A shell function that sets the values of the class named in its first argument."""
    arms = "".join(f"    {q(name)})\n" + "".join(
        f"        {k}=({words(v)})\n" if isinstance(v, list) else f"        {k}={q(v)}\n" for k, v in job.items())
        + "        ;;\n" for name, job in values.items())
    return f'{function}() {{\n    case "$1" in\n{arms}    *) die "unknown class $1" ;;\n    esac\n}}\n'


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


CHECKS = r'''
check 'core pipe signed off' test -f "$ROOT$ETC/stage1-signoff"
for p in "${COPY[@]}"; do check "trusted parent for $p" safe_parent "$(dirname "$ROOT$p")"; done
if [[ -n "$SOURCE_UNDO" ]]; then check 'fresh migration undo' absent "$ROOT$SOURCE_UNDO"; fi
for cls in "${ADDED[@]}" "${REPLACED[@]}"; do
    use_new "$cls"
    for f in "${FRESH_FILES[@]}"; do check "fresh class file $f" absent "$ROOT$f"; done
    if [[ "$SIMULATE" != 1 ]]; then
        for u in "${UNITS[@]}"; do
            if [[ " ${OTHER_UNITS[*]} " == *" $u "* ]]; then check "no site override for $u" no_override "$u"
            else check "fresh unit $u" no_unit "$u"; fi
        done
        if [[ " ${REPLACED[*]} " == *" $cls "* ]]; then
            check "account of $cls" test "$(id -u "$JOB_USER")" = "$UID_WANT"
            check 'gpasswd' command -v gpasswd
        else
            check 'unused job account' no_account "$JOB_USER"
            check 'unused numeric UID/GID' no_account "$UID_WANT"
        fi
        for group in "${FRESH_GROUPS[@]}"; do check "unused group $group" no_account "$group"; done
    fi
    if [[ -f "$RETIRED" ]]; then
        awk -v uid="$UID_WANT" -v cls="$CLS" '$1==uid && $2!=cls {exit 1}' "$RETIRED" || bad "UID of $cls belongs to another retired class"
    fi
    for c in "${RAW_CREDS[@]}"; do check "raw class seal $c present" test -s "$ROOT/etc/credstore.encrypted/$JOB_USER/$c"; done
done
'''

IDENTITY = r'''
set_identity() {
    create_class
    # systemd-sysusers only adds memberships, and a unit gets every group its user is in.
    for group in "${LEFT[@]}"; do
        if [[ "$SIMULATE" == 1 || " $(id -nG "$JOB_USER") " == *" $group "* ]]; then root_cmd gpasswd -d "$JOB_USER" "$group"; fi
    done
}
start_class() {
    if [[ "$START" == 1 && ${#ACTIVE[@]} -gt 0 ]]; then root_cmd systemctl enable --now "${ACTIVE[@]}"; fi
}
'''

APPLY = r'''
SAVE="$STATE/$CHANGE-$TS.before"
save
touch -- "$SAVE/.saved"
for name in "${SET_SEALS[@]}"; do
    rm -f -- "$ROOT$SEALS/$name"
    runtime seal --root "$ROOT" "${SEAL_ARGS[@]}" "$name"
done
touch -- "$SAVE/.changed"
for cls in "${REPLACED[@]}"; do
    use_old "$cls"
    stop_class
    use_new "$cls"
    for group in "${GONE_GROUPS[@]}"; do
        if [[ "$SIMULATE" != 1 ]]; then getent group "$group" | cut -d: -f1,3 >>"$SAVE/groups"; fi
    done
done
rm -f -- "${DROP[@]/#/$ROOT}"
for f in "${INSTALL[@]}"; do install -D -m 0644 -- "$HERE/payload$f" "$ROOT$f"; done
for cls in "${ADDED[@]}" "${REPLACED[@]}"; do use_new "$cls"; set_identity; done
refresh
if ((${#DOOR_NAMES[@]})); then runtime test-doors --root "$ROOT" "${DOOR_NAMES[@]}"; fi
for cls in "${JOB_NAMES[@]}"; do
    use_new "$cls"
    if [[ -n "$TEST_UNIT" ]]; then
        info "TEST: $TEST_UNIT"
        root_cmd timeout "$TEST_TIMEOUT" systemctl start --wait "$TEST_UNIT" || die "TEST of $cls failed"
    fi
done
for cls in "${JOB_NAMES[@]}"; do use_new "$cls"; start_class; done
if [[ "$RELAY" == 1 ]]; then root_cmd systemctl enable --now "$PREFIX-provider-relay.service"; fi
for cls in "${REPLACED[@]}"; do use_new "$cls"; drop_groups "${GONE_GROUPS[@]}"; done
for p in "${COPY[@]}"; do
    if [[ "$p" == "$SEALS/"* ]]; then continue; fi
    if absent "$ROOT$p"; then printf '%s\n' "$p" >>"$SAVE/after.absent"; else sha256sum -- "$ROOT$p" >>"$SAVE/after.sha256"; fi
done
'''

UNDO = r'''
SAVE="$STATE/$CHANGE-$TS.before"
[[ -f "$SAVE/.saved" ]] || exit 0
unchanged() {
    if [[ -f "$SAVE/after.sha256" ]]; then sha256sum --check --quiet -- "$SAVE/after.sha256" || return 1; fi
    if [[ -f "$SAVE/after.absent" ]]; then
        while IFS= read -r p; do absent "$ROOT$p" || return 1; done <"$SAVE/after.absent"
    fi
}
# The jobs, doors and seal names as they will be after this undo, checked before anything changes.
undo_fits() {
    local view rc=0
    view=$(mktemp -d "$STATE/.undo.XXXXXX") && [[ -d "$view" ]] || return 1
    mkdir -p -- "$view$JOBS" "$view$DOORS" "$view$SEALS"
    cp -- "$ROOT$JOBS"/*.toml "$view$JOBS/" 2>/dev/null || true
    cp -- "$ROOT$DOORS"/*.json "$view$DOORS/" 2>/dev/null || true
    for p in "$ROOT$SEALS"/*; do if [[ -f "$p" ]]; then : >"$view$SEALS/${p##*/}"; fi; done
    for p in "${COPY[@]}"; do
        case "$p" in "$JOBS"/*|"$DOORS"/*|"$SEALS"/*)
            rm -f -- "$view$p"
            if ! absent "$SAVE$p"; then cp -- "$SAVE$p" "$view$p"; fi ;;
        esac
    done
    for name in "${PROVISIONED[@]}"; do rm -f -- "$view$SEALS/$name"; done
    runtime check-installed --root "$view" "${DOOR_NAMES[@]}" || rc=1
    rm -rf -- "$view"
    return "$rc"
}
say "Undo: $TITLE. Put the earlier files back; an added class keeps its state and its reserved UID"
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    unchanged || die 'a file was changed after this run; undo the later change first (nothing was changed)'
    undo_fits || die 'the installed jobs and doors would not fit the earlier files (nothing was changed)'
    confirm
elif [[ -n "$SOURCE_UNDO" ]]; then
    rm -f -- "$ROOT$SOURCE_UNDO"
fi
if [[ ! -f "$SAVE/.changed" ]]; then
    restore
    rm -f -- "$SAVE/.saved"
    exit 0
fi
again=0
if [[ ${ITEM17_ROLLBACK:-} == 1 || -f "$SAVE/.undoing" ]]; then again=1; fi
# From here a stopped undo can be run again: the files no longer match the record of the finished run.
touch -- "$SAVE/.undoing"
rm -f -- "$SAVE/after.sha256" "$SAVE/after.absent"
for cls in "${ADDED[@]}" "${REPLACED[@]}"; do
    use_new "$cls"
    if [[ "$again" == 0 ]]; then stop_class; else stop_class || true; fi
done
# A seal that was put in place before the run goes with its door, except when a failed run is put back.
waiting=("${PROVISIONED[@]/#/--leaving=}")
if [[ ${ITEM17_ROLLBACK:-} != 1 ]]; then
    waiting=()
    for name in "${SET_SEALS[@]}" "${PROVISIONED[@]}"; do
        if [[ -f "$ROOT$SEALS/$name" ]]; then mv -- "$ROOT$SEALS/$name" "$SAVE/undone-$name"; fi
    done
fi
restore
if [[ -s "$SAVE/groups" ]]; then
    while IFS=: read -r group gid; do
        getent group "$group" >/dev/null || groupadd --system --gid "$gid" "$group"
    done <"$SAVE/groups"
    root_cmd systemd-sysusers "$ROOT/etc/sysusers.d/$PREFIX-job-"*.conf
fi
for cls in "${REPLACED[@]}"; do use_old "$cls"; set_identity; done
reload "${waiting[@]}"
for cls in "${ADDED[@]}"; do use_new "$cls"; retire_uid; remove_account; done
for cls in "${REPLACED[@]}"; do use_old "$cls"; drop_groups "${GONE_GROUPS[@]}"; done
piped=0
pipe_test || piped=1
for cls in "${REPLACED[@]}"; do use_old "$cls"; start_class; done
rm -f -- "$SAVE/.saved" "$SAVE/.changed" "$SAVE/.undoing"
((piped == 0)) || die 'the earlier files are back, but the pipe TEST failed'
'''


def _load_doors(files, catalog, replace, template):
    found = {}
    for file in files:
        with open(file, "rb") as f:
            door = doors.loads(f.read(doors.FILE_MAX + 1), str(file))
        if door.name in found:
            raise ValueError(f"door {door.name} is given twice")
        old = catalog.get(door.name)
        if old and not replace:
            raise ValueError(f"door {door.name} already exists; give --replace to change it in place")
        if template and template != door.name:
            raise ValueError("Catalog template name mismatch")
        label = template or (old and old.doc.get("template"))
        found[door.name] = doors.parse({**door.doc, **({"template": label} if label else {})}, installed=True)
    return found


def _load_jobs(files, manifests, replace):
    found = {}
    for file in files:
        m = schema.load(file, named=False)
        m.require_core_generation()
        if m.job_class in found:
            raise schema.ManifestError(f"class {m.job_class} is given twice")
        old = manifests.get(m.job_class)
        if old and not replace:
            raise schema.ManifestError(f"class {m.job_class} is already installed; give --replace to change it in place")
        if old and old.uid != m.uid:
            raise schema.ManifestError(f"class {m.job_class}: a replacement keeps uid {old.uid}, not {m.uid}")
        found[m.job_class] = m
    return found


def build_add(site, sysv, *, jobs=(), door_files=(), replace=False, template=None, new_seal=False, secret_fd=None,
              source_undo_id=None, source_undo_fd=None):
    """Install or replace doors and classes in one run: one plan, one undo, one restart, doors before classes."""
    from cli import door as dm
    from cli.native import SNAPSHOT, native_state
    root = "" if sysv.root == "/" else sysv.root
    old_jobs = schema.load_dir(sysv.p(paths.MANIFEST_DIR))
    old_doors = doors.load_dir(sysv.p(paths.DOORS_DIR), trusted=not root)
    new_doors = _load_doors(door_files, old_doors, replace, template)
    new_jobs = _load_jobs(jobs, old_jobs, replace)
    pipe = dm.Pipeline(dm.Host(site, root), native_state(site))
    for door in new_doors.values():
        pipe.check_upstream(door)
    for m in new_jobs.values():
        schema.check_privileged_code(m, sysv.root)
    manifests, catalog = {**old_jobs, **new_jobs}, {**old_doors, **new_doors}
    uids = {}
    for m in manifests.values():
        if uids.setdefault(m.uid, m.job_class) != m.job_class:
            raise schema.ManifestError(f"uid {m.uid} is already assigned: {uids[m.uid]} and {m.job_class}")
    schema.check_units(manifests)
    for m in manifests.values():
        if m.job_class in new_jobs or new_doors.keys() & m.routes.keys():
            check_grants(m, catalog, install=not m.site_managed)

    def seals(found):
        return {door.auth.credential for door in found.values()} - {None}

    store = Path(doors.cred_dir(root))
    missing = {name for name in seals(new_doors) if not (store / name).exists()}
    # The gateway refuses such a seal too, but only after the jobs are stopped.
    if stray := sorted({path.name for path in store.iterdir()} - seals(old_doors) - seals(new_doors)):
        raise ValueError(f"gateway seal without a door: {', '.join(stray)}; add its door in the same run or move the seal away")
    if template and seals(new_doors) != missing:
        raise ValueError("Choose an unused seal name")
    if new_seal and not missing:
        raise ValueError("migration requires an authenticated door with an unused seal name")
    given = missing
    if secret_fd is not None:
        if not missing:         # a value for a door that is replaced takes the place of its sealed one
            given = seals({name: door for name, door in new_doors.items() if name in old_doors})
        if len(given) > 1:
            raise ValueError("--secret-fd gives one credential, and this run needs one for each of: "
                             + ", ".join(sorted(given)))
    for name, door in new_doors.items():    # a new ID ends every pass for the earlier version
        new_doors[name] = doors.parse({**door.doc, "enrollment_id": uuid.uuid4().hex}, installed=True)
    catalog.update(new_doors)
    native_runtime.gateway_config(manifests, catalog)
    leaving = seals(old_doors) - seals(catalog)

    names = [*new_doors, *new_jobs]
    kind = "klass" if new_jobs else "door"
    title = f"add {'class' if new_jobs else 'door'} {names[0]}" if len(names) == 1 else f"add or replace {len(names)} jobs and doors"
    b = _bundle(site, f"{kind}-add-{names[0]}" if len(names) == 1 else "add-several", title)
    install, drop, use_new, use_old = [], [], {}, {}
    for name, door in new_doors.items():
        path = f"{paths.DOORS_DIR}/{name}.json"
        b.add(path, doors.dumps(door))
        install.append(path)
    for name, m in new_jobs.items():
        files = class_files(m, site)
        text = files[sysusers_path(site, m)]
        new = use_new[name] = _values(site, m, files, text)
        for path, content in files.items():
            b.add(path, content)
        install += files
        old = old_jobs.get(name)
        old_files, old_text, before = {}, "", {"UNITS": [], "OWN_GROUPS": []}
        if old:
            old_files = class_files(old, site)
            with open(sysv.p(sysusers_path(site, old)), encoding="utf-8") as f:    # as it was installed
                old_text = f.read()
            before = use_old[name] = _values(site, old, old_files, old_text)
            drop += sorted(old_files.keys() - files.keys())
        joined, was_in = set(_names(text, "m", 2)), set(_names(old_text, "m", 2))
        own, had = set(new["OWN_GROUPS"]), set(before["OWN_GROUPS"])
        new.update(LEFT=sorted(was_in - joined), GONE_GROUPS=sorted(had - own), FRESH_GROUPS=sorted(own - had),
                   FRESH_FILES=sorted(files.keys() - old_files.keys()), OTHER_UNITS=before["UNITS"],
                   RAW_CREDS=m.raw_credentials, TEST_TIMEOUT=m.runtime_max_sec + 60,
                   TEST_UNIT=m.test_unit if "test" in m.helpers else "" if m.long_running else m.unit)
        if old:
            before.update(LEFT=sorted(joined - was_in), GONE_GROUPS=sorted(own - had))
    seal_paths = [f"{doors.cred_dir()}/{name}" for name in sorted(given | leaving)]
    drop += [f"{doors.cred_dir()}/{name}" for name in sorted(leaving)]
    source_undo = ""
    seal_args = [] if secret_fd is None else ["--secret-fd", secret_fd]
    if source_undo_id is not None or source_undo_fd is not None:
        if not re.fullmatch(r"[a-f0-9]{32}", source_undo_id or "") or None in (source_undo_fd, secret_fd) or len(given) != 1:
            raise ValueError("invalid migration undo input")
        source_undo = f"{native_state(site)}/secure-{source_undo_id}.cred"
        seal_args += ["--source-undo", source_undo, "--source-undo-fd", source_undo_fd]

    b.var("CHANGE", b.ident)
    b.var("TITLE", title)
    b.var("SOURCE_UNDO", source_undo)
    b.var("RELAY", int(any("template" in d.doc and "api_mode" in d.doc for d in new_doors.values())))
    b.array("SERVICES", _services(site, *(["mint"] if new_jobs else []), "agw", "gate"))
    b.array("DOOR_NAMES", new_doors)
    b.array("JOB_NAMES", new_jobs)
    b.array("ADDED", [name for name in new_jobs if name not in old_jobs])
    b.array("REPLACED", [name for name in new_jobs if name in old_jobs])
    b.array("INSTALL", install)
    b.array("DROP", drop)
    b.array("COPY", dict.fromkeys([*install, *drop, *seal_paths]))
    b.array("SET_SEALS", sorted(given))
    b.array("SEAL_ARGS", seal_args)
    b.array("PROVISIONED", sorted(seals(new_doors) - missing - seals(old_doors)))
    steps = _use("use_new", use_new) + _use("use_old", use_old) + IDENTITY + SNAPSHOT
    b.checks += steps + CHECKS
    b.undo_prelude += steps

    with redirect_stdout(io.StringIO()) as out:
        for name, door in new_doors.items():
            pipe.plan(door, door.auth.credential in given, replaces=name in old_doors)
            if users := sorted(m.job_class for m in manifests.values() if name in m.routes):
                print(f"  used by: {', '.join(users)}")
        for name in sorted(given - missing):
            print(f"Replace the sealed credential {name}, used by: "
                  + ", ".join(sorted(d.name for d in catalog.values() if d.auth.credential == name)))
        for name in sorted(leaving):
            print(f"Remove the seal {name}, which no door uses any more (the undo keeps it).")
        for name, m in new_jobs.items():
            if name in old_jobs:
                print(f"Replace class {name}: stop it, also in the middle of a run; keep its user, UID {m.uid}, state and data.")
            else:
                print(f"Install class {name}: manifest, sandbox units and the dedicated UID {m.uid}.")
            print(f"  TEST {use_new[name]['TEST_UNIT'] or 'none'}, then " +
                  ("start its schedule." if m.enabled else "leave its schedule off (enabled = false)."))
    # A value, not plan text: the plan is a here-document, and these names come from the given files.
    b.var("CHANGES", out.getvalue().rstrip("\n").replace("\n", "\n    "))
    b.plan = ["$CHANGES", "Render the gateway, then restart ${SERVICES[*]} once and TEST the pipe.",
              "A failure puts everything back."]
    b.apply = APPLY
    b.verify = r'''
for f in "${INSTALL[@]}"; do v "installed $f" cmp -s "$HERE/payload$f" "$ROOT$f"; done
for f in "${DROP[@]}"; do v "removed $f" absent "$ROOT$f"; done
'''
    b.undo = UNDO
    return b


def build_remove_class(site, name, sysv):
    manifests = schema.load_dir(sysv.p(paths.MANIFEST_DIR))
    if name not in manifests:
        raise schema.ManifestError(f"class {name} is not installed")
    m = manifests[name]
    files = class_files(m, site)
    with open(sysv.p(sysusers_path(site, m)), encoding="utf-8") as f:    # queue_names may have changed since the install
        values = _values(site, m, files, f.read())
    b = _bundle(site, f"klass-remove-{name}", f"remove class {name}")
    for key, value in values.items():
        (b.array if isinstance(value, list) else b.var)(key, value)
    b.array("SERVICES", _services(site, "mint", "agw", "gate"))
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
