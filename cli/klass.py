"""item17 install-class, remove-class.

install-class <manifest>   validate, then a script that installs the class's user, units, gate policy and the installed
                           manifest, regenerates the agentgateway config from every manifest installed at that moment,
                           runs the class once in TEST mode and only then enables its timers, sockets, path units and
                           long-running service. On a class that is already installed it prints a diff of every file
                           first, keeps the old copies, and turns off and removes what the new manifest drops.
remove-class <class>       the reverse: activators off, units stopped, the class's generated files removed, the
                           agentgateway config regenerated from the manifests that remain, the user and its own groups
                           deleted, its uid retired so no other class ever gets the state it leaves behind.

A class undo never moves an old agentgateway config back: it puts the class's own files back (or removes them) and
regenerates the config from the manifests present at that moment, validates it, restarts and runs the negative test.
"""

from __future__ import annotations

import difflib
import hashlib
import os

from cli import preflight
from cli.script import Bundle
from common import config
from manifest import generate, newjob
from manifest.schema import HEAL_AGENT_CLASS, ManifestError, check_units, load, load_dir


def _agw():
    from agentgateway import gen
    return gen


def installed_manifests(sysv: "newjob.System", s: "config.Site", manifests_dir: str | None = None) -> dict:
    d = manifests_dir or sysv.p(f"{s.etc}/jobs")
    return load_dir(d)


def class_files(m, s: "config.Site") -> dict[str, str]:
    """installed path -> content for one class: its generated files and its installed manifest."""
    files = generate.files_for(m)
    with open(m.source, encoding="utf-8") as f:
        files[f"{s.etc}/jobs/{m.job_class}.toml"] = f.read()
    return files


def own_groups(m) -> list[str]:
    g = []
    if m.publishes:
        g.append(f"pub-{m.job_class}")
    if m.consumes_queue and m.job_class != HEAL_AGENT_CLASS:
        # The healer provisions this writer group before the class exists and keeps it after removal.
        g.append(f"q-{m.job_class}")
    return g


REGEN = r"""# the agentgateway config from the manifests present now (never an old copy moved back), validated, then restarts
regen_agw() {
	local cfg="$ROOT$ETC/agentgateway/config.yaml"
	env "ITEM17_SITE=$ROOT$ETC/site.toml" "$PY" -I "$ROOT$FW_LINK/agentgateway/gen.py" --root "$ROOT" --manifests "$ROOT$ETC/jobs" --out "$cfg.new" || return 1
	if [[ "$SIMULATE" != 1 ]]; then
		"$AGW_BIN" -f "$cfg.new" --validate-only >/dev/null || { rm -f "$cfg.new"; echo "agentgateway refused the regenerated config"; return 1; }
	fi
	mv "$cfg.new" "$cfg"
	chmod 0640 "$cfg"
	chown "root:$PREFIX-agw" "$cfg" 2>/dev/null || true
}
agw_current() { # the installed agentgateway config is what the manifests present now generate
	local cfg="$ROOT$ETC/agentgateway/config.yaml" rc=0
	env "ITEM17_SITE=$ROOT$ETC/site.toml" "$PY" -I "$ROOT$FW_LINK/agentgateway/gen.py" --root "$ROOT" --manifests "$ROOT$ETC/jobs" --out "$cfg.check" || rc=1
	cmp -s "$cfg.check" "$cfg" || rc=1
	rm -f "$cfg.check"
	return "$rc"
}
restart_chain() {
	root_cmd systemctl daemon-reload
	# a failed negative test fails agentgateway's own ExecStartPost, so this restart already stops the script
	root_cmd systemctl restart "$PREFIX-mint.service" "$PREFIX-gate.service" "$PREFIX-agw.service"
	if [[ "$SIMULATE" == 1 ]]; then
		echo "    SIM (not run): $FW_LINK/install/agw-negtest.sh post"
	else
		"$FW_LINK/install/agw-negtest.sh" post || die "the negative test failed after the restart: stop here and look${UNDO:+ (undo: sudo bash $UNDO)}"
	fi
}
user_uid() { # uid of a user: the sim root's passwd under SIMULATE=1 (never the host's), else NSS
	if [[ "$SIMULATE" == 1 ]]; then
		awk -F: -v u="$1" '$1 == u {print $3}' "$ROOT/etc/passwd" 2>/dev/null || true
	else
		getent passwd "$1" | cut -d: -f3 || true
	fi
}
uid_user() {
	if [[ "$SIMULATE" == 1 ]]; then
		awk -F: -v u="$1" '$3 == u {print $1}' "$ROOT/etc/passwd" 2>/dev/null || true
	else
		getent passwd "$1" | cut -d: -f1 || true
	fi
}
user_groups() { # the groups that list a user as a member: the sim root's group file under SIMULATE=1, else NSS
	local list
	if [[ "$SIMULATE" == 1 ]]; then list="$(cat "$ROOT/etc/group" 2>/dev/null || true)"; else list="$(getent group || true)"; fi
	awk -F: -v u="$1" '{ n = split($4, a, ","); for (i = 1; i <= n; i++) if (a[i] == u) print $1 }' <<<"$list"
}
sync_groups() { # systemd-sysusers only adds memberships: drop every group the class's sysusers file no longer names
	local conf="$ROOT/etc/sysusers.d/$PREFIX-job-$CLS.conf" want g
	want=" $(awk -v u="$USER_NAME" '$1 == "m" && $2 == u {printf "%s ", $3}' "$conf" 2>/dev/null || true) "
	for g in $(user_groups "$USER_NAME"); do
		[[ "$g" == "$USER_NAME" || "$want" == *" $g "* ]] && continue
		root_cmd gpasswd -d "$USER_NAME" "$g"
	done
}
""" + newjob.JREAD_REGEN


# The apply reads the INSTALLED site.toml (the agentgateway config, the policies), not the file a bundle was built
# with: a site edit made after install-core must stop in the checks, before any change (#21). install-core installs
# the site file byte for byte, so the two must be the same file.
SITE_CHECK = r"""if [[ ! -f "$ROOT$ETC/site.toml" ]]; then
	bad "no installed site config $ETC/site.toml: run item17 install-core first"
elif [[ "$(sha256sum <"$ROOT$ETC/site.toml" | cut -d' ' -f1)" == "$SITE_SHA" ]]; then
	ok "the installed site config $ETC/site.toml is the one this bundle was built with"
else
	bad "the installed site config $ETC/site.toml differs from $SITE_SRC, which this bundle was built with: after a site edit, run item17 install-core again with it (or build with --site $ETC/site.toml)"
fi
"""


def site_vars(b: Bundle, s: "config.Site") -> None:
    """SITE_SHA and SITE_SRC for SITE_CHECK: the site file this bundle is built from, read the way install-core reads it
    when it installs the copy (text, UTF-8, universal newlines: a CRLF file is installed with LF)."""
    try:
        with open(s.source, encoding="utf-8") as f:
            sha = hashlib.sha256(f.read().encode("utf-8")).hexdigest()
    except (OSError, UnicodeDecodeError):
        sha = "unreadable"
    b.var("SITE_SHA", sha)
    b.var("SITE_SRC", s.source)


def _common_vars(b: Bundle, s: "config.Site") -> None:
    b.var("PREFIX", s.prefix)
    b.var("ETC", s.etc)
    b.var("PY", s.python)
    b.var("FW_LINK", s.fw_lib)
    b.var("AGW_BIN", s.v("gateway", "agentgateway"))


def test_unit(m) -> str:
    """The unit an install runs once in TEST mode before anything of the class is enabled: the class's TEST helper
    (schedule.helpers.test) when it has one, else its main unit. A long-running class without a TEST helper has none
    (its main unit never exits); enabling it and the verify's is-active stand in for it."""
    if "test" in m.helpers:
        return m.test_unit
    return "" if m.long_running else m.unit


def build_install_class(s: "config.Site", manifest: str, sysv: "newjob.System", manifests_dir: str | None = None,
                        diff_out=None) -> Bundle:
    m = load(manifest)
    cls = m.job_class
    installed_all = installed_manifests(sysv, s, manifests_dir)
    others = {k: v for k, v in installed_all.items() if k != cls}
    for k, o in others.items():
        if o.uid == m.uid:
            raise ManifestError(f"uid {m.uid} is already class {k}'s")
    retired_by = newjob.retired_uids(sysv).get(m.uid)
    if retired_by and retired_by != cls:
        raise ManifestError(f"uid {m.uid} was class {retired_by}'s (removed; its retained state still carries the "
                            f"number): pick another uid")
    all_m = dict(others)
    all_m[cls] = m
    # a unit name two classes share would stop the mint from starting for every class: refuse before writing
    check_units(all_m)
    problems = []
    problems += newjob.credential_findings(all_m, sysv)[1]
    problems += newjob.login_findings(all_m, sysv)[1]
    problems += newjob.route_findings(all_m, sysv)[1]
    problems += newjob.raw_credential_findings({cls: m}, sysv)[1]
    if problems:
        raise ManifestError("refusing: " + "; ".join(problems))
    files = class_files(m, s)
    agw = _agw()
    # the agentgateway config is not shipped: the script regenerates it at apply time from the manifests installed at
    # that moment (a bundle built earlier must not overwrite a class installed since). Rendered here only to refuse a
    # manifest set that does not generate and to show the operator what changes.
    cfg_path = f"{s.etc}/agentgateway/config.yaml"
    cfg_preview = agw.render(agw.generate(all_m))
    installed = sysv.exists(f"{s.etc}/jobs/{cls}.toml")
    old = installed_all.get(cls) if installed else None
    if installed and diff_out is not None:
        for path, text in sorted({**files, cfg_path: cfg_preview}.items()):
            try:
                have = sysv.read(path)
            except PermissionError:
                diff_out.write(f"(cannot read {path} without root; it is replaced)\n")
                continue
            if have != text:
                diff_out.writelines(difflib.unified_diff((have or "").splitlines(True), text.splitlines(True),
                                                         f"installed {path}", f"new {path}"))
    creds = sorted(agw.required_credentials(all_m))
    activate = newjob.activators(m)
    units_new = newjob.class_units(m)
    if old is not None:
        old_files = set(class_files(old, s))
        old_units = newjob.class_units(old)
        old_active = newjob.activators(old)
    else:
        old_files, old_units, old_active = set(), [], []
    obsolete_files = sorted(old_files - set(files))
    b = Bundle(f"class-{cls}", f"install-class {cls}" + (" (update)" if installed else ""), s)
    b.undo_what = f"install-class {cls}" + (" (update: the previous files come back)" if installed else "")
    for path, text in sorted(files.items()):
        b.add(path, text)
    _common_vars(b, s)
    site_vars(b, s)
    b.var("CLS", cls)
    b.var("USER_NAME", m.user)
    b.var("UID_WANT", m.uid)
    b.var("QUEUE", m.queue_name)
    b.var("MODE", "update" if installed else "new")
    b.var("TEST_UNIT", test_unit(m) if activate else "")
    b.var("TEST_TIMEOUT", m.runtime_max_sec + 60)
    b.var("AGW_CREDSTORE", agw.AGW_CREDSTORE)
    b.var("AGW_DROPIN", agw.AGW_CRED_DROPIN)
    b.var("RAW_CREDSTORE", newjob.raw_credstore(m))
    b.var("RETIRED", newjob.retired_uids_path())
    b.array("UNITS", units_new)
    # enabled and started after the TEST run, in this order (listeners first, timers last); none when enabled = false
    b.array("ACTIVATE", activate)
    b.array("GROUPS_NEW", own_groups(m))
    b.array("AGW_CREDS", creds)
    b.array("RAW_CREDS", m.raw_credentials)
    b.array("CLASS_FILES", sorted(files))
    # update: what the installed version had and the new one drops (disabled, stopped, removed; the undo restores it)
    b.array("OBSOLETE_FILES", obsolete_files)
    b.array("OBSOLETE_UNITS", [u for u in old_units if u not in units_new])
    b.array("OBSOLETE_ACTIVE", [u for u in old_active if u not in activate])
    b.array("OLD_ACTIVE", old_active)
    b.array("NEW_ONLY_ACTIVE", [u for u in activate if u not in old_active])
    b.array("NEW_ONLY_UNITS", [u for u in units_new if u not in old_units])
    b.array("RESTART_SERVICES", newjob.restart_services())
    b.checks = REGEN + preflight.uid_block_bash(s) + r"""ENABLE_LINE="nothing enabled (enabled = false, or nothing to start)"
if [[ "${#ACTIVATE[@]}" -gt 0 ]]; then ENABLE_LINE="enable and start ${ACTIVATE[*]}"; fi
if [[ -n "$TEST_UNIT" && "${#ACTIVATE[@]}" -gt 0 ]]; then ENABLE_LINE="TEST: start $TEST_UNIT once and wait (up to ${TEST_TIMEOUT}s); only when it exits 0: $ENABLE_LINE"; fi
have_uid="$(user_uid "$USER_NAME")"
taken_by="$(uid_user "$UID_WANT")"
if [[ "$MODE" == new ]]; then
	if [[ -n "$have_uid" ]]; then bad "user $USER_NAME exists"; else ok "user $USER_NAME free"; fi
	if [[ -n "$taken_by" ]]; then bad "uid $UID_WANT taken by $taken_by"; else ok "uid $UID_WANT free"; fi
	for u in "${UNITS[@]}"; do
		if [[ -e "$ROOT/etc/systemd/system/$u" ]]; then bad "unit $u already installed"; else ok "unit $u free"; fi
	done
	# a removed class's state keeps its uid: that number is never another class's (its files would be the new class's)
	retired_by="$(awk -v u="$UID_WANT" '$1 == u {c = $2} END {print c}' "$ROOT$RETIRED" 2>/dev/null || true)"
	if [[ -n "$retired_by" && "$retired_by" != "$CLS" ]]; then bad "uid $UID_WANT was class $retired_by's (removed; $RETIRED): pick another uid"; fi
	owned="$(find "$ROOT/var/lib" "$ROOT/srv/pub" "$ROOT/srv/queue" -xdev \( -path "$ROOT/var/lib/$CLS" -o -path "$ROOT/srv/pub/$CLS" -o -path "$ROOT/srv/queue/$QUEUE" \) -prune -o -uid "$UID_WANT" -print -quit 2>/dev/null || true)"
	if [[ -n "$owned" ]]; then bad "uid $UID_WANT already owns ${owned#"$ROOT"} (state of a removed class?): pick another uid"; else ok "uid $UID_WANT owns no state outside $CLS's folders"; fi
else
	if [[ -z "$have_uid" || "$have_uid" == "$UID_WANT" ]]; then ok "class $CLS installed (update; user $USER_NAME uid $UID_WANT)"; else bad "user $USER_NAME has uid $have_uid, not $UID_WANT"; fi
fi
for c in "${AGW_CREDS[@]}"; do
	# existence test only: the sealed file is never opened
	if [[ -e "$ROOT$AGW_CREDSTORE/$c" ]]; then ok "gateway credential $c sealed"; else bad "gateway credential $c not sealed in $AGW_CREDSTORE/ (agentgateway would not start; item17 seal $c --for gateway)"; fi
	if grep -qxF "LoadCredentialEncrypted=$c:$AGW_CREDSTORE/$c" "$ROOT$AGW_DROPIN" 2>/dev/null; then ok "gateway credential $c loaded by $PREFIX-agw"; else bad "gateway credential $c not loaded by $PREFIX-agw ($AGW_DROPIN): item17 seal $c --for gateway"; fi
done
for c in "${RAW_CREDS[@]}"; do
	# existence test only: the class's units load it with LoadCredentialEncrypted= and would not start without it
	if [[ -e "$ROOT$RAW_CREDSTORE/$c" ]]; then ok "class credential $c sealed"; else bad "class credential $c not sealed in $RAW_CREDSTORE/ (the class would not start; item17 seal $c --for class:$CLS)"; fi
done
if [[ -f "$ROOT$ETC/stage1-signoff" ]]; then ok "core signed off (nft negative test passed)"; else bad "no $ETC/stage1-signoff: install-core is not signed off; no class may be installed"; fi
for svc in "$PREFIX-mint.service" "$PREFIX-gate.service" "$PREFIX-agw.service"; do
	if [[ -e "$ROOT/etc/systemd/system/$svc" ]]; then ok "$svc installed"; else bad "$svc missing: run item17 install-core first"; fi
done
""" + SITE_CHECK + r"""if command -v systemd-analyze >/dev/null && [[ "$SIMULATE" != 1 ]]; then
	if systemd-analyze verify "$HERE/payload/etc/systemd/system/"*.service >/dev/null 2>&1; then ok "systemd-analyze verify"; else warn "systemd-analyze verify reported problems (the user may not exist yet)"; fi
fi
"""
    b.plan = [
        "class $CLS ($MODE): install these files (root-owned, 0644):",
        *[f"  {p}" for p in sorted(files)],
        *(["update: disable and stop what the new manifest drops: ${OBSOLETE_ACTIVE[*]:-} ${OBSOLETE_UNITS[*]:-}",
           "update: remove (a copy is kept): ${OBSOLETE_FILES[*]:-none}"] if old is not None else []),
        "create or keep user $USER_NAME (uid $UID_WANT, nologin, locked) and groups: ${GROUPS_NEW[*]:-none};"
        " drop any membership its sysusers file no longer names",
        "regenerate the agentgateway config from the manifests installed at that moment (0640); validate",
        "restart $PREFIX-mint, $PREFIX-gate, $PREFIX-agw (they read the manifests at start); negative test",
        "$ENABLE_LINE",
    ]
    b.undo = REGEN + r"""if [[ "$MODE" == new ]]; then
	echo "Will: stop $CLS (${UNITS[*]}), remove its files, regenerate the agentgateway config from the"
	echo "      manifests that remain, restart the chain, userdel $USER_NAME${GROUPS_NEW[*]:+, groupdel ${GROUPS_NEW[*]}}."
	echo "      Left for a hand check: /var/lib/$CLS /srv/pub/$CLS /srv/queue/$QUEUE"
else
	echo "Will: put back $CLS's previous files from $STATE/class-$CLS-$TS/, regenerate the agentgateway config, restart,"
	echo "      enable ${OLD_ACTIVE[*]:-nothing}."
fi
confirm
remove_newdirs() { # the folders this run's install -D created, deepest first, each only if empty now (#19); only
	# folders above one of this class's files count (a damaged record reaches nothing else); then the record goes
	local nd="$STATE/class-$CLS-$TS.newdirs" d f mine
	[[ -f "$nd" ]] || return 0
	while IFS= read -r d; do
		[[ "$d" == /?* && "$d" != */../* ]] || continue
		mine=0
		for f in "${CLASS_FILES[@]}"; do [[ "$f" == "$d"/* ]] && mine=1; done
		if ((mine == 1)); then rmdir -- "$ROOT$d" 2>/dev/null || true; else echo "    skipped $d (not above a file of $CLS)"; fi
	done < <(sort -ru "$nd")
	rm -f "$nd"
}
if [[ "$MODE" == new ]]; then
	for u in "${ACTIVATE[@]}"; do root_cmd systemctl disable --now "$u" || true; done
	if [[ "${#UNITS[@]}" -gt 0 ]]; then root_cmd systemctl stop "${UNITS[@]}" || true; fi
else
	for u in "${NEW_ONLY_ACTIVE[@]}"; do root_cmd systemctl disable --now "$u" || true; done
	if [[ "${#NEW_ONLY_UNITS[@]}" -gt 0 ]]; then root_cmd systemctl stop "${NEW_ONLY_UNITS[@]}" || true; fi
fi
for f in "${CLASS_FILES[@]}" "${OBSOLETE_FILES[@]}"; do
	if [[ "$MODE" == update && -e "$STATE/class-$CLS-$TS$f" ]]; then
		install -D -m 0644 "$STATE/class-$CLS-$TS$f" "$ROOT$f"
	else
		rm -f "$ROOT$f"
	fi
done
regen_agw || echo "WARN: could not regenerate the agentgateway config; fix it before restarting"
if [[ "$CLS" == heal-agent ]]; then regen_jread || echo "WARN: could not regenerate the journal policy"; fi
if [[ "$MODE" == update ]]; then
	root_cmd systemd-sysusers "/etc/sysusers.d/$PREFIX-job-$CLS.conf"
	sync_groups
	root_cmd systemd-tmpfiles --create "/etc/tmpfiles.d/$PREFIX-job-$CLS.conf"
fi
restart_chain
if [[ "$MODE" == new ]]; then
	root_cmd userdel "$USER_NAME" || true
	for g in "${GROUPS_NEW[@]}"; do root_cmd groupdel "$g" || true; done
	remove_newdirs
	echo "Undone; left for a hand check: /var/lib/$CLS /srv/pub/$CLS /srv/queue/$QUEUE"
else
	for u in "${OLD_ACTIVE[@]}"; do root_cmd systemctl enable --now "$u" || true; done
	remove_newdirs
	echo "Undone: $CLS's previous files are back."
fi
"""
    b.apply = r"""if [[ "$MODE" == update ]]; then
	for f in "${CLASS_FILES[@]}" "${OBSOLETE_FILES[@]}"; do
		if [[ -e "$ROOT$f" ]]; then install -D -m 0600 "$ROOT$f" "$STATE/class-$CLS-$TS$f"; fi
	done
	# what the new manifest no longer has: off before its files go (a disabled class: every activator)
	# (a unit already gone is fine: the verify checks each is off)
	for u in "${OBSOLETE_ACTIVE[@]}"; do root_cmd systemctl disable --now "$u" || true; done
	if [[ "${#OBSOLETE_UNITS[@]}" -gt 0 ]]; then root_cmd systemctl stop "${OBSOLETE_UNITS[@]}" || true; fi
	for f in "${OBSOLETE_FILES[@]}"; do rm -f "$ROOT$f"; done
fi
# the folders install -D creates for these files, recorded so the undo can remove them again when empty (#19)
NEWDIRS="$STATE/class-$CLS-$TS.newdirs"
while read -r _sum path; do
	d="$(dirname "$path")"
	while [[ "$d" == /?* && ! -e "$ROOT$d" ]]; do echo "$d" >>"$NEWDIRS"; d="$(dirname "$d")"; done
	install -D -m 0644 "$HERE/payload$path" "$ROOT$path"
done <"$HERE/SHA256SUMS"
root_cmd systemd-sysusers "/etc/sysusers.d/$PREFIX-job-$CLS.conf"
sync_groups
root_cmd systemd-tmpfiles --create "/etc/tmpfiles.d/$PREFIX-job-$CLS.conf"
root_cmd passwd -l "$USER_NAME" >/dev/null 2>&1 || true
regen_agw || die "the agentgateway config did not generate or validate (undo: sudo bash $UNDO)"
if [[ "$CLS" == heal-agent ]]; then regen_jread || die "the journal policy did not generate (undo: sudo bash $UNDO)"; fi
restart_chain
# gateway route services that read the installed manifests at start (common/registry.py GatewayRoute.services)
for svc in "${RESTART_SERVICES[@]}"; do root_cmd systemctl try-restart "$svc"; done
# item17 migrate installs the class with nothing enabled; it runs its own TEST and enables after the cutover
if [[ "${ITEM17_NO_ENABLE:-}" != 1 && "${#ACTIVATE[@]}" -gt 0 ]]; then
	if [[ -n "$TEST_UNIT" ]]; then
		# a forwarder the job reaches during the TEST: started now, enabled with the rest only after it passes
		for u in "${ACTIVATE[@]}"; do
			if [[ "$u" == *.socket ]]; then root_cmd systemctl start "$u"; fi
		done
		info "TEST: $TEST_UNIT once"
		RC=0
		if [[ "$SIMULATE" == 1 ]]; then
			echo "    SIM (not run): systemctl start --wait $TEST_UNIT"
			RC="${SIM_TEST_RC:-0}"
		else
			timeout "$TEST_TIMEOUT" systemctl start --wait "$TEST_UNIT" || RC=$?
		fi
		if [[ "$RC" != 0 ]]; then
			for u in "${ACTIVATE[@]}"; do root_cmd systemctl disable --now "$u" || true; done
			echo "FAIL the TEST run of $TEST_UNIT exited $RC. Class $CLS is installed with nothing enabled."
			echo "Look: journalctl -u $TEST_UNIT -n 50 ; fix, then install-class again. Undo: sudo bash $UNDO"
			exit 1
		fi
		info "TEST passed (exit 0)"
	fi
	for u in "${ACTIVATE[@]}"; do root_cmd systemctl enable --now "$u"; done
fi
"""
    b.verify = r"""while read -r _sum path; do v "$path installed" cmp -s "$HERE/payload$path" "$ROOT$path"; done <"$HERE/SHA256SUMS"
for f in "${OBSOLETE_FILES[@]}"; do v "$f removed (no longer in the manifest)" test ! -e "$ROOT$f"; done
v "agentgateway config generated from the installed manifests" agw_current
if [[ "$SIMULATE" != 1 ]]; then
	v "user $USER_NAME has uid $UID_WANT" test "$(user_uid "$USER_NAME")" = "$UID_WANT"
	for svc in "$PREFIX-mint.service" "$PREFIX-gate.service" "$PREFIX-agw.service"; do v "$svc active" systemctl is-active --quiet "$svc"; done
	if [[ "${ITEM17_NO_ENABLE:-}" != 1 ]]; then
		for u in "${ACTIVATE[@]}"; do v "$u enabled" systemctl is-enabled --quiet "$u"; v "$u active" systemctl is-active --quiet "$u"; done
	fi
	stopped() { ! systemctl is-active --quiet "$1"; }
	off() { ! systemctl is-enabled --quiet "$1" && stopped "$1"; }
	for u in "${OBSOLETE_ACTIVE[@]}"; do v "$u disabled and stopped" off "$u"; done
	for u in "${OBSOLETE_UNITS[@]}"; do v "$u stopped" stopped "$u"; done
fi
"""
    return b


def build_remove_class(s: "config.Site", cls: str, sysv: "newjob.System", manifests_dir: str | None = None) -> Bundle:
    ms = installed_manifests(sysv, s, manifests_dir)
    if cls not in ms:
        raise ManifestError(f"class {cls} is not installed ({s.etc}/jobs/{cls}.toml)")
    m = ms[cls]
    remaining = {k: v for k, v in ms.items() if k != cls}
    # the config without this class must still start: every credential it points at is sealed and loaded
    problems = newjob.credential_findings(remaining, sysv)[1]
    if problems:
        raise ManifestError("refusing: " + "; ".join(problems))
    files = sorted(class_files(m, s))
    b = Bundle(f"remove-{cls}", f"remove-class {cls}", s)
    b.undo_what = f"remove-class {cls} (its files come back from the copies)"
    _common_vars(b, s)
    b.var("CLS", cls)
    b.var("USER_NAME", m.user)
    b.var("UID_OLD", m.uid)
    b.var("QUEUE", m.queue_name)
    b.var("RETIRED", newjob.retired_uids_path())
    b.array("UNITS", newjob.class_units(m))
    # every activator is disabled (a class set to enabled = false may still have one on by hand); the undo enables
    # only what the manifest enables
    b.array("DISABLE", newjob.activators(m, only_enabled=False))
    b.array("ACTIVATE", newjob.activators(m))
    b.array("GROUPS_OWN", own_groups(m))
    b.array("CLASS_FILES", files)
    b.checks = REGEN + r"""check "class $CLS installed ($ETC/jobs/$CLS.toml)" test -e "$ROOT$ETC/jobs/$CLS.toml"
for f in "${CLASS_FILES[@]}"; do [[ -e "$ROOT$f" ]] || warn "$f already missing"; done
"""
    b.plan = [
        "disable and stop ${DISABLE[*]:-} ${UNITS[*]}",
        "keep copies, then remove: ${CLASS_FILES[*]}",
        "regenerate the agentgateway config from the manifests that remain; validate; restart the chain; negative test",
        "userdel $USER_NAME; groupdel ${GROUPS_OWN[*]:-(none)}",
        "retire uid $UID_OLD in $RETIRED: never given to another class (the state left behind still carries it)",
        "left for a hand check (state, not removed): /var/lib/$CLS /srv/pub/$CLS /srv/queue/$QUEUE",
    ]
    b.undo = REGEN + r"""echo "Will: put $CLS's files back from $STATE/removed-$CLS-$TS/, recreate its user (sysusers), regenerate the"
echo "      agentgateway config, restart the chain, enable ${ACTIVATE[*]:-nothing}."
confirm
for f in "${CLASS_FILES[@]}"; do
	if [[ -e "$STATE/removed-$CLS-$TS$f" ]]; then install -D -m 0644 "$STATE/removed-$CLS-$TS$f" "$ROOT$f"; fi
done
root_cmd systemd-sysusers "/etc/sysusers.d/$PREFIX-job-$CLS.conf"
root_cmd systemd-tmpfiles --create "/etc/tmpfiles.d/$PREFIX-job-$CLS.conf"
root_cmd passwd -l "$USER_NAME" >/dev/null 2>&1 || true
if [[ -f "$ROOT$RETIRED" ]]; then
	grep -vxF "$UID_OLD $CLS $TS" "$ROOT$RETIRED" >"$ROOT$RETIRED.new" || true
	mv "$ROOT$RETIRED.new" "$ROOT$RETIRED"
fi
regen_agw || echo "WARN: could not regenerate the agentgateway config"
if [[ "$CLS" == heal-agent ]]; then regen_jread || echo "WARN: could not regenerate the journal policy"; fi
restart_chain
for u in "${ACTIVATE[@]}"; do root_cmd systemctl enable --now "$u" || true; done
echo "Undone: class $CLS is back."
"""
    b.apply = r"""for f in "${CLASS_FILES[@]}"; do
	if [[ -e "$ROOT$f" ]]; then install -D -m 0600 "$ROOT$f" "$STATE/removed-$CLS-$TS$f"; fi
done
# the uid is retired before anything else could take it: the retained state is still owned by that number
mkdir -p "$(dirname "$ROOT$RETIRED")"
echo "$UID_OLD $CLS $TS" >>"$ROOT$RETIRED"
chmod 0644 "$ROOT$RETIRED"
for u in "${DISABLE[@]}"; do root_cmd systemctl disable --now "$u" || true; done
if [[ "${#UNITS[@]}" -gt 0 ]]; then root_cmd systemctl stop "${UNITS[@]}" || true; fi
for f in "${CLASS_FILES[@]}"; do rm -f "$ROOT$f"; done
regen_agw || die "the agentgateway config without $CLS did not generate or validate (undo: sudo bash $UNDO)"
if [[ "$CLS" == heal-agent ]]; then regen_jread || die "the journal policy did not generate (undo: sudo bash $UNDO)"; fi
restart_chain
root_cmd userdel "$USER_NAME" || true
for g in "${GROUPS_OWN[@]}"; do root_cmd groupdel "$g" || true; done
"""
    b.verify = r"""for f in "${CLASS_FILES[@]}"; do v "$f removed" test ! -e "$ROOT$f"; done
v "agentgateway config no longer names $CLS" bash -c "! grep -qE '/job/$CLS([^a-z0-9-]|\$)' '$ROOT$ETC/agentgateway/config.yaml'"
v "uid $UID_OLD retired" grep -qxF "$UID_OLD $CLS $TS" "$ROOT$RETIRED"
"""
    return b
