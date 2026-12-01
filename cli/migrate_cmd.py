"""item17 migrate <class>: move one existing job into its class.

The script: checks (refused windows, the old job present, core signed off, the class's install checks) -> plan ->
y/N -> undo first -> install the class with its timers off (the class's own script, run with ITEM17_CONFIRMED=1) ->
copy the state -> the TEST unit once, compared with the old unit's recent runs (migrate/compare.py, the site's rule)
-> cutover (old timers or cron line off, the class's timers on) -> verify. A FAIL before cutover leaves the old job
live and the class installed without timers; `item17 undo run` removes the class again.
"""

from __future__ import annotations

import os

from cli import klass
from cli.script import Bundle
from common import config
from migrate import record as mrecord


def build_migrate(s: "config.Site", manifest: str, rec_path: str, sysv, out_dir: str,
                  manifests_dir: str | None = None) -> Bundle:
    from manifest.schema import ManifestError, load
    rec = mrecord.load(rec_path, s)
    m = load(manifest)
    if m.job_class != rec.job_class:
        raise ManifestError(f"{rec_path} is for class {rec.job_class}, the manifest for {m.job_class}")
    if rec.compare:
        from migrate import compare
        if rec.compare not in compare.rules():
            raise ManifestError(f"no compare rule {rec.compare!r} in the site package (or set [test] compare = \"\")")
    cls_b = klass.build_install_class(s, manifest, sysv, manifests_dir)
    b = Bundle(f"migrate-{m.job_class}", f"migrate {m.job_class}", s)
    b.undo_what = f"migrate {m.job_class} (the old job back on, the class removed)"
    sub = cls_b.write(os.path.join(out_dir, f"migrate-{m.job_class}.class"))
    if "test" in m.helpers:
        test_unit = m.test_unit
    elif rec.use_main_unit:
        test_unit = m.unit
    else:
        raise ManifestError(f"class {m.job_class} has no helpers.test, so its TEST would be a run of the production "
                            f"unit {m.unit} with its full scope while the old job is still live (a double post). Add "
                            f"helpers.test to the manifest, or set [test] use_main_unit = true in {rec_path}")
    b.var("PREFIX", s.prefix)
    b.var("ETC", s.etc)
    klass.site_vars(b, s)
    b.var("PY", s.python)
    b.var("FW_LINK", s.fw_lib)
    b.var("CLS", m.job_class)
    b.var("USER_NAME", m.user)
    b.var("OPERATOR", s.operator)
    b.var("KIND", rec.kind)
    b.var("CRON_LINE", rec.cron)
    b.var("LOG_UNIT", rec.log_unit)
    b.var("COMPARE", rec.compare)
    b.var("TEST_UNIT", test_unit)
    b.var("TEST_TIMEOUT", rec.timeout_sec)
    b.var("CLASS_BUNDLE", sub)
    b.var("USER_UNIT_DIR", f"{s.operator_home}/.config/systemd/user")
    b.array("OLD_UNITS", rec.units)
    b.array("OLD_TIMERS", rec.timers)
    b.array("OLD_SERVICES", rec.services)
    # every unit the class install would enable (timers, sockets, path units, a long-running service), enabled at the cutover
    b.array("NEW_TIMERS", klass.newjob.activators(m))
    b.array("STATE_FROM", [f for f, _ in rec.state])
    b.array("STATE_TO", [t for _, t in rec.state])
    b.array("WINDOWS", rec.refuse)
    b.checks = r"""plain_dst() { # plain_dst /var/lib/<cls>/a/b: no part below /var/lib/$CLS is a symlink, every parent that
	# exists is a directory (the last part may be absent, or a file when a file is copied)
	local rel="${1#"/var/lib/$CLS"}" p="$ROOT/var/lib/$CLS" part i
	local -a parts
	[[ "$rel" == /* && ! -L "$p" ]] || return 1
	[[ ! -e "$p" || -d "$p" ]] || return 1
	IFS=/ read -ra parts <<<"${rel#/}"
	for i in "${!parts[@]}"; do
		part="${parts[$i]}"
		[[ -n "$part" ]] || continue
		p="$p/$part"
		[[ ! -L "$p" ]] || return 1
		if ((i < ${#parts[@]} - 1)) && [[ -e "$p" && ! -d "$p" ]]; then return 1; fi
	done
}
NOW_HHMM="${SIM_HHMM:-$(date +%H:%M)}"
in_window() { # in_window FROM TO NOW (HH:MM; a window may cross midnight)
	if [[ "$1" < "$2" || "$1" == "$2" ]]; then [[ ! "$3" < "$1" && ! "$3" > "$2" ]]; else [[ ! "$3" < "$1" || ! "$3" > "$2" ]]; fi
}
for w in "${WINDOWS[@]}"; do
	if in_window "${w%-*}" "${w#*-}" "$NOW_HHMM"; then bad "now ($NOW_HHMM) is inside the refused window $w"; else ok "outside the refused window $w"; fi
done
OP_UID="$(id -u "$OPERATOR" 2>/dev/null || echo "${SIM_OP_UID:-}")"
uctl() { systemctl --user -M "$OPERATOR@" "$@"; }
crontab_file="$ROOT/var/spool/cron/crontabs/$OPERATOR"
case "$KIND" in
user-timer)
	for u in "${OLD_UNITS[@]}"; do check "old user unit $u present" test -e "$ROOT$USER_UNIT_DIR/$u"; done
	if [[ "$SIMULATE" != 1 ]]; then check "the operator's user manager runs (linger)" uctl is-system-running; fi
	;;
system-unit)
	for u in "${OLD_UNITS[@]}"; do check "old system unit $u present" test -e "$ROOT/etc/systemd/system/$u"; done
	;;
cron)
	if [[ "$SIMULATE" == 1 ]]; then CRONTAB="$(cat "$crontab_file" 2>/dev/null || true)"; else CRONTAB="$(crontab -l -u "$OPERATOR" 2>/dev/null || true)"; fi
	if grep -qxF -- "$CRON_LINE" <<<"$CRONTAB"; then ok "the cron line is in $OPERATOR's crontab"; else bad "the cron line is not in $OPERATOR's crontab (exact match)"; fi
	;;
esac
for i in "${!STATE_FROM[@]}"; do
	check "state to copy: ${STATE_FROM[$i]}" test -e "$ROOT${STATE_FROM[$i]}"
	check "state target ${STATE_TO[$i]}: no symlink or non-directory on its path below /var/lib/$CLS" plain_dst "${STATE_TO[$i]}"
done
check "the class bundle's payload is intact" bash -c "cd '$CLASS_BUNDLE/payload' && sed 's#  /#  #' '$CLASS_BUNDLE/SHA256SUMS' | sha256sum -c --quiet -"
""" + klass.SITE_CHECK
    b.plan = [
        "a. install class $CLS with its timers OFF ($CLASS_BUNDLE/run.sh; its own checks run again)",
        "b. copy state (cp -a, owner $USER_NAME): ${STATE_FROM[*]:-none} -> ${STATE_TO[*]:-}",
        "c. TEST: start $TEST_UNIT once (up to ${TEST_TIMEOUT}s); compare with the old ${LOG_UNIT:-job} (rule: ${COMPARE:-exit code only})",
        "   a FAIL stops here: the old job stays live, the class stays installed without timers",
    ]
    if test_unit == m.unit:
        b.plan.append("   NOTE: no helpers.test ([test] use_main_unit = true): the TEST is a PRODUCTION run with the "
                      "class's full scope while the old job is still live")
    b.plan += [
        "d. cutover: the old $KIND off (${OLD_TIMERS[*]:-${OLD_SERVICES[*]:-the cron line}}), then enable ${NEW_TIMERS[*]:-no timers};",
        "   (just before: the old units are recorded in $ETC/migrated/$CLS.units for the close; not for cron)",
        "e. verify: new timers enabled, old ones disabled",
    ]
    b.undo = r"""MARK="# moved to item17 class: $CRON_LINE"
TAB="$ROOT/var/spool/cron/crontabs/$OPERATOR"
if [[ "$KIND" == cron ]]; then
	# reverse only the one line this migration commented out, in the crontab as it is NOW: later edits and later
	# migrations stay. Checked before anything changes: without the old job back, removing the class leaves no job.
	if [[ "$SIMULATE" == 1 ]]; then CUR="$(cat "$TAB")" || die "cannot read $TAB"
	else CUR="$(crontab -l -u "$OPERATOR")" || die "cannot read $OPERATOR's crontab"; fi
	grep -qxF -- "$MARK" <<<"$CUR" || die "$OPERATOR's crontab no longer holds the line \"$MARK\"; nothing changed. Put the old line back by hand, then remove the class (item17 remove-class $CLS)."
fi
echo "Will: disable ${NEW_TIMERS[*]:-nothing}; undo the class install ($STATE/undo-class-$CLS-$TS.sh);"
echo "      put the old $KIND back on (${OLD_TIMERS[*]:-${OLD_SERVICES[*]:-the cron line}}). Copied state stays for a hand check."
confirm
for t in "${NEW_TIMERS[@]}"; do root_cmd systemctl disable --now "$t" || true; done
if [[ -e "$STATE/undo-class-$CLS-$TS.sh" ]]; then
	ITEM17_CONFIRMED=1 bash "$STATE/undo-class-$CLS-$TS.sh" --yes
fi
uctl() { systemctl --user -M "$OPERATOR@" "$@"; }
case "$KIND" in
user-timer) for t in "${OLD_TIMERS[@]}"; do root_cmd uctl enable --now "$t" || true; done ;;
system-unit) for t in "${OLD_TIMERS[@]}"; do root_cmd systemctl enable --now "$t" || true; done
	if [[ "${#OLD_TIMERS[@]}" == 0 ]]; then for u in "${OLD_SERVICES[@]}"; do root_cmd systemctl enable --now "$u" || true; done; fi ;;
cron)
	NEW="$STATE/undo-migrate-$CLS-$TS.crontab"
	MARK="$MARK" LINE="$CRON_LINE" awk '$0 == ENVIRON["MARK"] {print ENVIRON["LINE"]; next} {print}' <<<"$CUR" >"$NEW"
	if [[ "$SIMULATE" == 1 ]]; then cp "$NEW" "$TAB"; else crontab -u "$OPERATOR" "$NEW"; fi ;;
esac
# the close's record (#22): only when this run wrote it; an earlier migration's record comes back. Never fatal: the old
# job is already back on.
if [[ -e "$STATE/migrate-$CLS-$TS.units.written" ]]; then
	rec_ok=1
	if [[ -f "$STATE/migrate-$CLS-$TS.units.prev" ]]; then
		cp -p "$STATE/migrate-$CLS-$TS.units.prev" "$ROOT$ETC/migrated/$CLS.units" || rec_ok=0
	else
		rm -f "$ROOT$ETC/migrated/$CLS.units" || rec_ok=0
		rmdir "$ROOT$ETC/migrated" 2>/dev/null || true
	fi
	# the marker and the copy go only when the record is back as it was: a failed step can be run again
	if [[ "$rec_ok" == 1 ]]; then
		rm -f "$STATE/migrate-$CLS-$TS.units.written" "$STATE/migrate-$CLS-$TS.units.prev" || true
	else
		echo "WARN could not put $ETC/migrated/$CLS.units back; run this undo again (its copy stays in $STATE)"
	fi
fi
echo "Undone: the old job is live again; class $CLS removed. Left: /var/lib/$CLS for a hand check."
"""
    b.apply = r"""info "a. class $CLS (timers off)"
# in an if: under set -e and pipefail a failed pipe would end the script before this message and migrate's undo (#24)
if ! ITEM17_CONFIRMED=1 ITEM17_NO_ENABLE=1 ITEM17_TS="$TS" bash "$CLASS_BUNDLE/run.sh" --yes | sed 's/^/    | /'; then
	die "the class install failed; the old job is untouched (undo: sudo bash $UNDO)"
fi

info "b. state"
for i in "${!STATE_FROM[@]}"; do
	src="$ROOT${STATE_FROM[$i]}" dst="$ROOT${STATE_TO[$i]}"
	# again right before root writes: the job user owns /var/lib/$CLS, and a link there would send the copy and the
	# chown outside it
	plain_dst "${STATE_TO[$i]}" || die "${STATE_TO[$i]} has a symlink or non-directory on its path; nothing copied there"
	mkdir -p "$(dirname "$dst")"
	if [[ -d "$src" ]]; then mkdir -p "$dst"; cp -a "$src/." "$dst/"; else cp -a "$src" "$dst"; fi
	chown -hR "$USER_NAME:$USER_NAME" "$dst"
	info "   ${STATE_FROM[$i]} -> ${STATE_TO[$i]}"
done

info "c. TEST ($TEST_UNIT)"
TJ="$STATE/migrate-$CLS-$TS.test.json"
AJ="$STATE/migrate-$CLS-$TS.old.json"
if [[ "$SIMULATE" == 1 ]]; then
	echo "    SIM (not run): systemctl start --wait $TEST_UNIT"
	if [[ -n "${SIM_TEST_JSON:-}" ]]; then cp "$SIM_TEST_JSON" "$TJ"; else : >"$TJ"; fi
	if [[ -n "${SIM_OLD_JSON:-}" ]]; then cp "$SIM_OLD_JSON" "$AJ"; else : >"$AJ"; fi
	RC="${SIM_TEST_RC:-0}"
else
	T0="$(date '+%Y-%m-%d %H:%M:%S')"
	RC=0
	timeout "$((TEST_TIMEOUT + 60))" systemctl start --wait "$TEST_UNIT" || RC=$?
	journalctl -o json --since "$T0" "_SYSTEMD_UNIT=$TEST_UNIT" >"$TJ" 2>/dev/null || true
	case "$KIND" in
	user-timer) journalctl -o json --since -8d "_SYSTEMD_USER_UNIT=$LOG_UNIT" "_UID=$OP_UID" >"$AJ" 2>/dev/null || true ;;
	system-unit) journalctl -o json --since -8d "_SYSTEMD_UNIT=$LOG_UNIT" >"$AJ" 2>/dev/null || true ;;
	cron) : >"$AJ" ;;
	esac
fi
if [[ -n "$COMPARE" ]]; then
	if env "ITEM17_SITE=$ROOT$ETC/site.toml" "$PY" -I "$ROOT$FW_LINK/migrate/compare.py" "$COMPARE" --test "$TJ" --old "$AJ" \
		--old-unit "$LOG_UNIT" --test-unit "$TEST_UNIT" --rc "$RC" | sed 's/^/    /'; then
		info "   TEST passed"
	else
		echo "FAIL the TEST did not pass. No cutover: the old $KIND stays the live job; class $CLS is installed without timers."
		echo "Look: journalctl -u $TEST_UNIT -n 50 ; saved: $TJ $AJ. Undo: sudo bash $UNDO"
		exit 1
	fi
elif [[ "$RC" != 0 ]]; then
	echo "FAIL the TEST unit exited $RC. No cutover. Undo: sudo bash $UNDO"
	exit 1
else
	info "   TEST exit code 0 (no compare rule for this class)"
fi

# what the close needs to know (install/stage8.py reads <etc>/migrated/, #22): the old units this class replaces,
# "user <unit>" or "system <unit>", written BEFORE the cutover so a failure here leaves the old job live. A record an
# earlier migration of this class wrote is kept for this run's undo, which puts it back.
MIG=()
for u in "${OLD_UNITS[@]}"; do
	[[ "$u" == *.service || "$u" == *.timer || "$u" == *.path ]] || continue
	case "$KIND" in user-timer) MIG+=("user $u") ;; system-unit) MIG+=("system $u") ;; esac
done
if [[ "${#MIG[@]}" -gt 0 ]]; then
	REC_F="$ROOT$ETC/migrated/$CLS.units"
	install -d -m 0755 "$ROOT$ETC/migrated"
	if [[ -f "$REC_F" ]]; then cp -p "$REC_F" "$STATE/migrate-$CLS-$TS.units.prev"; fi
	# the marker first: an undo after an interruption from here on puts the record back
	: >"$STATE/migrate-$CLS-$TS.units.written"
	printf '%s\n' "${MIG[@]}" >"$REC_F.new"
	chmod 0644 "$REC_F.new"
	mv -f "$REC_F.new" "$REC_F"
	info "   recorded for the close: $ETC/migrated/$CLS.units"
fi

info "d. cutover"
case "$KIND" in
user-timer)
	for t in "${OLD_TIMERS[@]}"; do root_cmd systemctl --user -M "$OPERATOR@" disable --now "$t"; done
	for u in "${OLD_SERVICES[@]}"; do root_cmd systemctl --user -M "$OPERATOR@" stop "$u" || true; done
	;;
system-unit)
	# no `|| true`: a unit that does not go off stops the move here, before the new timers are enabled
	for u in "${OLD_UNITS[@]}"; do
		root_cmd systemctl disable --now "$u" || die "could not disable $u; the class's timers stay off (undo: sudo bash $UNDO)"
	done
	;;
cron)
	if [[ "$SIMULATE" == 1 ]]; then cp "$ROOT/var/spool/cron/crontabs/$OPERATOR" "$STATE/migrate-$CLS-$TS.crontab"
	else crontab -l -u "$OPERATOR" >"$STATE/migrate-$CLS-$TS.crontab"; fi
	# the line through the environment, not awk -v (which would eat the backslash of a crontab's \%)
	LINE="$CRON_LINE" awk '$0 == ENVIRON["LINE"] {print "# moved to item17 class: " $0; next} {print}' \
		"$STATE/migrate-$CLS-$TS.crontab" >"$STATE/migrate-$CLS-$TS.crontab.new"
	if [[ "$SIMULATE" == 1 ]]; then cp "$STATE/migrate-$CLS-$TS.crontab.new" "$ROOT/var/spool/cron/crontabs/$OPERATOR"
	else crontab -u "$OPERATOR" "$STATE/migrate-$CLS-$TS.crontab.new"; fi
	;;
esac
for t in "${NEW_TIMERS[@]}"; do root_cmd systemctl enable --now "$t"; done
"""
    b.verify = r"""for t in "${NEW_TIMERS[@]}"; do v "$t enabled" root_cmd systemctl is-enabled --quiet "$t"; done
case "$KIND" in
user-timer) for t in "${OLD_TIMERS[@]}"; do
	if [[ "$SIMULATE" == 1 ]]; then echo "    SIM (not run): $t disabled?"; else v "old $t disabled" bash -c "! systemctl --user -M '$OPERATOR@' is-enabled --quiet '$t'"; fi
done ;;
system-unit) for u in "${OLD_UNITS[@]}"; do
	if [[ "$SIMULATE" == 1 ]]; then echo "    SIM (not run): $u disabled and inactive?"; else
		v "old $u not enabled" bash -c "! systemctl is-enabled '$u' 2>/dev/null | grep -Eqx 'enabled(-runtime)?'"
		v "old $u inactive" bash -c "! systemctl is-active --quiet '$u'"
	fi
done ;;
cron) v "the cron line is commented out" bash -c "! grep -qxF -- \"\$1\" \"\$2\"" _ "$CRON_LINE" "$STATE/migrate-$CLS-$TS.crontab.new" ;;
esac
"""
    return b
