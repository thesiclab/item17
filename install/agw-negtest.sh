#!/usr/bin/env bash
# Negative connect test for the gate -> agentgateway hop. Runs as root.
#   pre   (ExecStartPre=+): the nft table and both drop rules are present. agentgateway is not
#         listening yet, so a connect test here would pass for the wrong reason (refused, not
#         dropped); we check the rule instead.
#   post  (ExecStartPost=+, the install sign-off): the port is listening, a connect as `nobody` times out
#         (dropped), and a connect as <prefix>-gate gets through.
#   periodic (the 10-minute timer, the nightly check): the post checks; on ANY failure it STOPS
#         agentgateway and the shims (review Finding A: alerting alone left the join open), then
#         exits non-zero so OnFailure alerts. Restarting agentgateway reruns pre/post, so it cannot come
#         back while the join is open.
# Exit non-zero on any failure: ExecStartPre/Post failing stops agentgateway (fail closed).
set -euo pipefail
mode="${1:-post}"
# The site's prefix, ports and listeners (install/negtest_env.py, from the site config): PREFIX, PORT, FETCH_PORT,
# LISTENERS (port:user:unit), STOP_UNITS.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE_VARS="$("${ITEM17_PY:-python3}" -I "$HERE/negtest_env.py")" || { echo "agw-negtest[$mode]: FAIL: no site config" >&2; exit 1; }
eval "$SITE_VARS"
PORT="${AGW_PORT:-$PORT}"

say() { echo "agw-negtest[$mode]: $*"; }

check_rule() {
	local j
	if ! j="$(nft -j list table inet "${PREFIX}_agw" 2>/dev/null)"; then
		say "FAIL: nft table inet ${PREFIX}_agw missing"; return 1
	fi
	# install/negtest_rules.py reads the loaded table as JSON: a port counts only when a rule of the framework's drop
	# shape in a chain hooked on output names it (exact port numbers, nothing else in that chain).
	local gate agw spec port suser out line
	gate="$(id -u "$PREFIX-gate" 2>/dev/null || echo -1)"
	agw="$(id -u "$PREFIX-agw" 2>/dev/null || echo -1)"
	local args=(--gate "$PREFIX-gate:$gate" --agw "$PREFIX-agw:$agw" --gate-port "$PORT" --agw-port "$FETCH_PORT")
	# every other listener's port is required in the agw-only rule once its user exists (an install step reloads the
	# nft table BEFORE it creates the user, so there is no window where the user exists and the old table is loaded)
	for spec in "${LISTENERS[@]}"; do
		port="${spec%%:*}"; suser="${spec#*:}"; suser="${suser%%:*}"
		[[ "$port" == "$FETCH_PORT" ]] && continue
		if id -u "$suser" >/dev/null 2>&1; then args+=(--agw-port "$port"); fi
	done
	if ! out="$("${ITEM17_PY:-python3}" -I "$HERE/negtest_rules.py" "${args[@]}" <<<"$j")"; then
		while IFS= read -r line; do say "FAIL: $line"; done <<<"$out"
		return 1
	fi
	say "ok: nft table and drop rules present"
}

# connect as a given user; prints "open", "closed" or "error <exit code>". 3 s timeout: a drop hangs until timeout
# kills the connect (exit 124), and only that counts as closed. Any other failure (setpriv cannot switch, the port
# refuses, bash is missing) is not a proof that the firewall dropped anything.
try_connect() {
	local user="$1" rc=0
	setpriv --reuid="$user" --regid="$(id -g "$user")" --clear-groups --no-new-privs -- \
		timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT" 2>/dev/null || rc=$?
	case "$rc" in
	0) echo open ;;
	124) echo closed ;;
	*) echo "error $rc" ;;
	esac
}

listening() {
	ss -Hltn "sport = :$PORT" 2>/dev/null | grep -q .
}

# owner_ok PORT USER UNIT...: every listener on PORT belongs to USER's uid AND to one of the UNITs'
# cgroups (ss -e prints uid: only when non-zero, so a missing uid means root). A job squatting the port
# while the real service is down (review re-review) fails here. Returns 2 when nothing listens.
# A UNIT that starts with / is a whole cgroup path and must match exactly, and then the port must have exactly one
# listener (the telegram shim's socket unit, issue #11: /system.slice/<prefix>-adapt.socket and nowhere else).
owner_ok() {
	local port="$1" user="$2"; shift 2
	local want lines line uid cg u okunit exact=0 n=0
	want="$(id -u "$user" 2>/dev/null)" || { say "FAIL: user $user unknown"; return 1; }
	lines="$(ss -Hltne "sport = :$port" 2>/dev/null)" || true
	[[ -n "$lines" ]] || return 2
	for u in "$@"; do [[ "$u" == /* ]] && exact=1; done
	while IFS= read -r line; do
		[[ -n "$line" ]] || continue
		n=$((n + 1))
		uid="$(grep -o 'uid:[0-9]*' <<<"$line" | head -1 | cut -d: -f2)"
		uid="${uid:-0}"
		cg="$(grep -o 'cgroup:[^ ]*' <<<"$line" | head -1 | cut -d: -f2-)"
		okunit=0
		for u in "$@"; do
			if [[ "$u" == /* ]]; then [[ "$cg" == "$u" ]] && okunit=1
			else [[ "$cg" == */"$u" ]] && okunit=1; fi
		done
		if [[ "$uid" != "$want" || "$okunit" != 1 ]]; then
			say "FAIL: port $port is held by uid $uid cgroup ${cg:-?}, not $user ($want) in $*"
			return 1
		fi
	done <<<"$lines"
	if [[ "$exact" == 1 && "$n" != 1 ]]; then
		say "FAIL: port $port has $n listeners; exactly one ($*) may hold it"
		return 1
	fi
	return 0
}

owners_ok() {
	local rc spec
	owner_ok "$PORT" "$PREFIX-agw" "$PREFIX-agw.service" || { say "FAIL: agentgateway port $PORT not owned by $PREFIX-agw"; return 1; }
	say "ok: $PORT owned by $PREFIX-agw ($PREFIX-agw.service)"
	# each listener (install/negtest_env.py): the shims as <prefix>-adapt, the login adapters as <prefix>-login, every
	# other service as its own user in its own unit
	for spec in "${LISTENERS[@]}"; do
		rc=0
		local port="${spec%%:*}" rest="${spec#*:}"
		local suser="${rest%%:*}" sunit="${rest#*:}"
		if ! id -u "$suser" >/dev/null 2>&1; then
			say "warn: user $suser not created yet ($sunit not installed); nothing may listen on $port"
			if ss -Hltn "sport = :$port" 2>/dev/null | grep -q .; then say "FAIL: port $port is held but $suser does not exist"; return 1; fi
			continue
		fi
		owner_ok "$port" "$suser" "$sunit" || rc=$?
		case "$rc" in
		0) say "ok: $port owned by $suser ($sunit)" ;;
		2) say "warn: nothing listening on $port ($sunit down; agentgateway gets 502 there)" ;;
		*) return 1 ;;
		esac
	done
}

post_checks() {
	check_rule || return 1
	# systemd decrypts every LoadCredentialEncrypted= (TPM2) before EACH command of the unit, about 1.8 s per
	# credential, and starts this ExecStartPost as soon as agentgateway is forked: with several credentials agentgateway
	# itself starts many seconds later. Wait up to 120 s (a 10 s wait was too short).
	for i in $(seq 1 600); do listening && break; (( i % 50 == 0 )) && say "waiting for 127.0.0.1:$PORT ($((i / 5)) s)"; sleep 0.2; done
	listening || { say "FAIL: nothing listening on 127.0.0.1:$PORT"; return 1; }
	owners_ok || return 1
	local r
	r="$(try_connect nobody)"
	case "$r" in
	closed) say "ok: nobody is dropped (the connect timed out)" ;;
	open) say "FAIL: user nobody reached 127.0.0.1:$PORT - the join is open"; return 1 ;;
	*) say "FAIL: the probe as nobody did not run to a timeout ($r): no proof the drop works"; return 1 ;;
	esac
	r="$(try_connect "$PREFIX-gate")"
	if [[ "$r" != open ]]; then
		say "FAIL: $PREFIX-gate cannot reach 127.0.0.1:$PORT ($r)"; return 1
	fi
	say "ok: $PREFIX-gate gets through"
}

case "$mode" in
pre)
	check_rule
	;;
post)
	post_checks || exit 1
	;;
periodic)
	if ! post_checks; then
		say "STOPPING ${STOP_UNITS[*]}: the gate-only join is not proven"
		for u in "${STOP_UNITS[@]}"; do   # one by one: a unit that is not installed must not keep the others up
			systemctl stop "$u" || say "WARN: systemctl stop $u returned non-zero"
		done
		exit 1
	fi
	;;
*)
	echo "usage: $0 pre|post|periodic" >&2; exit 2
	;;
esac
