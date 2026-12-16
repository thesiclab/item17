"""item17 seal, pin, pin-claude, close, egress-lock, docker-install, undo.

seal <name> --for gateway|alert|class:<c>|adapter:<service>
    reads the value from stdin (or a hidden prompt) when the script runs, pipes it into `systemd-creds encrypt` (host
    key + TPM2 when the host has one, else the host key; the mode is printed) and never writes or echoes it. For the
    gateway and an adapter it then rewrites that service's credential drop-in from the sealed files present (names
    only), restarts it and runs the negative test, so a seal after install-core takes effect at once.
pin <file> --to <path>
    a non-secret fixed file (certificate pin, CA, known_hosts, a pinned binary) installed root-owned at a path under
    /etc/<prefix>/ or /usr/local/lib/<prefix>-*/. Refuses anything that looks like a private key.
close
    the framework's close: the secret guard's policy and the close marker (after it a missing policy is a refusal),
    and removal of the disabled old units each migrated class replaced (copies kept). Refuses while the close scan
    (install/stage8.py) finds a blocker.
egress-lock
    an nft table that refuses network traffic from the operator's user-manager slices (app.slice, session.slice,
    background.slice, init.scope); the operator's login sessions and tmux scopes still go out. A tripwire, not a
    boundary. Before it applies it prints every live operator process with its cgroup and verdict, and refuses when the
    process running it would itself be refused.
undo list|run <id>
    the undo scripts every root subcommand wrote, newest last.
"""

from __future__ import annotations

import hashlib
import json
import os
import re

from cli import preflight
from cli.script import Bundle, state_dir
from common import config
from common import paths

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
CLASS_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")


class OpError(Exception):
    pass


# ---------------------------------------------------------------- seal

def seal_target(s: "config.Site", name: str, target: str) -> dict:
    """Where a credential is sealed and which service loads it."""
    p = s.prefix
    if not NAME_RE.fullmatch(name):
        raise OpError(f"credential name {name!r} must be [A-Za-z0-9_.-]{{1,64}}")
    if target == "gateway":
        return {"path": f"/etc/credstore.encrypted/{p}-agw/{name}", "cred_name": name, "service": f"{p}-agw",
                "dropin_dir": f"/etc/credstore.encrypted/{p}-agw"}
    if target == "alert":
        return {"path": f"/etc/credstore.encrypted/{p}-alert-bot", "cred_name": "bot", "service": f"{p}-alert",
                "dropin_dir": ""}
    if target.startswith("class:"):
        cls = target.split(":", 1)[1]
        rotating_owner = s.v("credentials", "rotating").get(name)
        if rotating_owner is not None and cls != rotating_owner:
            raise OpError(f"{name} is a rotating credential of class {rotating_owner} only")
        if rotating_owner is None and not CLASS_RE.fullmatch(cls):
            raise OpError(f"bad class name {cls!r}")
        raw = s.v("credentials", "raw")
        if name not in raw:
            raise OpError(f"{name} is not a raw credential the site allows ([credentials.raw] in site.toml)")
        return {"path": f"{paths.table(s)['CREDSTORE']}/job-{cls}/{name}", "cred_name": name, "service": "",
                "dropin_dir": ""}
    if target.startswith("adapter:"):
        svc = target.split(":", 1)[1]
        if not CLASS_RE.fullmatch(svc):
            raise OpError(f"bad service name {svc!r}")
        return {"path": f"/etc/credstore.encrypted/{p}-{svc}/{name}", "cred_name": name, "service": f"{p}-{svc}",
                "dropin_dir": f"/etc/credstore.encrypted/{p}-{svc}"}
    raise OpError("--for must be gateway, alert, class:<class> or adapter:<service>")


def build_seal(s: "config.Site", name: str, target: str, pcrs: str | None = None,
               *, native: bool = False) -> Bundle:
    t = seal_target(s, name, target)
    b = Bundle(f"seal-{name}", f"seal {name} for {target}", s)
    b.undo_what = f"seal {name} for {target} (the previous sealed file comes back, or the new one goes)"
    b.var("PREFIX", s.prefix)
    b.var("NATIVE_SEAL", "1" if native else "0")
    b.var("NEGTEST", f"{s.fw_lib}/install/" + ("native-isolation" if native else "agw-negtest.sh"))
    b.var("NAME", t["cred_name"])
    b.var("CRED", t["path"])
    b.var("CLASS_SEAL", "1" if target.startswith("class:") else "0")
    b.var("SERVICE", t["service"])
    b.var("DROPIN_DIR", t["dropin_dir"])
    b.var("PCRS", "" if pcrs is None else pcrs)
    b.var("PCRS_SET", "0" if pcrs is None else "1")
    b.var("TPM_LIBS_UBUNTU", "sudo apt install " + " ".join(preflight.TPM2_LIBS_UBUNTU_2404))
    b.var("TPM_LIBS_OTHER", preflight.TPM2_LIBS_OTHER)
    b.checks = r"""check "systemd-creds present" command -v systemd-creds
KEY=host
if TPM_PARTS="$(systemd-creds has-tpm2 2>/dev/null)"; then KEY=host+tpm2
elif grep -qx -- '+firmware' <<<"$TPM_PARTS" && grep -qx -- '-libraries' <<<"$TPM_PARTS"; then
	tpm_os="$(awk -F= '$1=="ID"{gsub(/["\047]/,"",$2);i=$2} $1=="VERSION_ID"{gsub(/["\047]/,"",$2);v=$2} END{print i"-"v}' "$ROOT/etc/os-release" 2>/dev/null || true)"
	if [[ "$tpm_os" == ubuntu-24.04 ]]; then tpm_hint="$TPM_LIBS_UBUNTU"; else tpm_hint="$TPM_LIBS_OTHER"; fi
	warn "a TPM is present but its libraries are missing, so this seal would use the host key only. Answer no, then: $tpm_hint, and run this seal again. A host-key seal confirmed now stays in the undo copy after a later TPM seal, so a stolen disk could still open it: rotate the value if you go on"
fi
ok "key mode: $KEY$( [[ "$PCRS_SET" == 1 ]] && echo " (tpm2 pcrs: '${PCRS}')" )"
if [[ -e "$ROOT$CRED" ]]; then info "note $CRED exists and will be replaced (the old sealed file is kept for the undo)"; fi
if [[ -n "$SERVICE" ]]; then
	if [[ -e "$ROOT/etc/systemd/system/$SERVICE.service" ]]; then ok "$SERVICE.service installed"; else warn "$SERVICE.service not installed yet: sealed now, loaded when it is"; fi
fi
"""
    b.plan = [
        "read the value from stdin (or a hidden prompt); never shown or written unsealed",
        "seal it: systemd-creds encrypt --with-key=$KEY --name=$NAME - $CRED (folder root 0700, file root 0600)",
        "test that it opens under the name $NAME in a throwaway unit (non-empty check; the value is not read)",
    ]
    if t["dropin_dir"]:
        b.plan += ["rewrite /etc/systemd/system/$SERVICE.service.d/10-credentials.conf from the sealed files present",
                   "(names only), daemon-reload, restart $SERVICE, then the nft negative test"]
    elif t["service"]:
        b.plan += ["restart $SERVICE"]
    b.undo = r"""echo "Will: put back the sealed file $CRED as it was before $TS (or remove it), rewrite the drop-in, restart."
confirm
if [[ "$CLASS_SEAL" == 1 ]]; then
	install -d -m 0700 "${ROOT}${CRED%/*}"
	lock_class_store
fi
if [[ -e "$STATE/sealed-$NAME-$TS" ]]; then
	if [[ "$CLASS_SEAL" == 1 ]]; then
		(
			stage=$(mktemp "${ROOT}${CRED%/*}/.seal-XXXXXXXX")
			trap 'rm -f -- "$stage"' EXIT
			install -m 0600 "$STATE/sealed-$NAME-$TS" "$stage"
			publish_class_seal "$stage"
		)
	else
		install -m 0600 "$STATE/sealed-$NAME-$TS" "$ROOT$CRED"
	fi
else
	rm -f "$ROOT$CRED"
fi
# the folder this seal created, when it is empty again (#19)
if [[ -e "$STATE/sealed-$NAME-$TS.newdir" ]]; then
	# Keep the class directory inode as the lock anchor, even when the last seal is removed.
	if [[ "$CLASS_SEAL" != 1 ]]; then rmdir -- "${ROOT}${CRED%/*}" 2>/dev/null || true; fi
	rm -f "$STATE/sealed-$NAME-$TS.newdir"
fi
""" + DROPIN + r"""if [[ -n "$DROPIN_DIR" ]]; then write_dropin; fi
if [[ -n "$SERVICE" ]]; then root_cmd systemctl daemon-reload; root_cmd systemctl restart "$SERVICE.service" || true; fi
echo "Undone."
"""
    b.undo_prelude = CLASS_SEAL
    b.apply = DROPIN + CLASS_SEAL + r"""if [[ -t 0 ]]; then
	read -r -s -p "value for $NAME (not shown): " VALUE </dev/tty; echo
else
	VALUE="$(cat)"
fi
[[ -n "$VALUE" ]] || die "empty value; nothing sealed (undo not needed)"
if [[ ! -d "$(dirname "$ROOT$CRED")" ]]; then : >"$STATE/sealed-$NAME-$TS.newdir"; fi
install -d -m 0700 "$(dirname "$ROOT$CRED")"
if [[ "$CLASS_SEAL" == 1 ]]; then lock_class_store; fi
if [[ -e "$ROOT$CRED" ]]; then install -m 0600 "$ROOT$CRED" "$STATE/sealed-$NAME-$TS"; fi
pcr_args=()
if [[ "$PCRS_SET" == 1 ]]; then pcr_args=("--tpm2-pcrs=$PCRS"); fi
encrypt_key="$KEY"
seal_report=""
if [[ "$NATIVE_SEAL" == 1 && "$SIMULATE" == 1 ]]; then
	export SYSTEMD_CREDENTIAL_SECRET="$HERE/credential.secret"
	encrypt_key=host
	seal_report="SIM (live host would report): "
fi
if [[ "$CLASS_SEAL" == 1 ]]; then
	(
		stage=$(mktemp "${ROOT}${CRED%/*}/.seal-XXXXXXXX")
		trap 'rm -f -- "$stage"' EXIT
		printf '%s' "$VALUE" | systemd-creds encrypt "--with-key=$encrypt_key" "${pcr_args[@]}" "--name=$NAME" - "$stage"
		publish_class_seal "$stage"
	)
else
	printf '%s' "$VALUE" | systemd-creds encrypt "--with-key=$encrypt_key" "${pcr_args[@]}" "--name=$NAME" - "$ROOT$CRED"
fi
unset VALUE
chmod 0600 "$ROOT$CRED"
chown root:root "$ROOT$CRED" 2>/dev/null || true
if [[ "$KEY" == host+tpm2 ]]; then info "${seal_report}sealed to the TPM: $CRED"
else info "${seal_report}sealed with the host key (trial mode, weaker: a copy of this disk can open it): $CRED"; fi
if [[ -n "$DROPIN_DIR" ]]; then write_dropin; fi
if [[ -n "$SERVICE" && -e "$ROOT/etc/systemd/system/$SERVICE.service" ]]; then
	root_cmd systemctl daemon-reload
	root_cmd systemctl restart "$SERVICE.service"
fi
"""
    b.verify = r"""# shellcheck disable=SC2016 # $CREDENTIALS_DIRECTORY must expand inside the throwaway unit
opens() { systemd-run --quiet --wait --collect -p "LoadCredentialEncrypted=$NAME:$CRED" /bin/sh -c "test -s \"\$CREDENTIALS_DIRECTORY/$NAME\""; }
if [[ "$SIMULATE" == 1 ]]; then
	v "$CRED written" test -s "$ROOT$CRED"
	echo "    SIM (not run): a throwaway unit opens $NAME"
else
	v "$NAME opens in a throwaway unit (non-empty, not read)" opens
	if [[ -n "$SERVICE" && -e "/etc/systemd/system/$SERVICE.service" ]]; then
		v "$SERVICE active" systemctl is-active --quiet "$SERVICE.service"
		if [[ -n "$DROPIN_DIR" ]]; then v "negative test" "$NEGTEST" post; fi
	fi
fi
"""
    return b


CLASS_SEAL = r"""lock_class_store() {
	local dir="${ROOT}${CRED%/*}"
	[[ ! -L "$dir" && $(stat -c %u:%a "$dir") == "$(id -u):700" ]] || die 'unsafe class credential store'
	exec {CLASS_SEAL_FD}<"$dir"
	flock -x "$CLASS_SEAL_FD"
}
publish_class_seal() {
	[[ -s "$1" ]] || die 'empty encrypted credential'
	chmod 0600 "$1"
	mv -fT -- "$1" "$ROOT$CRED"
}
"""

DROPIN = r"""write_dropin() { # the service's credential drop-in from the sealed files present (names only)
	local d="$ROOT/etc/systemd/system/$SERVICE.service.d" c
	mkdir -p "$d"
	{
		echo "# Written by item17 seal $TS from the files in $DROPIN_DIR/ (names only)."
		echo "[Service]"
		if [[ -d "$ROOT$DROPIN_DIR" ]]; then
			while IFS= read -r -d '' c; do
				c="$(basename "$c")"
				[[ "$c" =~ ^[A-Za-z0-9_.-]{1,64}$ ]] || continue
				echo "LoadCredentialEncrypted=$c:$DROPIN_DIR/$c"
			done < <(find "$ROOT$DROPIN_DIR" -maxdepth 1 -type f -print0 | sort -z)
		fi
	} >"$d/10-credentials.conf"
	chmod 0644 "$d/10-credentials.conf"
	if [[ "$NATIVE_SEAL" == 1 ]] && ! grep -q '^LoadCredentialEncrypted=' "$d/10-credentials.conf"; then
		rm -f -- "$d/10-credentials.conf"
		if [[ -z $(ls -A -- "$d") ]]; then rmdir -- "$d"; fi
	fi
}
"""


# ---------------------------------------------------------------- pin

def pin_allowed(s: "config.Site", dest: str) -> bool:
    if not dest.startswith("/") or ".." in dest.split("/") or "//" in dest:
        return False
    return dest.startswith(f"{s.etc}/") or re.match(rf"^/usr/local/lib/{re.escape(s.prefix)}-[a-z0-9-]+/", dest) \
        is not None


def build_pin(s: "config.Site", src: str, dest: str, mode: int = 0o644) -> Bundle:
    if not pin_allowed(s, dest):
        raise OpError(f"--to must be under {s.etc}/ or /usr/local/lib/{s.prefix}-<name>/")
    if dest.startswith("/etc/credstore"):
        raise OpError("credentials are sealed with item17 seal, not pinned")
    with open(src, "rb") as f:
        data = f.read()
    if b"PRIVATE KEY" in data or b"BEGIN OPENSSH PRIVATE" in data:
        raise OpError(f"{src} looks like a private key: pin is for non-secret files (item17 seal for secrets)")
    if len(data) > 256 * 1024 * 1024:
        raise OpError(f"{src} is over 256 MB")
    digest = hashlib.sha256(data).hexdigest()
    b = Bundle("pin-" + re.sub(r"[^A-Za-z0-9_.-]", "_", dest.strip("/")), f"pin {dest}", s)
    b.undo_what = f"pin {dest} (the previous file comes back, or the pinned one goes)"
    b.add(dest, data, mode)
    b.var("DEST", dest)
    b.var("SUM", digest)
    b.var("MODE", f"{mode:04o}")
    b.checks = r"""if [[ -e "$ROOT$DEST" ]]; then info "note $DEST exists ($(sha256sum "$ROOT$DEST" | cut -c1-16)...) and will be replaced"; fi
"""
    b.plan = ["install $DEST (root:root $MODE, sha256 $SUM)"]
    b.undo = r"""echo "Will: put back $DEST as it was before $TS (or remove it)."
confirm
if [[ -e "$STATE/pinned-$TS$DEST" ]]; then install -D -m "$MODE" "$STATE/pinned-$TS$DEST" "$ROOT$DEST"; else rm -f "$ROOT$DEST"; fi
echo "Undone."
"""
    b.apply = r"""if [[ -e "$ROOT$DEST" ]]; then install -D -m 0600 "$ROOT$DEST" "$STATE/pinned-$TS$DEST"; fi
install -D -m "$MODE" "$HERE/payload$DEST" "$ROOT$DEST"
chown root:root "$ROOT$DEST" 2>/dev/null || true
"""
    b.verify = r"""v "$DEST sha256 $SUM" test "$(sha256sum "$ROOT$DEST" | cut -d' ' -f1)" = "$SUM"
"""
    return b


def build_pin_claude(s: "config.Site", src: str) -> Bundle:
    """A new pinned Claude Code copy for Claude classes: <prefix>-claude/<version>/claude, link current. The site's
    [claude] betas are re-derived by hand afterwards (the script names the step); a snap or npm-script binary is
    refused (only a native build is pinned)."""
    from cli.core import CLAUDE_SH, claude_version_of
    real = os.path.realpath(src)
    with open(real, "rb") as f:
        head = f.read(2)
    if real.startswith("/snap/") or head == b"#!":
        raise OpError(f"{src} is a snap or npm-script binary, not copied: pin a native Claude Code build")
    # the candidate is never run as root (not here, not in the script): its version is the name of a native build
    cver = claude_version_of(real)
    if cver is None:
        raise OpError(f"{real} is not named by its version: name the native build's own file (.../versions/X.Y.Z)")
    b = Bundle("pin-claude", "pin-claude", s)
    b.undo_what = "pin-claude (the link points back at the previous version)"
    b.var("PREFIX", s.prefix)
    b.var("SRC", real)
    b.var("CVER", cver)
    b.var("DIR", f"/usr/local/lib/{s.prefix}-claude")
    b.checks = CLAUDE_SH + r"""if [[ -f "$SRC" && "$(claude_version "$SRC")" == "$CVER" ]]; then ok "claude $CVER ($SRC, not run)"; else bad "$SRC is no longer the file named $CVER"; fi
PREV="$(readlink "$ROOT$DIR/current" 2>/dev/null || true)"
"""
    b.plan = ["copy $SRC -> $DIR/$CVER/claude (root 0755), link current -> $CVER (was ${PREV:-none})",
              "then re-derive [claude] betas in the site config for $CVER and re-run install-class for each Claude class"]
    b.undo = r"""echo "Will: point $DIR/current back at the version recorded at $TS."
confirm
prev="$(cat "$STATE/pin-claude-$TS.prev" 2>/dev/null || true)"
if [[ -n "$prev" ]]; then ln -sfn "$prev" "$ROOT$DIR/current"; else rm -f "$ROOT$DIR/current"; fi
echo "Undone."
"""
    b.apply = r"""printf '%s\n' "$PREV" >"$STATE/pin-claude-$TS.prev"
mkdir -p "$ROOT$DIR/$CVER"
install -m 0755 "$SRC" "$ROOT$DIR/$CVER/claude"
ln -sfn "$CVER" "$ROOT$DIR/current"
chown -R root:root "$ROOT$DIR" 2>/dev/null || true
"""
    b.verify = r"""v "copied claude reports $CVER (run as uid 65534, not root)" claude_reports "$ROOT$DIR/$CVER/claude" "$CVER"
"""
    return b


# ---------------------------------------------------------------- close

def build_close(s: "config.Site", scan: dict, user_units: str) -> Bundle:
    """scan: install/stage8.py scan() as the operator saw it at build time; the script runs the scan again as root."""
    from install import stage8
    blockers = scan.get("blockers", [])
    if blockers:
        raise OpError("the close is blocked:\n" + "\n".join(f"  {b['kind']} {b['unit']}: {b['why']}" for b in blockers))
    removable = []
    for r in scan.get("removable", []):
        unit = r["unit"]
        if not re.fullmatch(r"[A-Za-z0-9@._:-]{1,128}", unit):
            continue
        path = f"/etc/systemd/system/{unit}" if r.get("scope") == "system" else f"{user_units}/{unit}"
        removable.append(path)
    b = Bundle("close", "close", s)
    b.undo_what = "close (the guard back to allow-all, the old unit files back)"
    b.var("PREFIX", s.prefix)
    b.var("ETC", s.etc)
    b.var("PY", s.python)
    b.var("FW_LINK", s.fw_lib)
    b.var("USER_UNITS", user_units)
    b.var("POLICY_JSON", json.dumps({"mode": "enforce", "allow": stage8.default_allow()}, indent=1))
    b.array("REMOVE", removable)
    b.checks = r"""SITE_PY=(env "ITEM17_SITE=$ROOT$ETC/site.toml" "$PY" -I)
scan_args=(scan --root "${ROOT:-/}")
if [[ -n "${SIM_ENABLED_JSON:-}" ]]; then scan_args+=(--enabled-json "$SIM_ENABLED_JSON"); fi
if [[ -n "${SIM_SYSTEM_JSON:-}" ]]; then scan_args+=(--system-json "$SIM_SYSTEM_JSON"); fi
if "${SITE_PY[@]}" "$ROOT$FW_LINK/install/stage8.py" "${scan_args[@]}" | sed 's/^/    /'; then ok "close scan: no blocker"; else bad "close scan found blockers (above)"; fi
if [[ -e "$ROOT$ETC/stage8-closed" ]]; then bad "already closed ($ETC/stage8-closed exists)"; fi
"""
    b.plan = [
        "write $ETC/secret-guard.json (mode enforce; the allow list from the site's migrate records)",
        "write the close marker $ETC/stage8-closed (after it a missing policy is a refusal, never an open guard)",
        "remove the disabled old unit files (copies kept in $STATE/close-$TS/): ${REMOVE[*]:-none}",
        "the nightly check reads the marker and alerts on any operator unit outside [operator] allowed_user_units",
    ]
    b.undo = r"""echo "Will: remove $ETC/stage8-closed and $ETC/secret-guard.json (the guard allows every caller again),"
echo "      put back the old unit files from $STATE/close-$TS/."
confirm
rm -f "$ROOT$ETC/stage8-closed" "$ROOT$ETC/secret-guard.json"
for f in "${REMOVE[@]}"; do
	if [[ -e "$STATE/close-$TS$f" ]]; then install -D -m 0644 "$STATE/close-$TS$f" "$ROOT$f"; fi
done
echo "Undone: the guard is open again; old unit files are back (still disabled)."
"""
    b.apply = r"""printf '%s\n' "$POLICY_JSON" >"$ROOT$ETC/secret-guard.json.new"
chmod 0644 "$ROOT$ETC/secret-guard.json.new"
mv "$ROOT$ETC/secret-guard.json.new" "$ROOT$ETC/secret-guard.json"
printf '# closed %s by item17 close: a missing secret-guard policy is now a refusal\n' "$TS" >"$ROOT$ETC/stage8-closed"
chmod 0644 "$ROOT$ETC/stage8-closed"
for f in "${REMOVE[@]}"; do
	if [[ -e "$ROOT$f" ]]; then install -D -m 0600 "$ROOT$f" "$STATE/close-$TS$f"; rm -f "$ROOT$f"; info "removed $f"; fi
done
"""
    b.verify = r"""v "policy in enforce mode" grep -q '"enforce"' "$ROOT$ETC/secret-guard.json"
v "close marker" test -s "$ROOT$ETC/stage8-closed"
for f in "${REMOVE[@]}"; do v "$f removed" test ! -e "$ROOT$f"; done
"""
    return b


# ---------------------------------------------------------------- egress-lock

REFUSED_SLICES = ("app.slice", "session.slice", "background.slice", "init.scope")

# the hardening both egress units share (root, nft and the operator's own bus only)
_EGRESS_HARDENING = """RestrictAddressFamilies=AF_UNIX AF_NETLINK
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETUID CAP_SETGID
NoNewPrivileges=yes
ProtectSystem=strict
# /run/user/<uid>/bus must stay reachable (the slices are started over the operator's own bus), so ProtectHome is
# not used
InaccessiblePaths=-/home -/root
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
"""


def egress(s: "config.Site", uid: int):
    from install.egress import operator_egress
    return operator_egress.Egress(s.prefix, s.operator, uid, s=s)


def egress_table(s: "config.Site", uid: int | None = None) -> str:
    return egress(s, uid).table


def egress_units(s: "config.Site", uid: int) -> dict[str, str]:
    """The loader and the 15-minute verify (install/egress/operator_egress.py); the table itself is rendered by the
    loader at each start, so its cgroup paths are the live ones."""
    e = egress(s, uid)
    p, op, title = s.prefix, s.operator, s.prefix[:1].upper() + s.prefix[1:]
    mgr = f"user@{uid}.service"
    load_args = " --recover-docker" if s.v("egress", "docker") else ""
    wants = f"Wants={mgr}\n" if load_args else ""
    py = f"{s.python} -I {s.fw_lib}/install/egress/operator_egress.py"
    loader = f"""# item17 egress-lock: loads the nft table {e.table} (install/egress/operator_egress.py load): uid {op} may not
# open network sockets from its user manager's app.slice, session.slice, background.slice or init.scope; the
# interactive session's scopes are not matched. The rule resolves cgroup ids at load, so it is tied to the operator's
# manager: started with it (WantedBy), restarted with it (PartOf), after it (After). It first starts the three slices
# in the operator's manager (as the operator, over its own bus), then loads the table in one nft transaction and reads
# it back. A failure fails the unit, which alerts through {p}-notify-fail@. ExecStop deletes the table.
[Unit]
Description={title} egress rule for {op}'s user manager (nft table {e.table})
After={mgr} {p}-alert.service nftables.service
{wants}PartOf={mgr}
OnFailure={p}-notify-fail@%n.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={py} load{load_args}
ExecStop={py} delete
TimeoutStartSec=120
RuntimeDirectory={e.name}
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
{_EGRESS_HARDENING}Environment=PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1

[Install]
WantedBy={mgr}
"""
    verify_svc = f"""# item17 egress-lock verify: every 15 minutes, reads the nft table {e.table} back and compares all of it (chains,
# hook, policy, rules, verdicts) with the rendered table, and its five cgroup matches with the live cgroups (a slice
# stopped and started again inside one manager lifetime gets a new id, which the loaded rule no longer matches: fail
# open). On a difference or a missing table it reloads the table and sends ONE
# counts-only alert. It writes {e.status}, which the nightly check reads.
[Unit]
Description={title} egress rule for {op}: verify the cgroup ids, reload on a difference
After={e.loader} {p}-alert.service
OnFailure={p}-notify-fail@%n.service

[Service]
Type=oneshot
ExecStart={py} verify
TimeoutStartSec=120
RuntimeDirectory={e.name}
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
{_EGRESS_HARDENING}Nice=10
Environment=PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
"""
    verify_timer = f"""# item17 egress-lock: the id check every 15 minutes.
[Unit]
Description={title} egress rule for {op}: id check every 15 minutes

[Timer]
OnCalendar=*-*-* *:00/15:30
AccuracySec=30s
Persistent=false

[Install]
WantedBy=timers.target
"""
    return {
        f"/etc/systemd/system/{e.loader}": loader,
        f"/etc/systemd/system/{e.name}-verify.service": verify_svc,
        f"/etc/systemd/system/{e.name}-verify.timer": verify_timer,
    }


def build_egress_lock(s: "config.Site", uid: int) -> Bundle:
    p = s.prefix
    b = Bundle("egress-lock", "egress-lock", s)
    b.undo_what = "egress-lock (the nft table deleted, its units removed)"
    files = egress_units(s, uid)
    for path, text in files.items():
        b.add(path, text)
    b.var("PREFIX", p)
    b.var("OPERATOR", s.operator)
    b.var("OP_UID", uid)
    e = egress(s, uid)
    b.var("TABLE", e.table)
    b.var("TABLE_TEXT", e.base().render())
    b.array("DELETE_TABLE", [s.python, "-IB", f"{s.fw_lib}/install/egress/operator_egress.py", "delete"])
    from install.egress import operator_egress
    b.array("START_SLICES", operator_egress.start_slices_cmd(e))
    b.array("UNITS", [e.loader, f"{e.name}-verify.timer"])
    b.array("FILES", sorted(files))
    n = paths.table(s)
    b.array("DOCKER_FILES", [n["DOCKER_UNIT_FILE"], n["DOCKER_SLICE_FILE"]])
    b.array("REFUSED", list(REFUSED_SLICES))
    b.checks = r"""MGR="user.slice/user-$OP_UID.slice/user@$OP_UID.service"
verdict() { # cgroup path -> refused | allowed
	local cg="${1#/}" sl
	for sl in "${REFUSED[@]}"; do
		if [[ "$cg" == "$MGR/$sl" || "$cg" == "$MGR/$sl/"* ]]; then echo refused; return; fi
	done
	echo allowed
}
cg_of() { awk -F: '$1 == "0" {print $3}' "/proc/$1/cgroup" 2>/dev/null || true; }
info "live processes of $OPERATOR and their verdict under the lock:"
if [[ "$SIMULATE" == 1 ]]; then
	PROCS="${SIM_PROCS:-}"
	SELF_CG="${SIM_SELF_CGROUP:-/user.slice/user-$OP_UID.slice/session-1.scope}"
else
	PROCS="$(ps -u "$OPERATOR" -o pid=,comm= 2>/dev/null | while read -r pid comm; do printf '%s %s %s\n' "$pid" "$comm" "$(cg_of "$pid")"; done)"
	SELF_CG="$(cg_of "${SUDO_PID:-$PPID}")"
	[[ -n "$SELF_CG" ]] || SELF_CG="$(cg_of $$)"
fi
n_ref=0
while read -r pid comm cg; do
	[[ -n "${pid:-}" ]] || continue
	vd="$(verdict "$cg")"
	[[ "$vd" == refused ]] && n_ref=$((n_ref + 1))
	info "  $vd  $pid $comm $cg"
done <<<"$PROCS"
info "($n_ref live process(es) of $OPERATOR would be refused network access)"
if [[ "$(verdict "$SELF_CG")" == refused ]]; then
	bad "this command runs in $SELF_CG, which the lock refuses: run it from a login session or a tmux scope"
else
	ok "this command runs in an allowed cgroup ($SELF_CG)"
fi
# nft resolves each `socket cgroupv2` path when it parses the table (also under -c), so the three slices must exist
# first: start them in the operator's manager as the loader does (empty slices; starting one that runs is a no-op)
if [[ "$SIMULATE" == 1 ]]; then
	echo "    SIM (not run): ${START_SLICES[*]}"
	echo "    SIM (not run): nft -c -f - (the table the loader renders)"
else
	check "the operator's slices started (its user manager must be running)" "${START_SLICES[@]}"
	check "nft accepts the table (nft -c)" nft -c -f - <<<"$TABLE_TEXT"
fi
"""
    b.plan = [
        "install ${FILES[*]}",
        "enable --now ${UNITS[*]}: table inet $TABLE refuses network sockets from $OPERATOR's ${REFUSED[*]}",
        "(desktop terminals and IDEs run in app.slice and are refused by design; logins and tmux scopes are not)",
    ]
    b.undo = r"""echo "Will: stop and disable ${UNITS[*]}, delete nft table inet $TABLE, remove ${FILES[*]}."
confirm
exec 9<"$ROOT/usr/local/lib"
flock -xn 9 || die "another Docker transaction is running"
for f in "${DOCKER_FILES[@]}"; do
	[[ ! -e "$ROOT$f" && ! -L "$ROOT$f" ]] || die "undo Docker before removing the egress lock"
done
root_cmd env -u ITEM17_SITE "${DELETE_TABLE[@]}"
root_cmd systemctl stop "${UNITS[1]}" "${UNITS[1]%.timer}.service" || true
root_cmd systemctl disable --now "${UNITS[@]}" || true
root_cmd env -u ITEM17_SITE "${DELETE_TABLE[@]}"
for f in "${FILES[@]}"; do rm -f "$ROOT$f"; done
root_cmd systemctl daemon-reload
echo "Undone: no egress lock."
"""
    b.apply = r"""while read -r _sum path; do install -D -m 0644 "$HERE/payload$path" "$ROOT$path"; done <"$HERE/SHA256SUMS"
root_cmd systemctl daemon-reload
root_cmd systemctl enable --now "${UNITS[@]}"
"""
    b.verify = r"""v "table inet $TABLE loaded" root_cmd nft list table inet "$TABLE"
for u in "${UNITS[@]}"; do v "$u active" root_cmd systemctl is-active --quiet "$u"; done
"""
    return b


# ---------------------------------------------------------------- docker-install

def build_docker_install(s: "config.Site", uid: int, static: str, extras: str) -> Bundle:
    from install import docker_provision, operator_docker as docker, render

    if not s.v("egress", "docker"):
        raise OpError("docker-install needs [egress] docker = true and a proxy")
    if any(not re.fullmatch(r"[0-9a-fA-F]{64}", digest) for digest in (static, extras)):
        raise OpError(f"supply independently verified SHA-256 digests for both Docker {docker.VERSION} archives")
    n = paths.table(s)
    b = Bundle("docker-install", "rootless Docker install", s)
    b.rollback_on_failure = True
    b.undo_what = "rootless Docker (keep Docker data, restore the egress lock without the Docker slice)"
    rendered = render.render(s)
    unit_files = [n["DOCKER_SLICE_FILE"], n["DOCKER_UNIT_FILE"]]
    for path in unit_files:
        b.add(path, rendered[f"docker/{os.path.basename(path)}"])
    daemon = n["DOCKER_ETC"] + "/daemon.json"
    b.add(daemon, json.dumps({"bip": docker.BRIDGE_CIDR, "userland-proxy": False,
                              "data-root": n["DOCKER_DATA"]}, indent=2) + "\n")
    for key in ("DOCKER_LIB", "DOCKER_ETC", "DOCKER_DATA", "DOCKER_UNIT", "DOCKER_SLICE", "EGRESS_LOADER"):
        b.var(key, n[key])
    b.var("PY", s.python)
    b.var("SITE_FILE", f"{s.etc}/site.toml")
    b.var("PROVISION", f"{s.fw_lib}/install/docker_provision.py")
    b.var("SIM_PROVISION_FALLBACK", os.path.abspath(docker_provision.__file__))
    b.var("EGRESS", f"{s.fw_lib}/install/egress/operator_egress.py")
    b.var("OPERATOR", s.operator)
    b.var("OP_UID", uid)
    b.var("PREFIX", s.prefix)
    b.var("PROXY", s.v("egress", "proxy"))
    b.var("ALLOW_DNS", int(s.v("egress", "allow_dns")))
    b.var("DNS_ADDRESS", s.v("egress", "dns_address"))
    b.var("ARCHIVE_URL", s.v("egress", "docker_archive_url"))
    b.var("STATIC_PIN", static.lower())
    b.var("EXTRAS_PIN", extras.lower())
    b.array("FILES", [daemon, *unit_files])
    b.checks = _DOCKER_CHECKS
    b.plan = [
        f"verify both pinned Docker {docker.VERSION} archives, then install under $DOCKER_LIB",
        "install daemon settings and the pinned system unit and slice; keep Docker data at $DOCKER_DATA",
        "reload the egress table with proxy $PROXY, then enable and start $DOCKER_UNIT",
    ]
    b.apply = _DOCKER_APPLY
    b.verify = _DOCKER_TEST
    b.undo_prelude = _DOCKER_TX
    b.undo = _DOCKER_UNDO
    return b


_DOCKER_TX = r'''TX="$STATE/docker-$TS"
if [[ "$SIMULATE" == 1 ]]; then
	PROVISION="$ROOT$PROVISION"
	[[ -f "$PROVISION" ]] || PROVISION="$SIM_PROVISION_FALLBACK"
fi
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset ITEM17_SITE
'''

_DOCKER_CHECKS = _DOCKER_TX + r'''command -v "$PY" >/dev/null || die "missing interpreter: $PY"
if [[ "$SIMULATE" != 1 ]]; then
	[[ -n "$ARCHIVE_URL" ]] || die "set [egress] docker_archive_url in site.toml"
	check "the egress lock is already active" systemctl is-active --quiet "$EGRESS_LOADER"
else
	[[ -n "${SIM_DOCKER_ARCHIVES:-}" ]] || die "simulation needs SIM_DOCKER_ARCHIVES (no downloads in simulation)"
	check "the egress lock is installed" test -f "$ROOT/etc/systemd/system/$EGRESS_LOADER"
fi
"$PY" -IB "$PROVISION" checks "${ROOT:-/}" "$ROOT$SITE_FILE" "$OPERATOR" "$OP_UID" "$PREFIX" "$PROXY" "$ALLOW_DNS" "$DNS_ADDRESS" "$ARCHIVE_URL" "$SIMULATE"
exec 9<"$ROOT/usr/local/lib"
flock -xn 9 || die "another Docker transaction is running"
if [[ -e "$TX" || -L "$TX" || -e "$UNDO" || -L "$UNDO" ]]; then die "Docker transaction already exists"; fi
'''

_DOCKER_APPLY = r'''"$PY" -IB "$PROVISION" checks "${ROOT:-/}" "$ROOT$SITE_FILE" "$OPERATOR" "$OP_UID" "$PREFIX" "$PROXY" "$ALLOW_DNS" "$DNS_ADDRESS" "$ARCHIVE_URL" "$SIMULATE"
mkdir -m 0700 "$TX"
archive_args=()
if [[ "$SIMULATE" == 1 ]]; then archive_args=(--archives-dir "$SIM_DOCKER_ARCHIVES"); fi
"$PY" -IB "$PROVISION" prepare "$TX" "$STATIC_PIN" "$EXTRAS_PIN" "$ARCHIVE_URL" "${archive_args[@]}"
"$PY" -IB "$PROVISION" manifest "$TX/staged-dist" >"$TX/distribution"
mv -T "$TX/staged-dist" "$ROOT$DOCKER_LIB"
: >"$TX/dist"
mkdir -m 0755 "$ROOT$DOCKER_ETC"
: >"$TX/config"
if [[ ! -d "$ROOT$DOCKER_DATA" ]]; then
	mkdir -m 0700 "$ROOT$DOCKER_DATA"
	: >"$TX/data"
	chown "$OPERATOR:$OPERATOR" "$ROOT$DOCKER_DATA" 2>/dev/null || [[ "$SIMULATE" == 1 ]]
fi
: >"$TX/files"
for f in "${FILES[@]}"; do install -m 0644 "$HERE/payload$f" "$ROOT$f"; done
root_cmd systemctl daemon-reload
root_cmd "$PY" -IB "$EGRESS" load
root_cmd "$PY" -IB "$EGRESS" require-docker
: >"$TX/start"
root_cmd systemctl enable --now "$DOCKER_UNIT"
'''

_DOCKER_TEST = r'''opts=()
if [[ "$SIMULATE" == 1 ]]; then opts+=(--no-exec); fi
v "pinned Docker, RootlessKit and launcher" "$PY" -IB "$PROVISION" test "$ROOT$DOCKER_LIB/bin" "${opts[@]}"
for f in "${FILES[@]}"; do v "$f installed" cmp -s "$HERE/payload$f" "$ROOT$f"; done
v "Docker slice egress restriction" root_cmd "$PY" -IB "$EGRESS" require-docker
v "rootless Docker active" root_cmd systemctl is-active --quiet "$DOCKER_UNIT"
'''

_DOCKER_UNDO = r'''echo "Will: remove this Docker install, keep its data, and reload the egress lock."
confirm
if [[ "${ITEM17_ROLLBACK:-}" != 1 ]]; then
	exec 9<"$ROOT/usr/local/lib"
	flock -xn 9 || die "another Docker transaction is running"
fi
[[ -d "$TX" && ! -L "$TX" ]] || exit 0
if [[ -f "$TX/dist" && "${ITEM17_ROLLBACK:-}" != 1 ]]; then
	manifest=$("$PY" -IB "$PROVISION" manifest "$ROOT$DOCKER_LIB") || die "Docker distribution changed; refusing undo"
	[[ "$manifest" == "$(<"$TX/distribution")" ]] || die "Docker distribution changed; refusing undo"
fi
if [[ -f "$TX/start" ]]; then root_cmd systemctl disable --now "$DOCKER_UNIT"; fi
if [[ -f "$TX/files" ]]; then
	for f in "${FILES[@]}"; do rm -f -- "$ROOT$f"; done
	root_cmd systemctl daemon-reload
	root_cmd systemctl stop "$DOCKER_SLICE"
	root_cmd "$PY" -IB "$EGRESS" load
fi
if [[ -f "$TX/dist" ]]; then rm -rf --one-file-system -- "$ROOT$DOCKER_LIB"; fi
if [[ -f "$TX/config" ]]; then rmdir -- "$ROOT$DOCKER_ETC" || true; fi
if [[ -f "$TX/data" ]]; then rmdir -- "$ROOT$DOCKER_DATA" 2>/dev/null || true; fi
rm -rf --one-file-system -- "$TX"
'''


# ---------------------------------------------------------------- undo

def undo_list(s: "config.Site", root: str = "/") -> list[tuple[str, str]]:
    d = os.path.join(root, state_dir(s).lstrip("/"))
    out = []
    try:
        names = sorted(os.listdir(d), key=lambda n: (n.rsplit("-", 1)[-1], n))
    except FileNotFoundError:
        return out
    except PermissionError:
        # the state directory is root's (0700): an empty answer here would read as "nothing to undo"
        raise OpError(f"{d} is readable only by root: sudo item17 undo list --site <site.toml>") from None
    for n in names:
        if not (n.startswith("undo-") and n.endswith(".sh")):
            continue
        what = ""
        try:
            with open(os.path.join(d, n), encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("# item17-undo:"):
                        what = line.split(":", 1)[1].strip()
                        break
                    if line.startswith("# undo") or line.startswith("# Undo"):
                        what = line[1:].strip()
                        break
        except PermissionError:
            what = "(not readable without root)"
        try:
            with open(os.path.join(d, n[:-3] + ".applied"), encoding="utf-8") as f:
                what += f" [APPLIED {f.read().strip()}]"
        except FileNotFoundError:
            pass
        except PermissionError:
            pass
        out.append((n[:-3], what))
    return out
