"""item17 install-core, upgrade, uninstall.

install-core installs the framework's own services for a site: service users, the /srv layout, the framework tree
(versioned: <FW_LIB> is a link to <prefix>-fw.d/<version>), agentgateway, the rendered units/nft/sysusers/tmpfiles,
the site config and <FW_LIB>/SITE, the alert path (journal or telegram sender), the mint key, the chain probe, the nft
negative test as a hard sign-off. The framework tree is the source's tracked files (fw_files), never the working
folder. Each run records, as it goes, what it created and what it replaced (with a copy) in
<state>/install-core-<TS>.files, and its undo reverses exactly that run; the runs' lines join
<state>/install-core.files, from which `uninstall` removes exactly what install-core made (never a glob, never an
account or folder that existed before) and `uninstall --purge` also the state, after a printed list and y/N.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess

from cli.script import Bundle, q, state_dir, words
from cli import preflight
from common import config

AGW_VERSION = "v1.7.0"
FW_TREE_EXCLUDES = ("./vendor", "./.git", "__pycache__", "./build", "./out", "./SITE", "*.pyc")


def core_units(s: "config.Site") -> list[str]:
    p = s.prefix
    return [f"{p}-nft.service", f"{p}-mint.service", f"{p}-agw.service", f"{p}-adapt.socket", f"{p}-adapt.service",
            f"{p}-fetch.service",
            f"{p}-gate.service", f"{p}-alert.service", f"{p}-agw-negtest.timer", f"{p}-jread.socket",
            f"{p}-check.timer"]


def service_users(s: "config.Site") -> list[str]:
    p = s.prefix
    users = [f"{p}-mint", f"{p}-gate", f"{p}-agw", f"{p}-adapt", f"{p}-alert", f"{p}-jread"]
    if s.v("scripts", "enabled"):
        users += [f"{p}-scripts", f"{p}-run-plan"]
    return users


def _git_checkout(src: str) -> bool:
    """src is the top of its own git checkout (not a folder inside some other repository)."""
    try:
        r = subprocess.run(["git", "-C", src, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                           timeout=10)
    except OSError:
        return False
    return r.returncode == 0 and os.path.realpath(r.stdout.strip()) == os.path.realpath(src)


def _fw_wanted(rel: str) -> bool:
    parts = rel.split("/")
    return not (parts[0] in ("vendor", "build", "out", "SITE") or ".git" in parts or "__pycache__" in parts
                or rel.endswith(".pyc"))


def fw_files(src: str) -> list[str]:
    """The framework files install-core and upgrade copy, relative to src, sorted. A git checkout gives its tracked
    files only: an untracked .env, host list or key file beside them is never published (the copy is made readable to
    every job user). A release tree without git gives every file others may already read; a private (o-r) file is
    left out."""
    out = []
    if os.path.lexists(os.path.join(src, ".git")) and not _git_checkout(src):
        # never fall back to the folder (untracked files) when git cannot answer, for example root on the operator's
        # checkout (git's safe.directory refusal); never override that refusal either (root would run its config)
        raise OSError(f"cannot list the tracked files of {src}: run item17 as the checkout's owner, or from a release tree")
    if _git_checkout(src):
        r = subprocess.run(["git", "-C", src, "ls-files", "-z", "--cached"], capture_output=True, timeout=30,
                           check=True)
        for rel in sorted(set(r.stdout.decode("utf-8", "surrogateescape").split("\0"))):
            full = os.path.join(src, rel)
            if rel and _fw_wanted(rel) and (os.path.islink(full) or os.path.isfile(full)):
                out.append(rel)
        return out
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted(d for d in dirnames if d not in ("vendor", ".git", "__pycache__", "build", "out"))
        for n in sorted(filenames):
            full = os.path.join(dirpath, n)
            rel = os.path.relpath(full, src)
            if not _fw_wanted(rel):
                continue
            st = os.lstat(full)
            if os.path.islink(full) or (os.path.isfile(full) and st.st_mode & 0o004):
                out.append(rel)
    return sorted(out)


def fw_version(src: str) -> str:
    """The version folder name for a framework tree: the git commit when there is one, else a hash of the files
    install-core copies (fw_files)."""
    if _git_checkout(src):
        try:
            r = subprocess.run(["git", "-C", src, "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True,
                               timeout=10)
            if r.returncode == 0 and re.fullmatch(r"[0-9a-f]{12}", r.stdout.strip()):
                dirty = subprocess.run(["git", "-C", src, "status", "--porcelain", "--untracked-files=no"],
                                       capture_output=True, text=True, timeout=10).stdout.strip()
                return r.stdout.strip() + ("-dirty" if dirty else "")
        except OSError:
            pass
    h = hashlib.sha256()
    for rel in fw_files(src):
        p = os.path.join(src, rel)
        h.update(rel.encode())
        if os.path.islink(p):
            h.update(b"->" + os.readlink(p).encode())
        else:
            with open(p, "rb") as f:
                h.update(f.read())
    return "tree-" + h.hexdigest()[:12]


# the shell lines that copy the framework's file list (FW_FILES, relative to SRC) into a new version folder
FW_COPY_SH = r"""	(cd "$SRC" && printf '%s\0' "${FW_FILES[@]}" | tar --null --no-recursion -T - -cf -) | tar -C "$ROOT$FW_DIR.new" -xf -
"""


# The install record. Each install-core run writes its own record as it goes (so its undo also covers a run that
# stopped half way) and keeps a copy of every file it replaces; at the end its lines join the cumulative record that
# uninstall reads. Run record lines: "first" (this run was the first install), "new <path>" (a file or link it
# created), "old <path>" (one it replaced; the copy is under <state>/install-core-<TS>.before), "tree <path>/" (a
# folder tree it created whole), "dir <path>/" (a folder it created), "user <name>" (an account it created),
# "group <name>" (one of the operator's groups it created: pub-<operator>, q-<operator>).
# Cumulative lines: "file <path>", "tree <path>/", "dir <path>/", "user <name>", "group <name>".
# group helpers for the apply, the undo and uninstall: install-core's apply records only the operator's groups it creates
# (#19), so it needs them too (#32)
GROUP_SH = r"""group_line() { # group_line <name>: its /etc/group line; under SIMULATE=1 from $ROOT/etc/group, otherwise getent
	if [[ "$SIMULATE" == 1 ]]; then grep "^$1:" "$ROOT/etc/group" 2>/dev/null; else getent group "$1"; fi
}
group_exists() { group_line "$1" >/dev/null; }
"""

RECORD_SH = GROUP_SH + r"""recorded_ok() { # a recorded file must be one of the framework's own paths (a damaged record never reaches others)
	case "$1" in
	*/../* | */.. | /usr/local/lib/"$PREFIX"-fw-install | /usr/local/lib/"$PREFIX"-fw-install/*) return 1 ;;
	"$ETC"/* | /etc/systemd/system/"$PREFIX"-* | /etc/sysusers.d/"$PREFIX"-* | /etc/tmpfiles.d/"$PREFIX"-* | /usr/local/lib/"$PREFIX"-* | /etc/polkit-1/rules.d/50-"$PREFIX"-heal.rules) return 0 ;;
	/etc/systemd/system/nftables.service.d/50-"$PREFIX".conf) return 0 ;;
	*) return 1 ;;
	esac
}
tree_ok() { # a tree removed whole: a framework version folder or a pinned Claude version, nothing else
	case "$1" in
	*/../* | */..) return 1 ;;
	"$FW_LINK".d/?*/ | /usr/local/lib/"$PREFIX"-claude/?*/) return 0 ;;
	*) return 1 ;;
	esac
}
dir_ok() { # a folder install-core created; removed only when empty
	case "$1" in
	/srv/ | /srv/pub/ | /srv/queue/ | /srv/pub/?*/ | /srv/queue/?*/) [[ "$1" != */../* ]] ;;
	"$ETC"/ | /etc/sysusers.d/ | /etc/tmpfiles.d/ | /etc/systemd/system/nftables.service.d/) return 0 ;;   # recorded as created by this run, removed only empty
	*) recorded_ok "${1%/}" ;;
	esac
}
user_ok() { local u; for u in "${SERVICE_USERS[@]}" "$PROBE_USER"; do [[ "$1" == "$u" ]] && return 0; done; return 1; }
remove_dirs() { # remove_dirs <record> <kind>: the recorded folders of that kind, deepest first, each only if empty
	local path
	while IFS= read -r path; do
		[[ -n "$path" ]] || continue
		if ! dir_ok "$path"; then echo "    skipped $path (not a folder install-core makes)"; continue; fi
		[[ -d "$ROOT$path" ]] || continue
		rmdir -- "$ROOT$path" 2>/dev/null || echo "    left $path (not empty)"
	done < <(awk -v k="$2" '$1 == k {print substr($0, length(k) + 2)}' "$1" | sort -r)
}
recorded_users() { awk '$1 == "user" {print $2}' "$1"; }
REMOVED_GROUPS=()
remove_groups() { # remove_groups <record>: the operator's groups the record says install-core created, once their
	# folder is gone and nobody but the operator is a member (another member may share files through it)
	local g d members
	REMOVED_GROUPS=()
	while IFS= read -r g; do
		case "$g" in
		"pub-$OPERATOR") d="/srv/pub/$OPERATOR" ;;
		"q-$OPERATOR") d="/srv/queue/$OPERATOR" ;;
		*) echo "    skipped group $g (not one of the operator's groups)"; continue ;;
		esac
		if [[ -e "$ROOT$d" ]]; then echo "    left group $g ($d is still there)"; continue; fi
		members="$(group_line "$g" | cut -d: -f4 || true)"
		if [[ -n "$members" && "$members" != "$OPERATOR" ]]; then echo "    left group $g (members: $members)"; continue; fi
		root_cmd groupdel "$g" 2>/dev/null || true
		REMOVED_GROUPS+=("$g")
	done < <(awk '$1 == "group" {print $2}' "$1" | sort -u)
}
"""

APPLY_RECORD_SH = GROUP_SH + r"""RECORD="$STATE/install-core.files"
RUNREC="$STATE/install-core-$TS.files"
BEFORE="$STATE/install-core-$TS.before"
FIRST=1
if [[ -f "$RECORD" ]]; then FIRST=0; fi
: >"$RUNREC"
chmod 0600 "$RUNREC"
rec() { printf '%s\n' "$*" >>"$RUNREC"; }
if ((FIRST == 1)); then rec first; fi
mkdirs_rec() { # mkdirs_rec <dir>: mkdir -p, recording each folder this run creates
	local d="$1" m
	local missing=()
	while [[ -n "$d" && "$d" != / && ! -e "$ROOT$d" && ! -L "$ROOT$d" ]]; do missing=("$d" "${missing[@]}"); d="$(dirname "$d")"; done
	for m in "${missing[@]}"; do mkdir "$ROOT$m"; rec "dir $m/"; done
}
before_write() { # before_write <path>: record that this run creates <path>, or keep a copy of the one it replaces
	local path="$1"
	if grep -qxF -e "new $path" -e "old $path" "$RUNREC"; then return 0; fi
	if [[ -e "$ROOT$path" || -L "$ROOT$path" ]]; then
		mkdir -p "$BEFORE$(dirname "$path")"
		cp -a -- "$ROOT$path" "$BEFORE$path"
		rec "old $path"
	else
		mkdirs_rec "$(dirname "$path")"
		rec "new $path"
	fi
}
publish_record() { # this run's lines join the cumulative record that uninstall reads
	{
		if [[ -f "$RECORD" ]]; then cat "$RECORD"; fi
		awk '{k = $1; p = substr($0, length(k) + 2)} k == "new" || k == "old" {print "file " p} k == "tree" || k == "dir" || k == "user" || k == "group" {print k " " p}' "$RUNREC"
	} | sort -u >"$RECORD.tmp"
	mv "$RECORD.tmp" "$RECORD"
	chmod 0600 "$RECORD"
}
"""


def _rendered(s: "config.Site") -> dict[str, str]:
    from install import render
    out = {}
    for rel, text in render.render(s).items():
        dest = render.installed_path(rel, s)
        if not dest:
            continue
        out[dest] = text
    return out


def client_stamp_b64(s: "config.Site") -> str:
    """The job client's stamp (install/client_stamp.py) for site s, base64 so it rides in one shell variable."""
    import base64
    from install import client_stamp
    return base64.b64encode(client_stamp.render(s).encode()).decode()


def site_files_b64(s: "config.Site") -> dict[str, str]:
    """Bundle variable -> base64 of a file the install writes into the framework tree for site s: the job client's
    site module (install/client_stamp.py site_gw) and the Claude job settings with the site's deny rules
    (install/claude_settings.py)."""
    import base64
    from install import claude_settings, client_stamp

    def b64(text: str) -> str:
        return base64.b64encode(text.encode()).decode()

    return {"SITE_GW_B64": b64(client_stamp.site_gw(s)),
            "JOB_SETTINGS_B64": b64(claude_settings.render(s)),
            "JOB_SETTINGS_EDIT_B64": b64(claude_settings.render(s, edit=True)),
            "JOB_SETTINGS_AGENT_B64": b64(claude_settings.render(s, agent=True))}


# the shell lines that write them, after the stamp (install-core and upgrade)
SITE_FILES_SH = r"""	printf '%s' "$SITE_GW_B64" | base64 -d >"$ROOT$FW_DIR.new/client/item17_client/site_gw.py"
	printf '%s' "$JOB_SETTINGS_B64" | base64 -d >"$ROOT$FW_DIR.new/install/claude/job-settings.json"
	printf '%s' "$JOB_SETTINGS_EDIT_B64" | base64 -d >"$ROOT$FW_DIR.new/install/claude/job-settings-edit.json"
	printf '%s' "$JOB_SETTINGS_AGENT_B64" | base64 -d >"$ROOT$FW_DIR.new/install/claude/job-settings-agent.json"
"""


def alert_json(s: "config.Site") -> str:
    host = s.v("operator", "host_label")
    if s.v("alert", "sender") == "journal":
        return json.dumps({"sender": "journal", "host": host}) + "\n"
    tg = s.v("alert", "telegram")
    # the same bytes install-core wrote: printf '{"chat_id": "%s", "topic": %d, "host": "%s"}\n'; per-kind topics,
    # when the site names any, are appended as one more key
    line = '{"chat_id": "%s", "topic": %d, "host": "%s"' % (tg["chat_id"], int(tg.get("topic", 0)), host)
    if tg.get("topics"):
        line += ', "topics": ' + json.dumps(tg["topics"], sort_keys=True)
    return line + "}\n"


def probe_files(s: "config.Site", fw_src: str) -> dict[str, str]:
    """The chain probe class's files (telegram sender only; the journal sender's probe hop is not built yet)."""
    if s.v("alert", "sender") != "telegram":
        return {}
    from install import probe_class
    tg = (s.v("probe", "telegram") or {}) or s.v("alert", "telegram")
    with open(os.path.join(fw_src, "install", "jobs", "gw-probe.toml.in"), encoding="utf-8") as f:
        text = probe_class.render(f.read(), str(tg["chat_id"]), str(int(tg.get("topic", 0))))
    return probe_class.files(text)


# Claude Code for the Claude classes: a candidate binary is never executed as root. Its version is the name a native
# build carries (.../versions/X.Y.Z); after the y/N and the copy, the copy's own --version is read as uid 65534 with no
# privileges (never as root) and must agree.
CLAUDE_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
CLAUDE_SH = r"""claude_version() { local v; v="$(basename -- "$1")"; [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && printf '%s\n' "$v"; }
# shellcheck disable=SC2317 # called from the verify step through v
claude_reports() { # claude_reports <copied binary> <version>
	if [[ "$SIMULATE" == 1 ]]; then echo "    SIM (not run): $1 --version as uid 65534"; return 0; fi
	local got
	got="$(timeout 30 setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- \
		env -i PATH=/usr/bin:/bin HOME=/nonexistent "$1" --version 2>/dev/null | awk '{print $1}')" || return 1
	[[ "$got" == "$2" ]]
}
"""


def claude_version_of(path: str) -> str | None:
    """The version a native Claude Code build is named by (its file name), read without running it."""
    v = os.path.basename(os.path.realpath(path))
    return v if CLAUDE_SEMVER_RE.fullmatch(v) else None


def build_install_core(s: "config.Site", fw_src: str, site_toml: str, agw_bin: str | None = None,
                       claude_bin: str | None = None) -> Bundle:
    p, etc, fw = s.prefix, s.etc, s.fw_lib
    b = Bundle("install-core", "install-core", s)
    b.undo_what = "install-core (the framework's services, layout and files)"
    sender = s.v("alert", "sender")
    payload = _rendered(s)
    with open(site_toml, encoding="utf-8") as f:
        payload[f"{etc}/site.toml"] = f.read()
    payload[f"{etc}/alert.json"] = alert_json(s)
    probe = probe_files(s, fw_src)
    for path, text in sorted(payload.items()):
        b.add(path, text)
    for path, text in sorted(probe.items()):
        b.add(path, text)
    version = fw_version(fw_src)
    probe_cls = "gw-probe"
    b.array("FW_FILES", fw_files(fw_src))
    b.var("PREFIX", p)
    b.var("ETC", etc)
    b.var("PY", s.python)
    b.var("SRC", os.path.abspath(fw_src))
    b.var("FW_LINK", fw)
    b.var("FW_VERSION", version)
    b.var("FW_DIR", f"{fw}.d/{version}")
    b.var("FW_REL", f"{os.path.basename(fw)}.d/{version}")   # the link target, relative (works under a sim root)
    b.var("AGW_VERSION", AGW_VERSION)
    b.var("AGW_SHA256", preflight.AGW_SHA256)
    b.var("AGW_SRC", agw_bin or os.path.join(fw_src, "vendor", f"agentgateway-{AGW_VERSION}", "agentgateway-linux-amd64"))
    b.var("AGW_DIR", f"/usr/local/lib/{p}-agw")
    b.var("SENDER", sender)
    b.var("OPERATOR", s.operator)
    # install-core's tmpfiles make the operator's queue folder unless a class took it over (render.core_snippets)
    b.var("OPERATOR_QUEUE_LINE", "" if s.operator in s.v("classes", "queue_names").values() else "1")
    b.array("RUN_DIRS", [f"/srv/pub/{p}-scripts", f"/srv/pub/{p}-scripts/runs", f"/srv/pub/{p}-scripts/requests",
                         f"/srv/queue/{p}-scripts", f"{etc}/scripts"] if s.v("scripts", "enabled") else [])
    b.var("PROBE_CLASS", probe_cls)
    b.var("PROBE_USER", f"job-{probe_cls}")
    b.var("PROBE_UID", s.uid_min + 1)
    b.var("PROBE_CRED", "telegram-bot-token")
    b.var("CLAUDE_SRC", claude_bin or "")
    b.var("TZ_LABEL", s.v("site", "timezone") or "the host's zone")
    b.var("PROBE_AT", s.v("probe", "schedule"))
    b.array("SERVICE_USERS", service_users(s))
    b.array("UNITS", core_units(s))
    b.array("PROBE_FILES", sorted(probe))
    b.array("SYSUSERS", sorted(x for x in payload if x.startswith("/etc/sysusers.d/")))
    b.array("TMPFILES", sorted(x for x in payload if x.startswith("/etc/tmpfiles.d/")))
    b.array("ALL_UNIT_FILES", sorted(x for x in payload if x.startswith("/etc/systemd/system/")))
    b.var("GITHUB_NFT_UNIT", f"{p}-github-nft.service" if s.v("github", "identities") else "")
    b.var("SITE_ENV", f"{etc}/site.toml")
    b.array("GITHUB_FILES", [f"/etc/systemd/system/{p}-gate.service.d/50-github.conf",
                             f"/etc/systemd/system/{p}-agw.service.d/05-github.conf",
                             f"/etc/systemd/system/{p}-github-nft.service",
                             f"{etc}/github/git.nft", f"{etc}/github/gh/config.yml"])
    b.var("CLIENT_STAMP_B64", client_stamp_b64(s))
    for k, v in site_files_b64(s).items():
        b.var(k, v)

    b.checks = preflight.bash_checks(s) + r"""
check "not a Trailcam native install" test ! -e "$ROOT$ETC/native-owner" -a ! -L "$ROOT$ETC/native-owner"
check "agentgateway binary present ($AGW_SRC)" test -x "$AGW_SRC"
agw_got="$(sha256sum "$AGW_SRC" 2>/dev/null | cut -d' ' -f1 || true)"
if [[ "$SIMULATE" == 1 && -n "${AGW_SHA256_OVERRIDE:-}" ]]; then AGW_SHA256="$AGW_SHA256_OVERRIDE"; fi
check "agentgateway sha256 matches the $AGW_VERSION pin" test "$agw_got" = "$AGW_SHA256"
check "framework source complete" test -f "$SRC/mint/server.py" -a -f "$SRC/gate/server.py" -a -f "$SRC/alert/sender.py" -a -f "$SRC/adapt/fetch_shim.py" -a -f "$SRC/install/agw-negtest.sh" -a -f "$SRC/client/item17_client/_stamp.py"
if [[ "$SENDER" == telegram ]]; then
	check "alert bot credential sealed as $PREFIX-alert-bot (test -e only)" test -e "$ROOT/etc/credstore.encrypted/$PREFIX-alert-bot"
	# shellcheck disable=SC2016 # $CREDENTIALS_DIRECTORY must expand inside the throwaway unit
	cred_opens_as_bot() {
		systemd-run --quiet --wait --collect -p "LoadCredentialEncrypted=bot:/etc/credstore.encrypted/$PREFIX-alert-bot" \
			/bin/sh -c 'test -s "$CREDENTIALS_DIRECTORY/bot"'
	}
	if [[ "$SIMULATE" != 1 ]]; then check "alert bot credential opens under the name bot (non-empty, not read)" cred_opens_as_bot; fi
else
	ok "alert sender: journal (no bot credential, no chat id needed)"
fi
for u in "${SERVICE_USERS[@]}"; do
	if getent passwd "$u" >/dev/null; then
		check "user $u already exists as a system user (kept)" test "$(getent passwd "$u" | cut -d: -f3)" -lt 1000
	else
		ok "user $u is free"
	fi
done
if [[ -e "$ROOT$FW_LINK" && ! -L "$ROOT$FW_LINK" ]]; then
	info "note $FW_LINK is a plain folder (an older install): it moves to $FW_LINK.d/flat-$TS and becomes the link"
fi
CREDS=()
if [[ -d "$ROOT/etc/credstore.encrypted/$PREFIX-agw" ]]; then
	while IFS= read -r -d '' f; do CREDS+=("$(basename "$f")"); done \
		< <(find "$ROOT/etc/credstore.encrypted/$PREFIX-agw" -maxdepth 1 -type f -print0 | sort -z)
fi
info "note agentgateway credentials present (names only): ${CREDS[*]:-none yet}"
cred_name_ok() { [[ "$1" =~ ^[A-Za-z0-9_.-]{1,64}$ ]]; }
for c in "${CREDS[@]}"; do check "credential name '$c' is [A-Za-z0-9_.-]{1,64}" cred_name_ok "$c"; done
PROBE_INSTALL=0
if [[ "${#PROBE_FILES[@]}" -gt 0 ]]; then
	for c in "${CREDS[@]}"; do [[ "$c" == "$PROBE_CRED" ]] && PROBE_INSTALL=1; done
fi
PROBE_LINE="not installed"
if ((PROBE_INSTALL == 1)); then
	PROBE_LINE="class $PROBE_CLASS (uid $PROBE_UID), daily $PROBE_AT ($TZ_LABEL), then once now"
	ok "$PROBE_CRED present: the chain probe (class $PROBE_CLASS) will be installed"
	if getent passwd "$PROBE_USER" >/dev/null; then
		check "user $PROBE_USER already exists with uid $PROBE_UID (kept)" test "$(getent passwd "$PROBE_USER" | cut -d: -f3)" = "$PROBE_UID"
	else
		check "uid $PROBE_UID is free for $PROBE_USER" bash -c "! getent passwd $PROBE_UID"
	fi
else
	info "note the chain probe is NOT installed (journal sender, or no $PROBE_CRED sealed for agentgateway:"
	info "     agentgateway does not start with a telegram route whose key file is missing)"
	check "no $PROBE_CLASS manifest is installed without its credential" test ! -e "$ROOT$ETC/jobs/$PROBE_CLASS.toml"
fi
# node and claude for Claude classes: pinned copies, never auto-updated. Detected, not required, and never run here
# (this is root, before the y/N): the version is the file name of a native build
""" + CLAUDE_SH + r"""CLAUDE_REAL="" CLAUDE_VER=""
if [[ -n "$CLAUDE_SRC" && -e "$CLAUDE_SRC" ]]; then
	CLAUDE_REAL="$(readlink -f "$CLAUDE_SRC")"
	if [[ "$CLAUDE_REAL" == /snap/* ]] || head -c 2 "$CLAUDE_REAL" 2>/dev/null | grep -q '^#!'; then
		info "note claude at $CLAUDE_SRC is a snap or npm-script binary, not copied (pin a native build with item17 pin-claude)"
		CLAUDE_REAL=""
	else
		CLAUDE_VER="$(claude_version "$CLAUDE_REAL")" || CLAUDE_VER=""
		[[ -n "$CLAUDE_VER" ]] || info "note claude at $CLAUDE_REAL is not named by its version (.../versions/X.Y.Z): not copied"
	fi
fi
info "note claude for Claude classes: ${CLAUDE_VER:-not copied}"
"""
    b.plan = [
        "a. sysusers: ${SYSUSERS[*]} -> users ${SERVICE_USERS[*]}, the operator's groups",
        "b. layout: $ROOT/srv/pub (root 0755), $ROOT/srv/pub/$OPERATOR ($OPERATOR:pub-$OPERATOR 2750), $ROOT/srv/queue (root 0755)",
        "c. framework $FW_VERSION: ${#FW_FILES[@]} files of $SRC (tracked files only; vendor/ left out) -> $ROOT$FW_DIR",
        "   (root-owned), link $FW_LINK -> $FW_DIR,",
        "   $FW_LINK/SITE -> $SITE_ENV, the job client $FW_LINK/client stamped for prefix $PREFIX",
        "d. agentgateway $AGW_VERSION -> $AGW_DIR/$AGW_VERSION/agentgateway, link current -> $AGW_VERSION",
        "e. config: $SITE_ENV, $ETC/alert.json (sender $SENDER), $ETC/nft/, $ETC/jobs/, $ETC/agentgateway/config.yaml (generated)",
        "f. unit files: ${ALL_UNIT_FILES[*]#/etc/systemd/system/}",
        "   + $PREFIX-agw.service.d/10-credentials.conf (${#CREDS[@]} credential(s))",
        "e2. chain probe: $PROBE_LINE",
        "g. claude: ${CLAUDE_VER:-not copied (no Claude binary given)}${CLAUDE_VER:+ -> /usr/local/lib/$PREFIX-claude/$CLAUDE_VER}",
        "h. mint signing key (only if none) and public JWKS under /var/lib/$PREFIX-mint",
        "i. daemon-reload; enable --now ${UNITS[*]}; restart $PREFIX-mint $PREFIX-gate $PREFIX-agw",
        "j. verify, then SIGN-OFF: the nft negative test (nobody refused, $PREFIX-gate allowed); on failure agentgateway",
        "   and the shims are stopped and no sign-off is written",
        "k. this run's record $STATE/install-core-$TS.files (its undo reverses only this run: what it created goes,",
        "   what it replaced comes back from a copy); then joined to $STATE/install-core.files (uninstall reads that)",
    ]
    b.apply = APPLY_RECORD_SH + r"""SITE_PY=(env "ITEM17_SITE=$ROOT$SITE_ENV" "$PY" -I)
install_payload() { # install_payload <path>: from the payload, root-owned 0644
	before_write "$1"
	case "$1" in
	"$ETC/github/git.nft" | "$ETC/nft/$PREFIX"_agw.nft)
		[[ ! -L "$ROOT$1" ]] || die "nft rules destination is a symlink: $1" ;;
	esac
	install -m 0644 "$HERE/payload$1" "$ROOT$1"
}
# the sign-off is written by the verify step; recorded now, so the undo of a re-run puts the previous one back
before_write "$ETC/stage1-signoff"

info "a. service users"
for f in "${SYSUSERS[@]}"; do install_payload "$f"; done
# only the accounts this run creates are its to remove (an existing system user is kept, and kept by the undo too)
for u in "${SERVICE_USERS[@]}"; do getent passwd "$u" >/dev/null || rec "user $u"; done
# the operator's groups (sysusers "g" lines): the undo removes the ones this run created (issue #19)
for g in "pub-$OPERATOR" "q-$OPERATOR"; do group_exists "$g" || rec "group $g"; done
root_cmd systemd-sysusers "${SYSUSERS[@]}"

info "b. /srv layout"
mkdirs_rec "/srv/pub/$OPERATOR"
mkdirs_rec "/srv/queue"
chmod 0755 "$ROOT/srv/pub" "$ROOT/srv/queue"
chown root:root "$ROOT/srv/pub" "$ROOT/srv/queue"
chown "$OPERATOR:pub-$OPERATOR" "$ROOT/srv/pub/$OPERATOR"
if ! chmod 2750 "$ROOT/srv/pub/$OPERATOR"; then
	[[ "$SIMULATE" == 1 ]] || die "chmod 2750 $ROOT/srv/pub/$OPERATOR failed"
	chmod 0750 "$ROOT/srv/pub/$OPERATOR"
	echo "$ROOT/srv/pub/$OPERATOR 2750" >>"$ROOT/.sim-setgid-not-set"
fi
for f in "${TMPFILES[@]}"; do install_payload "$f"; done
# the operator's queue folder comes from tmpfiles: recorded before it is made, like a folder this run made (#19);
# the undo removes it only when empty, and uninstall --purge never empties it (its requests are the operator's)
if [[ -n "$OPERATOR_QUEUE_LINE" && ! -e "$ROOT/srv/queue/$OPERATOR" ]]; then rec "dir /srv/queue/$OPERATOR/"; fi
for d in "${RUN_DIRS[@]}"; do [[ -e "$ROOT$d" ]] || rec "dir $d/"; done
if [[ "${#TMPFILES[@]}" -gt 0 ]]; then root_cmd systemd-tmpfiles --create "${TMPFILES[@]}"; fi

info "c. framework $FW_VERSION -> $FW_DIR"
mkdirs_rec "$FW_LINK.d"
if [[ ! -d "$ROOT$FW_DIR" ]]; then
	rm -rf "$ROOT$FW_DIR.new"
	mkdir -p "$ROOT$FW_DIR.new"
""" + FW_COPY_SH + r"""	printf '%s\n' "$SITE_ENV" >"$ROOT$FW_DIR.new/SITE"
	printf '%s' "$CLIENT_STAMP_B64" | base64 -d >"$ROOT$FW_DIR.new/client/item17_client/_stamp.py"
""" + SITE_FILES_SH + r"""	chmod -R u=rwX,go=rX "$ROOT$FW_DIR.new"
	chmod 0755 "$ROOT$FW_DIR.new/install/agw-negtest.sh"
	chown -R root:root "$ROOT$FW_DIR.new"
	mv "$ROOT$FW_DIR.new" "$ROOT$FW_DIR"
	rec "tree $FW_DIR/"
else
	info "   $FW_DIR exists (same version); kept"
fi
if [[ -e "$ROOT$FW_LINK" && ! -L "$ROOT$FW_LINK" ]]; then
	mv "$ROOT$FW_LINK" "$ROOT$FW_LINK.d/flat-$TS"
	echo "$FW_LINK.d/flat-$TS" >"$STATE/install-core.flat-$TS"
fi
before_write "$FW_LINK"
ln -sfn "$FW_REL" "$ROOT$FW_LINK.next"
mv -T "$ROOT$FW_LINK.next" "$ROOT$FW_LINK"

info "d. agentgateway $AGW_VERSION"
# only the binary and the link this run writes are recorded: an older pinned version or a file the operator keeps
# in $AGW_DIR is never the record's to remove
mkdirs_rec "$AGW_DIR/$AGW_VERSION"
before_write "$AGW_DIR/$AGW_VERSION/agentgateway"
install -m 0755 "$AGW_SRC" "$ROOT$AGW_DIR/$AGW_VERSION/agentgateway"
[[ "$(sha256sum "$ROOT$AGW_DIR/$AGW_VERSION/agentgateway" | cut -d' ' -f1)" == "$AGW_SHA256" ]] || die "copied binary checksum mismatch"
before_write "$AGW_DIR/current"
ln -sfn "$AGW_VERSION" "$ROOT$AGW_DIR/current"
chown -h root:root "$ROOT$AGW_DIR/$AGW_VERSION/agentgateway" "$ROOT$AGW_DIR/current"

info "e. config"
for d in "$ETC" "$ETC/nft"; do
	[[ ! -L "$ROOT$d" ]] || die "config directory is a symlink: $d"
done
# <etc>/gate too (the class policies): made and recorded here, so undo and uninstall remove it once empty (#19)
for d in "$ETC/jobs" "$ETC/gate" "$ETC/agentgateway" "$ETC/nft"; do mkdirs_rec "$d"; done
chmod 0755 "$ROOT$ETC" "$ROOT$ETC/jobs" "$ROOT$ETC/agentgateway" "$ROOT$ETC/nft"
chown root:root "$ROOT$ETC" "$ROOT$ETC/nft"
# Repair existing private rule directories too; never follow a directory symlink.
if [[ -n "$GITHUB_NFT_UNIT" ]]; then
	for d in "$ETC/github" "$ETC/github/gh"; do
		[[ ! -L "$ROOT$d" ]] || die "GitHub config directory is a symlink: $d"
		mkdirs_rec "$d"
		chown root:root "$ROOT$d"
		chmod 0755 "$ROOT$d"
	done
fi
while read -r _sum path; do
	case "$path" in
	/etc/sysusers.d/* | /etc/tmpfiles.d/* | /etc/systemd/system/*) ;;
	*) if [[ " ${PROBE_FILES[*]} " != *" $path "* ]]; then install_payload "$path"; fi ;;
	esac
done <"$HERE/SHA256SUMS"
if ((PROBE_INSTALL == 1)); then
	info "e2. chain probe class $PROBE_CLASS"
	for f in "${PROBE_FILES[@]}"; do install_payload "$f"; done
	getent passwd "$PROBE_USER" >/dev/null || rec "user $PROBE_USER"
	root_cmd systemd-sysusers "/etc/sysusers.d/$PREFIX-job-$PROBE_CLASS.conf"
	root_cmd systemd-tmpfiles --create "/etc/tmpfiles.d/$PREFIX-job-$PROBE_CLASS.conf"
	root_cmd passwd -l "$PROBE_USER" >/dev/null 2>&1 || true
fi
AGW_CFG="$ROOT$ETC/agentgateway/config.yaml"
before_write "$ETC/agentgateway/config.yaml"
before_write "$ETC/agentgateway/config.yaml.sha256"
# The checked generator publishes only after every installed lane has its seals.
# A simulation's administrator is its caller, not the host's uid 0.
"${SITE_PY[@]}" -c 'import os, sys; sys.path.insert(0, sys.argv[1]); from agentgateway import gen; from manifest.schema import load_dir; root = sys.argv[2]; probs = gen.write_checked(load_dir(root + sys.argv[3]), root=root, owner=os.geteuid() if root else 0); [print("refused: " + p, file=sys.stderr) for p in probs]; sys.exit(bool(probs))' "$ROOT$FW_LINK" "$ROOT" "$ETC/jobs" || die "agentgateway config generation failed (undo: sudo bash $UNDO)"
chmod 0640 "$AGW_CFG"
chown "root:$PREFIX-agw" "$AGW_CFG" 2>/dev/null || true

info "f. units"
if [[ -z "$GITHUB_NFT_UNIT" ]]; then
	if [[ -e "$ROOT/etc/systemd/system/$PREFIX-github-nft.service" ]]; then
		# Quiesce the Git listener before removing its barrier. The normal enable
		# phase starts Gate again after daemon-reload has removed the old binding.
		root_cmd systemctl stop "$PREFIX-gate.service"
		root_cmd systemctl stop "$PREFIX-github-nft.service"
	fi
	for f in "${GITHUB_FILES[@]}"; do
		if [[ -e "$ROOT$f" || -L "$ROOT$f" ]]; then before_write "$f"; rm -f -- "$ROOT$f"; fi
	done
fi
for f in "${ALL_UNIT_FILES[@]}"; do
	if [[ " ${PROBE_FILES[*]} " != *" $f "* ]]; then install_payload "$f"; fi
done
mkdirs_rec "/etc/systemd/system/$PREFIX-agw.service.d"
before_write "/etc/systemd/system/$PREFIX-agw.service.d/10-credentials.conf"
{
	echo "# Written by item17 install-core $TS from the files in /etc/credstore.encrypted/$PREFIX-agw/ (names only)."
	echo "# Add one: item17 seal <name> --for gateway (rewrites this file, validates, restarts, runs the negative test)."
	echo "[Service]"
	for c in "${CREDS[@]}"; do echo "LoadCredentialEncrypted=$c:/etc/credstore.encrypted/$PREFIX-agw/$c"; done
} >"$ROOT/etc/systemd/system/$PREFIX-agw.service.d/10-credentials.conf"
chmod 0644 "$ROOT/etc/systemd/system/$PREFIX-agw.service.d/10-credentials.conf"
if [[ "$SIMULATE" != 1 ]]; then
	systemd-analyze verify "${UNITS[@]/#//etc/systemd/system/}" || die "systemd-analyze verify failed (undo: sudo bash $UNDO)"
fi

info "g. claude for Claude classes"
if [[ -n "$CLAUDE_VER" ]]; then
	CLAUDE_DIR="/usr/local/lib/$PREFIX-claude"
	mkdirs_rec "$CLAUDE_DIR/$CLAUDE_VER"
	before_write "$CLAUDE_DIR/$CLAUDE_VER/claude"
	install -m 0755 "$CLAUDE_REAL" "$ROOT$CLAUDE_DIR/$CLAUDE_VER/claude"
	before_write "$CLAUDE_DIR/current"
	ln -sfn "$CLAUDE_VER" "$ROOT$CLAUDE_DIR/current"
	chown -h root:root "$ROOT$CLAUDE_DIR/$CLAUDE_VER/claude" "$ROOT$CLAUDE_DIR/current"
else
	info "   skipped"
fi

info "h. mint signing key"
MINT_STATE="$ROOT/var/lib/$PREFIX-mint"
mkdir -p "$MINT_STATE/keys" "$MINT_STATE/pub"
chmod 0755 "$MINT_STATE" "$MINT_STATE/pub"
chmod 0700 "$MINT_STATE/keys"
chown -R "$PREFIX-mint:$PREFIX-mint" "$MINT_STATE"
if [[ -z "$(find "$MINT_STATE/keys" -maxdepth 1 -name '*.pem' -print -quit)" ]]; then
	if [[ "$SIMULATE" == 1 ]]; then
		"${SITE_PY[@]}" "$ROOT$FW_LINK/mint/server.py" keygen --key-dir "$MINT_STATE/keys" --jwks "$MINT_STATE/pub/jwks.json"
	else
		runuser -u "$PREFIX-mint" -- "${SITE_PY[@]}" "$FW_LINK/mint/server.py" keygen --key-dir "$MINT_STATE/keys" --jwks "$MINT_STATE/pub/jwks.json"
	fi
else
	info "   key exists; kept"
fi
publish_record

info "i. enable"
root_cmd systemctl daemon-reload
# a shim that bound its port itself (an install before the socket unit) must let go of it before the socket starts
# (a re-run: the socket unit already holds the port; stopping the service under it only makes systemd warn)
if [[ "$SIMULATE" == 1 ]] || ! systemctl is-active --quiet "$PREFIX-adapt.socket"; then
	root_cmd systemctl stop "$PREFIX-adapt.service" || true
fi
if [[ -n "$GITHUB_NFT_UNIT" ]]; then root_cmd systemctl restart "$GITHUB_NFT_UNIT"; fi
root_cmd systemctl enable --now "${UNITS[@]}"
root_cmd systemctl restart "$PREFIX-mint.service" "$PREFIX-gate.service" "$PREFIX-agw.service" ||
	info "   WARN a restart failed; the verify below names the unit"
"""
    b.verify = r"""for unit in "${UNITS[@]}"; do v "$unit active" root_cmd systemctl is-active --quiet "$unit"; done
if [[ "$SIMULATE" != 1 ]]; then
	wait_sock() { local i; for ((i = 0; i < 30; i++)); do test -S "$1" && return 0; sleep 0.5; done; return 1; }
	v "mint socket" wait_sock "/run/$PREFIX-mint/mint.sock"
	v "gate socket" wait_sock "/run/$PREFIX-gate/api.sock"
	if [[ -n "$GITHUB_NFT_UNIT" ]]; then v "GitHub listener rules active" systemctl is-active --quiet "$GITHUB_NFT_UNIT"; fi
	v "alert socket" wait_sock "/run/$PREFIX-alert/alert.sock"
fi
v "JWKS present" test -s "$MINT_STATE/pub/jwks.json"
if [[ -n "$CLAUDE_VER" ]]; then
	v "the pinned claude reports $CLAUDE_VER (run as uid 65534, not root)" claude_reports "$ROOT/usr/local/lib/$PREFIX-claude/$CLAUDE_VER/claude" "$CLAUDE_VER"
fi
v "SITE names the site config" test "$(cat "$ROOT$FW_LINK/SITE")" = "$SITE_ENV"
v "the job client is stamped for prefix $PREFIX" grep -qx "PREFIX = '$PREFIX'" "$ROOT$FW_LINK/client/item17_client/_stamp.py"
v "nft table inet ${PREFIX}_agw" root_cmd nft list table inet "${PREFIX}_agw"
SIGNOFF="$ROOT$ETC/stage1-signoff"
negtest() {
	if [[ "$SIMULATE" == 1 ]]; then
		echo "    SIM (not run): $FW_LINK/install/agw-negtest.sh post  -> SIM_NEGTEST=${SIM_NEGTEST:-pass}"
		[[ "${SIM_NEGTEST:-pass}" == pass ]]
	else
		"$FW_LINK/install/agw-negtest.sh" post
	fi
}
if ! negtest; then
	root_cmd systemctl stop "$PREFIX-adapt.socket" || true # the trigger first, then what it starts
	root_cmd systemctl stop "$PREFIX-agw.service" "$PREFIX-adapt.service" "$PREFIX-fetch.service" || true
	rm -f "$SIGNOFF"
	echo "SIGN-OFF REFUSED: the nft negative test failed. agentgateway and the shims are STOPPED; no job may start."
	echo "Undo: sudo bash $UNDO"
	exit 1
fi
ok "negative test (nobody refused, $PREFIX-gate allowed)"
if ((VFAIL == 0)); then
	{
		echo "# signed off $TS by item17 install-core: verify clean, nft negative test passed. Job units assert this file."
		echo "signed_off=$TS"
	} >"$SIGNOFF"
	chmod 0644 "$SIGNOFF"
	ok "sign-off written: $SIGNOFF"
else
	rm -f "$SIGNOFF"
	info "NO sign-off: fix the verify failures above and re-run"
fi
probe_once() {
	if [[ "$SIMULATE" == 1 ]]; then
		echo "    SIM (not run): systemctl start --wait $PREFIX-job-$PROBE_CLASS.service  -> SIM_PROBE=${SIM_PROBE:-pass}"
		[[ "${SIM_PROBE:-pass}" == pass ]]
	else
		systemctl reset-failed "$PREFIX-job-$PROBE_CLASS.service" 2>/dev/null || true
		systemctl start --wait "$PREFIX-job-$PROBE_CLASS.service" || return 1
		[[ "$(systemctl show -p Result --value "$PREFIX-job-$PROBE_CLASS.service")" == success ]]
	fi
}
if ((PROBE_INSTALL == 1 && VFAIL == 0)); then
	root_cmd systemctl enable --now "$PREFIX-job-$PROBE_CLASS.timer"
	if probe_once; then
		echo "probe_passed=$TS" >>"$SIGNOFF"
		ok "chain probe passed"
	else
		rm -f "$SIGNOFF"
		info "FAIL chain probe: sign-off withdrawn (journalctl -u $PREFIX-job-$PROBE_CLASS -n 30); services left running"
		VFAIL=$((VFAIL + 1))
	fi
elif ((VFAIL == 0)); then
	echo "probe=not-installed" >>"$SIGNOFF"
	info "REPORT-ONLY: the chain probe is not installed (see the checks)"
fi
"""
    b.undo = RECORD_SH + r"""RECORD="$STATE/install-core.files"
RUNREC="$STATE/install-core-$TS.files"
BEFORE="$STATE/install-core-$TS.before"
[[ -f "$RUNREC" ]] || { echo "No record of the install-core run at $TS ($RUNREC): nothing to undo."; exit 0; }
FIRST=0
if grep -qx first "$RUNREC"; then FIRST=1; fi
mapfile -t MADE_USERS < <(recorded_users "$RUNREC")
if ((FIRST == 1)); then
	JOBS=()
	if [[ -d "$ROOT$ETC/jobs" ]]; then
		while IFS= read -r -d '' f; do n="$(basename "$f" .toml)"; [[ "$n" == "$PROBE_CLASS" ]] || JOBS+=("$n"); done \
			< <(find "$ROOT$ETC/jobs" -maxdepth 1 -name '*.toml' -print0 | sort -z)
	fi
	if [[ "${#JOBS[@]}" -gt 0 ]]; then
		die "classes still installed: ${JOBS[*]}. This undo removes the framework they run on: item17 remove-class each first"
	fi
	echo "Will: this run was the first install. Stop and disable ${UNITS[*]} and the chain probe; remove what"
	echo "      it created (listed in $RUNREC; never a glob); put back what it replaced; restore the flat framework"
	echo "      folder if it turned it into a link; delete nft table inet ${PREFIX}_agw; userdel the accounts it"
	echo "      created: ${MADE_USERS[*]:-none}; groupdel the operator's groups it created ($(awk '$1 == "group" {printf "%s%s", sep, $2; sep = " "}' "$RUNREC")) once"
	echo "      their folders are gone. Left for item17 uninstall --purge: /var/lib/$PREFIX-mint, $ETC/jobs."
else
	echo "Will: undo only the install-core run of $TS (a re-run): put back the $(grep -c '^old ' "$RUNREC") file(s) it"
	echo "      replaced, remove the $(grep -c -e '^new ' -e '^tree ' "$RUNREC") path(s) it created, userdel the accounts it"
	echo "      created (${MADE_USERS[*]:-none}), then reload and restart the core units. The framework stays installed."
fi
confirm
if grep -qxF "new /etc/systemd/system/$PREFIX-scripts.service" "$RUNREC"; then
	root_cmd systemctl disable --now "$PREFIX-scripts.service" "$PREFIX-run-local.socket" || true
fi
if grep -qxF "new /etc/systemd/system/$PREFIX-github-nft.service" "$RUNREC"; then
	root_cmd systemctl stop "$PREFIX-github-nft.service" || true
fi
if ((FIRST == 1)); then
	root_cmd systemctl stop "$PREFIX-adapt.socket" || true # the trigger first: no "triggering units are still active"
	root_cmd systemctl disable --now "${UNITS[@]}" || true
	root_cmd systemctl disable --now "$PREFIX-job-$PROBE_CLASS.timer" 2>/dev/null || true
elif grep -qxF "new /etc/systemd/system/$PREFIX-job-$PROBE_CLASS.timer" "$RUNREC"; then
	root_cmd systemctl disable --now "$PREFIX-job-$PROBE_CLASS.timer" 2>/dev/null || true
fi
while IFS=' ' read -r kind path; do
	[[ "$path" == /* ]] || continue
	case "$kind" in
	new) if recorded_ok "$path"; then rm -f -- "$ROOT$path"; else echo "    skipped $path (outside the framework's own paths)"; fi ;;
	old)
		if recorded_ok "$path" && [[ -e "$BEFORE$path" || -L "$BEFORE$path" ]]; then
			rm -f -- "$ROOT$path"
			cp -a -- "$BEFORE$path" "$ROOT$path"
		else
			echo "    skipped $path (no copy, or outside the framework's own paths)"
		fi
		;;
	tree) if tree_ok "$path"; then rm -rf -- "$ROOT$path"; else echo "    skipped $path (not a version folder)"; fi ;;
	esac
done <"$RUNREC"
remove_dirs "$RUNREC" dir
if [[ -f "$STATE/install-core.flat-$TS" ]]; then
	flat="$(cat "$STATE/install-core.flat-$TS")"
	if [[ -d "$ROOT$flat" && ! -e "$ROOT$FW_LINK" ]]; then mv "$ROOT$flat" "$ROOT$FW_LINK"; fi
	rm -f "$STATE/install-core.flat-$TS"
fi
root_cmd systemctl daemon-reload
if ((FIRST == 1)); then
	root_cmd nft delete table inet "${PREFIX}_agw" 2>/dev/null || true
	rm -f "$RECORD"
else
	# this run's created paths and accounts leave the cumulative record; what it replaced stays (it existed before)
	if [[ -f "$RECORD" ]]; then
		awk '{k = $1; p = substr($0, length(k) + 2)} k == "new" {print "file " p} k == "tree" || k == "dir" || k == "user" {print k " " p}' "$RUNREC" >"$RECORD.drop"
		grep -vxF -f "$RECORD.drop" "$RECORD" >"$RECORD.tmp" || true
		mv "$RECORD.tmp" "$RECORD"
		rm -f "$RECORD.drop"
	fi
	if [[ -f "$ROOT/etc/systemd/system/$PREFIX-github-nft.service" ]]; then
		root_cmd systemctl restart "$PREFIX-github-nft.service"
	fi
	root_cmd systemctl try-restart "${UNITS[@]}" || true
	root_cmd systemctl start "$PREFIX-gate.service"
fi
for u in "${MADE_USERS[@]}"; do
	if user_ok "$u"; then root_cmd userdel "$u" 2>/dev/null || true; else echo "    skipped account $u (not a framework account)"; fi
done
remove_groups "$RUNREC"
if ((FIRST == 0)) && [[ -f "$RECORD" && "${#REMOVED_GROUPS[@]}" -gt 0 ]]; then
	# a group this re-run removed leaves the cumulative record; one it left stays recorded for uninstall
	grep -vxF -f <(printf 'group %s\n' "${REMOVED_GROUPS[@]}") "$RECORD" >"$RECORD.tmp" || true
	mv "$RECORD.tmp" "$RECORD"
fi
rm -rf "$BEFORE"
rm -f "$RUNREC"
echo "Undone. Left for a hand check (or item17 uninstall --purge): /var/lib/$PREFIX-mint"
"""
    return b


def build_uninstall(s: "config.Site", purge: bool = False) -> Bundle:
    p, etc = s.prefix, s.etc
    b = Bundle("uninstall" + ("-purge" if purge else ""), "uninstall" + (" --purge" if purge else ""), s)
    b.undo_needed = False
    b.var("PREFIX", p)
    b.var("ETC", etc)
    b.var("FW_LINK", s.fw_lib)
    b.var("PURGE", "1" if purge else "0")
    b.var("PROBE_USER", "job-gw-probe")
    b.var("UID_LO", s.uid_min)
    b.var("UID_HI", s.uid_max)
    b.array("UNITS", core_units(s))
    # the accounts uninstall may remove, and only those install-core recorded as created
    b.array("SERVICE_USERS", service_users(s) + ([] if s.v("scripts", "enabled") else [f"{p}-scripts", f"{p}-run-plan"]))
    # the framework's own state; /srv/pub and /srv/queue are shared host folders: only what install-core created
    # there, and folders a class of this site's uid block left, are purged (PURGE_SRV, found by the checks)
    b.array("PURGE_PATHS", [f"/var/lib/{p}-mint", etc, f"/etc/credstore.encrypted/{p}-agw",
                            f"/etc/credstore.encrypted/{p}-alert-bot", f"{s.fw_lib}.d", state_dir(s)])
    b.array("RUN_STATE_DIRS", [f"/var/lib/{p}-run", f"/var/lib/{p}-scripts"])
    b.var("OPERATOR", s.operator)
    b.checks = r"""RECORD="$STATE/install-core.files"
check "not a Trailcam native install" test ! -e "$ROOT$ETC/native-owner" -a ! -L "$ROOT$ETC/native-owner"
check "install record present ($RECORD)" test -s "$RECORD"
JOBS=()
if [[ -d "$ROOT$ETC/jobs" ]]; then
	while IFS= read -r -d '' f; do n="$(basename "$f" .toml)"; [[ "$n" == gw-probe ]] || JOBS+=("$n"); done \
		< <(find "$ROOT$ETC/jobs" -maxdepth 1 -name '*.toml' -print0 | sort -z)
fi
if [[ "${#JOBS[@]}" -gt 0 ]]; then bad "classes still installed: ${JOBS[*]} (item17 remove-class each first)"; else ok "no job class installed"; fi
mapfile -t MADE_USERS < <(awk '$1 == "user" {print $2}' "$RECORD" 2>/dev/null)
PURGE_SRV=()
if [[ "$PURGE" == 1 ]]; then
	# the per-operator folders install-core created, then folders a removed class of this site left (owned by a uid of
	# the job block). Anything else under /srv/pub and /srv/queue belongs to someone else and stays.
	while IFS= read -r d; do
		case "$d" in
		"/srv/queue/$OPERATOR/") ;;   # the operator's own queue: its requests are the operator's (removed only empty)
		/srv/pub/?*/ | /srv/queue/?*/) [[ -d "$ROOT$d" ]] && PURGE_SRV+=("${d%/}") ;;
		esac
	done < <(awk '$1 == "dir" {print substr($0, 5)}' "$RECORD" 2>/dev/null)
	for d in "$ROOT"/srv/pub/* "$ROOT"/srv/queue/*; do
		[[ -d "$d" && ! -L "$d" ]] || continue
		o="$(stat -c %u "$d")"
		if ((o >= UID_LO && o <= UID_HI)); then
			rel="${d#"$ROOT"}"
			[[ " ${PURGE_SRV[*]} " == *" $rel "* ]] || PURGE_SRV+=("$rel")
		fi
	done
fi
"""
    b.plan = [
        "stop and disable ${UNITS[*]} and the chain probe",
        "remove exactly the $(grep -c -e '^file ' -e '^tree ' \"$RECORD\") files and version folders listed in $RECORD"
        " (never a glob), then the $(grep -c '^dir ' \"$RECORD\") folders it lists, each once it is empty",
        "delete nft table inet ${PREFIX}_agw; userdel the accounts install-core created: ${MADE_USERS[*]:-none};",
        "groupdel the operator's groups it created, once their folders are gone and only the operator is a member",
    ]
    if purge:
        b.plan += [
            "PURGE also (state, not restorable): ${PURGE_PATHS[*]}",
            "PURGE under /srv: ${PURGE_SRV[*]:-nothing}; /srv/pub and /srv/queue themselves only if install-core made",
            "     them and they are then empty (anything else there is left alone)",
            "NOTE /var/lib/systemd/credential.secret (the host key systemd-creds seals with) is NOT removed: other",
            "     software on this host may use it. Remove it by hand only if you know nothing else does.",
        ]
    b.apply = RECORD_SH + r"""# a copy for the last step: purge removes the state folder that holds the record
RECORD_COPY="$(mktemp)"
cp "$RECORD" "$RECORD_COPY"
root_cmd systemctl stop "$PREFIX-adapt.socket" || true # the trigger first: no "triggering units are still active"
root_cmd systemctl disable --now "${UNITS[@]}" || true
if grep -qxF "file /etc/systemd/system/$PREFIX-github-nft.service" "$RECORD_COPY"; then
	root_cmd systemctl stop "$PREFIX-github-nft.service" || true
fi
if grep -qxF "file /etc/systemd/system/$PREFIX-scripts.service" "$RECORD_COPY"; then
	root_cmd systemctl disable --now "$PREFIX-scripts.service" "$PREFIX-run-local.socket" || true
fi
root_cmd systemctl disable --now "$PREFIX-job-gw-probe.timer" 2>/dev/null || true
n=0
while IFS=' ' read -r kind path; do
	case "$kind" in
	file) if [[ "$path" == /* ]] && recorded_ok "$path"; then rm -f -- "$ROOT$path"; n=$((n + 1)); else echo "    skipped $path (outside the framework's own paths)"; fi ;;
	tree) if tree_ok "$path"; then rm -rf -- "$ROOT$path"; n=$((n + 1)); else echo "    skipped $path (not a version folder)"; fi ;;
	dir | user | group) ;;
	*) echo "    skipped record line: $kind $path" ;;
	esac
done <"$RECORD"
info "removed $n recorded file(s) and version folder(s)"
rm -f "$ROOT$ETC/stage1-signoff"
if [[ "$PURGE" == 1 ]]; then
	for d in "${PURGE_SRV[@]}"; do if [[ "$d" == /srv/*/?* ]]; then rm -rf -- "$ROOT$d"; info "purged $d"; fi; done
	if grep -qxF "file /etc/systemd/system/$PREFIX-scripts.service" "$RECORD_COPY"; then
		PURGE_PATHS+=("${RUN_STATE_DIRS[@]}")
	fi
	for d in "${PURGE_PATHS[@]}"; do if [[ "$d" == /?* ]]; then rm -rf -- "$ROOT$d"; info "purged $d"; fi; done
fi
# folders install-core created, deepest first, each only if it is empty now
remove_dirs "$RECORD_COPY" dir
root_cmd systemctl daemon-reload
root_cmd nft delete table inet "${PREFIX}_agw" 2>/dev/null || true
for u in "${MADE_USERS[@]}"; do
	if user_ok "$u"; then root_cmd userdel "$u" 2>/dev/null || true; else echo "    skipped account $u (not a framework account)"; fi
done
# the operator's groups install-core recorded as created, once their folders are gone (#19)
remove_groups "$RECORD_COPY"
rm -f "$RECORD_COPY"
rm -f "$RECORD"
"""
    b.verify = r"""v "$FW_LINK gone" test ! -e "$ROOT$FW_LINK"
for unit in "${UNITS[@]}"; do v "$unit file gone" test ! -e "$ROOT/etc/systemd/system/$unit"; done
if [[ "$PURGE" == 1 ]]; then for d in "${PURGE_PATHS[@]}" "${PURGE_SRV[@]}"; do v "$d gone" test ! -e "$ROOT$d"; done; fi
"""
    return b


def build_upgrade(s: "config.Site", fw_src: str) -> Bundle:
    """A new framework version beside the old one, then an atomic link swap; undo = swap back."""
    p = s.prefix
    version = fw_version(fw_src)
    b = Bundle(f"upgrade-{version}", f"upgrade to {version}", s)
    b.undo_what = f"upgrade to framework {version} (swap the link back)"
    b.var("PREFIX", p)
    b.var("ETC", s.etc)
    b.var("PY", s.python)
    b.var("SRC", os.path.abspath(fw_src))
    b.var("FW_LINK", s.fw_lib)
    b.var("FW_VERSION", version)
    b.var("FW_DIR", f"{s.fw_lib}.d/{version}")
    b.var("FW_REL", f"{os.path.basename(s.fw_lib)}.d/{version}")
    b.var("SITE_ENV", f"{s.etc}/site.toml")
    b.var("CLIENT_STAMP_B64", client_stamp_b64(s))
    for k, v in site_files_b64(s).items():
        b.var(k, v)
    b.array("FW_FILES", fw_files(fw_src))
    b.array("RESTART", [f"{p}-mint.service", f"{p}-gate.service", f"{p}-agw.service", f"{p}-adapt.service",
                        f"{p}-fetch.service", f"{p}-alert.service"])
    b.checks = r"""check "framework source complete" test -f "$SRC/mint/server.py" -a -f "$SRC/gate/server.py" -a -f "$SRC/install/agw-negtest.sh" -a -f "$SRC/client/item17_client/_stamp.py"
check "not a Trailcam native install" test ! -e "$ROOT$ETC/native-owner" -a ! -L "$ROOT$ETC/native-owner"
check "an installed framework at $FW_LINK" test -e "$ROOT$FW_LINK"
check "the site config $SITE_ENV" test -s "$ROOT$SITE_ENV"
OLD=""
if [[ -L "$ROOT$FW_LINK" ]]; then
	OLD="$(readlink "$ROOT$FW_LINK")"
	ok "current version: $OLD"
	if [[ "$OLD" == "$FW_REL" ]]; then bad "$FW_VERSION is already the installed version"; fi
else
	info "note $FW_LINK is a plain folder: it moves to $FW_LINK.d/flat-$TS first (once), then the link swaps"
fi
check "the new tree's generator runs for this site" env "ITEM17_SITE=$ROOT$SITE_ENV" "$PY" -I "$SRC/install/render.py" --list
"""
    b.plan = [
        "copy the ${#FW_FILES[@]} tracked files of $SRC -> $ROOT$FW_DIR (root-owned; the old version stays beside it; the",
        "   job client stamped for this site)",
        "swap $FW_LINK -> $FW_DIR atomically (rename of a new link over the old one)",
        "restart ${RESTART[*]}; negative test; chain probe once (if installed)",
    ]
    b.undo = r"""echo "Will: point $FW_LINK back at the version recorded in $STATE/upgrade-$TS.prev, restart ${RESTART[*]}."
confirm
prev="$(cat "$STATE/upgrade-$TS.prev")"
case "$prev" in
flat:*)
	flat="${prev#flat:}"
	rm -f "$ROOT$FW_LINK"
	mv "$ROOT$flat" "$ROOT$FW_LINK"
	;;
*)
	ln -sfn "$prev" "$ROOT$FW_LINK.next"
	mv -T "$ROOT$FW_LINK.next" "$ROOT$FW_LINK"
	;;
esac
root_cmd systemctl restart "${RESTART[@]}"
echo "Swapped back to $prev. The new version's folder stays for a hand check."
"""
    b.apply = r"""mkdir -p "$ROOT$FW_LINK.d" "$STATE"
MADE_DIR=0
if [[ ! -d "$ROOT$FW_DIR" ]]; then
	rm -rf "$ROOT$FW_DIR.new"
	mkdir -p "$ROOT$FW_DIR.new"
""" + FW_COPY_SH + r"""	printf '%s\n' "$SITE_ENV" >"$ROOT$FW_DIR.new/SITE"
	printf '%s' "$CLIENT_STAMP_B64" | base64 -d >"$ROOT$FW_DIR.new/client/item17_client/_stamp.py"
""" + SITE_FILES_SH + r"""	chmod -R u=rwX,go=rX "$ROOT$FW_DIR.new"
	chmod 0755 "$ROOT$FW_DIR.new/install/agw-negtest.sh"
	chown -R root:root "$ROOT$FW_DIR.new"
	mv "$ROOT$FW_DIR.new" "$ROOT$FW_DIR"
	MADE_DIR=1
fi
if [[ -L "$ROOT$FW_LINK" ]]; then
	readlink "$ROOT$FW_LINK" >"$STATE/upgrade-$TS.prev"
else
	mv "$ROOT$FW_LINK" "$ROOT$FW_LINK.d/flat-$TS"
	echo "flat:$FW_LINK.d/flat-$TS" >"$STATE/upgrade-$TS.prev"
fi
ln -sfn "$FW_REL" "$ROOT$FW_LINK.next"
mv -T "$ROOT$FW_LINK.next" "$ROOT$FW_LINK"
if [[ "$MADE_DIR" == 1 && -f "$STATE/install-core.files" ]]; then echo "tree $FW_DIR/" >>"$STATE/install-core.files"; fi
root_cmd systemctl restart "${RESTART[@]}"
"""
    b.verify = r"""v "$FW_LINK -> $FW_REL" test "$(readlink "$ROOT$FW_LINK")" = "$FW_REL"
v "SITE names the site config" test "$(cat "$ROOT$FW_LINK/SITE")" = "$SITE_ENV"
v "the job client is stamped for prefix $PREFIX" grep -qx "PREFIX = '$PREFIX'" "$ROOT$FW_LINK/client/item17_client/_stamp.py"
for u in "${RESTART[@]}"; do v "$u active" root_cmd systemctl is-active --quiet "$u"; done
if [[ "$SIMULATE" == 1 ]]; then
	echo "    SIM (not run): $FW_LINK/install/agw-negtest.sh post"
else
	v "negative test" "$FW_LINK/install/agw-negtest.sh" post
	if [[ -e "/etc/systemd/system/$PREFIX-job-gw-probe.service" ]]; then
		v "chain probe" systemctl start --wait "$PREFIX-job-gw-probe.service"
	fi
fi
"""
    return b


__all__ = ["build_install_core", "build_uninstall", "build_upgrade", "core_units", "service_users", "fw_version",
           "words", "q"]
