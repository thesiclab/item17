"""The root-script spine every root subcommand of `item17` shares.

A root subcommand never changes the system itself. It builds a bundle folder:

  <out>/<id>/run.sh          the script: checks -> printed plan -> "Go ahead? [y/N]" -> undo first -> apply -> verify
  <out>/<id>/undo.sh.in      the undo, copied to <state>/undo-<id>-<TS>.sh by run.sh BEFORE anything changes
  <out>/<id>/payload/...     the files it installs, at their installed paths (optional)
  <out>/<id>/SHA256SUMS      the payload's sums; run.sh refuses a payload changed since it was built
  <out>/<id>/files.list      the payload's installed paths, one per line

and then either prints `sudo bash <out>/<id>/run.sh`, runs it (as root, interactive), or, with `--simulate --root DIR`,
runs it as `SIMULATE=1 ROOT=DIR bash run.sh --yes`: every path under DIR, every command that changes the running system
printed and never executed (even as root), so the same script is tested as it will run.

The timestamp is taken when run.sh runs (`SIM_NOW` overrides it in a simulation), never when it is built: two builds of
the same inputs are byte-identical.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import subprocess
import sys

from common import config, paths

STEPS = ("checks", "plan", "undo script first", "apply", "verify")


def q(s: str) -> str:
    """Shell-quote one word."""
    return shlex.quote(str(s))


def words(items) -> str:
    return " ".join(q(x) for x in items)


def state_dir(s: "config.Site | None" = None) -> str:
    """Where undo scripts and install records live (root-owned)."""
    s = s or config.site()
    return f"/usr/local/lib/{s.prefix}-fw-install"


PRELUDE = r"""set -euo pipefail
umask 022
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${ROOT:-}"
SIMULATE="${SIMULATE:-0}"
YES=0
for arg in "$@"; do
	case "$arg" in
	--yes) YES=1 ;;
	*) echo "unknown argument: $arg" >&2; exit 2 ;;
	esac
done
say() { echo "==> $*"; }
info() { echo "    $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
if [[ "$SIMULATE" == 1 ]]; then
	# by what it IS, not how it is spelled: a link to / or ROOT=/tmp/.. resolves to the live root
	[[ -n "$ROOT" ]] || die "SIMULATE=1 needs ROOT=<existing temp dir>"
	ROOT="$(realpath -e -- "$ROOT" 2>/dev/null)" || die "SIMULATE=1 needs ROOT=<existing temp dir>"
	[[ "$ROOT" != "/" && -d "$ROOT" && -O "$ROOT" ]] || die "SIMULATE=1 needs ROOT=<an existing temp dir you own>, not $ROOT"
	for _top in "$ROOT"/* "$ROOT"/.[!.]*; do
		[[ ! -L "$_top" ]] || die "ROOT has a symlinked top-level entry ($_top); a simulation would write through it"
	done
	say "SIMULATION: writing under $ROOT; commands that change the running system are printed, not run"
else
	# --yes skips the question only in a simulation, or when a parent item17 script already asked it
	[[ "$YES" == 0 || "${ITEM17_CONFIRMED:-}" == 1 ]] || die "--yes is only for SIMULATE=1"
	[[ -z "$ROOT" ]] || die "ROOT is only for SIMULATE=1"
fi
# an unprivileged simulation cannot give files away: chown and chgrp say what they would have set instead of failing
if [[ "$SIMULATE" == 1 && "$(id -u)" != 0 ]]; then
	chown() { command chown "$@" 2>/dev/null || echo "    SIM (not root, owner not set): chown $*"; }
	chgrp() { command chgrp "$@" 2>/dev/null || echo "    SIM (not root, group not set): chgrp $*"; }
fi
# commands that change the RUNNING system: printed under SIMULATE=1, never executed (even when the simulation runs as root)
root_cmd() {
	if [[ "$SIMULATE" == 1 ]]; then echo "    SIM (not run): $*"; return 0; fi
	"$@"
}
FAILS=0
ok() { info "ok   $*"; }
bad() { info "FAIL $*"; FAILS=$((FAILS + 1)); }
warn() { info "WARN $*"; }
check() { # check "<what>" <command...>
	local what="$1"; shift
	if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi
}
confirm() {
	if [[ "$YES" != 1 ]]; then
		printf "Go ahead? [y/N] "
		# from the terminal when stdin carries data (item17 seal reads a value from stdin)
		if [[ "$SIMULATE" == 1 || -t 0 ]]; then
			IFS= read -r ans || ans=
		else
			{ IFS= read -r ans </dev/tty; } 2>/dev/null || ans=
		fi
		[[ "$ans" == y || "$ans" == Y ]] || { echo "Stopped. Nothing was changed."; exit 0; }
	fi
}
"""

# Ops mutations and framework bundles share this runtime lock when the ops door is installed.
INSTALL_LOCK = r'''if [[ "$SIMULATE" != 1 && "${ITEM17_ROLLBACK:-}" != 1 && ( -e "$INSTALL_LOCK" || -L "$INSTALL_LOCK" ) ]]; then
    lock_dir=${INSTALL_LOCK%/*}
    [[ -d "$lock_dir" && ! -L "$lock_dir" && $(stat -c %u:%a "$lock_dir") == 0:755 &&
       -f "$INSTALL_LOCK" && ! -L "$INSTALL_LOCK" && $(stat -c %u:%a:%h "$INSTALL_LOCK") == 0:600:1 ]] || die 'unsafe install lock'
    exec {INSTALL_FD}<"$INSTALL_LOCK"
    flock -n "$INSTALL_FD" || die 'another install or ops mutation is in progress'
fi
'''

# A simulation may run the framework's own Python steps under another interpreter (SIM_PY: the tests' interpreter,
# so a CI matrix leg tests its own Python and its own packages, not the host's /usr/bin/python3). Never in a real run.
SIM_PY = r"""if [[ "$SIMULATE" == 1 && -n "${SIM_PY:-}" && -n "${PY:-}" ]]; then PY="$SIM_PY"; fi
"""

PAYLOAD_CHECK = r"""if [[ -s "$HERE/SHA256SUMS" ]]; then
	if (cd "$HERE/payload" && sed 's#  /#  #' "$HERE/SHA256SUMS" | sha256sum -c --quiet - >/dev/null 2>&1); then
		ok "payload matches SHA256SUMS"
	else
		bad "payload changed since item17 built it"
	fi
fi
"""


class Bundle:
    """One root subcommand's script, undo and payload.

    `checks`, `plan`, `apply`, `verify`: bash fragments (they may use the prelude's helpers and $ROOT, $TS, $STATE,
    $UNDO, $HERE). `undo`: the undo body; @TS@ in it becomes the run's timestamp. `plan` is printed text: each line a
    plain string (shell-expanded in a here-document, so $ROOT and $UNDO show their values)."""

    def __init__(self, ident: str, title: str, site: "config.Site | None" = None):
        self.ident = ident
        self.title = title
        self.site = site or config.site()
        self.files: dict[str, str] = {}
        self.modes: dict[str, int] = {}
        self.vars: list[tuple[str, str]] = []
        self.arrays: list[tuple[str, list[str]]] = []
        self.checks = ""
        self.plan: list[str] = []
        self.rollback_on_failure = False
        self.undo_prelude = ""
        self.state_path = state_dir(self.site)
        self.install_lock = paths.table(self.site)["INSTALL_LOCK"]
        self.apply = ""
        self.verify = ""
        self.undo = ""
        self.undo_what = title
        self.undo_needed = True

    # ------------------------------------------------------------ building
    def var(self, name: str, value) -> None:
        self.vars.append((name, str(value)))

    def array(self, name: str, values) -> None:
        self.arrays.append((name, [str(v) for v in values]))

    def add(self, path: str, content: "str | bytes", mode: int = 0o644) -> None:
        if not path.startswith("/") or ".." in path.split("/"):
            raise ValueError(f"payload path must be absolute and plain: {path}")
        self.files[path] = content
        self.modes[path] = mode

    def _header(self) -> str:
        s = self.site
        return (f"#!/usr/bin/env bash\n"
                f"# shellcheck disable=SC2034 # one variable block is shared by run.sh and its undo\n"
                f"# item17 {self.title} (site {s.name}, prefix {s.prefix}). Generated by item17; review, then run:\n"
                f"#   sudo bash run.sh\n"
                f"# Checks -> printed plan -> \"Go ahead? [y/N]\" -> undo script written first -> apply -> verify.\n"
                f"# Simulation (unprivileged, every path under ROOT): SIMULATE=1 ROOT=<tmp> bash run.sh --yes\n")

    def script(self) -> str:
        out = [self._header(), PRELUDE]
        out.append('TS="${SIM_NOW:-${ITEM17_TS:-$(date +%Y%m%dT%H%M%S)}}"\n')
        out.append(f'STATE="$ROOT{self.state_path}"\n')
        out.append(f'INSTALL_LOCK="{self.install_lock}"\n' + INSTALL_LOCK)
        out.append(f'UNDO="$STATE/undo-{self.ident}-$TS.sh"\n')
        for name, value in self.vars:
            out.append(f"{name}={q(value)}\n")
        for name, values in self.arrays:
            out.append(f"{name}=({words(values)})\n")
        out.append(SIM_PY)
        out.append(f'\nsay "1/5 checks"\n')
        out.append('if [[ "$SIMULATE" != 1 ]]; then check "running as root" test "$(id -u)" -eq 0; fi\n')
        if self.files:
            out.append(PAYLOAD_CHECK)
        out.append(self.checks.rstrip("\n") + "\n" if self.checks else "")
        out.append('((FAILS == 0)) || die "$FAILS check(s) failed; nothing was changed"\n')
        out.append('\nsay "2/5 plan"\n')
        out.append("cat <<EOF\n")
        for line in self.plan:
            out.append(f"    {line}\n")
        if self.undo_needed:
            out.append("    undo script (written before any change): $UNDO\n")
        out.append("EOF\nconfirm\n")
        out.append('\nsay "3/5 undo script first"\n')
        if self.undo_needed:
            out.append('mkdir -p "$STATE"\nchmod 0700 "$STATE" 2>/dev/null || true\n')
            out.append('bash -n "$HERE/undo.sh.in" || die "the undo script does not parse; nothing was changed"\n')
            out.append('(umask 077; sed "s/@TS@/$TS/g" "$HERE/undo.sh.in" >"$UNDO")\n')
            out.append('chmod 0700 "$UNDO"\n')
            if self.rollback_on_failure:
                out.append(r'''rollback() {
    local rc=$?
    trap - EXIT
    if ((rc != 0)); then
        say "Apply or TEST failed; running the recorded undo"
        if ! ITEM17_CONFIRMED=1 ITEM17_ROLLBACK=1 bash "$UNDO" --yes; then
            echo "ERROR: rollback did not finish; review $UNDO" >&2
        fi
    fi
    exit "$rc"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
''')
            out.append('info "wrote $UNDO"\n')
        else:
            out.append('info "nothing to undo for this command"\n')
        out.append('\nsay "4/5 apply"\n')
        out.append(self.apply.rstrip("\n") + "\n")
        out.append('\nsay "5/5 verify"\nVFAIL=0\n')
        out.append('v() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; '
                   'else info "FAIL $what"; VFAIL=$((VFAIL + 1)); fi; }\n')
        out.append(self.verify.rstrip("\n") + "\n" if self.verify else "")
        out.append('say "done ($VFAIL verify failure(s))"\n')
        if self.undo_needed:
            if self.state_path == state_dir(self.site):
                out.append('echo "Undo: sudo bash $UNDO   (or: item17 undo run $(basename "$UNDO" .sh))"\n')
            else:
                out.append('echo "Undo (from a root terminal): bash $UNDO"\n')
        out.append('((VFAIL == 0)) || exit 1\n')
        return "".join(out)

    def undo_script(self) -> str:
        s = self.site
        return (f"#!/usr/bin/env bash\n"
                f"# shellcheck disable=SC2034 # one variable block is shared by run.sh and its undo\n"
                f"# item17-undo: {self.undo_what} (site {s.name}, written @TS@)\n"
                f"# Shows what it reverses, asks y/N, then reverses it. SIMULATE=1 ROOT=<tmp> bash <this> --yes in tests.\n"
                + PRELUDE
                + 'TS="@TS@"\n'
                + f'STATE="$ROOT{self.state_path}"\n'
                + f'INSTALL_LOCK="{self.install_lock}"\n' + INSTALL_LOCK
                + "".join(f"{n}={q(v)}\n" for n, v in self.vars)
                + "".join(f"{n}=({words(v)})\n" for n, v in self.arrays)
                + SIM_PY
                + self.undo_prelude.rstrip("\n") + "\n"
                + self.undo.rstrip("\n") + "\n")

    # ------------------------------------------------------------ writing
    def write(self, out_dir: str) -> str:
        dest = os.path.join(out_dir, self.ident)
        if os.path.exists(dest):
            shutil.rmtree(dest)
        os.makedirs(dest)
        sums, listing = [], []
        for path, content in sorted(self.files.items()):
            fp = os.path.join(dest, "payload", path.lstrip("/"))
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            data = content if isinstance(content, bytes) else content.encode("utf-8")
            with open(fp, "wb") as f:
                f.write(data)
            os.chmod(fp, self.modes[path])
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {path}")
            listing.append(path)
        with open(os.path.join(dest, "SHA256SUMS"), "w") as f:
            f.write("\n".join(sums) + ("\n" if sums else ""))
        with open(os.path.join(dest, "files.list"), "w") as f:
            f.write("\n".join(listing) + ("\n" if listing else ""))
        for name, text in (("run.sh", self.script()), ("undo.sh.in", self.undo_script() if self.undo_needed else None)):
            if text is None:
                continue
            p = os.path.join(dest, name)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(p, 0o755)
        return dest


def deliver(dest: str, simulate_root: str | None = None, run: bool = False, env: dict | None = None,
            stream=None) -> int:
    """Simulate, run (root, interactive) or print the run line for a written bundle."""
    stream = stream or sys.stdout
    script = os.path.join(dest, "run.sh")
    if simulate_root:
        e = dict(os.environ if env is None else env)
        root = os.path.realpath(simulate_root)
        if root == "/" or not os.path.isdir(root):
            print(f"--simulate needs --root <an existing temp dir>, not {simulate_root} ({root})", file=stream)
            return 2
        e.update({"SIMULATE": "1", "ROOT": root})
        r = subprocess.run(["bash", script, "--yes"], env=e)
        return r.returncode
    print(f"built {dest}", file=stream)
    print(f"  review: {script}" + (f" and {dest}/payload" if os.path.isdir(os.path.join(dest, 'payload')) else ""),
          file=stream)
    if run:
        if os.geteuid() != 0:
            print("  --run needs root: sudo item17 ... --run", file=stream)
            return 1
        return subprocess.run(["bash", script]).returncode
    print(f"  run:    sudo bash {script}", file=stream)
    return 0
