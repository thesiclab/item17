"""item17 preflight: is this host fit for the framework? Read-only, no root needed.

Every requirement is reported PASS, WARN or FAIL with what was found. An untested OS is a WARN, not a FAIL: Ubuntu 24.04 is the tested system; Debian 13 and Fedora 41+ likely work (systemd >= 255).
install-core runs the same checks again as root before it changes anything.

The host is reached through `Host` (files under a root, commands through a runner), so tests give it a fake one.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field

from common import config

TESTED_OS = {"ubuntu-24.04"}
UNTESTED_OS = ("debian-13", "fedora-41", "fedora-42", "fedora-43")   # likely work: systemd >= 255
MIN_KERNEL = "6.5"
MIN_SYSTEMD = 255
MIN_PYTHON = (3, 11)
AGW_SHA256 = "1b2fc01a2de29ca113bbb6258b5cae7b1eb3c724071c09d687a449132f2f42f8"   # v1.7.0 linux-amd64 (VENDOR.md)
TOOLS = ("nft", "setpriv", "runuser", "ss", "systemd-sysusers", "systemd-tmpfiles", "systemd-creds", "sha256sum")
STUB_RESOLVERS = {"127.0.0.53", "127.0.0.1", "::1"}
# The TPM2 libraries systemd 255 loads at run time (dlopen) for `systemd-creds --with-key=host+tpm2`. Not installed on
# the stock Ubuntu 24.04 server cloud image. Names from the noble archive (source tpm2-tss 4.0.1-7.1ubuntu5.1,
# pool/main/t/tpm2-tss); they are the t64 packages that provide what systemd 255.4-1ubuntu8 lists under Suggests
# (libtss2-esys-3.0.2-0, libtss2-mu-4.0.1-0, libtss2-rc0, libtss2-tcti-device0).
TPM2_LIBS_UBUNTU_2404 = ("libtss2-esys-3.0.2-0t64", "libtss2-rc0t64", "libtss2-mu-4.0.1-0t64", "libtss2-tcti-device0t64")
TPM2_LIBS_OTHER = ("install your distribution's tpm2-tss libraries (libtss2-esys, libtss2-rc, libtss2-mu, "
                   "libtss2-tcti-device)")
TPM2_FALLBACK = "credentials sealed with the host key only (trial mode, weaker: a copy of this disk can open sealed keys)"


def tpm2_libs_hint(os_name: str) -> str:
    """How to install the TPM2 libraries on this OS: the exact apt line on the tested OS, the library names elsewhere."""
    if os_name == "ubuntu-24.04":
        return "sudo apt install " + " ".join(TPM2_LIBS_UBUNTU_2404)
    return TPM2_LIBS_OTHER


def tpm2_check(host: "Host", os_name: str) -> tuple[bool, str]:
    """(usable, found) for systemd-creds' TPM2. `systemd-creds has-tpm2` exits 0 only when every part is there and
    prints one +/- line per part (firmware, driver, system, subsystem, libraries). Every missing part is named, and a
    missing `libraries` part also names the packages to install. No TPM at all (no /dev/tpmrm0 and no firmware TPM)
    is reported as absent."""
    rc, out = host.run(["systemd-creds", "has-tpm2"])
    if rc == 0:
        return True, "present"
    parts = {w[1:]: w[0] == "+" for w in out.split() if w[:1] in "+-" and len(w) > 1}
    missing = [k for k, have in parts.items() if not have]
    if not host.exists("/dev/tpmrm0") and parts.get("firmware") is not True:
        return False, "absent: " + TPM2_FALLBACK
    detail = f"missing: {', '.join(missing)}" if missing else f"has-tpm2 exited {rc}"
    found = f"a TPM is there but systemd-creds cannot use it ({detail})"
    if "libraries" in missing:
        found += f"; for the libraries: {tpm2_libs_hint(os_name)}"
    others = [m for m in missing if m != "libraries"]
    if others:
        found += f"; {', '.join(others)} is firmware or kernel setup, not a package"
    return False, found + "; until then " + TPM2_FALLBACK


def version_tuple(v: str) -> tuple[int, ...]:
    out = []
    for part in re.split(r"[.-]", v):
        if not part.isdigit():
            break
        out.append(int(part))
    return tuple(out)


@dataclass
class Host:
    """What preflight may look at. `root` prefixes file paths; `run(argv) -> (rc, stdout)`; `which(name)`."""

    root: str = "/"
    runner: object = None
    which_fn: object = None
    euid: int = field(default_factory=os.geteuid)

    def p(self, path: str) -> str:
        return path if self.root in ("", "/") else os.path.join(self.root, path.lstrip("/"))

    def read(self, path: str) -> str | None:
        try:
            with open(self.p(path), encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def exists(self, path: str) -> bool:
        return os.path.lexists(self.p(path))

    def run(self, argv: list[str]) -> tuple[int, str]:
        if self.runner is not None:
            return self.runner(argv)
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=20)
            return r.returncode, r.stdout
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""

    def which(self, name: str) -> str | None:
        if self.which_fn is not None:
            return self.which_fn(name)
        return shutil.which(name, path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")


def os_id(host: Host) -> str:
    txt = host.read("/etc/os-release") or ""
    kv = {}
    for line in txt.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")   # os-release allows either quote
    return f"{kv.get('ID', 'unknown')}-{kv.get('VERSION_ID', '')}"


def _sha256(path: str) -> str | None:
    import hashlib
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def checks(host: Host | None = None, site: "config.Site | None" = None, agw_bin: str | None = None) -> list[tuple]:
    """[(status, what, found)] with status PASS | WARN | FAIL."""
    host = host or Host()
    s = site or config.site()
    out: list[tuple] = []

    def res(ok, what, found, warn=False):
        out.append(("PASS" if ok else ("WARN" if warn else "FAIL"), what, found))

    # operating system: tested, untested (WARN) or unknown (WARN)
    oid = os_id(host)
    if oid in TESTED_OS:
        res(True, "tested OS (Ubuntu 24.04)", oid)
    else:
        known = " (listed as likely to work)" if oid in UNTESTED_OS else ""
        res(False, "tested OS (Ubuntu 24.04)", f"{oid}: untested{known}; systemd >= 255 is what matters", warn=True)
    rc, arch = host.run(["uname", "-m"])
    res(arch.strip() == "x86_64", "amd64 (the pinned agentgateway binary)", arch.strip() or "unknown")
    rc, kver = host.run(["uname", "-r"])
    kv = kver.strip()
    res(version_tuple(kv) >= version_tuple(MIN_KERNEL), f"kernel >= {MIN_KERNEL} (SO_PEERPIDFD)", kv or "unknown")
    rc, sd = host.run(["systemctl", "--version"])
    sdv = (sd.split() + ["", "0"])[1] if sd else "0"
    res(version_tuple(sdv) >= (MIN_SYSTEMD,), f"systemd >= {MIN_SYSTEMD}", sdv or "none")
    res(host.exists("/sys/fs/cgroup/cgroup.controllers"), "cgroup v2 (unified hierarchy)",
        "unified" if host.exists("/sys/fs/cgroup/cgroup.controllers") else "not unified")
    # the interpreter the units run, not the one on PATH
    py = s.python
    rc, pyv = host.run([py, "-I", "-c", "import sys,tomllib,cryptography,jwt;print('%d.%d' % sys.version_info[:2])"])
    pv = pyv.strip()
    res(rc == 0 and version_tuple(pv) >= MIN_PYTHON,
        f"{py} >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]} with tomllib, cryptography, jwt",
        pv if rc == 0 else "missing or an import failed")
    for t in TOOLS:
        w = host.which(t)
        res(bool(w), f"{t} present", w or "not found")
    # agentgateway: the pinned binary, by sha256
    agw = agw_bin or s.v("gateway", "agentgateway")
    got = _sha256(host.p(agw)) if host.exists(agw) else None
    if got is None:
        res(False, "agentgateway v1.7.0 present", f"{agw} not found (tools/fetch-agentgateway.sh)", warn=True)
    else:
        res(got == AGW_SHA256, "agentgateway sha256 matches the v1.7.0 pin", agw)
    # not in a container
    rc, virt = host.run(["systemd-detect-virt", "-c"])
    v = virt.strip() or "none"
    res(v == "none", "not in a container", v)
    # the job uid block is free of users and subuid ranges that are not ours
    res(*_uid_block(host, s))
    # DNS: the units allow only a local stub resolver
    ns = [ln.split()[1] for ln in (host.read("/etc/resolv.conf") or "").splitlines()
          if ln.startswith("nameserver") and len(ln.split()) > 1]
    res(bool(ns) and all(n in STUB_RESOLVERS for n in ns), "local stub resolver in /etc/resolv.conf",
        ", ".join(ns) or "no nameserver line; the fetch unit allows only 127.0.0.53 or 127.0.0.1 for DNS")
    # a host firewall reload flushes our tables until PartOf= brings them back
    fw = [u for u in ("nftables.service", "firewalld.service") if host.run(["systemctl", "is-enabled", u])[1].strip()
          == "enabled"]
    res(not fw, "no host firewall service that flushes tables", ", ".join(fw) + " enabled: a reload flushes our "
        "tables until their units restart" if fw else "none enabled", warn=True)
    # SELinux: reported; enforcing is untested
    se = (host.read("/sys/fs/selinux/enforce") or "").strip()
    res(se != "1", "SELinux not enforcing (untested)", {"1": "enforcing", "0": "permissive"}.get(se, "absent"),
        warn=True)
    # TPM2: recommended; without it systemd-creds uses the host key alone
    tpm, found = tpm2_check(host, oid)
    res(tpm, "TPM2 for systemd-creds (host key + TPM2)", found, warn=True)
    # core_pattern: LimitCORE=0 means nothing when cores are piped to a collector (issue #18; apport on stock Ubuntu)
    res(*core_pattern_check(host))
    # the existing-setup path: the operator's user manager must run for migrate's cutover
    op = s.operator
    linger = host.exists(f"/var/lib/systemd/linger/{op}")
    res(linger, f"linger for the operator {op} (migrate cuts over user timers)",
        "yes" if linger else f"no (loginctl enable-linger {op}); only needed by migrate", warn=True)
    return out


def _uid_block(host: Host, s) -> tuple:
    lo, hi = s.uid_min, s.uid_max
    clash = []
    for line in (host.read("/etc/passwd") or "").splitlines():
        parts = line.split(":")
        if len(parts) > 2 and parts[2].isdigit() and lo <= int(parts[2]) <= hi and not parts[0].startswith("job-"):
            clash.append(f"user {parts[0]} ({parts[2]})")
    for f in ("/etc/subuid", "/etc/subgid"):
        for line in (host.read(f) or "").splitlines():
            parts = line.split(":")
            if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                a, n = int(parts[1]), int(parts[2])
                if a <= hi and a + n - 1 >= lo:
                    clash.append(f"{os.path.basename(f)} range of {parts[0]} ({a}-{a + n - 1})")
    return (not clash, f"job uid block {lo}-{hi} free (only job-* users)", "; ".join(clash) or "free")


APPORT_HINT = ("apport: sudo systemctl disable --now apport.service (its stop sets core_pattern to the file "
               "pattern core); if the pipe stays, a sysctl file or another service sets it: grep -rs core_pattern "
               "/etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /etc/sysctl.conf")


def core_pattern_check(host: Host) -> tuple:
    """(ok, what, found[, warn]) for res(): the rule `check` and the nightly check apply (newjob.judge_core_pattern).
    A FAIL, because every job's crash would hand its memory, tokens included, to the collector."""
    CORE_PATTERN = "/proc/sys/kernel/core_pattern"
    what = "core_pattern keeps LimitCORE=0 (no collector that ignores the limit receives a job's memory)"
    pat = host.read(CORE_PATTERN)
    if pat is None:
        # this host: the file is world-readable, so not reading it is a failure; a copied tree may not have /proc
        return False, what, f"{CORE_PATTERN} not readable", os.path.realpath(host.root or "/") != "/"
    pattern = pat.strip()
    if not pattern.startswith("|"):
        return True, what, pattern
    argv = pattern[1:].split()
    if argv and (argv[0] == "/bin/false" or
                 (argv[0] in ("/usr/lib/systemd/systemd-coredump", "/lib/systemd/systemd-coredump") and
                  len(argv) > 6 and argv[6] == "%c")):
        return True, what, pattern
    return False, what, "a collector may bypass LimitCORE=0" + ("; " + APPORT_HINT if "apport" in pat else "")


def report(results: list[tuple]) -> str:
    lines = [f"{st:5} {what}: {found}" for st, what, found in results]
    n = {k: sum(1 for r in results if r[0] == k) for k in ("PASS", "WARN", "FAIL")}
    lines.append(f"preflight: {n['PASS']} pass, {n['WARN']} warn, {n['FAIL']} fail")
    return "\n".join(lines)


def uid_block_bash(site: "config.Site | None" = None) -> str:
    """The job uid block check (_uid_block) as bash, for the root scripts' checks at apply time: no user but job-* and no
    subordinate uid or gid range inside the block (a range there lets a rootless container map one of its ids onto a
    job's uid). Under SIMULATE=1 the users come from $ROOT/etc/passwd; otherwise from getent (NSS too)."""
    s = site or config.site()
    lo, hi = int(s.uid_min), int(s.uid_max)
    return r"""uid_block_clash() { # prints every user and subordinate range inside the job uid block
	local pw
	if [[ "$SIMULATE" == 1 ]]; then pw="$(cat "$ROOT/etc/passwd" 2>/dev/null || true)"; else pw="$(getent passwd || true)"; fi
	awk -F: -v lo=@LO@ -v hi=@HI@ '$3 ~ /^[0-9]+$/ && $3+0 >= lo && $3+0 <= hi && $1 !~ /^job-/ {print "user " $1 " (" $3 ")"}' <<<"$pw"
	local f
	for f in /etc/subuid /etc/subgid; do
		[[ -r "$ROOT$f" ]] || continue
		awk -F: -v lo=@LO@ -v hi=@HI@ -v f="${f##*/}" 'NF == 3 && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $2+0 <= hi && ($2 + $3 - 1) >= lo {print f " range of " $1 " (" $2 "-" ($2 + $3 - 1) ")"}' "$ROOT$f"
	done
}
UID_CLASH="$(uid_block_clash | paste -sd ';' -)"
if [[ -z "$UID_CLASH" ]]; then ok "job uid block @LO@-@HI@ free (only job-* users, no subuid/subgid range)"; else bad "job uid block @LO@-@HI@ holds: $UID_CLASH"; fi
""".replace("@LO@", str(lo)).replace("@HI@", str(hi))


def bash_checks(site: "config.Site | None" = None) -> str:
    """The same requirements as bash for install-core's checks (run as root, at apply time). OS is a WARN."""
    return uid_block_bash(site) + r"""os_id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2);i=$2} $1=="VERSION_ID"{gsub(/"/,"",$2);v=$2} END{print i"-"v}' /etc/os-release 2>/dev/null || true)"
if [[ "$os_id" == "ubuntu-24.04" ]]; then ok "tested OS ($os_id)"; else warn "untested OS ($os_id): Ubuntu 24.04 is tested; systemd >= 255 is what matters"; fi
version_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" == "$2" ]]; }
# a simulation may state the host's answers (SIM_SYSTEMD_VERSION, SIM_KERNEL_RELEASE, SIM_CGROUP2), so the same
# script is tested the same way on any machine; without them it reads this host, as the real run does
if [[ "$SIMULATE" == 1 && -n "${SIM_SYSTEMD_VERSION:-}" ]]; then sd_ver="$SIM_SYSTEMD_VERSION"
else sd_ver="$(PATH=/usr/bin:/bin systemctl --version 2>/dev/null | awk 'NR==1{print $2}' || true)"; fi
check "systemd >= 255 (found ${sd_ver:-none})" version_ge "${sd_ver:-0}" 255
if [[ "$SIMULATE" == 1 && -n "${SIM_KERNEL_RELEASE:-}" ]]; then k_ver="${SIM_KERNEL_RELEASE%%-*}"
else k_ver="$(uname -r | cut -d- -f1)"; fi
check "kernel >= 6.5 for SO_PEERPIDFD (found $k_ver)" version_ge "$k_ver" 6.5
if [[ "$SIMULATE" == 1 && -n "${SIM_CGROUP2:-}" ]]; then check "cgroup v2" test "$SIM_CGROUP2" = 1
else check "cgroup v2" test -e /sys/fs/cgroup/cgroup.controllers; fi
check "$PY with tomllib, cryptography, jwt" "$PY" -I -c "import cryptography, jwt, tomllib"
for tool in nft setpriv runuser ss systemd-sysusers systemd-tmpfiles; do check "$tool present" command -v "$tool"; done
"""
