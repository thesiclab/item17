"""newjob: one command makes a job class real.

  newjob <class>                 build everything for jobs/<class>/job.toml into build/<class>/ and
                                 write the operator-run apply script (checks, plan, y/N, apply, verify, undo)
  newjob <class> --skeleton      write a manifest skeleton with the next free uid, then stop
  newjob --check                 compare installed state with the manifests (read-only, no root needed
                                 for what it can see; says what it could not see)

The operator runs it without root. Refuses when the class's unit or user already exists.
"""

from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import paths  # noqa: E402
from manifest import generate  # noqa: E402
from common import config  # noqa: E402
from manifest import schema  # noqa: E402
from manifest.schema import ManifestError, load, load_dir  # noqa: E402


def _P() -> str:
    """The site prefix."""
    return config.site().prefix


def _E() -> str:
    """/etc/<prefix>"""
    return config.site().etc

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SKELETON = """# Job-class manifest. Fill in, then run `newjob {cls}` again.
schema = 1
class = "{cls}"
uid = {uid}
description = ""
command = ["/usr/bin/python3", "-I", "/srv/jobs/{cls}/{cls}.py"]
enabled = true

[schedule]
on_calendar = []

[token]
ttl_seconds = 900

[sandbox]
runtime_max_sec = 3600
bind_read_only = []

[io]
publishes = false
consumes_queue = false
reads_pub = []
submits_to = []

# [routes.telegram]   target (site.toml) or chat_id and topic; verbs, max_bytes, content, words, link_hosts
# [routes.fetch]      hosts = ["exact.host"], max_bytes
# [routes.anthropic]  betas = [...]
# [routes.mcp.servers] <server> = ["read tool", ...]

[quota]
requests_per_minute = 30
max_connections = 4
"""

AGENT_SKELETON = """# Agent job. Install the brief at the path below, then run `newjob {cls}` again.
schema = 1
class = "{cls}"
uid = {uid}
description = ""
command = ["{py}", "-I", "{fw}/tools/agent_job.py"]

[helpers]
test = ["{py}", "-I", "{fw}/tools/agent_job.py", "--test"]

[schedule]
on_calendar = ["Mon *-*-* 08:00:00"]

[agent]
engine = "claude"
brief = "/usr/local/lib/{prefix}-briefs/{cls}.md"
time_limit_sec = 1800
notify = false

[sandbox]
runtime_max_sec = 2400

[sandbox.hardening_opt_out]
MemoryDenyWriteExecute = "Claude Code needs writable and executable memory for its JavaScript JIT at startup"

[io]
publishes = true

[routes.anthropic]
betas = ["@claude-code"]

# [routes.telegram]
# target = "{cls}"           # configure [telegram.targets] in site.toml
# verbs = ["sendMessage"]
# max_bytes = 4000
# content = "text"

[credentials]
raw = ["claude-token"]
"""

HERMES_SKELETON = """# Persistent agent job: install Hermes, stage the named profile, and opt in to the Ollama route.
schema = 1
class = "{cls}"
uid = {uid}
description = ""
command = ["{py}", "-I", "{fw}/tools/agent_job.py"]

[helpers]
test = ["{py}", "-I", "{fw}/tools/agent_job.py", "--test"]

[agent]
engine = "hermes"
python = "/usr/local/lib/{prefix}-hermes/current/bin/python"
profile = "{cls}"
model = "qwen3:8b"
toolsets = []
dispatch_users = ["{operator}"]

[service]
heartbeat_sec = 60

[routes.ollama]
models = ["qwen3:8b"]
"""


# ---------------------------------------------------------------- system views (injectable root)

class System:
    """What newjob can see of the installed system. `root` prefixes every path (tests); user and group
    lookups read <root>/etc/passwd and <root>/etc/group when root != '/', else the real NSS."""

    def __init__(self, root: str = "/"):
        self.root = root

    def p(self, path: str) -> str:
        return os.path.join(self.root, path.lstrip("/")) if self.root != "/" else path

    def _db(self, name):
        rows = {}
        try:
            with open(self.p(f"/etc/{name}")) as f:
                for line in f:
                    parts = line.rstrip("\n").split(":")
                    if len(parts) >= 4:
                        rows[parts[0]] = parts
        except OSError:
            pass
        return rows

    def user(self, name: str):
        if self.root != "/":
            r = self._db("passwd").get(name)
            return None if r is None else {"uid": int(r[2]), "gid": int(r[3]), "home": r[5], "shell": r[6]}
        try:
            pw = pwd.getpwnam(name)
            return {"uid": pw.pw_uid, "gid": pw.pw_gid, "home": pw.pw_dir, "shell": pw.pw_shell}
        except KeyError:
            return None

    def users_in_block(self) -> dict[str, int]:
        if self.root != "/":
            rows = self._db("passwd")
            return {n: int(r[2]) for n, r in rows.items() if schema.UID_MIN <= int(r[2]) <= schema.UID_MAX}
        return {pw.pw_name: pw.pw_uid for pw in pwd.getpwall() if schema.UID_MIN <= pw.pw_uid <= schema.UID_MAX}

    def uid_taken(self, uid: int) -> str | None:
        if self.root != "/":
            for n, r in self._db("passwd").items():
                if int(r[2]) == uid:
                    return n
            return None
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return None

    def group_members(self, name: str):
        if self.root != "/":
            r = self._db("group").get(name)
            return None if r is None else [m for m in r[3].split(",") if m]
        try:
            return list(grp.getgrnam(name).gr_mem)
        except KeyError:
            return None

    def groups_of(self, user: str) -> list[str]:
        """Every group that lists `user` as a member (supplementary memberships)."""
        if self.root != "/":
            return sorted(n for n, r in self._db("group").items() if user in r[3].split(","))
        return sorted(g.gr_name for g in grp.getgrall() if user in g.gr_mem)

    def listdir(self, path: str) -> list[str] | None:
        """None = absent; raises PermissionError when present but unreadable."""
        try:
            return sorted(os.listdir(self.p(path)))
        except (FileNotFoundError, NotADirectoryError):
            return None

    def read(self, path: str) -> str | None:
        """None = absent; raises PermissionError when present but unreadable."""
        try:
            with open(self.p(path)) as f:
                return f.read()
        except FileNotFoundError:
            return None

    def exists(self, path: str) -> bool:
        return os.path.lexists(self.p(path))

    def presence(self, path: str) -> str:
        """'present' | 'absent' | 'hidden' (a parent directory refuses us). lstat only: never opens."""
        try:
            os.lstat(self.p(path))
            return "present"
        except FileNotFoundError:
            return "absent"
        except NotADirectoryError:
            return "absent"
        except PermissionError:
            return "hidden"


# ---------------------------------------------------------------- gateway credentials

CRED_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _agw():
    from agentgateway import gen as agw_gen
    return agw_gen


def loaded_agw_credentials(sysv: System) -> set[str] | None:
    """Names i17-agw.service loads (its 10-credentials.conf drop-in, written by install-core from
    the sealed files). None when the drop-in cannot be read; empty set when it is absent."""
    try:
        txt = sysv.read(_agw().AGW_CRED_DROPIN)
    except PermissionError:
        return None
    names = set()
    for line in (txt or "").splitlines():
        line = line.strip()
        if line.startswith("LoadCredentialEncrypted="):
            names.add(line.split("=", 1)[1].split(":", 1)[0])
    return names


def credential_findings(manifests: dict, sysv: System) -> tuple[list[str], list[str], list[str]]:
    """For every gateway credential the agentgateway config generated from `manifests` points at:
    sealed in /etc/credstore.encrypted/i17-agw/ (existence test only, never opened) AND loaded by
    i17-agw.service. agentgateway v1.7.0 does not start when a route's key file is missing, so a
    missing one would take the whole gateway down. Returns (ok, problems, not_visible)."""
    agw = _agw()
    ok, problems, hidden = [], [], []
    loaded = loaded_agw_credentials(sysv)
    for name, need in agw.required_credentials(manifests).items():
        who = f"route {'/'.join(need['routes'])} of class {', '.join(need['classes'])}"
        if not CRED_NAME_RE.fullmatch(name):  # pragma: no cover - names come from gen.CRED_FILES
            problems.append(f"{who} needs credential {name!r}: not a valid credential name")
            continue
        store = f"{agw.AGW_CREDSTORE}/{name}"
        state = sysv.presence(store)
        if state == "absent":
            problems.append(f"{who} needs gateway credential {name}, not sealed in {agw.AGW_CREDSTORE}/ "
                            f"(agentgateway would not start). Seal it, re-run install-core, then newjob.")
            continue
        if loaded is None:
            if state == "hidden":
                problems.append(f"{who} needs gateway credential {name}: cannot see {agw.AGW_CREDSTORE}/ "
                                f"nor read {agw.AGW_CRED_DROPIN}; cannot verify it is sealed")
            else:
                hidden.append(f"{agw.AGW_CRED_DROPIN} (permission): {name} sealed, load not verified")
            continue
        if name not in loaded:
            problems.append(f"{who} needs gateway credential {name}: "
                            + ("sealed but " if state == "present" else "")
                            + f"not loaded by {_P()}-agw.service ({agw.AGW_CRED_DROPIN}); "
                            f"re-run install-core so it loads it")
            continue
        if state == "hidden":
            ok.append(f"gateway credential {name} loaded by {_P()}-agw ({who}); the sealed file itself is "
                      f"not visible without root ({agw.AGW_CREDSTORE}/ is 0700), the apply script re-checks it")
        else:
            ok.append(f"gateway credential {name} sealed and loaded ({who})")
    return ok, problems, hidden


def raw_credstore(m) -> str:
    """Where a class's raw credentials ([credentials] raw) are sealed; its units load each with
    LoadCredentialEncrypted= (generate.service)."""
    return f"{paths.CREDSTORE}/job-{m.job_class}"


def raw_credential_findings(manifests: dict, sysv: System) -> tuple[list[str], list[str], list[str]]:
    """Every raw credential a class's units load must be sealed (existence test only, never opened): systemd refuses
    to start a unit whose LoadCredentialEncrypted= file is missing. Returns (ok, problems, not_visible); the credential
    store is root 0700, so without root the sealed files are not visible and the install script re-checks them."""
    ok, problems, hidden = [], [], []
    for cls, m in sorted(manifests.items()):
        for c in m.raw_credentials:
            path = f"{raw_credstore(m)}/{c}"
            state = sysv.presence(path)
            if state == "absent":
                problems.append(f"{cls}: class credential {c} not sealed in {raw_credstore(m)}/ (the class would not "
                                f"start; item17 seal {c} --for class:{cls})")
            elif state == "hidden":
                hidden.append(f"{cls}: {path} (permission): class credential {c} not verified")
            else:
                ok.append(f"{cls}: class credential {c} sealed")
    return ok, problems, hidden


def adapter_credstore(service: str) -> str:
    """Where a site adapter service's credentials are sealed (common/registry.py Adapter.service)."""
    return f"/etc/credstore.encrypted/{_P()}-{service}"


def adapter_cred_dropin(service: str) -> str:
    return f"/etc/systemd/system/{_P()}-{service}.service.d/10-credentials.conf"


def _loaded(sysv, dropin):
    try:
        txt = sysv.read(dropin)
        return {ln.split("=", 1)[1].split(":", 1)[0] for ln in (txt or "").splitlines()
                if ln.strip().startswith("LoadCredentialEncrypted=")}
    except PermissionError:
        return None


def login_findings(manifests: dict, sysv: System) -> tuple[list[str], list[str], list[str]]:
    """Every adapter route a manifest names (the site package's registry) needs the adapter's credential sealed in
    /etc/credstore.encrypted/<prefix>-<service>/ (existence only, never opened), loaded by its service, and the
    route's fixed file (a certificate pin, a CA). Without them the route answers 503 (the gateway stays up), so the job
    fails at its first call: reported here before that."""
    from common import registry
    ok, problems, hidden = [], [], []
    specs = registry.adapters()
    need: dict[str, list[str]] = {}
    for cls, m in manifests.items():
        for r in m.routes:
            if r in specs and specs[r].credential:
                need.setdefault(r, []).append(cls)
    if not need:
        return ok, problems, hidden
    shared = registry.SHARED_SERVICE
    read_routes = sorted(r for r in need if not specs[r].own_service)
    if read_routes and not sysv.exists(f"/etc/systemd/system/{_P()}-{shared}.service"):
        problems.append(f"login adapters: {_P()}-{shared}.service not installed (routes {', '.join(read_routes)})")
    for route, classes in sorted(need.items()):
        spec = specs[route]
        cred, fixed = spec.credential, spec.fixed_file
        unit = f"{_P()}-{spec.service}.service"
        store, dropin = adapter_credstore(spec.service), adapter_cred_dropin(spec.service)
        if spec.own_service and not sysv.exists(f"/etc/systemd/system/{unit}"):
            problems.append(f"login adapters: {unit} not installed (route {route})")
        loaded = _loaded(sysv, dropin)
        who = f"route {route} of class {', '.join(sorted(classes))}"
        state = sysv.presence(f"{store}/{cred}")
        if state == "absent":
            problems.append(f"{who} needs login credential {cred}, not sealed in {store}/")
        elif loaded is not None and cred not in loaded:
            problems.append(f"{who} needs login credential {cred}: not loaded by {unit} ({dropin})")
        elif loaded is None:
            hidden.append(f"{dropin} (permission): {cred} load not verified")
        else:
            ok.append(f"login credential {cred} " + ("sealed and " if state == "present" else "") + f"loaded ({who})")
        if spec.extra_credentials:
            for item in (x for c in classes for x in spec.extra_credentials(manifests[c].routes[route])):
                st = sysv.presence(f"{store}/{item}")
                if st == "absent":
                    problems.append(f"{who}: credential {item} not sealed in {store}/")
                elif loaded is not None and item not in loaded:
                    problems.append(f"{who}: credential {item} not loaded by {unit} ({dropin})")
        if fixed:
            if sysv.exists(fixed):
                ok.append(f"{who}: {fixed} present")
            else:
                problems.append(f"{who}: {fixed} missing (the adapter's install writes it)")
        # more sealed names and fixed files a class's parameters need (Adapter.extra_needs: a verb with a key of its
        # own, such as a read through a forced-command key, and that verb's known_hosts file)
        if spec.extra_needs:
            seen_needs = set()
            for c in sorted(classes):
                for item, item_fixed in spec.extra_needs(manifests[c].routes[route]):
                    if (item, item_fixed) in seen_needs:
                        continue
                    seen_needs.add((item, item_fixed))
                    st = sysv.presence(f"{store}/{item}")
                    if st == "absent":
                        problems.append(f"{who} needs login credential {item}, not sealed in {store}/")
                    elif loaded is None:
                        hidden.append(f"{dropin} (permission): {item} load not verified")
                    elif item not in loaded:
                        problems.append(f"{who} needs login credential {item}: not loaded by {unit}")
                    else:
                        ok.append(f"login credential {item} " + ("sealed and " if st == "present" else "")
                                  + f"loaded ({who})")
                    if item_fixed:
                        if sysv.exists(item_fixed):
                            ok.append(f"{who}: {item_fixed} present")
                        else:
                            problems.append(f"{who}: {item_fixed} missing (the adapter's install writes it)")
    return ok, problems, hidden


def route_findings(manifests: dict, sysv: System) -> tuple[list[str], list[str], list[str]]:
    """The site package's gateway routes' own checks (common/registry.py GatewayRoute.findings), e.g. an adapter
    service behind a route and the credentials sealed for it: (ok, problems, not visible)."""
    from common import registry
    ok, problems, hidden = [], [], []
    for g in registry.gateway_routes().values():
        if g.findings is not None:
            o, p, h = g.findings(manifests, sysv)
            ok += o
            problems += p
            hidden += h
    return ok, problems, hidden


def restart_services() -> list[str]:
    """<prefix>-<name>.service of every gateway route service that reads the installed manifests at start."""
    from common import registry
    out: list[str] = []
    for g in registry.gateway_routes().values():
        out += [f"{_P()}-{n}.service" for n in g.services if f"{_P()}-{n}.service" not in out]
    return out


SYSTEM_UNIT_DIR = "/etc/systemd/system/"
_INSTALL_RE = re.compile(r"(?m)^\[Install\]\s*$")
# the order units are enabled in: listeners first (a forwarder socket the job needs), the timers last
_ENABLE_ORDER = {".socket": 0, ".path": 1, ".service": 2, ".timer": 3}


def class_units(m) -> list[str]:
    """Every systemd unit file name a class generates (its services, helpers, timers, socket, relay and path units,
    and a plugin's), from generate.files_for, sorted."""
    return sorted(p[len(SYSTEM_UNIT_DIR):] for p in generate.files_for(m)
                  if p.startswith(SYSTEM_UNIT_DIR) and "/" not in p[len(SYSTEM_UNIT_DIR):])


def activators(m, only_enabled: bool = True) -> list[str]:
    """The units of a class that an install enables and starts: every generated unit with an [Install] section (the
    timers, socket and path units, the main service of a long-running class, a plugin's), listeners first and timers
    last. Empty for a manifest with enabled = false unless only_enabled is False (removal disables them all)."""
    if only_enabled and not m.enabled:
        return []
    files = generate.files_for(m)
    names = [n for n in class_units(m) if _INSTALL_RE.search(files[SYSTEM_UNIT_DIR + n])]
    return sorted(names, key=lambda n: (_ENABLE_ORDER.get(os.path.splitext(n)[1], 2), n))


def member_groups(m) -> list[str]:
    """The supplementary groups the class's sysusers file makes its user a member of ("m job-<class> <group>")."""
    out = []
    for line in generate.sysusers(m).splitlines():
        f = line.split()
        if len(f) >= 3 and f[0] == "m" and f[1] == m.user and f[2] not in out:
            out.append(f[2])
    return sorted(out)


def retired_uids_path() -> str:
    """remove-class records each removed class's uid here: its retained state (/var/lib/<class>, /srv/pub/<class>,
    /srv/queue/<class>) still carries that number, so the uid is never handed to another class."""
    return f"{_E()}/retired-uids"


def retired_uids(sysv: System) -> dict[int, str]:
    """uid -> the class it belonged to, from the tombstone file ("<uid> <class> <timestamp>" per line)."""
    out: dict[int, str] = {}
    try:
        txt = sysv.read(retired_uids_path()) or ""
    except PermissionError:
        return out
    for line in txt.splitlines():
        f = line.split()
        if len(f) >= 2 and f[0].isdigit():
            out[int(f[0])] = f[1]
    return out


def next_free_uid(sysv: System, manifests: dict) -> int:
    used = {m.uid for m in manifests.values()} | set(sysv.users_in_block().values()) | set(retired_uids(sysv))
    for uid in range(schema.UID_MIN + 10, schema.UID_MAX + 1):
        if uid not in used and not sysv.uid_taken(uid):
            return uid
    raise ManifestError(f"uid block {schema.UID_MIN}-{schema.UID_MAX} is full")


# ---------------------------------------------------------------- build

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(cls: str, jobs_dir: str, out_dir: str, sysv: System) -> str:
    mpath = os.path.join(jobs_dir, cls, "job.toml")
    m = load(mpath)
    if m.job_class != cls:
        raise ManifestError(f"{mpath} declares class {m.job_class}, not {cls}")
    all_m = load_dir(jobs_dir)
    problems = []
    if sysv.user(m.user):
        problems.append(f"user {m.user} already exists")
    for u in class_units(m):
        if sysv.exists(f"/etc/systemd/system/{u}"):
            problems.append(f"unit {u} already installed")
    taken = sysv.uid_taken(m.uid)
    if taken and taken != m.user:
        problems.append(f"uid {m.uid} already used by {taken}")
    retired_by = retired_uids(sysv).get(m.uid)
    if retired_by and retired_by != cls:
        problems.append(f"uid {m.uid} was class {retired_by}'s (removed; its state still carries the number)")
    # the agentgateway config the script regenerates comes from every installed manifest: every credential it points
    # at must be sealed and loaded, or installing this job takes the gateway down
    _ok, cred_problems, _hidden = credential_findings(all_m, sysv)
    problems.extend(cred_problems)
    problems.extend(login_findings(all_m, sysv)[1])
    problems.extend(route_findings(all_m, sysv)[1])
    problems.extend(raw_credential_findings({cls: m}, sysv)[1])
    if problems:
        raise ManifestError("refusing: " + "; ".join(problems))

    files = generate.files_for(m)
    files[f"{_E()}/jobs/{cls}.toml"] = schema.installed_manifest(m)
    # the agentgateway config is not shipped: the apply script regenerates it from the manifests installed when it
    # runs (a config built now would drop a class installed in between). Generated here only to refuse early.
    _agw().render(_agw().generate(all_m))

    dest = os.path.join(out_dir, cls)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    payload = os.path.join(dest, "payload")
    sums = []
    for path, content in sorted(files.items()):
        fp = os.path.join(payload, path.lstrip("/"))
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w") as f:
            f.write(content)
        sums.append(f"{sha256(content.encode())}  {path}")
    with open(os.path.join(dest, "SHA256SUMS"), "w") as f:
        f.write("\n".join(sums) + "\n")
    script = apply_script(m, sorted(files), sorted(_agw().required_credentials(all_m)))
    ap = os.path.join(dest, f"apply-{cls}.sh")
    with open(ap, "w") as f:
        f.write(script)
    os.chmod(ap, 0o755)
    return dest


# shared by the apply script and its undo: commands that change the RUNNING system are printed under SIMULATE=1, never
# run (even when the simulation runs as root); the agentgateway config is always regenerated from the manifests
# installed at that moment, never an old copy moved back
JREAD_REGEN = r"""regen_jread() {
	env "ITEM17_SITE=$ROOT$ETC/site.toml" "$PY" -I "$ROOT$FW_LINK/install/jread_policy.py" --root "${ROOT:-/}"
}
"""


SCRIPT_HELPERS = r"""root_cmd() {
	if [[ "$SIMULATE" == 1 ]]; then echo "    SIM (not run): $*"; return 0; fi
	"$@"
}
regen_agw() {
	local cfg="$ROOT$ETC/agentgateway/config.yaml"
	env "ITEM17_SITE=$ROOT$ETC/site.toml" "$PY" -I "$ROOT$FW_LINK/agentgateway/gen.py" --manifests "$ROOT$ETC/jobs" --out "$cfg.new" || return 1
	if [[ "$SIMULATE" != 1 ]]; then
		"$AGW_BIN" -f "$cfg.new" --validate-only >/dev/null || { rm -f "$cfg.new"; echo "agentgateway refused the regenerated config"; return 1; }
	fi
	mv "$cfg.new" "$cfg"
	chmod 0640 "$cfg"
	chown "root:$PREFIX-agw" "$cfg" 2>/dev/null || true
}
""" + JREAD_REGEN


def apply_script(m, paths_: list[str], creds: list[str] = ()) -> str:
    cls = m.job_class
    for c in creds:
        if not CRED_NAME_RE.fullmatch(c):
            raise ManifestError(f"bad credential name {c!r}")
    agw = _agw()
    s = config.site()
    units = " ".join(class_units(m))
    activate = " ".join(activators(m))
    groups = []
    if m.publishes:
        groups.append(f"pub-{cls}")
    if m.consumes_queue and cls != schema.HEAL_AGENT_CLASS:
        groups.append(f"q-{m.queue_name}")
    files_list = "\n".join(f"  {p}" for p in paths_)
    rm_lines = "\n".join(f'rm -f "$ROOT{p}"' for p in paths_)
    test_u = (m.test_unit if "test" in m.helpers else ("" if m.long_running else m.unit)) if activate else ""
    raw = " ".join(m.raw_credentials)

    def _restart_lines() -> str:
        # gateway route services that read the installed manifests at start (common/registry.py GatewayRoute.services)
        return "".join(f"root_cmd systemctl try-restart {u}   # reads the manifests at start\n" for u in restart_services())

    common = f"""PREFIX={shlex.quote(_P())}
ETC={shlex.quote(_E())}
PY={shlex.quote(s.python)}
FW_LINK={shlex.quote(s.fw_lib)}
AGW_BIN={shlex.quote(s.v("gateway", "agentgateway"))}
CLS="{cls}"
USER_NAME="job-{cls}"
UNITS=({units})
ACTIVATE=({activate})
GROUPS_NEW=({' '.join(groups)})
"""
    undo = f"""#!/usr/bin/env bash
# undo newjob {cls} (@TS@): its activators off, its units stopped, its files removed, the agentgateway config
# regenerated from the manifests that remain (never an old copy moved back), the chain restarted, its user deleted.
# Leaves /var/lib/{cls} and /srv/pub|queue/{cls} for a check by hand.
# Simulation (tests, unprivileged): SIMULATE=1 ROOT=<tmp> bash <this>
set -uo pipefail
ROOT="${{ROOT:-}}"
SIMULATE="${{SIMULATE:-0}}"
if [[ "$SIMULATE" == 1 ]]; then
	[[ -n "$ROOT" && "$ROOT" != "/" && -d "$ROOT" ]] || {{ echo "SIMULATE=1 needs ROOT=<existing temp dir>" >&2; exit 1; }}
else
	[[ -z "$ROOT" ]] || {{ echo "ROOT is only for SIMULATE=1" >&2; exit 1; }}
fi
{common}{SCRIPT_HELPERS}for u in "${{ACTIVATE[@]}}"; do root_cmd systemctl disable --now "$u"; done
if [[ "${{#UNITS[@]}}" -gt 0 ]]; then root_cmd systemctl stop "${{UNITS[@]}}"; fi
{rm_lines}
regen_agw || echo "WARN: could not regenerate the agentgateway config; fix it before restarting"
if [[ "$CLS" == "{schema.HEAL_AGENT_CLASS}" ]]; then regen_jread || echo "WARN: could not regenerate the journal policy"; fi
root_cmd systemctl daemon-reload
root_cmd systemctl restart "$PREFIX-mint.service" "$PREFIX-gate.service" "$PREFIX-agw.service"
root_cmd userdel "$USER_NAME"
for g in "${{GROUPS_NEW[@]}}"; do root_cmd groupdel "$g"; done
echo "undone; left for a hand check: /var/lib/$CLS /srv/pub/$CLS /srv/queue/$CLS"
"""

    return f"""#!/usr/bin/env bash
# Generated by newjob for job class {cls}. the operator runs it:  sudo bash apply-{cls}.sh
# Checks -> printed plan -> "Go ahead? [y/N]" -> apply (TEST run, then enable) -> verify -> undo line.
# Simulation (tests, unprivileged): SIMULATE=1 ROOT=<tmp> bash apply-{cls}.sh --yes
set -euo pipefail
umask 022
HERE="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
ROOT="${{ROOT:-}}"
SIMULATE="${{SIMULATE:-0}}"
YES=0
[[ "${{1:-}}" == "--yes" ]] && YES=1
{common}UID_WANT={m.uid}
TEST_UNIT="{test_u}"
TEST_TIMEOUT={m.runtime_max_sec + 60}
# gateway credentials the regenerated agentgateway config points at (agentgateway v1.7.0 does not start
# when one is missing): each must be sealed AND loaded by {_P()}-agw.service
AGW_CREDS=({' '.join(creds)})
AGW_CREDSTORE="$ROOT{agw.AGW_CREDSTORE}"
AGW_DROPIN="$ROOT{agw.AGW_CRED_DROPIN}"
# the class's raw credentials: its units load them with LoadCredentialEncrypted= and do not start without them
RAW_CREDS=({raw})
RAW_CREDSTORE="$ROOT{raw_credstore(m)}"
TS="${{SIM_NOW:-$(date +%Y%m%dT%H%M%S)}}"
STATE="$ROOT/usr/local/lib/{_P()}-fw-install"
UNDO="$STATE/undo-job-$CLS-$TS.sh"

die() {{ echo "ERROR: $*" >&2; exit 1; }}
if [[ "$SIMULATE" == 1 ]]; then
	[[ -n "$ROOT" && "$ROOT" != "/" && -d "$ROOT" ]] || die "SIMULATE=1 needs ROOT=<existing temp dir>"
	echo "==> SIMULATION: writing under $ROOT; commands that change the running system are printed, not run"
else
	[[ "$YES" == 0 ]] || die "--yes is only for SIMULATE=1"
	[[ -z "$ROOT" ]] || die "ROOT is only for SIMULATE=1"
fi
{SCRIPT_HELPERS}
echo "==> 1/5 checks"
FAILS=0
ok() {{ echo "    ok   $*"; }}
bad() {{ echo "    FAIL $*"; FAILS=$((FAILS + 1)); }}
if [[ "$SIMULATE" != 1 ]]; then
	if [[ "$(id -u)" == 0 ]]; then ok "root"; else bad "must run as root"; fi
fi
if getent passwd "$USER_NAME" >/dev/null 2>&1; then bad "user $USER_NAME exists"; else ok "user $USER_NAME free"; fi
if getent passwd "$UID_WANT" >/dev/null 2>&1; then bad "uid $UID_WANT taken"; else ok "uid $UID_WANT free"; fi
for u in "${{UNITS[@]}}"; do
	if [[ -e "$ROOT/etc/systemd/system/$u" ]]; then bad "unit $u already installed"; else ok "unit $u free"; fi
done
if (cd "$HERE/payload" && sed 's#  /#  #' "$HERE/SHA256SUMS" | sha256sum -c --quiet -); then ok "payload matches SHA256SUMS"; else bad "payload changed since newjob built it"; fi
for c in "${{AGW_CREDS[@]}}"; do
	# existence test only: the sealed file is never opened
	if [[ -e "$AGW_CREDSTORE/$c" ]]; then ok "gateway credential $c sealed"; else bad "gateway credential $c not sealed in $AGW_CREDSTORE/ (agentgateway would not start with this config)"; fi
	if grep -qxF "LoadCredentialEncrypted=$c:{agw.AGW_CREDSTORE}/$c" "$AGW_DROPIN" 2>/dev/null; then ok "gateway credential $c loaded by {_P()}-agw"; else bad "gateway credential $c not loaded by {_P()}-agw ($AGW_DROPIN): re-run item17 install-core"; fi
done
for c in "${{RAW_CREDS[@]}}"; do
	# existence test only
	if [[ -e "$RAW_CREDSTORE/$c" ]]; then ok "class credential $c sealed"; else bad "class credential $c not sealed in $RAW_CREDSTORE/ (the class would not start)"; fi
done
if [[ -f "$ROOT{_E()}/stage1-signoff" ]]; then ok "install-core signed off (nft negative test passed)"; else bad "no $ROOT{_E()}/stage1-signoff: install-core is not signed off; no job may be installed"; fi
for s in {_P()}-mint.service {_P()}-gate.service {_P()}-agw.service; do
	if [[ -e "$ROOT/etc/systemd/system/$s" ]]; then ok "$s installed (install-core)"; else bad "$s missing: run install-core first"; fi
done
if command -v systemd-analyze >/dev/null && [[ "$SIMULATE" != 1 ]]; then
	if systemd-analyze verify "$HERE/payload/etc/systemd/system/"*.service >/dev/null 2>&1; then ok "systemd-analyze verify"; else echo "    WARN systemd-analyze verify reported problems (user may not exist yet)"; fi
fi
[[ "$FAILS" == 0 ]] || die "$FAILS check(s) failed; nothing changed"

echo "==> 2/5 plan"
echo "    install these files (root-owned, 0644):"
cat <<'LIST'
{files_list}
LIST
echo "    create user $USER_NAME (uid $UID_WANT, nologin, locked) and groups: ${{GROUPS_NEW[*]:-none}} (systemd-sysusers)"
echo "    create /var/lib/$CLS/home (root 0755) and pub/queue dirs (systemd-tmpfiles)"
echo "    regenerate the agentgateway config from the installed manifests; restart {_P()}-mint, {_P()}-gate, {_P()}-agw"
if [[ -n "$TEST_UNIT" ]]; then echo "    TEST: start $TEST_UNIT once and wait; only an exit 0 goes on"; fi
if [[ "${{#ACTIVATE[@]}}" -gt 0 ]]; then echo "    enable and start ${{ACTIVATE[*]}}"; else echo "    leave the units disabled"; fi
echo "    undo script: $UNDO"
if [[ "$YES" != 1 ]]; then
	printf "Go ahead? [y/N] "; read -r ans
	[[ "$ans" == y || "$ans" == Y ]] || {{ echo "nothing changed"; exit 0; }}
fi

echo "==> 3/5 apply"
mkdir -p "$STATE"
sed "s/@TS@/$TS/g" >"$UNDO" <<'UNDO_SCRIPT'
{undo}UNDO_SCRIPT
chmod 0700 "$UNDO"
bash -n "$UNDO" || die "the undo script does not parse; nothing changed"
while read -r _sum path; do
	install -D -m 0644 "$HERE/payload$path" "$ROOT$path"
done < "$HERE/SHA256SUMS"
systemd-sysusers --root="${{ROOT:-/}}" "$ROOT/etc/sysusers.d/{_P()}-job-$CLS.conf"
systemd-tmpfiles --root="${{ROOT:-/}}" --create "$ROOT/etc/tmpfiles.d/{_P()}-job-$CLS.conf"
root_cmd passwd -l "$USER_NAME" >/dev/null 2>&1 || true
regen_agw || die "the agentgateway config did not generate or validate (undo: sudo bash $UNDO)"
if [[ "$CLS" == "{schema.HEAL_AGENT_CLASS}" ]]; then regen_jread || die "the journal policy did not generate (undo: sudo bash $UNDO)"; fi
root_cmd systemctl daemon-reload
root_cmd systemctl restart {_P()}-mint.service {_P()}-gate.service {_P()}-agw.service
{_restart_lines()}if [[ -n "$TEST_UNIT" ]]; then
	for u in "${{ACTIVATE[@]}}"; do
		if [[ "$u" == *.socket ]]; then root_cmd systemctl start "$u"; fi
	done
	RC=0
	if [[ "$SIMULATE" == 1 ]]; then
		echo "    SIM (not run): systemctl start --wait $TEST_UNIT"
		RC="${{SIM_TEST_RC:-0}}"
	else
		timeout "$TEST_TIMEOUT" systemctl start --wait "$TEST_UNIT" || RC=$?
	fi
	if [[ "$RC" != 0 ]]; then
		for u in "${{ACTIVATE[@]}}"; do root_cmd systemctl stop "$u" || true; done
		die "the TEST run of $TEST_UNIT exited $RC: nothing enabled (journalctl -u $TEST_UNIT -n 50; undo: sudo bash $UNDO)"
	fi
	echo "    TEST passed (exit 0)"
fi
for u in "${{ACTIVATE[@]}}"; do root_cmd systemctl enable --now "$u"; done

echo "==> 4/5 verify"
if [[ "$SIMULATE" != 1 ]]; then
	getent passwd "$USER_NAME" || echo "    WARN user not visible yet"
	for u in "${{UNITS[@]}}"; do systemctl show -p User -p PrivateNetwork -p LoadCredential "$u" || true; done
	for u in "${{ACTIVATE[@]}}"; do systemctl is-enabled --quiet "$u" || echo "    WARN $u is not enabled"; done
	for s in {_P()}-mint.service {_P()}-gate.service {_P()}-agw.service; do
		systemctl is-active --quiet "$s" || echo "    WARN $s is not active"
	done
fi

echo "==> 5/5 done"
echo "    undo: sudo bash $UNDO"
"""


# ---------------------------------------------------------------- check

# systemd's unit search path, highest priority first (systemd.unit(5)). A unit file of the same name in a directory above
# /etc/systemd/system replaces the installed one; a drop-in in any of them changes it.
UNIT_DIRS_ABOVE_ETC = ["/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
                       "/run/systemd/generator.early"]
UNIT_DIRS_BELOW_ETC = ["/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached",
                       "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
                       "/lib/systemd/system", "/run/systemd/generator.late"]
# where the distribution's packages put drop-ins for every unit of a type (Ubuntu ships service.d/10-timeout-abort.conf):
# a type-wide drop-in in these is reported when it sets any key but PACKAGE_BENIGN_KEYS; a prefix one (<prefix>-job-...)
# always (no package ships those)
PACKAGE_UNIT_DIRS = ("/usr/lib/systemd/system", "/lib/systemd/system")
PACKAGE_BENIGN_KEYS = {"TimeoutStopFailureMode"}     # Ubuntu's service.d/10-timeout-abort.conf


def dropin_dirs(unit: str) -> list[str]:
    """The drop-in folder names systemd reads for `unit`, most specific first: <unit>.d, then each dash prefix
    (i17-job-.service.d, i17-.service.d) and the type (service.d), which apply to every matching unit."""
    base, typ = unit.rsplit(".", 1)
    parts = base.split("-")
    out = [f"{unit}.d"] + [f"{'-'.join(parts[:i])}-.{typ}.d" for i in range(len(parts) - 1, 0, -1)]
    return out + [f"{typ}.d"]


def override_findings(m, sysv: System) -> tuple[list[str], list[str]]:
    """What changes a class's units beyond the files newjob generated: a drop-in for one of them (its own, a prefix
    or a type-wide one) in any unit folder, or a unit file of the same name in a folder systemd reads before
    /etc/systemd/system. The base files can match byte for byte while a drop-in turns PrivateNetwork off.
    Returns (mismatch, not_visible)."""
    bad, hidden = [], []
    files = generate.files_for(m)
    expected = set(files)
    for unit in class_units(m):
        for d in UNIT_DIRS_ABOVE_ETC:
            if sysv.presence(f"{d}/{unit}") == "present":
                bad.append(f"{m.job_class}: {d}/{unit} replaces the installed {unit}")
        names = dropin_dirs(unit)
        for d in [*UNIT_DIRS_ABOVE_ETC, SYSTEM_UNIT_DIR.rstrip("/"), *UNIT_DIRS_BELOW_ETC]:
            for name in names:
                folder = f"{d}/{name}"
                try:
                    entries = sysv.listdir(folder)
                except PermissionError:
                    hidden.append(f"{m.job_class}: {folder} (permission)")
                    continue
                for e in entries or []:
                    path = f"{folder}/{e}"
                    if not e.endswith(".conf") or path in expected:
                        continue
                    if d in PACKAGE_UNIT_DIRS and name == names[-1]:
                        # a package's type-wide drop-in (Ubuntu's timeout default) is expected;
                        # anything else in one changes the class: reported
                        try:
                            txt = sysv.read(path) or ""
                        except PermissionError:
                            hidden.append(f"{m.job_class}: {path} (permission)")
                            continue
                        # any key but the distribution's timeout default: a key our unit also sets replaces it, and
                        # one it does not set ADDS to it (ReadWritePaths=/, ExecStartPre=+...)
                        clash = sorted(_unit_keys(txt) - PACKAGE_BENIGN_KEYS)
                        if clash:
                            bad.append(f"{m.job_class}: drop-in {path} sets {', '.join(clash)} for {unit}")
                        continue
                    bad.append(f"{m.job_class}: drop-in {path} changes {unit}")
    return sorted(set(bad)), sorted(set(hidden))


def _unit_keys(text: str) -> set[str]:
    """The directive names a unit file or drop-in sets (any section)."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith(("#", ";", "[")) and "=" in line:
            out.add(line.split("=", 1)[0].strip())
    return out


CORE_PATTERN = "/proc/sys/kernel/core_pattern"
COREDUMP_HANDLERS = ("/usr/lib/systemd/systemd-coredump", "/lib/systemd/systemd-coredump")


def core_pattern_finding(sysv: System) -> tuple[str, str]:
    """LimitCORE=0 stops a core FILE, but the kernel does not apply RLIMIT_CORE to a
    core_pattern that pipes to a program (fs/coredump.c: "core limits are irrelevant to pipes"), and systemd has no
    directive that makes a job non-dumpable. So the pattern itself is checked: a file pattern (the kernel enforces the
    limit), |/bin/false, or systemd-coredump given %c (it skips storing a dump when that is under a page)
    keep LimitCORE=0 meaningful; any other handler (apport, a custom collector) receives the job's memory.
    Returns ("ok" | "bad" | "hidden", text)."""
    try:
        pat = sysv.read(CORE_PATTERN)
    except PermissionError:
        return "hidden", f"{CORE_PATTERN} (permission)"
    if pat is None:
        if sysv.root != "/":
            return "ok", "core_pattern: not simulated (test root)"
        return "hidden", f"{CORE_PATTERN} missing"
    return judge_core_pattern(pat)


def judge_core_pattern(pat: str) -> tuple[str, str]:
    """The rule of core_pattern_finding for one pattern (also preflight's): ("ok" | "bad", text)."""
    pat = pat.strip()
    if not pat.startswith("|"):
        return "ok", f"core_pattern {pat!r}: a file, which LimitCORE=0 stops"
    args = pat[1:].split()
    prog = (args or [""])[0]
    if prog == "/bin/false":
        return "ok", f"core_pattern {pat!r}: LimitCORE=0 holds"
    if prog in COREDUMP_HANDLERS and len(args) > 6 and args[6] == "%c":
        # systemd-coredump stores nothing when the limit it is GIVEN in its sixth argument (%c, the crashing
        # process's RLIMIT_CORE) is under a page; a constant there, or %c in another slot, hides the job's LimitCORE=0
        return "ok", f"core_pattern {pat!r}: systemd-coredump with %c as its limit, LimitCORE=0 holds"
    return "bad", (f"core_pattern {pat!r} pipes core dumps to {prog}: the kernel ignores LimitCORE=0 for a pipe, so a "
                   f"crashing job's memory (its tokens) reaches that handler (set it to |/bin/false, or systemd-coredump "
                   f"with %c as its sixth argument)")


def check(jobs_dir: str, sysv: System, operator_user_units: str | None = None) -> dict:
    """Read-only comparison of installed state against manifests. Returns
    {"ok": [...], "mismatch": [...], "not_visible": [...]}."""
    res = {"ok": [], "mismatch": [], "not_visible": [], "opt_out": []}
    if operator_user_units is None:
        operator_user_units = config.site().operator_home.rstrip("/") + "/.config/systemd/user"

    def ok(x):
        res["ok"].append(x)

    def bad(x):
        res["mismatch"].append(x)

    def hidden(x):
        res["not_visible"].append(x)

    try:
        ms = load_dir(jobs_dir)
    except (ManifestError, PermissionError) as e:
        bad(f"manifests in {jobs_dir}: {e}")
        return res
    known_users = {m.user for m in ms.values()}
    c_ok, c_bad, c_hidden = credential_findings(ms, sysv)
    l_ok, l_bad, l_hidden = login_findings(ms, sysv)
    g_ok, g_bad, g_hidden = route_findings(ms, sysv)
    r_ok, r_bad, r_hidden = raw_credential_findings(ms, sysv)
    c_ok, c_bad = c_ok + l_ok + g_ok + r_ok, c_bad + l_bad + g_bad + r_bad
    c_hidden = c_hidden + l_hidden + g_hidden + r_hidden
    for x in c_ok:
        ok(x)
    for x in c_bad:
        bad(x)
    for x in c_hidden:
        hidden(x)
    for cls, m in sorted(ms.items()):
        # every default hardening line a class drops, with the manifest's reason (never a mismatch: the schema
        # refused the manifest if a reason were missing)
        for k, why in sorted(m.hardening_opt_out.items()):
            res["opt_out"].append(f"{cls}: {k}: {why}")
        u = sysv.user(m.user)
        if not u:
            bad(f"{cls}: user {m.user} missing")
        else:
            if u["uid"] != m.uid:
                bad(f"{cls}: user {m.user} uid {u['uid']} != manifest {m.uid}")
            elif not schema.UID_MIN <= u["uid"] <= schema.UID_MAX:
                bad(f"{cls}: uid outside block")
            else:
                ok(f"{cls}: user {m.user} uid {m.uid}")
            if not u["shell"].endswith("nologin"):
                bad(f"{cls}: {m.user} shell {u['shell']} is not nologin")
        for g in generate.groups_for(m):
            mem = sysv.group_members(g)
            if mem is None:
                bad(f"{cls}: group {g} missing")
            elif m.user not in mem:
                bad(f"{cls}: {m.user} not in {g}")
        # systemd-sysusers only adds memberships: one the manifest no longer grants stays until removed
        for g in sysv.groups_of(m.user):
            if g not in member_groups(m) and g != m.user:
                bad(f"{cls}: {m.user} is a member of {g}, which the manifest does not grant")
        o_bad, o_hidden = override_findings(m, sysv)
        for x in o_bad:
            bad(x)
        for x in o_hidden:
            hidden(x)
        for path, want in generate.files_for(m).items():
            try:
                have = sysv.read(path)
            except PermissionError:
                hidden(f"{cls}: {path} (permission)")
                continue
            if have is None:
                bad(f"{cls}: {path} missing")
            elif have != want:
                bad(f"{cls}: {path} differs from the manifest's generated content")
            else:
                ok(f"{cls}: {path}")
        try:
            inst = sysv.read(f"{_E()}/jobs/{cls}.toml")
            if inst is None:
                bad(f"{cls}: installed manifest missing")
            elif inst != schema.installed_manifest(m):
                bad(f"{cls}: installed manifest differs from {m.source}")
        except PermissionError:
            hidden(f"{cls}: {_E()}/jobs/{cls}.toml (permission)")
        # no config growth in the job's dirs
        for d in (m.home_dir, m.state_dir):
            full = sysv.p(d)
            if not os.path.exists(full):
                continue
            try:
                found = []
                for dirpath, dirnames, filenames in os.walk(full):
                    for n in dirnames + filenames:
                        if n in (".claude", "CLAUDE.md", "AGENTS.md", ".mcp.json", "settings.json", ".claude.json") \
                                or n.endswith(".pth") or "hook" in n.lower():
                            found.append(os.path.join(dirpath, n))
                    if len(found) > 20:
                        break
                if found:
                    bad(f"{cls}: config growth under {d}: {', '.join(found[:5])}")
                elif os.access(full, os.R_OK | os.X_OK):
                    ok(f"{cls}: no config growth in {d}")
                else:
                    hidden(f"{cls}: {d} (permission)")
            except PermissionError:
                hidden(f"{cls}: {d} (permission)")
    # journal reads (io.journal_units) against i17-jread's policy
    try:
        pol_txt = sysv.read(f"{_E()}/jread.json")
    except PermissionError:
        pol_txt = None
        hidden(f"{_E()}/jread.json (permission)")
    if pol_txt is not None:
        from install import jread_policy
        try:
            diffs = jread_policy.differences(json.loads(pol_txt), ms)
        except ValueError:
            diffs = [f"jread policy: {_E()}/jread.json is not JSON"]
        for d in diffs:
            bad(d)
        if not diffs and any(m.journal_reads or m.unit_results for m in ms.values()):
            ok("jread policy: job entries match the manifests")
    elif any(m.journal_reads or m.unit_results for m in ms.values()):
        bad(f"jread policy: {_E()}/jread.json missing but a manifest grants journal reads")
    if any("LimitCORE" not in m.hardening_opt_out for m in ms.values()):     # a plugin's own unit may set it too
        x, why = core_pattern_finding(sysv)
        if x == "bad":
            bad(why)
        elif x == "hidden":
            hidden(why)
        else:
            ok(why)
    for name, uid in sorted(sysv.users_in_block().items()):
        if name not in known_users:
            bad(f"user {name} (uid {uid}) is in the job block but has no manifest")
    # Nothing runs as the operator outside the session (install/operator_units.py): ANY unit file, drop-in folder or
    # enable link in the operator's user unit folder is a mismatch, except links to the distribution's plumbing in
    # /usr/lib/systemd/user and units named in [operator] allowed_user_units; so is any transient operator unit that
    # is not a session scope (`systemd-run --user` lands in app.slice, which the egress lock refuses anyway).
    from install import operator_units
    op = operator_units.Operator(home=operator_user_units.rsplit("/.config/systemd/user", 1)[0]
                                 if operator_user_units.endswith("/.config/systemd/user") else None,
                                 uid=(sysv.user(config.site().operator) or {}).get("uid"), lookup=False)
    a_bad, a_hidden = operator_units.user_dir_findings(sysv.root, op)
    t_bad, t_hidden = operator_units.transient_findings(sysv.root, op)
    for x in a_bad + t_bad:
        bad(x)
    for x in a_hidden + t_hidden:
        hidden(x)
    if not (a_bad or t_bad or a_hidden or t_hidden):
        ok("operator: no user unit outside the session (only the distribution's plumbing and allowed units)")
    return res


def operator_unit_excepted(name: str) -> bool:
    """An operator user unit a site keeps on purpose ([operator] allowed_user_units, fnmatch patterns)."""
    import fnmatch
    return any(fnmatch.fnmatchcase(name, p) for p in config.site().v("operator", "allowed_user_units"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="newjob")
    ap.add_argument("cls", nargs="?")
    ap.add_argument("--jobs-dir", default=os.path.join(REPO, "jobs"))
    ap.add_argument("--out", default=os.path.join(REPO, "build"))
    ap.add_argument("--root", default="/", help="installed-system root (tests)")
    ap.add_argument("--skeleton", action="store_true")
    ap.add_argument("--kind", choices=("plain", "agent"), help="skeleton kind (default: plain)")
    ap.add_argument("--engine", choices=("hermes",), help="persistent engine for an agent skeleton")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--manifests", default=paths.MANIFEST_DIR, help="for --check: installed manifests")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.kind is not None and not a.skeleton:
        ap.error("--kind requires --skeleton")
    if a.engine is not None and (not a.skeleton or a.kind != "agent"):
        ap.error("--engine requires --skeleton --kind agent")
    sysv = System(a.root)
    if a.check:
        res = check(a.manifests if a.root == "/" else sysv.p(a.manifests), sysv)
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            for k, label in (("mismatch", "MISMATCH"), ("not_visible", "NOT VISIBLE"), ("opt_out", "OPT-OUT"),
                             ("ok", "ok")):
                for x in res[k]:
                    print(f"{label:12} {x}")
            print(f"summary: {len(res['ok'])} ok, {len(res['mismatch'])} mismatch, {len(res['not_visible'])} not visible"
                  + (" (run as root for those)" if res["not_visible"] else "")
                  + f"; {len(res['opt_out'])} hardening opt-out(s)")
        return 1 if res["mismatch"] else 0
    if not a.cls:
        ap.error("class required")
    mdir = os.path.join(a.jobs_dir, a.cls)
    mpath = os.path.join(mdir, "job.toml")
    if a.skeleton or not os.path.exists(mpath):
        if os.path.exists(mpath):
            print(f"{mpath} exists; not overwriting", file=sys.stderr)
            return 2
        os.makedirs(mdir, exist_ok=True)
        uid = next_free_uid(sysv, load_dir(a.jobs_dir) if os.path.isdir(a.jobs_dir) else {})
        site = config.site()
        skeleton = HERMES_SKELETON if a.engine == "hermes" else AGENT_SKELETON if a.kind == "agent" else SKELETON
        with open(mpath, "x") as f:
            f.write(skeleton.format(cls=a.cls, uid=uid, py=site.python, fw=site.fw_lib, prefix=site.prefix,
                                    operator=site.operator))
        print(f"wrote {mpath} (uid {uid}); fill it in and run `newjob {a.cls}` again")
        return 2
    try:
        dest = build(a.cls, a.jobs_dir, a.out, sysv)
    except ManifestError as e:
        print(f"newjob: {e}", file=sys.stderr)
        return 1
    print(f"built {dest}\n  review: {dest}/payload\n  run it: sudo bash {dest}/apply-{a.cls}.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
