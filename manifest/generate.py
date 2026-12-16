"""Generate everything one job class needs from its manifest.

Pure functions: manifest in, file contents out. `newjob` writes them to a build dir and wraps them in a
the operator-run apply script; `newjob --check` regenerates them and diffs against what is installed.
"""

from __future__ import annotations

import json
import shlex

from common import config, paths
from manifest import schema
from manifest.schema import Manifest


def _p() -> str:
    """The site prefix (unit, user and path names)."""
    return config.site().prefix


def _etc() -> str:
    return config.site().etc


def _fw() -> str:
    return config.site().fw_lib


def _py() -> str:
    return config.site().python


def _env() -> str:
    """Prefix of the environment names a job sees (I17_* for prefix i17)."""
    return config.site().env_prefix


def signoff() -> str:
    """Written by install-core after the negative test passed; every job unit asserts it."""
    return f"{_etc()}/stage1-signoff"


def unix_bridge() -> str:
    return f"/tmp/{_p()}-gw.sock"


def _exts() -> list:
    """The site package's manifest and generator plugins (manifest/plugin.py), in order."""
    from common import registry
    return registry.extensions()


def __getattr__(name: str):
    # FW, SIGNOFF, PY, UNIX_BRIDGE, READ_EVERYTHING_INACCESSIBLE: computed from the site when asked for
    lazy = {"FW": _fw, "SIGNOFF": signoff, "PY": _py, "UNIX_BRIDGE": unix_bridge,
            "READ_EVERYTHING_INACCESSIBLE": read_everything_inaccessible}
    if name in lazy:
        return lazy[name]()
    raise AttributeError(name)

# the design hardening list, in order; additions beyond the plan are marked (+)
HARDENING = [
    ("PrivateTmp", "yes"),
    ("PrivateDevices", "yes"),
    ("NoNewPrivileges", "yes"),
    ("CapabilityBoundingSet", ""),
    ("AmbientCapabilities", ""),  # (+)
    ("ProtectSystem", "strict"),
    ("ProtectHome", "tmpfs"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    ("ProtectProc", "invisible"),  # (+) jobs never need other processes
    ("RestrictNamespaces", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("LockPersonality", "yes"),
    ("ProcSubset", "pid"),
    ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"),
    ("SystemCallFilter", "@system-service"),
    ("SystemCallArchitectures", "native"),  # (+)
    ("KeyringMode", "private"),  # (+)
    ("RemoveIPC", "yes"),  # (+)
    ("PrivateMounts", "yes"),  # (+) implied by the mount options above; written for the reader
]

# The rest of systemd's hardening, ON for every class by default. A manifest may drop one only through
# [sandbox.hardening_opt_out] with a reason (schema.HARDENING_OPT_OUTS, listed by newjob --check); the HARDENING list
# above can never be dropped. Measured on systemd 255 / kernel 6.8: docs/hardening.md.
#   PrivateIPC                  own System V IPC and POSIX message queue namespace
#   MemoryDenyWriteExecute      no writable+executable memory; breaks JIT runtimes (Claude Code maps W+X at startup,
#                               so Claude classes opt out)
#   SystemCallFilterPrivileged  ~@privileged (chown, setuid, chroot, ...) answered EPERM instead of killing the job;
#                               capset then plain-denied (killed), so systemd drops the bounding set before the
#                               filter (issue #17); a call outside @system-service still kills the job
#   SystemCallFilterResources   ~@resources (nice, ioprio, sched_set*, mbind, setrlimit) answered EPERM;
#                               these lines narrow @system-service, and a call in either group that
#                               @system-service leaves out (chroot) answers EPERM too instead of killing the job
#   LimitCORE                   no core file (a core holds tokens)
#   NoExecPaths                 nothing the job can WRITE can be executed; code it reads is untouched
#   IPAddressDeny               PrivateNetwork classes: loopback only, a second wall behind the empty namespace
EXTRA_HARDENING = ("PrivateIPC", "MemoryDenyWriteExecute", "SystemCallFilterPrivileged", "SystemCallFilterResources",
                   "LimitCORE", "NoExecPaths", "IPAddressDeny")


def writable_paths(m: Manifest) -> list[str]:
    """Every path the class's unit can write: what NoExecPaths= covers. The same list for the main unit and its
    helpers (so a TEST helper runs under the main unit's NoExecPaths=); the ingress RuntimeDirectory carries "-", so
    systemd skips it where it is absent."""
    rw = ["/tmp", "/var/tmp", "/dev/shm", f"/var/lib/{m.job_class}"]
    if m.publishes:
        rw.append(f"/srv/pub/{m.job_class}")
    if m.consumes_queue:
        rw.append(f"/srv/queue/{m.queue_name}")
    rw += [f"/srv/queue/{t}" for t in m.submits_to if t != m.queue_name or not m.consumes_queue]
    rw += list(m.bind_read_write)
    if _hermes(m):
        rw.append(ingress_dir(m))
    if m.service and m.service.get("ingress"):
        rw.append(ingress_dir(m))     # its own RuntimeDirectory (BindPaths=, run_binds): it writes its sockets there
    return sorted(set(rw))


def extra_hardening(m: Manifest, *, runtime_dir: str = "") -> list[str]:
    """The default extra lines for one class, minus its opt-outs."""
    off = set(m.hardening_opt_out)
    L = []
    if "PrivateIPC" not in off:
        L.append("PrivateIPC=yes")
    if "MemoryDenyWriteExecute" not in off:
        L.append("MemoryDenyWriteExecute=yes")
    deny = [g for k, g in (("SystemCallFilterPrivileged", "@privileged"), ("SystemCallFilterResources", "@resources"))
            if k not in off]
    if deny:
        L.append("SystemCallFilter=~" + " ".join(f"{g}:EPERM" for g in deny))
    if "SystemCallFilterPrivileged" not in off:
        # capset plain-denied after the errno line (issue #17). systemd 255 drops a non-root unit's bounding set with
        # capset: before loading the filter when the filter would kill capset, after it otherwise. The errno entry
        # from "~@privileged:EPERM" made it the late drop, which the filter then refused (218/CAPABILITIES, the job
        # never ran). The plain "~capset" removes that entry: the drop runs early, and a job that calls capset is
        # killed like any call outside @system-service (measured on 255.4: the unit starts, the payload's capset is
        # SIGSYS, chown/setuid/nice still answer EPERM).
        L.append("SystemCallFilter=~capset")
    if "LimitCORE" not in off:
        L.append("LimitCORE=0")
    if "NoExecPaths" not in off:
        L.append("NoExecPaths=" + " ".join(p if p in ("/tmp", "/var/tmp", "/dev/shm") else "-" + p
                                           for p in writable_paths(m)))
        if runtime_dir:
            L[-1] += " " + runtime_dir
    return L


def job_inaccessible() -> list[str]:
    """World-readable host folders no job needs, hidden from every class but the read_everything one (it backs them
    up): the install records (credential drop-in copies, kept units, TEST outputs). Found by install/read_sweep.py."""
    return [f"-/usr/local/lib/{config.site().prefix}-fw-install"]


# the design: what the read_everything class (job-backup) must never see, even with CAP_DAC_READ_SEARCH.
# Fixed here, not in the manifest, so no manifest can drop one. "-" = ignore when absent.
# The plan's list (mint key, host credential key, credstore, the two vault logins) plus the login tokens that
# the operator's backup excludes file ([backup] excludes_owner) already keeps out of snapshots and host secrets the
# backup never sources (shadow, ssh host keys, the VPN client node key, root's home, the review reviewer's sandbox).
def read_everything_inaccessible(site: "config.Site | None" = None) -> list[str]:
    """The fixed head (mint key, host credential key, credstore), the operator's secret paths ([operator] secret_paths),
    the fixed host secrets, then the site's other host paths ([classes] read_everything_hidden); /root always."""
    s = site or config.site()
    head = [f"/var/lib/{s.prefix}-mint/keys", "-/var/lib/systemd/credential.secret", "-/etc/credstore.encrypted",
            "-/etc/credstore"]
    op = ["-" + p for p in s.v("operator", "secret_paths")]
    # the password databases and every copy the system keeps of them: shadow-/gshadow- (written by every account
    # change), opasswd (pam_pwhistory's old hashes) and the daily copies in /var/backups (Debian's cron.daily/passwd)
    tail = ["/etc/shadow", "-/etc/gshadow", "-/etc/shadow-", "-/etc/gshadow-", "-/etc/security/opasswd",
            "-/var/backups/shadow.bak", "-/var/backups/gshadow.bak", "-/etc/ssh"]
    extra = [p.rstrip("/") or "/" for p in s.v("classes", "read_everything_hidden")]
    if "/root" not in extra:
        extra.append("/root")
    return head + op + tail + ["-" + p for p in extra]


# the design: the only HARDENING values a read_everything unit changes (bounding + ambient = exactly
# CAP_DAC_READ_SEARCH, which with NoNewPrivileges still reaches restic through execve; /home read-only, not tmpfs).
READ_EVERYTHING_OVERRIDES = {
    "CapabilityBoundingSet": "CAP_DAC_READ_SEARCH",
    "AmbientCapabilities": "CAP_DAC_READ_SEARCH",
    "ProtectHome": "read-only",
}


# Host IPC. A private network namespace stops IP, not filesystem sockets: /run holds world-connectable ones (the
# systemd-resolved varlink resolver, the D-Bus system bus, nscd, userdb and whatever else a host runs), and a job that
# could reach the host resolver could send data out in the names it looks up. So every job unit gets an empty,
# read-only /run, and only the sockets the framework hands a job are bound back. The folders are bound, never the
# socket files, so a restart of the service behind one (a new socket in the same folder) reaches running jobs; the
# mint, gate and alert units keep their folders across restarts (RuntimeDirectoryPreserve=yes) for that reason.
RUN_HIDE = "/run:ro"


def run_binds(m: Manifest, helper: str | None = None, *, shell: bool = False) -> tuple[list[str], list[str]]:
    """(read-only, read-write) paths under /run a job unit gets back after TemporaryFileSystem=/run:ro. "-" = skip when
    absent. A site plugin that needs another host socket names it in its bind_read_only hook."""
    import os
    ro = [os.path.dirname(paths.REFRESH_SOCKET),          # the bridge refreshes and narrows its token here
          os.path.dirname(paths.GATE_SOCKET),             # the bridge (or a class without a private network) asks here
          "-" + os.path.dirname(paths.ALERT_SOCKET),       # the job client's alerts (the sender is optional)
          # the journal's own sockets (logging, systemd-cat): a sink on this host, not a road out
          "-/run/systemd/journal/socket", "-/run/systemd/journal/stdout", "-/run/systemd/journal/dev-log"]
    if m.journal_reads or m.unit_results:
        ro.append("-" + paths.JREAD_SOCKET.rsplit("/", 1)[0])
    if m.forward:
        ro.append(f"-{os.path.dirname(forward_socket(m, 'x'))}")   # each socket is 0600, owned by its own class
    if not m.private_network:
        # /etc/resolv.conf links here: a class with a host network (and 127.0.0.53 in its ip_address_allow) resolves
        # names over IP, which IPAddressAllow governs, not through the resolver's varlink socket
        ro += ["-/run/systemd/resolve/stub-resolv.conf", "-/run/systemd/resolve/resolv.conf"]
    rw = []
    if _hermes(m) and helper is None and not shell:
        rw.append(ingress_dir(m))
    if m.service and m.service.get("ingress"):
        rw.append(ingress_dir(m))     # its own RuntimeDirectory, where it listens
    if m.rotating_credential and not shell:
        rw.append(_rotating_dir(m, helper))
    return ro, rw


def _rotating_dir(m: Manifest, helper: str | None) -> str:
    return f"{paths.ROTATING_RUNTIME}-{m.job_class}" + (f"-{helper}" if helper else "")


def _q(args: list[str]) -> str:
    """systemd ExecStart quoting: double-quote words with spaces or specials; escape % as %%."""
    out = []
    for a in args:
        a = a.replace("%", "%%")
        if a == "" or any(c in a for c in " \t\"'\\;$"):
            a = '"' + a.replace("\\", "\\\\").replace('"', '\\"') + '"'
        out.append(a)
    return " ".join(out)


def groups_for(m: Manifest) -> list[str]:
    g = [f"pub-{r}" for r in m.reads_pub] + [f"q-{t}" for t in m.submits_to]
    if m.consumes_queue:
        # long-running services: the consumer reads files other users drop in its queue (owner: the writer; the default ACL names
        # the consumer, the group is for the folder)
        g.append(f"q-{m.queue_name}")
    if m.service and m.service.get("ingress"):
        # long-running services: the class hands its ingress sockets to this group (0660); only its relays are members
        g.append(ingress_group(m))
    for e in _exts():
        g += list(e.groups(m))
    return sorted(set(g))


def sysusers(m: Manifest) -> str:
    lines = [
        f"# {_p()} job class {m.job_class} (generated by newjob)",
        # The group must exist before a "u name uid:gid" line can name it: systemd-sysusers refuses
        # "please create GID n" otherwise. Declare it first, same name and id as the user.
        f"g job-{m.job_class} {m.uid}",
        f'u job-{m.job_class} {m.uid}:{m.uid} "{_p()} job {m.job_class}" {m.home_dir} /usr/sbin/nologin',
    ]
    if m.publishes:
        lines.append(f"g pub-{m.job_class} -")
    if m.consumes_queue:
        lines.append(f"g q-{m.queue_name} -")
    if m.service and m.service.get("ingress"):
        lines.append(f"g {ingress_group(m)} -")
    for e in _exts():
        lines += list(e.sysusers_lines(m))
    for g in groups_for(m):
        lines.append(f"m job-{m.job_class} {g}")
    return "\n".join(lines) + "\n"


# long-running services queues (/srv/queue/<consumer>): writers are the members of q-<consumer> (rwx on the folder through the
# group); sticky (1000), so a writer can rename or delete only its own files and the consumer (the folder's owner)
# removes any; setgid (2000), so files carry the group. The default ACL gives every new file NO access for the owning
# group or others and read for the consumer only: one writer can neither read nor change another writer's file (a
# chat mention, a ticket answer), whatever mode it asks for, and the consumer checks each file's owner.
QUEUE_MODE = "3770"


def queue_acl(consumer: str) -> str:
    return f"d:u::rw-,d:g::---,d:o::---,d:u:{consumer}:r--,d:m::r--"


def ingress_group(m: Manifest) -> str:
    """the group whose members may connect to a class's ingress sockets (its relays; a site plugin's reader)."""
    return f"ingress-{m.job_class}"


def _hermes(m: Manifest) -> bool:
    return bool(m.agent and m.agent["engine"] == "hermes")


def _hermes_policy_dir(m: Manifest) -> str:
    return f"{_etc()}/hermes/{m.job_class}"


def _hermes_policy(m: Manifest) -> str:
    a = m.agent
    settings = {
        "agent": {"coding_context": "off", "disabled_toolsets": ["terminal", "execute_code", "browser", "cronjob"]},
        "platform_toolsets": {"cli": a["toolsets"], "acp": a["toolsets"], "desktop": a["toolsets"]},
        "model": {"provider": "custom", "default": a["model"], "api_key": "item17",
                  "base_url": f"http://127.0.0.1:{paths.BRIDGE_PORT}/ollama/v1"},
        "plugins": {"enabled": []},
        "webapp": {"enabled": False},
        "gateway": {"multiplex_profiles": True},
    }
    return json.dumps(settings, indent=2, sort_keys=True) + "\n"


def tmpfiles(m: Manifest) -> str:
    lines = [
        f"# {_p()} job class {m.job_class} (generated by newjob)",
        f"d /var/lib/{m.job_class} 0755 root root -",
        next((h for h in (e.tmpfiles_home(m) for e in _exts()) if h), f"d {m.home_dir} 0755 root root -"),
    ]
    if _hermes(m):
        lines.append(f"d {m.state_dir} 0700 job-{m.job_class} job-{m.job_class} -")
        directory = ingress_dir(m)
        lines.append(f"d {directory} 0700 {m.user} {m.user} -")
        readers = m.agent["dispatch_users"]
        acl = ",".join([f"u:{user}:--x" for user in readers] + [f"d:u:{user}:rw-" for user in readers])
        lines.append(f"a+ {directory} - - - - {acl}")
    if m.publishes:
        lines.append(f"d /srv/pub/{m.job_class} 2750 job-{m.job_class} pub-{m.job_class} -")
        if m.pub_readers:
            # named readers (io.pub_readers): read + traverse now, and a default entry so new files inherit it
            # (a file written 0600 still masks it out: publishing code writes 0640)
            acl = ",".join([f"u:{r}:r-x" for r in m.pub_readers] + [f"d:u:{r}:r-x" for r in m.pub_readers])
            lines.append(f"a+ /srv/pub/{m.job_class} - - - - {acl}")
    if m.consumes_queue:
        lines.append(f"d /srv/queue/{m.queue_name} {QUEUE_MODE} job-{m.job_class} q-{m.queue_name} -")
        lines.append(f"a+ /srv/queue/{m.queue_name} - - - - {queue_acl(f'job-{m.job_class}')}")
    return "\n".join(lines) + "\n"


# long-running services: where a long-running class without PrivateNetwork reaches its bridge: a Unix socket in the unit's own
# PrivateTmp, so no other process on the host can ride the class's token through it (a TCP bridge on the host loopback
# could be reached by any local user).


def exec_start(m: Manifest, command: list[str], helper: str | None = None) -> str:
    if m.long_running:
        flags = (["--service", "--recycle-grace", str(m.service["recycle_grace_sec"])] if helper is None else []) \
            + ([] if m.private_network else ["--listen-unix", unix_bridge()])
        return _q([_py(), "-I", f"{_fw()}/bridge/bridge.py", *flags, "--"] + command)
    if m.private_network:
        return _q([_py(), "-I", f"{_fw()}/bridge/bridge.py", "--"] + command)
    # exceptions (long-running services without PrivateNetwork, backup): no TCP bridge on the HOST loopback (any local
    # process could ride this job's token through it); job code talks to the gate socket directly
    return _q(command)


def service(m: Manifest, helper: str | None = None) -> str:
    return _service(m, helper, test_release=helper == "test")


def _service(m: Manifest, helper: str | None, *, test_release: bool, shell: bool = False) -> str:
    for e in _exts():
        text = e.service(m, helper)
        if text is not None:
            return text
    command = m.helpers[helper] if helper else m.command
    name = f"{m.job_class}-{helper}" if helper else m.job_class
    svc = m.service if (m.long_running and not helper) else None
    rotating = m.rotating_credential if not shell else ""
    rd = _rotating_dir(m, helper) if rotating else ""
    L = [f"# Generated by newjob from {_etc()}/jobs/%s.toml. Do not edit; edit the manifest." % m.job_class,
         "[Unit]",
         f"Description={_p()} job {name}" + (f": {m.description}" if m.description and not helper else ""),
         f"OnFailure={_p()}-notify-fail@%n.service" + (f" {m.after_run_unit}" if m.after_run and not helper else ""),
         # after_run: the helper runs after every run of the main unit, in its own unit with its own token (a step
         # after a run as ExecStopPost= would get no token: the mint is asked only while a unit starts)
         *([f"OnSuccess={m.after_run_unit}"] if m.after_run and not helper else []),
         *([f"StartLimitIntervalSec={svc['start_limit_interval_sec']}", f"StartLimitBurst={svc['start_limit_burst']}"]
           if svc else []),
         f"After={_p()}-mint.service {_p()}-gate.service",
         f"Wants={_p()}-mint.service {_p()}-gate.service",
         # no job starts until install-core is signed off (nft negative test passed; review Finding A)
         f"AssertPathExists={signoff()}",
         "",
         "[Service]",
         "Type=exec",
         f"User=job-{m.job_class}",
         f"Group=job-{m.job_class}"]
    if groups_for(m):
        L.append("SupplementaryGroups=" + " ".join(groups_for(m)))
    L += [f"StateDirectory={m.job_class}/state",
          "StateDirectoryMode=0700",
          f"WorkingDirectory={m.state_dir}",
          f"Environment=HOME={m.home_dir}",
          "Environment=PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1",
          "Environment=DISABLE_AUTOUPDATER=1",
          f"Environment={_env()}_CLASS={m.job_class}"]
    layout = paths.table()
    current = layout["JOBS_CURRENT"] + "/"
    target = layout["JOBS_RUN"]
    release_bound = bool(m.code_roots)
    for k, v in sorted(m.environment.items()):
        if v.startswith(current):
            v = target + "/" + v[len(current):]
            release_bound = True
        L.append(f"Environment={k}={_q([v]) if ' ' in v else v}")
    if m.claude:
        # the Claude classes: the pinned Claude Code and the root-owned job settings (lib/claude.py in the operator's job tree reads both; the
        # setup-token itself is the credential claude-token, read from $CREDENTIALS_DIRECTORY by that helper)
        L.append(f"Environment={_env()}_CLAUDE_BIN={schema._v('CLAUDE_BIN')}")
        # the Claude classes: research's edit stage gets the Edit-allowing job settings (schema EDIT_TOOL_CLASSES)
        L.append(f"Environment={_env()}_CLAUDE_SETTINGS={m.claude_settings}")
    if _hermes(m):
        p, a = _env(), m.agent
        L += [f"Environment={p}_AGENT_ENGINE=hermes",
              f"Environment={p}_AGENT_HERMES_PYTHON={a['python']}",
              f"Environment={p}_AGENT_HERMES_PROFILE={a['profile']}",
              f"Environment={p}_AGENT_HERMES_USERS={_q([','.join(a['dispatch_users'])])}",
              f"Environment={p}_AGENT_HERMES_POLICY={_hermes_policy_dir(m)}",
              f"Environment={p}_AGENT_HEARTBEAT_SEC={m.service['heartbeat_sec']}"]
        if svc and not shell:
            L.append(f"Environment={p}_AGENT_HERMES_SOCKET={ingress_dir(m)}/dispatch.sock")
    elif m.agent:
        p, a = _env(), m.agent
        L += [f"Environment={p}_AGENT_ENGINE={a['engine']}",
              f"Environment={p}_AGENT_BRIEF={a['brief']}",
              f"Environment={p}_AGENT_TIME_LIMIT={a['time_limit_sec']}",
              f"Environment={p}_PUB_DIR=/srv/pub/{m.job_class}"]
        if a["model"]:
            L.append(f"Environment={p}_AGENT_MODEL={a['model']}")
        if a["notify"]:
            L.append(f"Environment={p}_AGENT_NOTIFY=1")
        if a["engine"] == "codex":
            L.append(f"Environment={p}_CODEX_BIN={_q([config.site().v('codex', 'bin')])}")
    if m.long_running:
        L.append(f"Environment={_env()}_HEARTBEAT={m.heartbeat}")
    elif not m.private_network:
        L.append(f"Environment={_env()}_GATE_SOCKET={paths.GATE_SOCKET}")
    if svc and svc.get("ingress"):
        # long-running services: the class listens on Unix sockets here; host-side socket units relay to them (ingress_units)
        # The sockets are 0660, group ingress-<class> (members: the relays; a site plugin's reader), never 0666: a filesystem
        # socket is reachable through PrivateNetwork and ProtectSystem, so any other job class could otherwise read
        # the board and press the remote's buttons.
        L += [f"RuntimeDirectory={ingress_dir(m).removeprefix('/run/')}", "RuntimeDirectoryMode=0755",
              f"Environment={_env()}_INGRESS_DIR={ingress_dir(m)} {_env()}_INGRESS_GROUP={ingress_group(m)}"]
    for name in m.forward:
        L.append(f"Environment={_env()}_FORWARD_{name.upper()}={forward_socket(m, name)}")
    for e in _exts():
        L += list(e.service_env(m))
    L.append("UMask=0077" if _hermes(m) else "UMask=0027")
    L.append(f"LoadCredential=run-token:{paths.MINT_SOCKET}")
    for c in m.raw_credentials:
        if shell and c == m.rotating_credential:
            continue
        L.append(f"LoadCredentialEncrypted={c}:{paths.CREDSTORE}/job-{m.job_class}/{c}")
    if rd:
        L += [f"RuntimeDirectory={rd.removeprefix('/run/')}", "RuntimeDirectoryMode=0700",
              f"Environment={_env()}_ROTATING_DIR={rd}"]
        hook = ["/usr/bin/env", "-i", _py(), "-I", f"{_fw()}/install/reseal_credential.py",
                "--class", m.job_class, "--name", rotating, "--dir", rd]
        # Let systemd expand its invocation ID before env -i clears the environment.
        hook_args = " --invocation ${INVOCATION_ID}"
        L.append("ExecStartPre=+" + _q(hook) + hook_args + " --capture %d")
    L.append(f"ExecStart={exec_start(m, command, helper)}")
    if m.stop_post and not helper:
        L.append(f"ExecStopPost={exec_start(m, m.stop_post)}")
    if rd:
        L.append("ExecStopPost=+" + _q(hook) + hook_args +
                 (" --other " + _q([c for c in m.raw_credentials if c != rotating])
                  if len(m.raw_credentials) > 1 else ""))
    if svc:
        # always on: restarted in place (RestartMode=direct: no pass through "failed", so OnFailure= fires only when
        # the start limit gives up, i.e. a real crash loop); the bridge recycles it before the token chain ends
        L += ["Restart=always", f"RestartSec={svc['restart_sec']}", "RestartMode=direct",
              f"TimeoutStopSec={svc['stop_timeout_sec']}", f"RuntimeMaxSec={m.max_lifetime + 900}"]
    else:
        L.append(f"RuntimeMaxSec={m.runtime_max_sec}")
    if m.private_network:
        L.append("PrivateNetwork=yes")
        if "IPAddressDeny" not in m.hardening_opt_out:
            # numeric, never "localhost": systemd-run 255 does not parse the word through -p (shells, TESTs)
            L += ["IPAddressDeny=any", "IPAddressAllow=127.0.0.0/8 ::1/128"]
    else:
        L.append("IPAddressDeny=any")
        L.append("IPAddressAllow=" + " ".join(m.ip_address_allow))
    for k, v in HARDENING:
        if m.read_everything and k in READ_EVERYTHING_OVERRIDES:
            v = READ_EVERYTHING_OVERRIDES[k]
        L.append(f"{k}={v}")
    L += extra_hardening(m, runtime_dir=rd)
    if m.read_everything:
        L.append("InaccessiblePaths=" + " ".join(read_everything_inaccessible()))
    else:
        L.append("InaccessiblePaths=" + " ".join(job_inaccessible()))
    if m.idle_priority:
        L.append("Nice=10")
        L.append("IOSchedulingClass=idle")
    # host IPC hidden: an empty read-only /run, then only the framework's sockets bound back (run_binds)
    L.append(f"TemporaryFileSystem={RUN_HIDE}")
    if config.site().v("jobs_store", "enabled"):
        # Hide the live pointers and release directories; expose only this unit's pinned release view.
        L.append(f"TemporaryFileSystem={layout['JOBS_STORE']}:ro {layout['JOBS_PRIVATE_STORE']}:ro")
    run_ro, run_rw = run_binds(m, helper, shell=shell)
    ro = run_ro
    if release_bound:
        source = layout["JOBS_CANDIDATE" if test_release else "JOBS_CURRENT"]
        ro.append(f"{source}:{target}")
        if m.private_code:
            part = m.private_code
            pointer = "candidate" if test_release else "current"
            ro.append(f"{layout['JOBS_PRIVATE_STORE']}/{part}/{pointer}:{target}/{part}")
    ro += m.bind_read_only
    ro.extend(p for e in _exts() for p in e.bind_read_only(m))
    L.append("BindReadOnlyPaths=" + " ".join(ro))
    if m.bind_read_write or run_rw:
        L.append("BindPaths=" + " ".join(run_rw + list(m.bind_read_write)))
    rw = []
    if m.publishes:
        rw.append(f"/srv/pub/{m.job_class}")
    if m.consumes_queue:
        rw.append(f"/srv/queue/{m.queue_name}")
    rw += [f"/srv/queue/{t}" for t in m.submits_to if t != m.queue_name or not m.consumes_queue]
    if rw:
        L.append("ReadWritePaths=" + " ".join(rw))
    if svc:
        L += ["", "[Install]", "WantedBy=multi-user.target"]
    return "\n".join(L) + "\n"


def path_unit(m: Manifest) -> str | None:
    """schedule.path_changed: start the class when one of the files changes (e.g. an override file
    another class writes), beside its timer."""
    if not m.path_changed:
        return None
    return "\n".join(["# Generated by newjob. Do not edit; edit the manifest.", "[Unit]",
                      f"Description=start {_p()} job {m.job_class} when its input changes", "", "[Path]",
                      *[f"PathChanged={p}" for p in m.path_changed], f"Unit={m.unit}", "",
                      "[Install]", "WantedBy=paths.target"]) + "\n"


def queue_path_unit(m: Manifest) -> str | None:
    """Start the main command or a helper while a request file waits in the class's own queue.
    The command removes every file it takes, or the path would immediately start it again."""
    if not m.queue_trigger:
        return None
    return "\n".join(["# Generated by newjob. Do not edit; edit the manifest.", "[Unit]",
                      f"Description=start {m.queue_target_unit} when its queue holds a file",
                      # a path unit that hits its trigger limit stops watching: say so instead of going quiet
                      f"OnFailure={_p()}-notify-fail@%n.service", "", "[Path]",
                      f"PathExistsGlob=/srv/queue/{m.queue_name}/*.json",
                      f"Unit={m.queue_target_unit}", "",
                      "[Install]", "WantedBy=paths.target"]) + "\n"


PROXYD = "/usr/lib/systemd/systemd-socket-proxyd"

# hardening of the relay services (systemd-socket-proxyd as a dynamic user; it only copies bytes)
PROXY_HARDENING = [
    ("DynamicUser", "yes"), ("NoNewPrivileges", "yes"), ("CapabilityBoundingSet", ""), ("PrivateTmp", "yes"),
    ("PrivateDevices", "yes"), ("ProtectSystem", "strict"), ("ProtectHome", "yes"), ("ProtectProc", "invisible"),
    ("ProcSubset", "pid"), ("ProtectKernelTunables", "yes"), ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"), ("ProtectControlGroups", "yes"), ("ProtectClock", "yes"), ("ProtectHostname", "yes"),
    ("RestrictNamespaces", "yes"), ("RestrictRealtime", "yes"), ("RestrictSUIDSGID", "yes"), ("LockPersonality", "yes"),
    ("MemoryDenyWriteExecute", "yes"), ("SystemCallFilter", "@system-service"), ("SystemCallArchitectures", "native"),
]


def ingress_dir(m: Manifest) -> str:
    return f"/run/{_p()}-job-{m.job_class}"


def forward_socket(m: Manifest, name: str) -> str:
    return f"/run/{_p()}-fwd/{m.job_class}-{name}.sock"


def ingress_units(m: Manifest) -> dict[str, str]:
    """[service] ingress: per name a host-side .socket on the address and a relay .service
    (systemd-socket-proxyd, dynamic user, its own empty network: the accepted connection is handed to it) that
    connects to the class's Unix socket. The class keeps PrivateNetwork=yes."""
    out = {}
    if not m.service:
        return out
    for name, addr in m.service.get("ingress", {}).items():
        base = f"{_p()}-job-{m.job_class}-in-{name}"
        out[f"/etc/systemd/system/{base}.socket"] = "\n".join([
            "# Generated by newjob. Do not edit; edit the manifest.", "[Unit]",
            f"Description={_p()} job {m.job_class}: ingress {name} ({addr})", "",
            "[Socket]", f"ListenStream={addr}", "FreeBind=yes", "NoDelay=yes", "",
            "[Install]", "WantedBy=sockets.target"]) + "\n"
        out[f"/etc/systemd/system/{base}.service"] = "\n".join([
            "# Generated by newjob. Do not edit; edit the manifest.", "[Unit]",
            f"Description={_p()} job {m.job_class}: relay {name} to its Unix socket",
            f"Requires={base}.socket", f"After={base}.socket {m.unit}", "",
            "[Service]", f"ExecStart={PROXYD} --exit-idle-time=10min {ingress_dir(m)}/{name}.sock",
            f"SupplementaryGroups={ingress_group(m)}",
            "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            *[f"{k}={v}" for k, v in PROXY_HARDENING]]) + "\n"
    return out


def forward_units(m: Manifest) -> dict[str, str]:
    """[sandbox.forward]: per name a .socket at /run/i17-fwd/<class>-<name>.sock, owned by the job user
    0600, and a relay .service that connects to exactly `to` (IPAddressAllow = `allow`, plus 127.0.0.53 to resolve a
    host name). The class reaches that one host:port through the socket; everything else stays unreachable."""
    out = {}
    for name, f in m.forward.items():
        base = f"{_p()}-job-{m.job_class}-fwd-{name}"
        allow = list(f["allow"]) + (["127.0.0.53"] if f["name"] else [])
        out[f"/etc/systemd/system/{base}.socket"] = "\n".join([
            "# Generated by newjob. Do not edit; edit the manifest.", "[Unit]",
            f"Description={_p()} job {m.job_class}: forwarder {name} ({f['to']})", "",
            "[Socket]", f"ListenStream={forward_socket(m, name)}", f"SocketUser=job-{m.job_class}",
            f"SocketGroup=job-{m.job_class}", "SocketMode=0600", "DirectoryMode=0755", "",
            "[Install]", "WantedBy=sockets.target"]) + "\n"
        out[f"/etc/systemd/system/{base}.service"] = "\n".join([
            "# Generated by newjob. Do not edit; edit the manifest.", "[Unit]",
            f"Description={_p()} job {m.job_class}: relay {name} to {f['to']}",
            f"Requires={base}.socket", f"After={base}.socket network-online.target", "",
            "[Service]", f"ExecStart={PROXYD} --exit-idle-time=10min {f['to']}",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "IPAddressDeny=any",
            "IPAddressAllow=" + " ".join(allow),
            *[f"{k}={v}" for k, v in PROXY_HARDENING]]) + "\n"
    return out


def socket_units(m: Manifest) -> list[str]:
    """The .socket units of a class, enabled at install."""
    return sorted(p.rsplit("/", 1)[1] for p in {**ingress_units(m), **forward_units(m)} if p.endswith(".socket"))


def timer(m: Manifest, helper: str | None = None) -> str | None:
    """The main unit's timer, or a scheduled helper's (schedule.helpers.<name>). Calendar entries, the monotonic
    pair (OnBootSec=/OnUnitActiveSec=, the adapters), or both; Persistent= is written only with OnCalendar=."""
    if helper:
        sch = m.helper_schedules.get(helper)
        if not sch:
            return None
        name, unit = f"{m.job_class}-{helper}", f"{_p()}-job-{m.job_class}-{helper}.service"
    else:
        if not (m.on_calendar or m.on_boot_sec):
            return None
        sch = {"on_calendar": m.on_calendar, "persistent": m.persistent, "accuracy_sec": m.accuracy_sec,
               "on_boot_sec": m.on_boot_sec, "on_unit_active_sec": m.on_unit_active_sec}
        name, unit = m.job_class, m.unit
    cal, accuracy = sch["on_calendar"], sch["accuracy_sec"]
    L = ["# Generated by newjob. Do not edit; edit the manifest.", "[Unit]",
         f"Description=timer for {_p()} job {name}", "", "[Timer]"]
    L += [f"OnCalendar={c}" for c in cal]
    if sch.get("on_boot_sec"):
        L.append(f"OnBootSec={sch['on_boot_sec']}")
    if sch.get("on_unit_active_sec"):
        L.append(f"OnUnitActiveSec={sch['on_unit_active_sec']}")
    if accuracy:
        L.append(f"AccuracySec={accuracy}")
    if cal:
        L.append(f"Persistent={'true' if sch['persistent'] else 'false'}")
    L += [f"Unit={unit}", "", "[Install]", "WantedBy=timers.target"]
    return "\n".join(L) + "\n"


def gate_policy(m: Manifest) -> str:
    """What the gate learns about this class from manifests (caps per uid). Route parameters travel in
    the token's tctx, so the gate needs nothing else."""
    return json.dumps({"class": m.job_class, "uid": m.uid, "routes": m.scope,
                       "max_connections": m.max_connections, "requests_per_minute": m.requests_per_minute},
                      indent=2, sort_keys=True) + "\n"


def files_for(m: Manifest) -> dict[str, str]:
    """Installed path -> content."""
    out = {
        f"/etc/sysusers.d/{_p()}-job-{m.job_class}.conf": sysusers(m),
        f"/etc/tmpfiles.d/{_p()}-job-{m.job_class}.conf": tmpfiles(m),
        f"/etc/systemd/system/{m.unit}": service(m),
        f"{_etc()}/gate/{m.job_class}.json": gate_policy(m),
    }
    if _hermes(m):
        out[f"{_hermes_policy_dir(m)}/config.yaml"] = _hermes_policy(m)
    for h in m.helpers:
        out[f"/etc/systemd/system/{_p()}-job-{m.job_class}-{h}.service"] = service(m, h)
        ht = timer(m, h)
        if ht:
            out[f"/etc/systemd/system/{_p()}-job-{m.job_class}-{h}.timer"] = ht
    t = timer(m)
    if t:
        out[f"/etc/systemd/system/{m.timer}"] = t
    out.update(ingress_units(m))
    out.update(forward_units(m))
    for e in _exts():
        out.update(e.files(m))
    pu = path_unit(m)
    if pu:
        out[f"/etc/systemd/system/{m.path_unit}"] = pu
    qu = queue_path_unit(m)
    if qu:
        out[f"/etc/systemd/system/{m.queue_path_unit}"] = qu
    return out


def unit_properties(m: Manifest) -> list[str]:
    """[Service] lines usable as `systemd-run -p` properties (for jobctl shell)."""
    units = " ".join(m.units) if m.rotating_credential else ""
    props = [f"Conflicts={units}", f"After={units}"] if units else []
    skip = ("Type=", "ExecStart=", "ExecStartPre=", "ExecStopPost=", "RuntimeMaxSec=", "Restart=", "RestartSec=",
            "RestartMode=", "TimeoutStopSec=", "WantedBy=")
    in_service = False
    # a plugin may name the helper whose lines a shell gets (e.g. its TEST unit's, never the tty or the grant)
    helper = next((h for h in (e.shell_helper(m) for e in _exts()) if h), None)
    for line in _service(m, helper if helper in m.helpers else None, test_release=False, shell=True).splitlines():
        if line == "[Service]":
            in_service = True
            continue
        if line.startswith("["):
            in_service = False
        if in_service and line and not line.startswith("#") and not line.startswith(skip):
            props.append(line)
    return props


def shell_quote(args: list[str]) -> str:
    return " ".join(shlex.quote(a) for a in args)
