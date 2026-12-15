"""Fixed system operations. Recheck approval facts before invoking any mutator."""
from __future__ import annotations

import fcntl
import fnmatch
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shlex
import signal
import socket
import stat
import struct

from adapt import ops_apt_hook
from adapt.ops_base import ENV, Plan, Refusal
from adapt.ops_data import checked_path, matches_path, need, oversight_paths, protected_homes, safe_execute, stale, under
from cli.script import state_dir
from common import paths

APT_GET = '/usr/bin/apt-get'
DPKG_QUERY = '/usr/bin/dpkg-query'
UFW = '/usr/sbin/ufw'
SYSTEMCTL = '/usr/bin/systemctl'
SYSTEMD_RUN = '/usr/bin/systemd-run'
AUDITCTL = '/usr/sbin/auditctl'
LSBLK = '/usr/bin/lsblk'
WIPEFS = '/usr/sbin/wipefs'
PARTPROBE = '/usr/sbin/partprobe'
CRYPTSETUP = '/usr/sbin/cryptsetup'
MKFS = {
    'ext4': ('/usr/sbin/mkfs.ext4', '-F', '-L'),
    'vfat': ('/usr/sbin/mkfs.vfat', '-I', '-n'),
    'exfat': ('/usr/sbin/mkfs.exfat', '-L'),
}

REQUEST_ID = r'q[0-9]{14}-[0-9a-f]{8}'
UNDO_NAME = r'[a-z0-9][a-z0-9-]{0,60}'
STAMP = r'[0-9]{8}T[0-9]{6}'
UNDO_FILE = re.compile(rf'undo-({UNDO_NAME})-({STAMP})\.sh')
UNDO_MARKER = '# item17-undo: accepts --yes'
APT_ENV = dict(ENV, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_SUSPEND='1')
APT_GUARDED = frozenset('''apparmor apt auditd bash coreutils cryptsetup-bin dash dbus dpkg fido2-tools
    iproute2 libfido2-1 login nftables openssh-server passwd policykit-1 polkitd python3
    sudo systemd systemd-sysv tailscale tpm2-tools ufw util-linux'''.split())
APT_ARG = re.compile(rf'{ops_apt_hook.NAME}(?:={ops_apt_hook.VERSION})?')
KERNEL_HOLD = re.compile(r'linux-(?:image|headers|modules|generic)(?:-[a-z0-9.+-]+)?')
BOOT_PACKAGE = re.compile(r'(?:linux-[a-z0-9.+-]+|(?:grub|shim|initramfs-tools|dracut)(?:-[a-z0-9.+-]+)?)')
AUDIT_KEY = re.compile(r'ops-[a-z0-9-]{1,27}')  # Linux audit key limit is 31 bytes
SIGNALS = {s.name[3:]: s for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGKILL)}
CORE_PROCESSES = frozenset(('init', 'systemd', 'sshd', 'auditd', 'dbus-daemon', 'polkitd', 'systemd-logind'))
CORE_UNITS = frozenset(('ssh.service', 'sshd.service', 'auditd.service', 'dbus.service', 'polkit.service',
                        'systemd-logind.service', 'nftables.service', 'ufw.service', 'apparmor.service'))
CHUNK = 1 << 20


def _summary(lines):
    return [''.join(c if c.isprintable() else '?' for c in line)[:120] for line in lines[:4]]


def _probe(ctx, cmd, **kwargs):
    cut = ctx.cut
    code, out, _ = ctx.run(cmd, **kwargs)
    need(not code and ctx.cut == cut, f'{cmd[0]} probe failed or returned incomplete output; nothing changed',
         1, 'probe_failed')
    return out


def _result(code, message='ok'):
    return (code, b'', b'the fixed operation failed\n') if code else (0, (message + '\n').encode(), b'')


def _plan(rows, collect, describe, apply, *, lock=True):
    facts = collect()
    summary = _summary(describe(facts))

    @safe_execute
    def execute():
        if collect() != facts:
            stale(summary[0])
        return apply(facts)

    return Plan(rows, facts, summary, execute, house_lock=lock)


def _trusted_file(ctx, path, *, flags=os.O_RDONLY):
    fd = ctx.open(path, flags, trusted_parents=True)
    st = os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and st.st_uid == ctx.owner and not st.st_mode & 0o022,
         f'{path} must be a root-owned, non-writable regular file', 77, 'unsafe_file')
    return fd, st


def _read(fd, limit):
    with os.fdopen(os.dup(fd), 'rb') as file:
        data = file.read(limit + 1)
    need(len(data) <= limit, 'file is too large to inspect')
    return data


def _sha256(fd, size):
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        data = os.pread(fd, min(CHUNK, size - offset), offset)
        need(data, 'file or device shrank during inspection', 1, 'stale')
        digest.update(data)
        offset += len(data)
    return digest.hexdigest()


def _ids(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _framework_paths(site):
    t = paths.table(site)
    return (t['ETC'], t['FW_LIB'], t['SITE_LIB'], t['CREDSTORE'], *oversight_paths(site))


def _undo(ctx, argv, payload):
    need(len(argv) in (1, 2) and re.fullmatch(UNDO_NAME, argv[0])
         and (len(argv) == 1 or re.fullmatch(STAMP, argv[1])), 'undo <name> [YYYYMMDDTHHMMSS]')
    name = argv[0]
    directory = state_dir(ctx.site)
    p = ctx.site.prefix
    install_lock = paths.table(ctx.site)['INSTALL_LOCK']
    boundary = r'(?:install-core|install-ops|uninstall|native|upgrade|approve|ops|sas|egress-lock)(?:-|$)'
    need(not re.match(boundary, name), 'this undo changes the approval boundary; the operator runs it',
         77, 'operator_only')
    protected = ('/root', '/etc/sudoers', '/etc/sudoers.d', '/etc/pam.d', '/etc/ssh', '/etc/audit',
                 '/etc/apparmor.d', '/etc/polkit-1', '/etc/nftables.conf', '/etc/ufw', *_framework_paths(ctx.site))

    def collect():
        try:
            directory_fd = ctx.open(directory, os.O_RDONLY | os.O_DIRECTORY, trusted_parents=True)
        except FileNotFoundError:
            raise Refusal('the installation undo directory does not exist') from None
        st = os.fstat(directory_fd)
        need(st.st_uid == ctx.owner and not st.st_mode & 0o022, 'undo directory must be root-owned and non-writable',
             77, 'unsafe_parent')
        entries = [(m[1], m[2]) for entry in os.listdir(directory_fd) if (m := UNDO_FILE.fullmatch(entry))]
        stamps = [stamp for n, stamp in entries if n == name]
        stamp = argv[1] if len(argv) == 2 else max(stamps, default='')
        need(stamp in stamps, f'no undo script found for {name} at the requested timestamp')
        path = f'{directory}/undo-{name}-{stamp}.sh'
        fd, st = _trusted_file(ctx, path)
        need(stat.S_IMODE(st.st_mode) in (0o700, 0o755) and st.st_nlink == 1,
             'the undo script must have mode 0700 or 0755 and exactly one link', 77, 'unsafe_file')
        data = _read(fd, 4 << 20)
        need(_ids(st) == _ids(os.fstat(fd)), 'the undo script changed while being read', 1, 'stale')
        text = data.decode('utf-8', 'replace')
        need(UNDO_MARKER in text.splitlines()[:60], f'undo needs the opt-in marker {UNDO_MARKER!r}', 77, 'no_marker')
        for word in re.findall(r'/[A-Za-z0-9_.@/*+-]+', text):
            if under(word, directory) or word == install_lock:
                continue
            need(not any(matches_path(word, pattern) for pattern in protected),
                 f'this undo names a protected path ({word}); the operator runs it', 77, 'operator_only')
        for unit in re.findall(r'[A-Za-z0-9_.@-]+\.(?:service|socket|timer|path)', text):
            need(unit not in CORE_UNITS and (not unit.startswith(p + '-') or unit.startswith(p + '-job-')),
                 f'this undo names a protected unit ({unit}); the operator runs it', 77, 'operator_only')
        # A literal scan cannot establish what arbitrary shell evaluation will touch. Only a narrow
        # set of straightforward operations can use the window row on its own.
        simple = re.compile(r'(?:echo(?: [A-Za-z0-9., +:-]+)?|rm -f(?: /[A-Za-z0-9_.,/-]+)+)')
        dynamic = any(not (line.startswith('#') or (simple.fullmatch(line) and '..' not in line.split('/')))
                      for line in map(str.strip, text.splitlines()) if line)
        facts = {'name': name, 'stamp': stamp, 'path': path, 'sha256': hashlib.sha256(data).hexdigest(),
                 'later': sorted(f'{n} ({ts})' for n, ts in entries if ts > stamp), 'dynamic': dynamic}
        return facts

    facts = collect()
    rows = ['root-undo-script']
    summary = [f'Undo {name} from {facts["stamp"]}', 'Later installs: ' + (', '.join(facts['later']) or 'none')]
    if facts['dynamic']:
        rows.append('root-oversight-change')
        summary.append('Touch: the script can evaluate commands or paths')

    @safe_execute
    def execute():
        if collect() != facts:
            stale(f'undo {name}')
        # Use the installed pathname: undo programs can resolve assets relative to their own location.
        return ctx.run(['/bin/bash', facts['path'], '--yes'], env=dict(ENV, ITEM17_CONFIRMED='1'))

    # The undo, not its caller, takes the shared installation lock.
    return Plan(rows, facts, _summary(summary), execute)


def _apt(ctx, argv, payload):
    need(argv and argv[0] in ('install', 'remove', 'upgrade'),
         'apt install <pkg>... | apt remove <pkg>... | apt upgrade')
    op, packages = argv[0], argv[1:]
    need(not packages if op == 'upgrade' else 1 <= len(packages) <= 10,
         'apt upgrade takes no operands; install/remove take 1–10 package names')
    for arg in packages:
        name, _, version = arg.partition('=')
        need(len(name) <= 63 and len(version) <= 64 and APT_ARG.fullmatch(arg)
             and not name.endswith(('.deb', '.udeb', '.ddeb', '+', '-')),
             'use an archive package name with an optional =version')
    guarded = APT_GUARDED.union(ctx.site.v('ops', 'apt_guarded_packages'))
    if op == 'remove':
        need(not any(arg.split('=', 1)[0] in guarded for arg in packages),
             'apt would remove a guarded package; use a reviewed installer', 77, 'guarded')

    options = {'install': ['--no-install-recommends'], 'remove': [],
               'upgrade': ['-o', 'Dpkg::Options::=--force-confold']}[op]
    action = [*options, '-o', 'DPkg::ConfigurePending=false', op, *packages]

    def installed_arch(name, qual, version):
        operand = f'{name}:{qual}' if qual else name
        output = _probe(ctx, [DPKG_QUERY, '-W', '-f=${Version}\t${Architecture}\n', operand])
        fields = output.decode('utf-8', 'replace').split()
        if len(fields) != 2 or fields[0] != version:
            raise ValueError('removal no longer matches installed version')
        return fields[1]

    def collect():
        out = _probe(ctx, [APT_GET, '-s', *action], env=APT_ENV)
        transaction = [' '.join(line.split()) for line in out.decode('utf-8', 'replace').splitlines()
                       if line.startswith(('Inst ', 'Conf ', 'Remv ', 'Purg '))]
        need(len(transaction) <= 1000, 'transaction too large; use a reviewed installer')
        try:
            approved = ops_apt_hook.plan_from_transaction(transaction, installed_arch)
        except ValueError as exc:
            raise Refusal(f'cannot verify apt simulation: {exc}', 1, 'probe_failed') from None
        need(not any(name in guarded for name, _, _ in approved['remv']),
             'apt would remove a guarded package; use a reviewed installer', 77, 'guarded')
        encoded = json.dumps(approved, sort_keys=True, separators=(',', ':'))
        need(len(encoded) <= 96 * 1024, 'transaction too large; use a reviewed installer')
        return {'op': op, 'packages': packages, 'transaction': transaction, 'approved': encoded}

    rows = ['root-apt']

    def describe(facts):
        approved = json.loads(facts['approved'])
        touched = {pkg for group in approved.values() for pkg, _, _ in group}
        touched.update(arg.split('=', 1)[0] for arg in packages)
        boot = any(BOOT_PACKAGE.fullmatch(pkg) for pkg in touched)
        if boot:
            rows.append('root-kernel-grub')
        return [f'apt {op} {" ".join(packages)}'.rstrip(),
                f'{len(approved["inst"])} installs or upgrades, {len(approved["remv"])} removals'
                + ('; kernel or boot packages (Touch)' if boot else '')]

    def apply(facts):
        hook = f'{paths.table(ctx.site)["FW_LIB"]}/tools/item17-ops-apt-hook'
        no_remove = ['--no-remove'] if not json.loads(facts['approved'])['remv'] else []
        return ctx.run([APT_GET, '-y', *no_remove, '-o', f'DPkg::Pre-Install-Pkgs::={hook}',
                        '-o', f'DPkg::Tools::Options::{hook}::Version=3', *action],
                       env=dict(APT_ENV, **{f'{ctx.site.env_prefix}_OPS_APT_PLAN': facts['approved']}))

    return _plan(rows, collect, describe, apply)


def _port(value):
    return bool(re.fullmatch(r'[1-9][0-9]{0,4}', value) and int(value) <= 65535)


def _network(ctx, value, *, prefix=False):
    need(re.fullmatch(r'[0-9.]+(?:/[0-9]{1,2})?', value), 'use an IPv4 address or CIDR prefix')
    need(not prefix or '/' in value, 'specify an IPv4 network and prefix')
    try:
        net = ipaddress.IPv4Network(value)
    except ValueError:
        raise Refusal('use an IPv4 address or network without host bits') from None
    allowed = map(ipaddress.ip_network, ctx.site.v('ops', 'firewall_cidrs'))
    need(net.prefixlen >= 16 and any(c.version == 4 and net.subnet_of(c) for c in allowed),
         'the network must be inside an [ops] firewall_cidrs range and /16 or narrower', 77, 'not_lan')
    return str(net)


def _address(value):
    if value in ('any', 'Anywhere'):
        return 'any'
    return str(ipaddress.ip_network(value))


def _parse_ufw(line):
    try:
        words = shlex.split(line)
    except ValueError:
        return None
    if words[:2] != ['ufw', 'allow']:
        return None
    rule = {'dir': 'in', 'proto': 'any', 'from': 'any', 'to': 'any', 'port': '', 'comment': ''}
    i = 2
    if i < len(words) and words[i] in ('in', 'out'):
        rule['dir'] = words[i]
        i += 1
    if len(words) == i + 1:  # UFW also prints unscoped rules as "allow 80/tcp"
        rule['port'], _, proto = words[i].partition('/')
        rule['proto'] = proto or 'any'
        return rule
    seen = set()
    while i + 1 < len(words):
        key, value = words[i:i + 2]
        i += 2
        if key not in ('proto', 'from', 'to', 'port', 'comment') or key in seen:
            return None
        seen.add(key)
        if key == 'port' and 'to' not in seen and 'from' in seen:
            return None  # source port, unsupported by these verbs
        try:
            rule[key] = _address(value) if key in ('from', 'to') else value
        except ValueError:
            return None
    return rule if i == len(words) else None


def _rules(ctx):
    output = _probe(ctx, [UFW, 'show', 'added']).decode('utf-8', 'replace')
    return [rule for line in output.splitlines() if (rule := _parse_ufw(line))]


def _comments(ctx):
    base = re.escape(ctx.site.prefix + '-ops')
    return re.compile(rf'{base} (?:TEMP )?({REQUEST_ID})(?: until [0-9]{{1,12}})?'), re.compile(
        rf'{base} TEMP ({REQUEST_ID})(?: until ([0-9]{{1,12}}))?')


def _rule_args(rule):
    return ['allow', rule['dir'], 'proto', rule['proto'], 'from', rule['from'].removesuffix('/32'),
            'to', rule['to'].removesuffix('/32'), 'port', rule['port']]


def _same_rule(a, b):
    return all(a[key] == b[key] for key in ('dir', 'proto', 'from', 'to', 'port'))


def _generated_rule(rule):
    remote, local = ('from', 'to') if rule['dir'] == 'in' else ('to', 'from')
    return (rule['proto'] in ('tcp', 'udp') and _port(rule['port']) and rule[local] == 'any'
            and rule[remote] != 'any' and ':' not in rule[remote])


def _unique(rule, rules):
    return sum(_same_rule(rule, candidate) for candidate in rules) == 1


def _timer(ctx, verb, label, minutes):
    need(re.fullmatch(REQUEST_ID, ctx.request), 'invalid operation request ID')
    t = paths.table(ctx.site)
    unit = f'{ctx.site.prefix}-ops-{label}-{ctx.request}'
    code, _, _ = ctx.run([SYSTEMD_RUN, f'--unit={unit}', f'--on-active={minutes}min',
                          '--timer-property=AccuracySec=1s', f'--working-directory={t["FW_LIB"]}',
                          '--', t['PY'], '-EB', '-m', 'adapt.ops', verb, ctx.request])
    return code, unit


def expire_temp_rules(ctx, now, only=None):
    """Remove expired tagged rules, or the uniquely identified rule when its timer fires."""
    _, marker = _comments(ctx)
    rules = _rules(ctx)
    tagged = [(rule, m[1], m[2]) for rule in rules if (m := marker.fullmatch(rule['comment']))]
    deleted = []
    for rule, rid, until in tagged:
        if only is not None and rid != only or only is None and until is not None and int(until) > now:
            continue
        if (rule['dir'] != 'out' or not rule['to'].endswith('/32') or not _generated_rule(rule)
                or not _unique(rule, rules) or sum(rid == tag for _, tag, _ in tagged) != 1):
            continue
        code, _, _ = ctx.run([UFW, 'delete', *_rule_args(rule)])
        if not code:
            deleted.append(rid)
    return deleted


def _firewall(ctx, argv, payload, *, temporary=False):
    if temporary:
        need(len(argv) == 4 and '/' not in argv[0], 'fw-temp-allow <IPv4 address> <port> <tcp|udp> <minutes>')
        dest, port, proto, duration = argv
        need(re.fullmatch(r'[1-9][0-9]{0,2}', duration) and int(duration) <= 240, 'minutes: 1..240')
        minutes = int(duration)
        op = 'allow-out'
    else:
        need(argv and argv[0] in ('allow-in', 'allow-out', 'delete'),
             'firewall allow-in <port> <tcp|udp> <CIDR> | allow-out <IPv4 or CIDR> <port> <tcp|udp> | delete <ID>')
        op = argv[0]
        minutes = 0
        if op == 'delete':
            need(len(argv) == 2 and re.fullmatch(REQUEST_ID, argv[1]), 'firewall delete <rule request ID>')
            return _firewall_delete(ctx, argv[1])
        need(len(argv) == 4, 'specify exactly an address or network, port, and protocol')
        if op == 'allow-in':
            _, port, proto, source = argv
        else:
            _, dest, port, proto = argv
    need(_port(port) and proto in ('tcp', 'udp'), 'use a port in 1..65535 and tcp or udp')
    direction = 'in' if op == 'allow-in' else 'out'
    source, dest = (_network(ctx, source, prefix=True), 'any') if direction == 'in' else ('any', _network(ctx, dest))
    rule = {'dir': direction, 'proto': proto, 'from': source, 'to': dest, 'port': port}
    need(re.fullmatch(REQUEST_ID, ctx.request), 'invalid operation request ID')

    def collect():
        need(not any(_same_rule(rule, other) for other in _rules(ctx)), 'UFW already has this rule', 77, 'exists')
        return {'rule': rule, 'minutes': minutes}

    def describe(facts):
        span = f' for {minutes} min' if temporary else ''
        return [f'Allow {direction} {proto} from {source} to {dest} port {port}{span} (UFW)']

    def apply(facts):
        base = f'{ctx.site.prefix}-ops'
        comment = f'{base} {ctx.request}'
        insert = []
        if temporary:
            until = int(ctx.now) + 60 * minutes
            comment = f'{base} TEMP {ctx.request} until {until}'
            insert = ['insert', '1']
        code, _, _ = ctx.run([UFW, *insert, *_rule_args(rule), 'comment', comment])
        if code or not temporary:
            return _result(code, f'added rule {ctx.request}')
        code, unit = _timer(ctx, 'fw-expire', 'fwtemp', minutes)
        if not code:
            return _result(0, f'allowed for {minutes} min (expiry timer {unit}.timer)')
        removed = ctx.request in expire_temp_rules(ctx, until, only=ctx.request)
        note = 'rule removed' if removed else 'the rule may still exist; check UFW now'
        return code, b'', f'expiry timer failed to start; {note}\n'.encode()

    return _plan(['root-firewall'], collect, describe, apply)


def _firewall_delete(ctx, rid):
    marker, _ = _comments(ctx)

    def collect():
        rules = _rules(ctx)
        matches = [r for r in rules if (m := marker.fullmatch(r['comment'])) and m[1] == rid]
        need(len(matches) == 1 and _generated_rule(matches[0]) and _unique(matches[0], rules),
             'only a unique rule created by ops can be deleted', 77, 'ambiguous')
        return {'id': rid, 'rule': matches[0]}

    return _plan(['root-firewall'], collect, lambda f: [f'Delete UFW rule {rid}: {" ".join(_rule_args(f["rule"]))}'],
                 lambda f: _result(ctx.run([UFW, 'delete', *_rule_args(f['rule'])])[0]))


def _temp_firewall(ctx, argv, payload):
    return _firewall(ctx, argv, payload, temporary=True)


def _protected_accounts(ctx):
    for name in ctx.protected_users:
        try:
            yield ctx.user(name)
        except Refusal:
            continue  # a configured but absent account has no uid or home to guard


def _proc_facts(ctx, pid):
    def read(name):
        try:
            fd = ctx.open(f'/proc/{pid}/{name}')
        except FileNotFoundError:
            stale(f'process {pid}')
        return _read(fd, 64 << 10).decode('utf-8', 'replace')

    raw = read('stat')
    head, end, tail = raw.rpartition(')')
    fields = tail.split()
    status = read('status')
    uid_line = re.search(r'^Uid:\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)[ \t]*$', status, re.M)
    need(end and head.startswith(f'{pid} (') and len(fields) >= 20 and uid_line
         and all(fields[i].isdigit() for i in (1, 6, 19)), 'cannot identify process', 77)
    comm = head[len(str(pid)) + 2:]
    uids = list(map(int, uid_line.groups()))
    need(pid != 2 and int(fields[1]) != 2 and not int(fields[6]) & 0x00200000,
         'kernel threads may not be signaled', 77, 'protected')
    protected = {0, ctx.uid}
    protected.update(account.pw_uid for account in _protected_accounts(ctx))
    need(not protected.intersection(uids) and comm not in CORE_PROCESSES,
         'a core process or protected account may not be signaled', 77, 'protected')
    cgroups = read('cgroup').splitlines()
    need(cgroups and all(line.count(':') >= 2 for line in cgroups), 'cannot identify process cgroup', 77)
    units = sorted({part for line in cgroups for part in line.split(':', 2)[2].split('/')
                    if part.endswith(('.service', '.scope'))})
    p = ctx.site.prefix
    jobs = f'{p}-job-'
    need(not any(unit in CORE_UNITS or unit.startswith(p + '-') and not unit.startswith(jobs) for unit in units),
         'a core or oversight unit may not be signaled', 77, 'protected')
    return {'pid': pid, 'uids': uids, 'comm': comm, 'start': int(fields[19]), 'units': units}


def _kill(ctx, argv, payload):
    need(len(argv) in (1, 2) and re.fullmatch(r'[1-9][0-9]{0,9}', argv[0]) and 1 < int(argv[0]) < 2**31,
         'kill <pid> [TERM|INT|HUP|KILL] (pid > 1)')
    pid, sig = int(argv[0]), argv[1] if len(argv) == 2 else 'TERM'
    need(sig in SIGNALS, 'signal must be TERM, INT, HUP, or KILL')
    facts = _proc_facts(ctx, pid) | {'signal': sig}
    rows = ['root-kill']
    job_pattern = f'{ctx.site.prefix}-job-*.service'
    if any(fnmatch.fnmatchcase(unit, job_pattern) for unit in facts['units']):
        rows.append('root-oversight-change')

    @safe_execute
    def execute():
        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            stale(f'process {pid}')
        try:
            if _proc_facts(ctx, pid) | {'signal': sig} != facts:
                stale(f'process {pid}')
            signal.pidfd_send_signal(fd, SIGNALS[sig])
        finally:
            os.close(fd)
        return _result(0, f'sent {sig} to process {pid}')

    return Plan(rows, facts, _summary([f'Send {sig} to pid {pid} (uid {facts["uids"][0]})',
                                       f'Process name: {facts["comm"]}']), execute)


def _exists(lookup, name):
    try:
        return lookup(name) is not None
    except Refusal:
        return False


def _used_ids():
    return {user.pw_uid for user in pwd.getpwall()} | {group.gr_gid for group in grp.getgrall()}


def _user_add(ctx, argv, payload):
    need(len(argv) == 1 and re.fullmatch(r'job-[a-z0-9-]{1,24}', argv[0]), 'user-add job-<name>')
    name = argv[0]
    job = name.removeprefix('job-')
    directory = f'/var/lib/{job}'
    home = f'{directory}/home'
    p = ctx.site.prefix
    reserved = (*_framework_paths(ctx.site), *ctx.site.v('ops', 'private_roots'), '/var/lib/systemd')
    need(name not in ctx.protected_users and not job.startswith(p + '-')
         and not any(matches_path(directory, pat) or under(pat, directory) for pat in reserved),
         'choose a job account whose name and home are not reserved', 77, 'protected')

    def collect():
        need(not _exists(ctx.user, name) and not _exists(ctx.group, name), 'job user or group already exists')
        used = _used_ids()
        uid = next((i for i in range(ctx.site.uid_min, ctx.site.uid_max + 1) if i not in used), None)
        need(uid is not None, 'no free job UID/GID; ask the operator', 77)
        return {'name': name, 'uid': uid, 'home': home}

    def apply(facts):
        uid = facts['uid']
        code, _, _ = ctx.run(['/usr/bin/systemd-sysusers', '--inline', f'g {name} {uid}',
                              f'u {name} {uid}:{uid} "item17 job {job}" {home} /usr/sbin/nologin'])
        return _result(code, f'created {name} (uid {uid})')

    return _plan(['root-users-groups'], collect, lambda f: [f'Create {name}, uid {f["uid"]}, nologin, home {home}'], apply)


def _check_reboot(ctx):
    p = ctx.site.prefix
    busy_units = (f'{p}-approve-run*.service', f'{p}-approve-apply*.service', f'{p}-sas-elevate.service',
                  f'{p}-upgrade*.service', f'{p}-install*.service', f'{p}-review*.service',
                  'apt-daily*.service', 'unattended-upgrades.service', *ctx.site.v('ops', 'reboot_busy_units'))
    out = _probe(ctx, [SYSTEMCTL, 'list-units', '--plain', '--no-legend', '--no-pager',
                       '--state=active,activating,reloading,deactivating', '--', *busy_units])
    busy = sorted({line.split()[0] for line in out.decode('utf-8', 'replace').splitlines() if line.strip()})
    need(not busy, f'not now: {", ".join(busy)[:100]} is still running', 77, 'busy')
    _, marker = _comments(ctx)
    try:
        rules = _rules(ctx)
    except FileNotFoundError:
        rules = []  # no UFW executable: this door cannot manage a temporary UFW rule
    need(not any(marker.fullmatch(r['comment']) for r in rules),
         'temporary firewall rules would outlive their timers; remove them before rebooting', 77, 'busy')


def reboot_now(ctx):
    """Recheck reboot blockers immediately before reboot; caller holds the install lock."""
    try:
        _check_reboot(ctx)
    except Refusal as exc:
        return 75, exc.text
    code, _, _ = ctx.run([SYSTEMCTL, 'reboot'])
    return code, f'systemctl reboot failed ({code})' if code else 'rebooting'


def _reboot(ctx, argv, payload):
    need(not argv or (len(argv) == 2 and argv[0] == '--in' and re.fullmatch(r'[1-9][0-9]?', argv[1])
                      and int(argv[1]) <= 60), 'reboot [--in <minutes>] (1..60, default 2)')
    minutes = int(argv[1]) if argv else 2

    def collect():
        _check_reboot(ctx)
        return {'minutes': minutes}

    def apply(facts):
        code, unit = _timer(ctx, 'reboot-now', 'reboot', minutes)
        return _result(code, f'reboot in {minutes} min if idle; systemctl stop {unit}.timer cancels')

    return _plan(['root-reboot'], collect, lambda f: [f'Reboot this host in {minutes} min if idle'], apply)


def _audit_lines(ctx, key):
    pattern = re.compile(rf'(?:^|\s)(?:-k\s+|(?:-F\s+)?key=){re.escape(key)}(?:\s|$)')
    out = _probe(ctx, [AUDITCTL, '-l']).decode('utf-8', 'replace')
    return sorted(line.strip() for line in out.splitlines() if pattern.search(line))


def _audit(ctx, argv, payload):
    usage = 'audit-rule add <path> <permissions from rwxa> <ops-key> | audit-rule remove <ops-key>'
    need((len(argv) == 2 and argv[0] == 'remove') or (len(argv) == 4 and argv[0] == 'add'), usage)
    key = argv[-1]
    need(AUDIT_KEY.fullmatch(key), 'only ops- keys with 1–27 lowercase letters, digits or hyphens')
    if argv[0] == 'remove':
        def collect():
            rules = _audit_lines(ctx, key)
            need(rules, f'no audit rule uses {key}')
            return {'key': key, 'rules': rules}

        return _plan(['root-audit-rules'], collect, lambda f: [f'Remove runtime audit rules keyed {key}'],
                     lambda f: _result(ctx.run([AUDITCTL, '-D', '-k', key])[0]), lock=False)

    path, perms = checked_path(argv[1]), argv[2]
    need(re.fullmatch(r'[rwxa]{1,4}', perms) and len(set(perms)) == len(perms),
         'specify unique permission letters from rwxa')
    perms = ''.join(c for c in 'rwxa' if c in perms)

    def collect():
        private = ('/root', ctx.site.operator_home, *ctx.site.v('ops', 'private_roots'), *protected_homes(ctx))
        need(not any(under(path, home) or under(home, path) for home in private),
             'a watch may not cover a private path, its contents, or its parents', 77, 'not_eligible')
        try:
            fd = ctx.open(path, os.O_PATH, trusted_parents=True)
        except FileNotFoundError:
            raise Refusal('watch an existing path') from None
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode), 'watch a regular file or directory')
        need(not _audit_lines(ctx, key), f'audit key {key} is already in use')
        return {'key': key, 'path': path, 'perms': perms, 'device': str(st.st_dev), 'inode': str(st.st_ino)}

    return _plan(['root-audit-rules'], collect, lambda f: [f'Audit {path} ({perms}, key {key}, runtime only)'],
                 lambda f: _result(ctx.run([AUDITCTL, '-w', path, '-p', perms, '-k', key])[0]), lock=False)


def _open_image(ctx, path):
    """Return an fd opened by the authenticated caller, not by the ops service."""
    account = ctx.user(ctx.caller)
    need(ctx.lane in ('agent', 'requester') and ctx.uid == account.pw_uid > 0 and account.pw_gid > 0,
         'the caller account changed; reconnect', 77, 'not_eligible')
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with reader, writer:
        pid = os.fork()
        if pid == 0:
            try:
                reader.close()
                os.initgroups(ctx.caller, account.pw_gid)
                os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
                os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
                fd = ctx.open(path)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    os._exit(1)
                socket.send_fds(writer, [b'1'], [fd])
            except (OSError, Refusal):
                os._exit(1)
            os._exit(0)
        writer.close()
        try:
            msg, fds, flags, _ = socket.recv_fds(reader, 1, 1, socket.MSG_CMSG_CLOEXEC)
        finally:
            _, status = os.waitpid(pid, 0)
        for fd in fds:
            ctx.stack.callback(os.close, fd)
        need(status == 0 and msg == b'1' and not flags & socket.MSG_CTRUNC and len(fds) == 1,
             'the image must be readable by the caller without following symlinks', 77, 'not_eligible')
        return fds[0]


def _disk_node(ctx, dev, fd):
    target = f'/proc/self/fd/{fd}'
    columns = 'NAME,PATH,TYPE,RM,TRAN,SIZE,MODEL,SERIAL,MOUNTPOINTS'
    output = _probe(ctx, [LSBLK, '--json', '--bytes', '--tree', '--output', columns, '--', target],
                    pass_fds=(fd,))
    try:
        node, = json.loads(output)['blockdevices']
    except (ValueError, TypeError, KeyError):
        raise Refusal(f'cannot identify {dev} with lsblk', 1, 'probe_failed') from None
    need(isinstance(node, dict) and node.get('path') == dev and node.get('type') == 'disk',
         f'{dev} is not a whole disk')
    need(node.get('rm') in (True, 1, '1') or node.get('tran') == 'usb',
         f'{dev} is not a removable or USB disk', 77, 'not_removable')
    entries = [node]
    while entries:
        item = entries.pop()
        need(isinstance(item, dict) and (item is node or item.get('type') == 'part'),
             f'{dev} has an active block-device mapping', 77, 'mounted')
        mounts = item.get('mountpoints')
        need(isinstance(mounts, list) and not any(mounts), f'{dev} has a mounted or swap volume', 77, 'mounted')
        entries.extend(item.get('children') or ())
    size = node.get('size')
    need(type(size) is int and size > 0, f'could not read the size of {dev}', 1, 'probe_failed')
    return {'device': dev, 'size': size, 'serial': node.get('serial'), 'model': node.get('model')}


def _disk_identity(ctx, dev, flags):
    fd = ctx.open(dev, flags, trusted_parents=True)
    st = os.fstat(fd)
    need(stat.S_ISBLK(st.st_mode), f'{dev} is not a block device')
    # Linux BLKGETDISKSEQ identifies the disk generation, not just the reusable device number.
    try:
        seq = struct.unpack('=Q', fcntl.ioctl(fd, 0x80081280, bytes(8)))[0]
    except OSError:
        raise Refusal(f'cannot verify the disk generation of {dev}', 1, 'probe_failed') from None
    return fd, _disk_node(ctx, dev, fd) | {'rdev': str(st.st_rdev), 'diskseq': str(seq)}


def _image_facts(ctx, image, capacity):
    fd = _open_image(ctx, image)
    st = os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= capacity,
         'the image must be a nonempty regular file no larger than the disk')
    digest = _sha256(fd, st.st_size)
    need(_ids(os.fstat(fd)) == _ids(st), 'image changed during inspection', 1, 'stale')
    return fd, {'path': image, 'identity': [str(i) for i in _ids(st)], 'size': st.st_size, 'sha256': digest}


def _write_all(fd, data, offset):
    pending = memoryview(data)
    while pending:
        n = os.pwrite(fd, pending, offset)
        if not n:
            raise OSError('short device write')
        yield n
        offset += n
        pending = pending[n:]


def _restore_zeroes(fd, length):
    zeroes = memoryview(bytes(min(CHUNK, length)))
    offset = 0
    while offset < length:
        offset += sum(_write_all(fd, zeroes[:length - offset], offset))
    os.fsync(fd)


def _write_image(fd, source, facts):
    size, written = facts['size'], 0
    try:
        while written < size:
            data = os.pread(source, min(CHUNK, size - written), written)
            need(data, 'the image shrank during copying', 1, 'stale')
            for n in _write_all(fd, data, written):
                written += n
        os.fsync(fd)
        need(_sha256(fd, size) == facts['sha256'], 'readback did not match the approved image', 1, 'stale')
    except (Refusal, OSError):
        if written:
            try:
                _restore_zeroes(fd, written)
            except OSError:
                return 1, b'', b'image write failed and cleanup failed; the operator must check the disk\n'
        return 1, b'', f'image write failed; zeroed the {written} bytes written by this operation\n'.encode()
    return _result(0)


def _disk(ctx, argv, payload):
    usage = ('disk wipe <dev> | format <dev> <ext4|vfat|exfat> <label> | '
             'luks-format <dev> (key on stdin) | image <dev> <file>; device: /dev/sdX')
    counts = {'wipe': 2, 'format': 4, 'luks-format': 2, 'image': 3}
    need(len(argv) >= 2 and counts.get(argv[0]) == len(argv) and re.fullmatch(r'/dev/sd[a-z]', argv[1]), usage)
    op, dev = argv[:2]
    fmt = label = image = None
    if op == 'format':
        fmt, label = argv[2:]
        need(fmt in MKFS and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_-]{0,10}', label),
             'use ext4, vfat or exfat with an alphanumeric, underscore or hyphen label (maximum 11 chars)')
    if op == 'image':
        image = checked_path(argv[2])
    if op == 'luks-format':
        need(8 <= len(payload) <= 512, 'send 8–512 passphrase bytes on stdin')

    _, approved_disk = _disk_identity(ctx, dev, os.O_RDONLY)
    facts = approved_disk | {'op': op, 'format': fmt, 'label': label}
    if image:
        _, facts['image'] = _image_facts(ctx, image, facts['size'])
    summary = [f'{op.capitalize()} {dev} ({facts["size"]} bytes)',
               f'Device model: {facts["model"]}; serial: {facts["serial"]}']
    if fmt:
        summary.append(f'Filesystem: {fmt}; label: {label}')
    if image:
        summary.append(f'Image: {image}')

    @safe_execute
    def execute():
        if image:
            source, current_image = _image_facts(ctx, image, facts['size'])
            if current_image != facts['image']:
                stale(f'image {image}')
        # Check the exact descriptor that will be used, not the device node a second time.
        flags = os.O_RDWR | os.O_EXCL if image else os.O_RDONLY
        fd, current = _disk_identity(ctx, dev, flags)
        if approved_disk != current:
            stale(f'disk {dev}')
        target = f'/proc/self/fd/{fd}'
        kwargs = {'pass_fds': (fd,)}
        if image:
            need([str(i) for i in _ids(os.fstat(source))] == current_image['identity'],
                 'image changed before copying', 1, 'stale')
            code, out, err = _write_image(fd, source, current_image)
            if code:
                return code, out, err
            try:
                fcntl.ioctl(fd, 0x125F)  # Linux BLKRRPART: reread the partition table on this fd.
            except OSError:
                return _result(0, f'wrote and verified image on {dev}; unplug/replug to reread its partitions')
            return _result(0, f'wrote and verified image on {dev}')
        if op == 'wipe':
            cmd = [WIPEFS, '-a', '--', target]
        elif op == 'format':
            cmd = [*MKFS[fmt], label, target]
        else:
            cmd = [CRYPTSETUP, 'luksFormat', '--batch-mode', '--key-file=-', '--', target]
            kwargs['stdin'] = payload
        code, _, _ = ctx.run(cmd, **kwargs)
        if code:
            return _result(code)
        reread, _, _ = ctx.run([PARTPROBE, target], pass_fds=(fd,))
        return _result(0, f'{op} {dev}: done' + ('; unplug/replug to reread partitions' if reread else ''))

    rows = ['root-disks']
    if ctx.lane == 'requester':
        rows.append('root-requester-disk')
    return Plan(rows, facts, _summary(summary), execute)


def _grub_entry(text, version):
    entries, submenus = [], []
    depth = 0
    for line in text.splitlines():
        line = line.strip()
        match = re.match(r"(submenu|menuentry)\s+'([^']+)'(?:\s+.*?)?\s+\{\s*$", line)
        if match:
            kind, title = match.groups()
            if kind == 'submenu':
                submenus.append((depth, title))
            elif title.endswith(f'with Linux {version}'):
                entries.append('>'.join([*(name for _, name in submenus), title]))
            depth += 1
        elif line.endswith('{'):
            depth += 1
        elif line == '}':
            depth -= 1
            if submenus and submenus[-1][0] == depth:
                submenus.pop()
    need(len(entries) == 1 and not entries[0].startswith('-'), 'GRUB needs one matching plain boot entry')
    return entries[0]


def _kernel(ctx, argv, payload):
    need(len(argv) == 2 and argv[0] in ('hold', 'unhold', 'boot-default'),
         'kernel hold <package> | unhold <package> | boot-default <version>')
    op, value = argv
    if op != 'boot-default':
        need(len(value) <= 63 and KERNEL_HOLD.fullmatch(value), 'specify a Linux image, headers, modules or generic package')

        def collect():
            data = _probe(ctx, [DPKG_QUERY, '-W', '-f=${Status}\t${Version}\t${Architecture}\n', value])
            fields = data.decode('utf-8', 'replace').strip().split('\t')
            need(len(fields) == 3 and fields[0].endswith(' ok installed'), f'{value} is not installed')
            return {'op': op, 'package': value, 'status': fields[0], 'version': fields[1], 'arch': fields[2]}

        return _plan(['root-kernel-grub'], collect, lambda f: [f'Kernel: {op} {value} ({f["version"]})'],
                     lambda f: _result(ctx.run(['/usr/bin/apt-mark', op, value])[0]))

    need(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-[a-z0-9][a-z0-9.-]*', value), 'invalid installed kernel version')

    def collect():
        try:
            kernel, st = _trusted_file(ctx, f'/boot/vmlinuz-{value}')
            defaults, _ = _trusted_file(ctx, '/etc/default/grub')
            config, _ = _trusted_file(ctx, '/boot/grub/grub.cfg')
        except FileNotFoundError:
            raise Refusal(f'kernel {value} or the GRUB configuration is missing') from None
        settings = _read(defaults, 1 << 16).decode('utf-8', 'replace')
        effective = re.findall(r'^\s*GRUB_DEFAULT\s*=\s*([^\n]*?)\s*$', settings, flags=re.M)
        need(effective and effective[-1] in ('saved', '"saved"', "'saved'"), 'GRUB_DEFAULT=saved is required', 77)
        data = _read(config, 4 << 20)
        text = data.decode('utf-8', 'replace')
        need(re.search(r'^\s*load_env\b', text, re.M)
             and re.search(r'^\s*set default="\$\{saved_entry\}"\s*$', text, re.M),
             'the generated GRUB config does not boot the saved entry; regenerate it first', 77)
        digest = _sha256(kernel, st.st_size)
        need(st.st_size > 0 and _ids(st) == _ids(os.fstat(kernel)), 'the installed kernel changed', 1, 'stale')
        return {'op': op, 'version': value, 'entry': _grub_entry(text, value), 'kernel_sha256': digest,
                'grub_sha256': hashlib.sha256(data).hexdigest()}

    return _plan(['root-kernel-grub'], collect, lambda f: [f'Boot kernel {value} by default', f['entry']],
                 lambda f: _result(ctx.run(['/usr/sbin/grub-set-default', '--', f['entry']])[0]))


_HANDLERS = {'undo': _undo, 'apt': _apt, 'firewall': _firewall, 'fw-temp-allow': _temp_firewall,
             'kill': _kill, 'user-add': _user_add, 'reboot': _reboot, 'audit-rule': _audit,
             'disk': _disk, 'kernel': _kernel}
VERBS = tuple(_HANDLERS)


def prepare(ctx, verb, argv, payload):
    need(verb in _HANDLERS, 'unknown system operation')
    need(all(arg and arg.isascii() and arg.isprintable() and
             (not arg.startswith('-') or (verb == 'reboot' and i == 0 and arg == '--in'))
             for i, arg in enumerate(argv)), 'use printable fixed operands; extra options are not accepted')
    need(not payload or (verb == 'disk' and argv[:1] == ['luks-format']), 'this operation does not take stdin')
    return _HANDLERS[verb](ctx, argv, payload)
