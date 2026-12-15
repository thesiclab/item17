"""Fixed, bounded host diagnostics; privileged error output is not relayed."""
import os
import re

from adapt.ops_access import normalized, private_roots, under
from adapt.ops_base import Plan, Refusal
from adapt.ops_data import redact_bytes
from adapt.ops_settings import target

_FIXED = {
    'ss': (('/usr/bin/ss', '-tulpnH'),),
    'nft': (('/usr/sbin/nft', 'list', 'ruleset'),),
    'ufw': (('/usr/sbin/ufw', 'status', 'numbered'),),
    'iptables': (('/usr/sbin/iptables', '-S'), ('/usr/sbin/ip6tables', '-S')),
    'audit-status': (('/usr/sbin/auditctl', '-s'),),
    'audit-rules': (('/usr/sbin/auditctl', '-l'),),
    'dpkg-audit': (('/usr/bin/dpkg', '--audit'),),
}
FACTS = (*_FIXED, 'ausearch', 'blkid', 'sfdisk', 'dmidecode', 'fwupd', 'sshd', 'getcap',
         'crontab', 'passwd-status', 'apt-simulate', 'unit-security')
_EMPTY = {'ausearch': (1, b'no matches\n'), 'crontab': (1, b'no crontab\n'),
          'fwupd': (2, b'nothing to report\n')}
_NAME = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
_DISK = re.compile(r'(?:sd[a-z]{1,2}|mmcblk[0-9]{1,2})')
_PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]{1,63}')
_UNIT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@:-]{0,240}\.service')
_PASSWD = re.compile(rb'([a-z_][a-z0-9_-]{0,31}) +(P|NP|L) +([0-9-]{1,10}|never) +.*')
_AUDIT_KEY = re.compile(r'[a-z0-9_][a-z0-9_-]{0,39}')
_CAP_PATH = re.compile(r'/[A-Za-z0-9_./+-]{1,255}')


def _disk(ctx, name):
    if not _DISK.fullmatch(name):
        raise Refusal('use a removable whole disk (for example sdb)')
    try:
        with open(ctx.path(f'/sys/block/{name}/removable'), 'rb') as stream:
            removable = stream.read(8).strip() == b'1'
    except OSError:
        removable = False
    if not removable:
        raise Refusal('use a whole disk marked removable by the kernel', 77)
    return f'/dev/{name}'


def _diagnostic_account(ctx, name):
    if name == 'root':
        if ctx.user('root').pw_uid == 0:
            return 0
        raise Refusal('root account identity changed', 77)
    return target(ctx, name)[0]


def _command(ctx, fact, args):
    cap, verify, identity = 1 << 20, None, {}
    first = args[0] if args else ''
    one = len(args) == 1
    if fact in _FIXED and not args:
        return _FIXED[fact], cap, verify, identity
    if (fact == 'ausearch' and 1 <= len(args) <= 2 and _AUDIT_KEY.fullmatch(first)
            and (one or args[1] in ('today', 'recent', 'this-week'))):
        command = ('/usr/sbin/ausearch', '--input-logs', '-k', first, '--format', 'raw', '--start',
                   'today' if one else args[1])
        cap = 4 << 20
    elif fact in ('blkid', 'sfdisk') and one:
        name = first.removeprefix('/dev/')
        dev = _disk(ctx, name)
        command = ('/usr/sbin/blkid', dev) if fact == 'blkid' else ('/usr/sbin/sfdisk', '-d', dev)
        cap, identity = 64 << 10, {'disk': dev}

        def verify():
            _disk(ctx, name)

    elif fact == 'dmidecode' and one and first in ('bios', 'system', 'memory', 'processor'):
        command, cap = ('/usr/sbin/dmidecode', '-t', first), 256 << 10
    elif fact == 'fwupd' and one and first in ('devices', 'updates', 'history'):
        command = ('/usr/bin/fwupdmgr', 'get-' + first, '--no-unreported-check', '--no-metadata-check',
                   '--no-remote-check')
    elif fact == 'sshd' and (not args or one and _NAME.fullmatch(first) and first not in ctx.protected_users):
        command = ('/usr/sbin/sshd', '-T')
        if one:
            command += ('-C', f'user={first},host=localhost,addr=127.0.0.1')
        cap = 256 << 10
    elif (fact == 'getcap' and one and _CAP_PATH.fullmatch(first) and normalized(first)
          and any(under(first, root) for root in ('/usr', '/opt'))
          and not any(under(first, root) or under(root, first) for root in private_roots(ctx))):
        def verify():
            try:
                ctx.open(first, os.O_PATH, trusted_parents=True)
            except FileNotFoundError:
                raise Refusal('capability target does not exist') from None

        verify()
        command = ('/usr/sbin/getcap', '-r', first)
    elif fact in ('crontab', 'passwd-status') and one:
        uid = _diagnostic_account(ctx, first)
        identity = {'account': first, 'uid': uid}
        command, cap = (('/usr/bin/crontab', '-l', '-u', first), 256 << 10) if fact == 'crontab' else (
                        ('/usr/bin/passwd', '-S', first), 4 << 10)

        def verify():
            if _diagnostic_account(ctx, first) != uid:
                raise Refusal('account changed; ask again', 77)

    elif fact == 'apt-simulate' and (args == ['upgrade'] or
                                    first == 'install' and 2 <= len(args) <= 17 and all(
                                        _PACKAGE.fullmatch(arg) and not arg.endswith(('+', '-')) for arg in args[1:])):
        command = ('/usr/bin/apt-get', '-s', '--no-download', *args)
    elif fact == 'unit-security' and one and _UNIT.fullmatch(first) and not first.startswith(('user@', 'user-')):
        command, cap = ('/usr/bin/systemd-analyze', 'security', '--no-pager', first), 256 << 10
    else:
        raise Refusal('invalid host-facts arguments; choose a supported diagnostic: ' + ', '.join(FACTS))
    return (command,), cap, verify, identity


_CRON_ENV = re.compile(rb'[A-Za-z_][A-Za-z0-9_]{0,63}')
_CRON_FIELD = re.compile(rb'(?:[0-9*/,-]{1,40}|[A-Za-z]{3}(?:-[A-Za-z]{3})?)')
_CRON_TIMES = {b'@reboot', b'@yearly', b'@annually', b'@monthly', b'@weekly', b'@daily', b'@midnight', b'@hourly'}
_CRON_PROGRAM = re.compile(rb'[A-Za-z0-9._+/-]{1,255}')


def reduce_crontab(data, hidden):
    entries = []
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith(b'#'):
            continue
        name, equals, _ = line.partition(b'=')
        if equals and _CRON_ENV.fullmatch(name.strip()):
            entries.append(b'env ' + name.strip() + b' (value not shown)')
            continue
        words = line.split()
        fields = 1 if words[0] in _CRON_TIMES else 5
        if len(words) <= fields or fields == 5 and not all(_CRON_FIELD.fullmatch(w) for w in words[:fields]):
            entries.append(b'? (not a crontab entry; not shown)')
            continue
        program = words[fields]
        if not _CRON_PROGRAM.fullmatch(program) or any(
                under(os.path.normpath(program.decode()), root) for root in hidden):
            program = b'?'
        rest = len(words) - fields - 1
        suffix = f' (+{rest} arguments not shown)'.encode() if rest else b''
        entries.append(b' '.join((*words[:fields], program)) + suffix)
    return b'\n'.join(entries) + b'\n' if entries else b'no entries\n'


_AUDIT_REC = re.compile(rb'type=([A-Z_]{1,40}) msg=audit\(([0-9]{1,12})\.[0-9]{1,3}:([0-9]{1,20})\): ?(.*)')
_AUDIT_FIELDS = re.compile(rb'(?:^| )([a-z0-9_-]{1,24})=("[^"]*"|[^ ]*)')
_AUDIT_KEEP = {
    b'SYSCALL': (b'syscall', b'success', b'exit', b'auid', b'uid', b'euid', b'comm', b'exe', b'key'),
    b'PATH': (b'item', b'name', b'nametype', b'ouid', b'mode'),
    b'CWD': (b'cwd',),
    b'CONFIG_CHANGE': (b'auid', b'op', b'key', b'list', b'res'),
}
_AUDIT_UIDS = {b'auid', b'uid', b'euid', b'ouid', b'suid', b'fsuid', b'old-auid', b'id'}
_AUDIT_PATHS = {b'name', b'cwd', b'exe'}
_AUDIT_SAFE = re.compile(rb'[A-Za-z0-9_./:@+,-]{1,255}')


def _audit_path(value):
    if value.startswith(b'"') and value.endswith(b'"'):
        return value[1:-1].decode('utf-8', 'surrogateescape')
    try:
        return os.fsdecode(bytes.fromhex(value.decode('ascii')))
    except (UnicodeError, ValueError):
        return ''


def reduce_ausearch(data, hidden, protected_uids):
    events = {}
    for line in data.splitlines():
        record = _AUDIT_REC.fullmatch(line)
        if record:
            kind, time, serial, fields = record.groups()
            events.setdefault((time, serial), []).append((kind, _AUDIT_FIELDS.findall(fields)))
    result = []
    withheld = 0
    for event, records in events.items():
        cwd = next((_audit_path(value) for kind, fields in records if kind == b'CWD'
                    for key, value in fields if key == b'cwd'), '')
        private = False
        for _, fields in records:
            for key, value in fields:
                if key in _AUDIT_UIDS and value in protected_uids:
                    private = True
                if key in _AUDIT_PATHS:
                    path = _audit_path(value)
                    if not path or not path.startswith('/') and not cwd.startswith('/'):
                        private = True
                        continue
                    absolute = '/' + os.path.normpath(os.path.join(cwd, path)).lstrip('/')
                    private |= any(under(absolute, root) for root in hidden)
        if private:
            withheld += 1
            continue
        for kind, fields in records:
            keep = _AUDIT_KEEP.get(kind)
            if not keep:
                continue
            values = dict(fields)
            pieces = [*event, kind]
            for key in keep:
                if key not in values:
                    continue
                value = values[key]
                if value.startswith(b'"') and value.endswith(b'"'):
                    value = value[1:-1]
                elif key in (*_AUDIT_PATHS, b'comm', b'key'):
                    value = b'<encoded>'
                if value != b'<encoded>' and not _AUDIT_SAFE.fullmatch(value):
                    value = b'?'
                pieces.append((b'rule' if key == b'key' else key) + b'=' + value)
            result.append(b' '.join(pieces))
    if withheld:
        result.append(f'({withheld} private or unclassified events not shown)'.encode())
    return b'\n'.join(result) + b'\n' if result else b'no matches\n'


def _sensitive_uids(ctx):
    # Deliberate root administrative activity remains available; named accounts
    # assigned to people and request callers are excluded.
    uids = set()
    for name in ctx.protected_users - {'root'}:
        try:
            uid = ctx.user(name).pw_uid
        except Refusal:
            continue
        if uid > 0:
            uids.add(str(uid).encode())
    return uids


def _run(ctx, fact, args, commands, cap, verify):
    if verify:
        verify()
    ctx.output_cap = cap
    status = 0
    pieces = []
    before = ctx.cut
    for cmd in commands:
        code, out, _ = ctx.run(cmd, timeout=30)
        if code:
            empty_code, empty = _EMPTY.get(fact, (None, b''))
            if code == empty_code and not out.strip() and ctx.cut == before:
                code, out = 0, empty
            else:
                out = b''
        elif fact == 'passwd-status':
            match = _PASSWD.fullmatch(out.strip())
            if not match or match[1] != args[0].encode() or ctx.cut != before:
                return 1, b'', b'host-facts passwd-status: unexpected output\n'
            return 0, b' '.join(match.groups()) + b'\n', b''
        elif fact == 'crontab':
            out = reduce_crontab(out, private_roots(ctx))
        elif fact == 'ausearch':
            if ctx.cut != before:
                return 1, b'', b'audit event data truncated; choose a narrower time range\n'
            out = reduce_ausearch(out, private_roots(ctx), _sensitive_uids(ctx))
        if len(commands) > 1:
            pieces.append(b'# ' + os.path.basename(cmd[0]).encode() + b' ' + b' '.join(s.encode() for s in cmd[1:]) + b'\n')
        pieces.append(out)
        status = status or code
    data = redact_bytes(b''.join(pieces))
    error = f'host-facts {fact}: command failed (exit {status})\n'.encode() if status else b''
    if ctx.cut != before or len(data) > cap:
        error += f'host-facts {fact}: output cut at {cap} bytes\n'.encode()
    return status, data[:cap], error


def prepare(ctx, verb, argv, payload):
    if payload or not argv:
        raise Refusal('host-facts <fact> [arg]: ' + ', '.join(FACTS))
    fact, *args = argv
    commands, cap, verify, identity = _command(ctx, fact, args)
    facts = {'fact': fact, 'commands': [list(cmd) for cmd in commands], **identity}
    return Plan(['root-reads'], facts, ['Read host fact: ' + ' '.join(argv)],
                lambda: _run(ctx, fact, args, commands, cap, verify))
