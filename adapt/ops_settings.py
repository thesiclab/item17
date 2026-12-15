"""Typed runtime settings and account operations; no caller-selected program."""
import base64
import binascii
import json
import os
import re
import socket
import stat
import struct

from adapt.ops_access import normalized
from adapt.ops_base import Plan, Refusal
from common import paths
from manifest import schema
from manifest.newjob import UNIT_DIRS_ABOVE_ETC, UNIT_DIRS_BELOW_ETC

# Only tuning knobs, never authentication, privilege, namespace or routing policy.
SYSCTL = {
    'vm.swappiness': (0, 100),
    'vm.dirty_ratio': (1, 80),
    'vm.dirty_background_ratio': (1, 50),
    'net.core.rmem_max': (4096, 64 << 20),
    'net.core.wmem_max': (4096, 64 << 20),
    'net.core.rmem_default': (4096, 4 << 20),
    'net.core.wmem_default': (4096, 4 << 20),
}
SERVICE_USERS = ('adapt', 'agw', 'alert', 'gate', 'jread', 'mint')
_USER = re.compile(r'[a-z][a-z0-9_-]{0,31}')


def target(ctx, name, *, services=False):
    if not _USER.fullmatch(name) or name in ctx.protected_users:
        raise Refusal('use a non-protected job or framework service account', 77)
    suffix = name.removeprefix(f'{ctx.site.prefix}-')
    job = name.startswith('job-') and schema.CLASS_RE.fullmatch(name[4:])
    service = services and suffix != name and suffix in SERVICE_USERS
    if not (job or service):
        raise Refusal('not an eligible job or framework service account', 77)
    account = ctx.user(name)
    uid, gid = account.pw_uid, account.pw_gid
    if (uid <= 0 or gid <= 0 or uid == ctx.uid
            or job and not ctx.site.uid_min <= uid <= ctx.site.uid_max):
        raise Refusal('not an eligible account identity', 77)
    for protected in ctx.protected_users - {'root', ctx.caller}:
        try:
            protected_uid = ctx.user(protected).pw_uid
        except Refusal:
            continue  # the account named in policy does not exist
        if uid == protected_uid:
            raise Refusal('the account aliases a protected identity', 77)
    return uid, gid


_CREDSTORES = ('/etc/credstore.encrypted', '/run/credstore.encrypted', '/usr/local/lib/credstore.encrypted',
               '/usr/lib/credstore.encrypted')
_UNIT_DIRS = (*UNIT_DIRS_ABOVE_ETC, '/etc/systemd/system', *UNIT_DIRS_BELOW_ETC)
_PCRLOCK = ('/var/lib/systemd/pcrlock.json', '/run/systemd/pcrlock.json')
_DEV = re.compile(r'/dev/[A-Za-z0-9][A-Za-z0-9_./-]{0,127}')
_B64_HEAD = re.compile(rb'[A-Za-z0-9+/=\r\n ]{1,64}')


def _credential_binds(blob, pcr):
    """Encrypted header, then the aligned TPM2 policy header (systemd creds-util.c).

    An unknown format is not proof that a credential is unbound. Read only the
    header; neither the credential plaintext nor the file name is returned.
    """
    if _B64_HEAD.fullmatch(blob[:64]):
        compact = b''.join(blob.split())
        blob = base64.b64decode(compact[:len(compact) & ~3], validate=True)
    key_size, block_size, iv_size, tag_size = struct.unpack_from('<IIII', blob, 16)
    if not any(blob[:16]) or not all(1 <= size <= 64 for size in (key_size, block_size, iv_size, tag_size)):
        raise ValueError('unknown credential header')
    offset = (32 + iv_size + 7) & ~7
    mask, bank, primary = struct.unpack_from('<QHH', blob, offset)
    if bank not in (4, 11, 12, 13) or primary not in (1, 35) or mask >= 1 << 24:
        raise ValueError('unknown credential policy')
    return bool(mask & (1 << pcr))


def _read_file(path, limit, *, partial=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('not a regular file')
        data = stream.read(limit if partial else limit + 1)
    if len(data) > limit:
        raise ValueError('file exceeds limit')
    return data


def _files(path):
    """Yield regular paths and links, not silently skipping inaccessible folders."""
    def failed(error):
        raise error

    for folder, dirs, files in os.walk(path, followlinks=False, onerror=failed):
        for name in dirs:
            link = os.path.join(folder, name)
            if os.path.islink(link):
                yield link
        yield from (os.path.join(folder, name) for name in files)


def _store_binds(path, pcr):
    mode = os.lstat(path).st_mode
    if stat.S_ISDIR(mode):
        return any(_store_binds(entry, pcr) for entry in _files(path))
    return _credential_binds(_read_file(path, 8192, partial=True), pcr)


def _unit_binds(ctx, path, pcr):
    # Follow aliases to their fragment, including linked units outside the
    # standard search paths; /dev/null is the explicit systemd mask.
    resolved = os.path.realpath(path, strict=True)
    if resolved == ctx.path('/dev/null') or resolved == '/dev/null':
        return False
    text = _read_file(resolved, 1 << 20).decode('utf-8')
    text = re.sub(r'\\\n(?:[ \t]*[#;][^\n]*\n)*', ' ', text)
    for line in text.splitlines():
        key, eq, operand = line.partition('=')
        key, operand = key.strip(), operand.strip()
        if not eq or not operand or key not in ('LoadCredentialEncrypted', 'SetCredentialEncrypted'):
            continue
        name, colon, value = operand.partition(':')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,255}', name):
            raise ValueError('unsupported credential directive')
        if key == 'SetCredentialEncrypted':
            if not colon or _credential_binds(base64.b64decode(''.join(value.split()), validate=True), pcr):
                return True
        elif colon:
            if not normalized(value) or not re.fullmatch(r'/[A-Za-z0-9_.+/-]+', value):
                raise ValueError('unsupported credential source')
            if _store_binds(ctx.path(value), pcr):
                return True
    return False


def _luks_devices(nodes):
    for node in nodes:
        if node['fstype'] == 'crypto_LUKS':
            dev = node['path']
            if not _DEV.fullmatch(dev) or not normalized(dev):
                raise ValueError('unexpected device path')
            yield dev
        yield from _luks_devices(node.get('children', ()))


def _luks_binds(ctx, pcr):
    code, raw, _ = ctx.run(['/usr/bin/lsblk', '--json', '--paths', '--output', 'NAME,PATH,FSTYPE'], timeout=10)
    if code or ctx.cut:
        return True
    for dev in set(_luks_devices(json.loads(raw)['blockdevices'])):
        code, raw, _ = ctx.run(['/usr/sbin/cryptsetup', 'luksDump', '--dump-json-metadata', dev], timeout=10)
        if code or ctx.cut:
            return True
        for token in json.loads(raw)['tokens'].values():
            if token['type'] == 'systemd-tpm2':
                pcrs = (token.get('tpm2-pcrs'), token.get('tpm2_pubkey_pcrs', []))
                if (token.get('tpm2-pcrlock') or any(not isinstance(bank, list) or
                        any(type(n) is not int for n in bank) or pcr in bank for bank in pcrs)):
                    return True
    return False


def pcr_binders(ctx, pcr):
    """Report policy sources, not file names. Missing or ambiguous checks fail closed."""
    try:
        for path in _PCRLOCK:
            try:
                os.lstat(ctx.path(path))
            except FileNotFoundError:
                continue
            return 'systemd PCR policy'
        for path in _CREDSTORES:
            store = ctx.path(path)
            try:
                os.lstat(store)
            except FileNotFoundError:
                continue
            if _store_binds(store, pcr):
                return 'encrypted systemd credential'
        seen = set()
        for path in _UNIT_DIRS:
            directory = ctx.path(path)
            try:
                st = os.stat(directory)
            except FileNotFoundError:
                continue
            identity = (st.st_dev, st.st_ino)
            if identity in seen:
                continue
            seen.add(identity)
            if any(_unit_binds(ctx, unit, pcr) for unit in _files(directory)):
                return 'encrypted unit credential'
        if _luks_binds(ctx, pcr):
            return 'LUKS TPM policy or unavailable metadata'
    except (OSError, ValueError, struct.error, KeyError, TypeError, AttributeError, RecursionError):
        return 'unavailable or unsupported policy metadata'
    return None


_ROWS = {'sysctl': 'root-sysctl', 'netcfg': 'root-network-config', 'tpm-pcr': 'root-tpm-pcr',
         'passwd': 'root-passwords-sudoers', 'linger': 'root-cron-linger', 'broadcast': 'root-broadcast'}


def _pcr_output(out):
    pairs = re.findall(rb'^\s*(16|23)\s*:\s*0x([0-9a-fA-F]{64})\s*$', out, re.M)
    if sorted(pcr for pcr, _ in pairs) != [b'16', b'23']:
        return 1, b'', b'unexpected PCR response\n'
    return 0, b''.join(pcr + b' ' + value.lower() + b'\n' for pcr, value in sorted(pairs)), b''


def prepare(ctx, verb, argv, payload):
    if payload or verb not in _ROWS:
        raise Refusal('use a typed setting without stdin')
    row, lock, stdin = _ROWS[verb], True, b''
    recheck = None
    facts = {'arguments': argv}
    summary = [f'{verb}: ' + ' '.join(argv)]
    if verb == 'sysctl':
        if len(argv) != 2 or argv[0] not in SYSCTL or not re.fullmatch(r'0|[1-9][0-9]{0,8}', argv[1]):
            raise Refusal('choose a listed memory or buffer setting and a decimal value')
        key, value = argv
        lo, hi = SYSCTL[key]
        if not lo <= int(value) <= hi:
            raise Refusal(f'{key} must be in {lo}..{hi}')
        cmd = ['/usr/sbin/sysctl', '-w', f'{key}={value}']
    elif verb in ('passwd', 'linger'):
        allowed = ('lock', 'unlock', 'expire') if verb == 'passwd' else ('enable', 'disable')
        if len(argv) != 2 or argv[0] not in allowed:
            raise Refusal(f'{verb}: choose {" or ".join(allowed)} and an eligible account')
        op, name = argv

        def recheck():
            uid, gid = target(ctx, name, services=verb == 'passwd')
            return {'operation': op, 'account': name, 'uid': uid, 'gid': gid}

        facts = recheck()
        if verb == 'linger':
            cmd = ['/usr/bin/loginctl', f'{op}-linger', name]
        elif op == 'expire':
            cmd = ['/usr/bin/chage', '-E', '0', name]
        else:
            cmd = ['/usr/sbin/usermod', '-L' if op == 'lock' else '-U', name]
    elif verb == 'broadcast':
        if len(argv) != 2:
            raise Refusal('broadcast wall <message> or chvt <1-12>')
        op, value = argv
        if op == 'wall' and 0 < len(value) <= 200 and value.isprintable():
            cmd = ['/usr/bin/wall', '--nobanner']
            stdin = f'{ctx.caller} says (via {paths.table(ctx.site)["PREFIX"]}-ops): {value}\n'.encode()
            summary = ['Broadcast to local sessions', f'Caller message: {value!r}']
        elif op == 'chvt' and value in ('1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12'):
            cmd = ['/usr/bin/chvt', value]
        else:
            raise Refusal('use a printable message up to 200 characters, or a VT in 1..12')
    elif verb == 'netcfg':
        if argv == ['reload']:
            cmd = ['/usr/bin/networkctl', 'reload']
        elif argv == ['dns-flush']:
            cmd = ['/usr/bin/resolvectl', 'flush-caches']
        elif (len(argv) == 2 and argv[0] == 'reconfigure' and argv[1] != 'lo'
              and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,14}', argv[1])
              and argv[1] in ctx.site.v('ops', 'network_interfaces')):
            def recheck():
                try:
                    return {'interface': argv[1], 'ifindex': socket.if_nametoindex(argv[1])}
                except OSError:
                    raise Refusal('use an existing configured non-management interface') from None

            facts = recheck()
            cmd = ['/usr/bin/networkctl', 'reconfigure', str(facts['ifindex'])]
        else:
            raise Refusal('use reload, dns-flush, or reconfigure on a configured non-management interface')
    elif argv == ['read']:
        row, lock = 'root-reads', False
        cmd = ['/usr/bin/tpm2_pcrread', '-T', 'device:/dev/tpmrm0', 'sha256:16,23']
    else:
        if len(argv) == 2 and argv[0] == 'reset' and argv[1] in ('16', '23'):
            cmd = ['/usr/bin/tpm2_pcrreset', '-T', 'device:/dev/tpmrm0', argv[1]]
        elif (len(argv) == 3 and argv[0] == 'extend' and argv[1] in ('16', '23')
              and re.fullmatch(r'[a-f0-9]{64}', argv[2])):
            cmd = ['/usr/bin/tpm2_pcrextend', '-T', 'device:/dev/tpmrm0', f'{argv[1]}:sha256={argv[2]}']
        else:
            raise Refusal('tpm-pcr read, reset <16|23>, or extend <16|23> <sha256>')

        def recheck():
            source = pcr_binders(ctx, int(argv[1]))
            if source:
                raise Refusal(f'PCR {argv[1]} is bound or could not be checked ({source})', 77, 'pcr_bound')
            return facts

        recheck()

    def execute():
        if recheck and recheck() != facts:
            return 1, b'', b'operand changed; ask again\n'
        code, out, _ = ctx.run(cmd, stdin=stdin, timeout=30)
        if code:
            return code, b'', b'fixed operation failed\n'
        if verb == 'tpm-pcr' and argv == ['read']:
            return _pcr_output(out)
        return 0, b'ok\n', b''

    return Plan([row], facts, summary, execute, house_lock=lock)
