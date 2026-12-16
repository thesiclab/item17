"""Root side of the closed script runner, independent of the queue adapter's approval decisions."""
from __future__ import annotations

import base64
import contextlib
import fcntl
import glob
import grp
import io
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import socket
import stat
import subprocess
import struct
import sys
import tarfile
import tempfile
import time

if __package__ in (None, ''):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adapt import run_changeset as cs, run_wire as wire
from adapt.approve_gate_exec import read_gate_file
from common import approve_canon as canon, config, paths, script_lint as lint, tiers, tiers_decide, upgrade_verbs
from common.tiers import TierError
from common.log import Log

PROMPT = 'Go ahead? [y/N] '
STOP = PROMPT + 'Stopped. Nothing was changed.\nRESULT - refused test=skip undo=none\n'
HEADER_MAX = 4096
OUT_MAX = 8 << 20
OUT_CHUNK = 3072
PROMPT_BYTES = PROMPT.encode()
UNDO_AGE = 14 * 86400
UNIT_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,200}\.(?:service|socket|timer|path|target|mount)')
PROP_RE = re.compile(r'[A-Z][A-Za-z0-9]{0,63}')
CTL_READ = ('is-active', 'is-enabled', 'status', 'journal', 'show')
CTL_ACT = ('start', 'stop', 'restart', 'try-restart', 'reload', 'enable', 'disable', 'daemon-reload', 'run-test')
CTL_SOCKET = '/run/script-ctl/sock'
BUNDLE_MOUNT = '/run/bundle'
UNDO_MOUNT = '/run/run-undo'
TAR_MOUNT = '/run/fw.tar'
HEADERS = {'plan': {'run', 'snapshot_dir'}, 'check': {'snapshot_dir'}, 'undo_plan': {'orig'},
           'apply': {'run', 'request'}, 'undo': {'run', 'request'}, 'keep': {'run', 'request'},
           'status': {'run', 'offset'}, 'test': set()}


class Refuse(ValueError):
    def __init__(self, reason, detail=''):
        super().__init__(detail or reason)
        self.reason, self.detail = reason, detail


def result(run='-', outcome='ok', test='skip', undo='none'):
    return f'RESULT {run} {outcome} test={test} undo={undo}'


def refusal(err, run='-'):
    detail = wire.public_line(err.detail)
    return [f'refused: {err.reason}' + (f' {detail}' if detail else ''), result(run, 'refused')], 126


def check_header(h):
    if not isinstance(h, dict) or type(h.get('v')) is not int or h['v'] != 1:
        raise Refuse('bad_version', 'header')
    verb = h.get('verb')
    if not isinstance(verb, str) or verb not in HEADERS or h.keys() != HEADERS[verb] | {'v', 'verb'}:
        raise Refuse('bad_shape', 'header keys')
    for key in ('run', 'orig'):
        if key in h and not (isinstance(h[key], str) and wire.RUN_RE.fullmatch(h[key])):
            raise Refuse('bad_shape', key)
    if 'offset' in h and not (type(h['offset']) is int and 0 <= h['offset'] <= OUT_MAX):
        raise Refuse('bad_shape', 'output offset')
    req = h.get('request')
    if req is not None and not (isinstance(req, str) and wire.REQUEST_RE.fullmatch(req)):
        raise Refuse('bad_shape', 'request')
    return verb


def read_line(sock, cap, timeout):
    """One newline-terminated request, no body; the client closes its write side."""
    deadline = time.monotonic() + timeout
    raw = bytearray()
    while len(raw) <= cap:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        chunk = sock.recv(min(4096, cap + 1 - len(raw)))
        if len(raw) + len(chunk) > cap:
            break
        if not chunk:
            if raw.endswith(b'\n') and raw.count(b'\n') == 1:
                return bytes(raw[:-1])
            break
        raw.extend(chunk)
    raise Refuse('bad_shape', 'expected one bounded request line')


def peer_uid(sock):
    return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))[1]


def parse_plan_output(raw, rc, generated):
    try:
        text = raw.decode('utf-8')
    except UnicodeError:
        raise Refuse('no_plan', 'plan is not UTF-8') from None
    if rc != 126 or not text.endswith(STOP) or text.count(PROMPT) != 1:
        raise Refuse('checks_failed', 'script did not stop at its one prompt')
    po = plan_prefix(text[:-len(STOP)])
    files = {}
    target, content = None, []
    for line in po['lines'][1:-1]:
        if line.startswith('--- file '):
            path = line[9:]
            if target is not None or path in files or path not in {*generated, 'undo.env'}:
                raise Refuse('checks_failed', 'duplicate, nested or undeclared plan_file')
            target = path
        elif line == '--- end file':
            if target is None:
                raise Refuse('checks_failed', 'unmatched plan_file end')
            body = ''.join(content).encode()
            if len(body) > 32768:
                raise Refuse('too_big', 'generated file exceeds 32 KiB')
            if target == 'undo.env':
                lint.check_undo_env(body)
            files[target] = body
            target, content = None, []
        elif target is not None:
            content.append(line + '\n')
    if target is not None or set(generated) - files.keys():
        raise Refuse('checks_failed', 'generated file missing from plan')
    po['generated'] = files
    return po


def plan_prefix(text):
    lines = text.split('\n')
    begin = [i for i, line in enumerate(lines) if line == wire.PLAN_BEGIN]
    end = [i for i, line in enumerate(lines) if line == wire.PLAN_END]
    if len(begin) != 1 or len(end) != 1 or not begin[0] < end[0] < len(lines) - 1:
        raise Refuse('no_plan', 'expected one complete plan block before the prompt')
    b, e = begin[0], end[0]
    block = lines[b:e + 1]
    data = ('\n'.join(block) + '\n').encode()
    if len(data) > wire.PLAN_MAX or any(len(x.encode()) >= 4096 for x in block):
        raise Refuse('too_big', 'plan block or line exceeds its limit')
    if any(wire.secret_shaped(x) for x in block):
        raise Refuse('secret_in_plan')
    if any(any(ord(c) < 32 and c != '\t' or ord(c) == 127 for c in x) or x.startswith('RESULT ') for x in block):
        raise Refuse('bad_shape', 'unsafe plan line')
    checks = [line for line in (*lines[:b], *lines[e + 1:]) if re.match(r'(?:ok|fail|deferred)(?:\s|$)', line)]
    counts = tuple(sum(bool(re.match(prefix + r'(?:\s|$)', line)) for line in checks) for prefix in ('ok', 'fail', 'deferred'))
    if len(checks) > 400:
        raise Refuse('too_big', 'too many check lines')
    return {'lines': block, 'sha': canon.sha256_hex(data), 'counts': counts, 'checks': checks}


def decide_answer(text, expected):
    try:
        po = plan_prefix(text)
    except Refuse:
        return 'plan_changed'
    if po['sha'] != expected:
        return 'plan_changed'
    return 'checks_failed' if po['counts'][1] else 'yes'


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, mode=0o600):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _fsync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _read(path, owner, cap, mode=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o022
                or st.st_size > cap or mode is not None and stat.S_IMODE(st.st_mode) != mode):
            raise Refuse('bad_shape', f'unsafe {path.name} file')
        raw = f.read(cap + 1)
        if len(raw) > cap:
            raise Refuse('too_big', path.name)
        return raw


@contextlib.contextmanager
def _locked(path, owner, mode=0o600, *, create=False):
    flags = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags | (os.O_RDWR | os.O_CREAT if create else os.O_RDONLY), mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != mode:
            raise Refuse('bad_shape', f'unsafe {path.name} lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refuse('busy', 'another root transition is in progress') from None
        yield
    finally:
        os.close(fd)


class Systemd:
    def _run(self, argv, timeout):
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'SYSTEMD_PAGER': 'cat'},
                              timeout=timeout, check=False)

    def _transient(self, unit, props, argv, wait):
        return ['/usr/bin/systemd-run', '--quiet', '--expand-environment=no', '--unit=' + unit,
                *(['--wait', '--collect'] if wait else ['--no-block']),
                *(f'--property={p}' for p in props), '--', *argv]

    def run_wait(self, unit, props, argv, timeout):
        try:
            return self._run(self._transient(unit, props, argv, True), timeout).returncode
        except subprocess.TimeoutExpired:
            self.stop(unit)
            return None

    def start(self, unit):
        return self._run(['/usr/bin/systemctl', 'start', '--', unit], 30).returncode == 0

    def start_transient(self, unit, props, argv):
        return self._run(self._transient(unit, props, argv, False), 30).returncode == 0

    def show(self, unit):
        props = 'LoadState,ActiveState,SubState,ExecMainCode,ExecMainStatus,Id,Names,FragmentPath,DropInPaths'
        p = self._run(['/usr/bin/systemctl', 'show', '--no-pager', '--property=' + props, '--', unit], 5)
        return dict(line.split('=', 1) for line in p.stdout.decode('utf-8', 'replace').splitlines() if '=' in line)

    def stop(self, unit):
        return self._run(['/usr/bin/systemctl', 'stop', '--', unit], 65).returncode == 0

    def freeze(self, unit):
        return self._run(['/usr/bin/systemctl', 'freeze', '--', unit], 5).returncode == 0

    def thaw(self, unit):
        return self._run(['/usr/bin/systemctl', 'thaw', '--', unit], 5).returncode == 0

    def ctl(self, argv, timeout):
        p = self._run(argv, timeout)
        return p.returncode, p.stdout


def chunks(data):
    return ['OUT ' + base64.b64encode(data[i:i + OUT_CHUNK]).decode('ascii')
            for i in range(0, len(data), OUT_CHUNK)]


def parse_ctl_request(raw):
    h = canon.parse_canonical(raw)
    if not isinstance(h, dict) or h.keys() != {'v', 'verb', 'unit', 'file', 'property'} or type(h['v']) is not int or h['v'] != 1:
        raise Refuse('bad_shape', 'control request keys')
    verb, unit, prop, file = h['verb'], h['unit'], h['property'], h['file']
    if verb not in CTL_READ + CTL_ACT:
        raise Refuse('bad_shape', 'control verb')
    for value, regex, present in ((unit, UNIT_RE, verb not in ('daemon-reload', 'run-test')),
                                  (prop, PROP_RE, verb == 'show'), (file, lint.TEST_JSON_RE, verb == 'run-test')):
        if present and not (isinstance(value, str) and regex.fullmatch(value)) or not present and value is not None:
            raise Refuse('bad_shape', 'control arguments')
    return h


def ctl_command(req, started):
    verb, unit = req['verb'], req['unit']
    if verb == 'journal':
        return ['/usr/bin/journalctl', '--unit=' + unit, f'--since=@{started}', '--no-pager', '-n', '200']
    cmd = ['/usr/bin/systemctl', '--no-pager', verb]
    if verb == 'show':
        cmd += ['--property=' + req['property'], '--value']
    return cmd + (['--', unit] if unit else [])


class Executor:
    def __init__(self, site=None, *, base='', sysd=None, owner=0, review_uid=None, clock=time.time):
        self.site = site or config.site()
        self.names = paths.table(self.site)
        self.base = base
        self.state = self.fs(self.names['RUN_STATE'])
        self.runs = self.state / 'runs'
        self.approve = self.fs(self.names['APPROVE_STATE'])
        self.owner, self.review_uid = owner, review_uid
        self.clock, self.sysd = clock, Systemd() if sysd is None else sysd
        self.log = Log('run-exec')

    def fs(self, logical):
        return Path(self.base + logical)

    def now(self):
        return int(self.clock())

    def run_dir(self, run):
        if not isinstance(run, str) or not wire.RUN_RE.fullmatch(run):
            raise Refuse('bad_shape', 'run identifier')
        return self.runs / run

    def unit(self, phase, run):
        stem = 'run-watch@' if phase == 'watch' else f'run-{phase}-'
        return f'{self.site.prefix}-{stem}{run}.service'

    def _lock(self):
        self._directory(self.state, 0o700)
        return _locked(self.state / 'lock', self.owner, create=True)

    def _directory(self, path, mode=None):
        st = path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.owner or st.st_mode & 0o022 or (
                mode is not None and stat.S_IMODE(st.st_mode) != mode):
            raise Refuse('bad_shape', f'unsafe {path.name} directory')

    def json(self, path, *, optional=False, cap=2 << 20):
        try:
            raw = _read(path, self.owner, cap, 0o600)
        except FileNotFoundError:
            if optional:
                return None
            raise
        return canon.parse_canonical(raw)

    def put(self, path, doc, mode=0o600):
        atomic(path, canon.canonical(doc), mode)

    def record(self, run):
        rec = self.json(self.run_dir(run) / 'record.json', optional=True)
        if rec is None:
            raise Refuse('not_eligible', 'unknown run')
        if not isinstance(rec, dict) or rec.get('run') != run or rec.get('state') not in wire.STATES:
            raise Refuse('bad_shape', 'run record')
        return rec

    def save(self, rec):
        self.put(self.run_dir(rec['run']) / 'record.json', rec)

    def publish(self, rec, text=None):
        path = self.fs(self.names['RUN_PUB']) / 'runs' / (rec['run'] + '.json')
        try:
            self._directory(path.parent)
            if text is None:
                try:
                    text = canon.parse_canonical(_read(path, self.owner, 128 << 10)).get('tail', '')
                except FileNotFoundError:
                    text = ''
            tail = '\n'.join(wire.public_line(x, 1000) for x in text.split('\n')[-200:])
            self.put(path, {k: v for k, v in rec.items() if k != 'request'} | {'tail': tail[-16000:]}, 0o640)
        except (OSError, ValueError):
            self.log.event('run_publish_failed', run=rec['run'])

    def marker(self, name):
        return self.json(self.state / (name + '.json'), optional=True)

    def set_marker(self, name, value):
        self.put(self.state / (name + '.json'), value)

    def _active(self):
        active = self.marker('active')
        if active is None:
            return
        rec = self.record(active['run'])
        if rec['state'] not in ('approved', 'running'):
            self.set_marker('active', None)
        elif self.sysd.show(self.unit('watch', active['run'])).get('ActiveState') in ('active', 'activating', 'deactivating'):
            raise Refuse('busy', 'another run owns the watcher')
        else:
            self.set_marker('latched', {'run': active['run'], 'reason': 'watcher_lost'})
            stopped = self.sysd.stop(self.unit('apply', active['run']))
            if stopped:
                rec.update(state='interrupted', ended=self.now())
                self.save(rec)
                self.publish(rec)
                self.set_marker('active', None)
            raise Refuse('latched', 'the previous run lost its watcher')

    def _gate(self, name):
        directory = self.approve / 'gate'
        try:
            self._directory(directory, 0o755)
            if name.startswith('grants/'):
                self._directory(directory / 'grants', 0o755)
            return read_gate_file(directory / name, self.owner)
        except FileNotFoundError:
            return None

    def _authorize(self, verb, rec, request):
        """Call with the run-state lock held. The approval lock orders this against lock-up and tightening."""
        self._directory(self.approve / 'exec', 0o700)
        with _locked(self.approve / 'exec' / 'lock', self.owner):
            now = self.now()
            action = wire.ACTIONS[verb]
            row = tiers.row(tiers.read(self.fs(self.names['TIERS']), self.owner), action)
            tier = max((wire.MINIMUM[verb], row['tier'] if row else 'touch'), key=tiers.rank)
            lk = self._gate('lockup.json')
            if lk is not None and (lk.keys() != {'v', 'at', 'by'} or type(lk['v']) is not int or lk['v'] != 1
                                   or type(lk['at']) is not int or not 0 <= lk['at'] <= now or not isinstance(lk['by'], str)):
                raise Refuse('bad_shape', 'lock-up state')
            since = lk['at'] if lk else -1
            if tier == 'free':
                if request is not None:
                    raise Refuse('bad_shape', 'free action does not take a grant')
                return
            if tier == 'window':
                window = self._gate('window.json')
                if request is not None or not tiers_decide.window_is_open(window, now) or window['opened'] <= since:
                    raise Refuse('not_eligible', 'operator window is closed')
                return
            if request is None:
                raise Refuse('not_eligible', 'Touch grant required')
            g = self._gate(f'grants/{request}.json')
            want = wire.keep_binding(rec['run']) if verb == 'keep' else wire.binding(verb, rec)
            if not (isinstance(g, dict) and g.get('door') == wire.DOOR and type(g.get('used')) is int
                    and type(g.get('granted')) is int and since < g['granted'] <= g['used'] <= now
                    and tiers_decide.grant_matches(g | {'used': None}, request, action, want, now)):
                raise Refuse('grant_mismatch', 'no live consumed Touch grant for these exact arguments')
            ledger = self.state / 'spent'
            ledger.mkdir(mode=0o700, exist_ok=True)
            self._directory(ledger, 0o700)
            try:
                fd = os.open(ledger / request, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            except FileExistsError:
                raise Refuse('grant_used', 'Touch grant already started an action') from None
            with os.fdopen(fd, 'wb') as fh:
                fh.write(want.encode())
                fh.flush()
                os.fsync(fh.fileno())
            _fsync_dir(ledger)
            _fsync_dir(self.state)

    def _protected(self):
        variable = set(lint.framework_roots(self.site))
        return tuple(dict.fromkeys(p for p in (*lint.protected_paths(self.site), '/etc/ld.so.preload',
                    '/etc/systemd/system.conf', '/proc/1', self.names['TIERS'], self.names['RUN_ETC'])
                    if p not in variable))

    def _expand(self, patterns, *, existing=False):
        for pattern in patterns:
            magic = glob.has_magic(pattern)
            found = glob.iglob(str(self.fs(pattern))) if magic else (str(self.fs(pattern)),)
            for physical in found:
                logical = physical[len(self.base):]
                if lint.ABS_PATH_RE.fullmatch(logical) and cs.clean_root(logical) and (not existing or os.path.lexists(physical)):
                    yield logical

    def _latch_paths(self):
        volatile = ('/run', '/var/lib', '/srv/queue', '/proc', '/home', self.names['TIERS'])
        return tuple(p for p in self._expand(self._protected()) if not cs.under(p, volatile))

    def _fw_dir(self):
        logical = self.site.fw_lib
        path = self.fs(logical)
        if path.is_symlink():
            target = os.readlink(path)
            if not target.startswith('/'):
                target = os.path.join(os.path.dirname(logical), target)
            if not cs.clean_root(target) or not cs.under(target, (logical + '.d',)) or target == logical + '.d':
                raise Refuse('fw_mismatch', 'framework link is outside the version store')
            self._safe_target(logical + '.d', directory=True)
            logical = target
        self._safe_target(logical, directory=True)
        return logical

    def _safe_target(self, path, *, directory=False):
        expected = stat.S_ISDIR if directory else stat.S_ISREG
        p = self.fs(path)
        info = p.lstat()
        if (not expected(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o7022
                or not directory and info.st_nlink != 1):
            raise Refuse('not_eligible', 'unsafe write target')
        while (p := p.parent) != self.fs('/'):
            self._directory(p)

    def _roots(self, meta):
        roots = list(dict.fromkeys(self._expand(lint.enforced_roots(self.site))))
        for dst in (*meta['generated'], *(row['dst'] for row in meta['installs'])):
            if ':' in dst:
                raise Refuse('not_eligible', 'declared target cannot be mounted safely')
            if lint.protected_hit(dst, site=self.site):
                raise Refuse('not_eligible', 'declared target is protected')
            if not cs.under(dst, roots):
                self._safe_target(dst)
                roots.append(dst)
        return tuple(roots)

    def _write_roots(self, roots):
        writable = []
        fw = self.site.fw_lib
        for p in roots:
            if p == self.names['RUN_INSTALL_DIR'] or p == self.site.site_lib or cs.under(p, (fw, fw + '.d')):
                continue
            if not os.path.lexists(self.fs(p)):
                continue  # its parent is deliberately not writable
            self._safe_target(p, directory=self.fs(p).is_dir())
            writable.append(p)
        return writable

    def _excludes(self):
        return tuple(p for p in lint.hidden_paths(self.site) if cs.clean_root(p) and not any(c in p for c in '*?['))

    def _bind_props(self, rd, run, meta, phase):
        # Bind immutable inputs through PID 1. The services never need a path into the root's state directory.
        env = [f'PHASE={phase}', f'BUNDLE_DIR={BUNDLE_MOUNT}', f'RUN={run}']
        source = f'{rd}/b:{BUNDLE_MOUNT}'
        if meta['kind'] == 'undo':
            env.append(f'UNDO_ENV={BUNDLE_MOUNT}/undo.env')
        if meta['kind'] == 'fw-update':
            source += f' {rd}/fw.tar:{TAR_MOUNT}'
            env.append(f'FW_TAR={TAR_MOUNT}')
        return ['BindReadOnlyPaths=' + source, 'Environment=' + ' '.join(env), 'WorkingDirectory=' + BUNDLE_MOUNT]

    def _floor(self, shadow=None):
        hidden = [*lint.hidden_paths(self.site), self.names['APPROVE_ETC'], self.names['CREDSTORE'],
                  self.names['RUN_PUB'], self.names['RUN_REVIEW_PUB'], self.names['RUN_INSTALL_DIR'],
                  self.names['RUN_ETC'], '/proc/1', '/var/lib/systemd/coredump']
        hidden.extend(('/etc/shadow', '/etc/gshadow'))
        hidden = tuple(dict.fromkeys(self._expand(p for p in hidden if not cs.under(p, ('/run', '/home')))))
        protected = [p for p in self._expand(self._protected()) if not cs.under(p, hidden) and not cs.under(p, ('/run', '/home'))]
        fw = self.site.fw_lib
        if shadow is None:
            protected.extend((fw, fw + '.d'))
        else:
            protected.extend(p for p in self._expand((fw + '.d/*',)) if p != shadow)
        return ['NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes', 'PrivateDevices=yes',
                'ProtectControlGroups=yes', 'ProtectKernelModules=yes', 'ProtectKernelTunables=yes', 'ProtectKernelLogs=yes',
                'ProtectClock=yes', 'ProtectHostname=yes', 'ProtectProc=ptraceable', 'RestrictNamespaces=yes',
                'RestrictSUIDSGID=yes', 'RestrictRealtime=yes', 'LockPersonality=yes', 'SystemCallArchitectures=native',
                'TemporaryFileSystem=/run:ro', 'InaccessiblePaths=' + ' '.join('-' + p for p in hidden),
                'ReadOnlyPaths=' + ' '.join('-' + p for p in dict.fromkeys(protected)),
                'CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_BOOT CAP_SYS_PTRACE CAP_SYS_RAWIO CAP_SYS_TIME '
                'CAP_BPF CAP_PERFMON CAP_MAC_ADMIN CAP_MAC_OVERRIDE CAP_LINUX_IMMUTABLE CAP_NET_ADMIN CAP_NET_RAW CAP_KILL '
                'CAP_SYS_CHROOT CAP_SETUID CAP_SETGID CAP_MKNOD',
                'SystemCallFilter=~@mount @module @reboot @swap @clock @raw-io @obsolete @debug pidfd_open pidfd_getfd '
                'process_vm_readv process_vm_writev kill pidfd_send_signal rt_sigqueueinfo rt_tgsigqueueinfo',
                'PrivateNetwork=yes', 'RestrictAddressFamilies=AF_UNIX', 'KillMode=control-group', 'LimitCORE=0',
                'UMask=0022', 'TimeoutStopSec=30']

    def _plan(self, rd, run, meta):
        out = rd / 'plan.out'
        out.touch(mode=0o600, exist_ok=False)
        props = [*self._floor(), *self._bind_props(rd, run, meta, 'plan'),
                 f"User={self.names['RUN_PLAN_USER']}", f"Group={self.names['RUN_PLAN_USER']}", 'SupplementaryGroups=',
                 'CapabilityBoundingSet=',
                 f'StandardOutput=append:{out}', f'StandardError=append:{out}', 'StandardInput=null',
                 'RuntimeMaxSec=300', f'LimitFSIZE={OUT_MAX}']
        rc = self.sysd.run_wait(self.unit('plan', run), props, ['/bin/bash', f'{BUNDLE_MOUNT}/script.sh'], 330)
        return parse_plan_output(_read(out, self.owner, OUT_MAX), rc, meta['generated'])

    def _apply_props(self, rd, run, meta, writes, target):
        runtime = meta['run_max_s'] + meta['wait_human_s']
        shadow = [f'BindPaths={rd}/firmware:{target}'] if target else []
        writes = [*writes, target] if target else writes
        watcher = self.unit('watch', run)
        # The private /run is read-only except for explicit bind mounts, including the undo staging directory.
        return [*self._floor(target), *self._bind_props(rd, run, meta, 'apply'), *shadow, 'User=root',
                f'BindsTo={watcher}', f'After={watcher}',
                'ReadWritePaths=' + ' '.join((*writes, UNDO_MOUNT)),
                f'BindReadOnlyPaths={rd}/ctl.sock:{CTL_SOCKET}', f'BindPaths={rd}/stage:{UNDO_MOUNT}',
                f"Environment=RUN_WAIT_HUMAN_S={meta['wait_human_s']} RUN_UNDO_DIR={UNDO_MOUNT}",
                f'StandardInput=file:{rd}/answer.fifo', f'StandardOutput=append:{rd}/out.log',
                f'StandardError=append:{rd}/out.log', f'RuntimeMaxSec={runtime}',
                'RemainAfterExit=yes', f'LimitFSIZE={OUT_MAX}']

    def _snap_id(self, value):
        root = self.names['RUN_REVIEW_PUB'] + '/bundles/'
        if not isinstance(value, str) or not value.startswith(root):
            raise Refuse('bad_shape', 'snapshot location')
        bid = value[len(root):]
        if not wire.hex64(bid):
            raise Refuse('bad_shape', 'snapshot location')
        return bid

    def _fw(self, meta, att, review_dir, reviewer):
        if meta['kind'] != 'fw-update':
            return None
        from jobs.script_review import fwtar
        raw = _read(review_dir / 'fwtar' / (meta['framework']['target'] + '.tar'), reviewer, lint.MAX_TOTAL)
        if canon.sha256_hex(raw) != att['fw_tar_sha256']:
            raise Refuse('fw_mismatch', 'published tar differs from the review')
        manifest = fwtar.tar_manifest(raw)
        if canon.canonical(list(manifest)) != canon.canonical(att['fw_files']):
            raise Refuse('fw_mismatch', 'published tar manifest differs from the review')
        self._fw_base(meta, att)
        return raw

    def _fw_base(self, meta, att):
        from jobs.script_review import fwtar
        root = self.fs(self._fw_dir())
        have = fwtar.installed_manifest(root, meta['framework']['base'], site=self.site)
        if fwtar.manifest_sha256(have) != att['fw_base_sha256']:
            raise Refuse('fw_base_moved', 'installed framework differs from the reviewed base')

    def _reviewed(self, bid):
        from jobs.script_review import review
        reviewer = self.review_uid
        if reviewer is None:
            reviewer = pwd.getpwnam(self.names['RUN_REVIEW_USER']).pw_uid
        pub = self.fs(self.names['RUN_REVIEW_PUB'])
        files = lint.read_bundle(pub / 'bundles' / bid, owner_uid=reviewer)
        meta, got = lint.check_snapshot(files, site=self.site)
        if bid != got:
            raise Refuse('bundle_mismatch')
        raw = _read(pub / 'reviews' / (bid + '.json'), reviewer, review.REVIEW_MAX)
        att = review.parse_attestation(raw)
        review.bind_attestation(att, meta, bid, now=self.now())
        if att['verdict'] != 'pass':
            raise Refuse('reviews_missing', 'the configured review did not pass')
        return files, meta, raw, self._fw(meta, att, pub, reviewer)

    def _create(self, rd, files, meta, review=None, tariff=None):
        lint.bind_snapshot(files, rd / 'b', file_mode=0o444, dir_mode=0o555)
        for row in meta['files']:
            (rd / 'b' / row['path']).chmod(0o555 if row['mode'] == '0755' else 0o444)
        if review is not None:
            atomic(rd / 'review.json', review)
        if tariff is not None:
            atomic(rd / 'fw.tar', tariff, 0o444)

    def _record_plan(self, run, bid, files, meta, *, review=None, tariff=None, orig=None, reviews=None, check=False):
        self.runs.mkdir(mode=0o700, exist_ok=True)
        self._directory(self.runs, 0o700)
        rd = Path(tempfile.mkdtemp(dir=self.runs, prefix='check-')) if check else self.run_dir(run)
        if not check:
            try:
                rd.mkdir(mode=0o700)
            except FileExistsError:
                raise Refuse('busy', 'run already exists') from None
        try:
            self._create(rd, files, meta, review, tariff)
            po = self._plan(rd, run, meta)
            facts = dict(bundle=bid, plan=po['sha'], reviews=reviews if reviews is not None else [canon.sha256_hex(review)],
                         fw_tar=canon.sha256_hex(tariff) if tariff is not None else None, orig=orig)
            if not check:
                self.save({'v': 1, 'run': run, 'host': self.site.name, 'kind': 'undo' if orig else 'apply', 'name': meta['name'],
                           'state': 'checks_failed' if po['counts'][1] else 'planned', 'created': self.now(), 'ended': None,
                           'saved_undo': None, **facts})
            lines = [wire.public_line(x) for x in po['checks']]
            return [*lines, 'BIND ' + canon.canonical(facts).decode(), 'PLAN_SHA256 ' + po['sha'], *po['lines'],
                    'CHECKS {} {} {}'.format(*po['counts']), result('-' if check else run)]
        finally:
            if check:
                shutil.rmtree(rd)

    def v_plan(self, h):
        run, bid = h['run'], self._snap_id(h['snapshot_dir'])
        if run[-8:] != bid[:8]:
            raise Refuse('bundle_mismatch', 'run identifier does not name this bundle')
        if self.marker('latched'):
            raise Refuse('latched')
        files, meta, raw, tariff = self._reviewed(bid)
        return self._record_plan(run, bid, files, meta, review=raw, tariff=tariff), 0

    def v_check(self, h):
        bid = self._snap_id(h['snapshot_dir'])
        files, meta, raw, tariff = self._reviewed(bid)
        run = upgrade_verbs.make_run_id(self.now(), bid)
        return self._record_plan(run, bid, files, meta, review=raw, tariff=tariff, check=True), 0

    def _eligible(self, rec):
        return (rec['kind'] == 'apply' and rec['state'] in ('done', 'test_failed', 'kept') and rec['saved_undo'] is not None
                and type(rec['ended']) is int and 0 <= self.now() - rec['ended'] < UNDO_AGE)

    def _undo_bundle(self, orig):
        old = self.record(orig)
        if not self._eligible(old):
            raise Refuse('not_eligible', 'original run has no recent reviewed undo')
        rd = self.run_dir(orig)
        files = lint.read_bundle(rd / 'b', owner_uid=self.owner)
        original, bid = lint.check_snapshot(files, site=self.site)
        sh, env = (_read(rd / 'undo' / name, self.owner, cap, mode) for name, cap, mode in
                   (('undo.sh', lint.MAX_UNDO, 0o700), ('undo.env', 32768, 0o600)))
        if (bid != old['bundle'] or sh != files.get('undo.sh') or canon.sha256_hex(sh) != old['saved_undo']['sha256']
                or canon.sha256_hex(env) != old['saved_undo']['env_sha256']):
            raise Refuse('bundle_mismatch', 'saved undo differs from the reviewed run')
        lint.check_undo_env(env)
        new = {'script.sh': sh, 'undo.env': env}
        meta = dict(v=1, host=self.site.name, name=original['name'], author=self.site.operator, kind='undo', prompts=1,
                    run_max_s=original['run_max_s'], wait_human_s=0, installs=[], generated=[], framework=None,
                    rerun_of=orig, created=old['ended'], files=[dict(path=p, size=len(x), sha256=canon.sha256_hex(x),
                    mode='0755' if p == 'script.sh' else '0644') for p, x in new.items()])
        new['bundle.json'] = canon.canonical(meta)
        checked, bid = lint.check_snapshot(new, site=self.site, allow_undo=True)
        return new, checked, bid, old['reviews']

    def v_undo_plan(self, h):
        if self.marker('latched'):
            raise Refuse('latched')
        orig = h['orig']
        files, meta, bid, reviews = self._undo_bundle(orig)
        run = upgrade_verbs.make_run_id(self.now(), bid)
        return ['UNDO_BUNDLE ' + bid, *self._record_plan(run, bid, files, meta, orig=orig, reviews=reviews)], 0

    def _validate_copy(self, rec):
        rd = self.run_dir(rec['run'])
        files = lint.read_bundle(rd / 'b', owner_uid=self.owner)
        meta, bid = lint.check_snapshot(files, site=self.site, allow_undo=rec['kind'] == 'undo')
        if bid != rec['bundle'] or meta['rerun_of'] != rec['orig'] and rec['kind'] == 'undo':
            raise Refuse('bundle_mismatch')
        return files, meta

    def _verify_start_inputs(self, rec):
        from jobs.script_review import review
        files, meta = self._validate_copy(rec)
        rd = self.run_dir(rec['run'])
        if rec['kind'] == 'undo':
            want, _, bid, reviews = self._undo_bundle(rec['orig'])
            if want != files or bid != rec['bundle'] or reviews != rec['reviews']:
                raise Refuse('bundle_mismatch', 'original undo binding changed')
            # A framework undo can only reverse the still-active reviewed release.
            self._rollback_fw(rec['orig'])
        else:
            raw = _read(rd / 'review.json', self.owner, review.REVIEW_MAX, 0o600)
            att = review.parse_attestation(raw)
            review.bind_attestation(att, meta, rec['bundle'], now=self.now())
            if [canon.sha256_hex(raw)] != rec['reviews'] or att['verdict'] != 'pass':
                raise Refuse('reviews_missing')
            if rec['fw_tar'] is not None:
                copy = _read(rd / 'fw.tar', self.owner, lint.MAX_TOTAL, 0o444)
                if canon.sha256_hex(copy) != rec['fw_tar'] or att['fw_tar_sha256'] != rec['fw_tar']:
                    raise Refuse('fw_mismatch')
                self._fw_base(meta, att)
        plan = parse_plan_output(_read(rd / 'plan.out', self.owner, OUT_MAX), 126, meta['generated'])
        if plan['sha'] != rec['plan'] or plan['counts'][1]:
            raise Refuse('plan_mismatch')
        return meta, plan

    def _start(self, h):
        run, verb = h['run'], h['verb']
        rd = self.run_dir(run)
        with self._lock():
            self._active()
            if self.marker('latched'):
                raise Refuse('latched', 'operator repair required')
            rec = self.record(run)
            if rec['kind'] != verb or rec['state'] != 'planned' or not 0 <= self.now() - rec['created'] <= 7200:
                raise Refuse('not_eligible', 'run is not a recent pending plan for this verb')
            blocked = self.marker('blocked')
            if blocked and rec['orig'] != blocked['run']:
                raise Refuse('blocked', 'resolve the failed test before starting another run')
            meta, _ = self._verify_start_inputs(rec)
            roots = self._roots(meta)
            if rec['orig']:
                old_inventory = cs.read_inventory(self.run_dir(rec['orig']) / 'inventory.before')
                roots = tuple(dict.fromkeys((*roots, *old_inventory.roots)))
            writes = self._write_roots(roots)
            inv = cs.capture(self.base, roots, self._excludes())
            if inv.errors:
                raise Refuse('bad_shape', 'could not inventory enforced roots')
            protected = cs.latch(self.base, self._latch_paths())
            if meta['kind'] == 'fw-update' and not self.fs(self.site.fw_lib).is_symlink():
                raise Refuse('fw_mismatch', 'framework updates require the root-owned version store')
            declared = cs.declared_before([*meta['generated'], *(e['dst'] for e in meta['installs'])], inv.entries, self.base)
            fw_root = self._fw_dir() if meta['kind'] == 'fw-update' else None
            self._authorize(verb, rec, h['request'])
            rec.update(state='approved', request=h['request'], started=self.now(), fw_root=fw_root)
            try:
                self.set_marker('active', {'run': run})
                self.save(rec)
                cs.write_inventory(rd / 'inventory.before', inv)
                self.put(rd / 'latch.before.json', protected)
                self.put(rd / 'declared.before.json', declared)
                self.put(rd / 'units.json', {'enable': [], 'disable': []})
                if fw_root is not None:
                    shutil.copytree(self.fs(fw_root), rd / 'firmware', symlinks=True)
                (rd / 'stage').mkdir(mode=0o700)
                os.mkfifo(rd / 'answer.fifo', 0o600)
                (rd / 'out.log').touch(mode=0o600, exist_ok=False)
                rec.update(state='running')
                self.save(rec)
                if not self.sysd.start(self.unit('watch', run)):
                    raise Refuse('busy', 'watcher did not start')
                deadline = time.monotonic() + 15
                while not (rd / 'watch.ready').exists():
                    if time.monotonic() >= deadline:
                        raise Refuse('busy', 'watcher did not bind its control socket')
                    time.sleep(.05)
                if not self.sysd.start_transient(self.unit('apply', run), self._apply_props(rd, run, meta, writes, fw_root),
                                                 ['/bin/bash', f'{BUNDLE_MOUNT}/script.sh']):
                    raise Refuse('busy', 'apply unit did not start')
            except (OSError, ValueError, subprocess.SubprocessError):
                # A lost start reply is ambiguous. Stop the unit; never remove the latch or refund the grant.
                self.set_marker('latched', {'run': run, 'reason': 'start_failed'})
                if self.sysd.stop(self.unit('apply', run)):
                    rec.update(state='interrupted', ended=self.now())
                    self.save(rec)
                    self.set_marker('active', None)
                self.publish(rec)
                raise
        return [f'STATE {run} running 0', result(run, 'started')], 6

    v_apply = _start
    v_undo = _start

    def v_keep(self, h):
        run = h['run']
        with self._lock():
            self._active()
            rec = self.record(run)
            if self.marker('blocked') != {'run': run} or rec['state'] != 'test_failed':
                raise Refuse('not_eligible', 'run does not own the failed-test block')
            self._authorize('keep', rec, h['request'])
            rec.update(state='kept')
            self.save(rec)
            self.set_marker('blocked', None)
            self.publish(rec)
        return [f'STATE {run} kept 0', result(run)], 0

    def v_status(self, h):
        run, off = h['run'], h['offset']
        rec = self.record(run)
        if rec['state'] in ('approved', 'running') and self.marker('active') == {'run': run}:
            try:
                with self._lock():
                    self._active()
            except Refuse as e:
                if e.reason not in ('busy', 'latched'):
                    raise
            rec = self.record(run)
        try:
            with (self.run_dir(run) / 'out.log').open('rb') as f:
                f.seek(off)
                data = f.read(min(16 * OUT_CHUNK, OUT_MAX - off))
        except FileNotFoundError:
            data = b''
        lines = chunks(data)
        for line in data.decode('utf-8', 'replace').split('\n')[:-1]:
            if m := re.fullmatch(r'WAIT_HUMAN ([1-9][0-9]{0,3}) (.{1,200})', line):
                lines.append(f'WAIT_HUMAN {m[1]} {wire.public_line(m[2]) or "[redacted]"}')
        if self._eligible(rec):
            undo = rec['saved_undo']
            lines.append(f"UNDO {undo['path']} {undo['sha256']}")
        if blocked := self.marker('blocked'):
            lines.append('BLOCKED ' + blocked['run'])
        return [*lines, f"STATE {run} {rec['state']} {off + len(data)}", result(run)], 0

    def v_test(self, _h):
        self._directory(self.state, 0o700)
        return [result()], 0

    def handle(self, h):
        run = '-'
        try:
            verb = check_header(h)
            run = h.get('run', '-')
            if not self.site.v('scripts', 'enabled'):
                raise Refuse('not_eligible', 'script runner is disabled')
            return getattr(self, 'v_' + verb)(h)
        except (Refuse, lint.SnapshotError) as e:
            return refusal(e, run)
        except (OSError, ValueError, KeyError, TierError, subprocess.SubprocessError) as e:
            self.log.event('run_refused', run=run, error=type(e).__name__)
            return refusal(Refuse('bad_shape', 'required runner state or input is unavailable'), run)

    def _authorize_ctl(self, req, yes, rec, meta):
        verb, unit = req['verb'], req['unit']
        if verb in CTL_READ:
            if verb == 'show' and req['property'] not in {
                    'Id', 'Names', 'Description', 'ActiveState', 'SubState', 'LoadState', 'UnitFileState',
                    'Result', 'MainPID', 'ExecMainCode', 'ExecMainStatus', 'FragmentPath'}:
                raise Refuse('not_eligible', 'systemd property is not exposed')
            if unit and self._sensitive_unit(unit):
                raise Refuse('not_eligible', 'unit state is not exposed')
            if any(self._sensitive_unit(x) for x in self._unit_names(unit)):
                raise Refuse('not_eligible', 'unit state is not exposed')
            return
        if not yes:
            raise Refuse('not_eligible', 'changing controls require the approved prompt')
        if meta['kind'] == 'fw-update' and verb != 'run-test':
            raise Refuse('not_eligible', 'a staged framework update cannot change host units')
        if unit:
            names = self._unit_names(unit)
            if any(self._sensitive_unit(name) or name.endswith(('.target', '.mount')) for name in names):
                raise Refuse('not_eligible', 'protected unit, target or mount')
            if verb in ('enable', 'disable'):
                # enable/disable also operate on Also= and aliases. Change links only for a single checked unit.
                info = self.sysd.show(unit)
                fragment = info.get('FragmentPath', '')
                if (not fragment or info.get('DropInPaths') or not cs.clean_root(fragment)
                        or not cs.under(fragment, ('/etc/systemd/system', '/usr/lib/systemd/system'))):
                    raise Refuse('not_eligible', 'unit must have one installed fragment and no drop-ins')
        if verb in ('daemon-reload', 'start', 'restart', 'try-restart', 'reload', 'enable', 'disable'):
            report = self._changes(rec, meta, yes)
            if not report.ok or self._latch_changed(rec):
                raise Refuse('changeset_violation', 'unreviewed changes before the unit action')
            if unit and verb in ('enable', 'disable'):
                source = self.fs(fragment)
                raw = _read(source, self.owner, 1 << 20)
                # Strictly forbid unit-file syntax that can name other units here, including continuations.
                if re.search(rb'\\\r?\n|^\s*(?:Also|Alias)\s*=', raw, re.M | re.I):
                    raise Refuse('not_eligible', 'unit install aliases or peer units are not controlled')

    def _sensitive_unit(self, unit):
        return unit.startswith((self.site.prefix + '-', 'systemd-', 'dbus', 'user@', 'getty@', 'serial-getty@',
                                'ssh.', 'sshd.', 'auditd.', 'cron.', 'polkit.', 'sudo.', 'init.', 'rescue.',
                                'emergency.', 'docker.', 'containerd.', 'snapd.', 'udev.'))

    def _unit_names(self, unit):
        info = self.sysd.show(unit)
        names = {unit, info.get('Id'), *info.get('Names', '').split()}
        names.discard(None)
        if not info.get('LoadState') or not info.get('Id') or any(not UNIT_RE.fullmatch(n) for n in names):
            raise Refuse('not_eligible', 'could not identify the systemd unit and aliases')
        return names

    def _credentials(self, cred, user):
        if cred is None:
            return []
        path = self.fs(self.names['RUN_ETC']) / 'test_credentials.json'
        doc = canon.parse(_read(path, self.owner, 65536))
        if not (isinstance(doc, dict) and doc.keys() == {'v', 'pairs'} and type(doc['v']) is int
                and doc['v'] == 1 and isinstance(doc['pairs'], list)):
            raise Refuse('bad_shape', 'test credential configuration')
        pairs = doc['pairs']
        if any(not isinstance(p, dict) or p.keys() != {'credential', 'user', 'path'} for p in pairs):
            raise Refuse('bad_shape', 'test credential configuration')
        matches = [p['path'] for p in pairs if p['credential'] == cred and p['user'] == user]
        if len(matches) != 1 or not isinstance(matches[0], str) or not lint.ABS_PATH_RE.fullmatch(matches[0]):
            raise Refuse('not_eligible', 'no credential mapping for this test user')
        path = matches[0]
        if ':' in path or not cs.clean_root(path):
            raise Refuse('bad_shape', 'test credential path')
        parent = self.fs(path).parent
        while parent != self.fs('/'):
            self._directory(parent)
            parent = parent.parent
        _read(self.fs(path), self.owner, 1 << 20)
        return [f'LoadCredentialEncrypted={cred}:{path}']

    def _run_test(self, rec, meta, rel):
        run = rec['run']
        rd = self.run_dir(run)
        files, _ = self._validate_copy(rec)
        if rel not in files:
            raise Refuse('bad_shape', 'test properties were not reviewed')
        errors = lint.check_test_props(files[rel], meta, set(files), site=self.site)
        if errors:
            raise Refuse('bad_shape', errors[0])
        test = lint.strict_json(files[rel])
        account = pwd.getpwnam(test['user'])
        user, props = account.pw_name, test['properties']
        if (account.pw_uid == 0 and (user != 'root' or test['credential'] is not None) or account.pw_uid != 0
                and account.pw_shell not in ('/bin/false', '/usr/bin/false', '/sbin/nologin', '/usr/sbin/nologin')):
            raise Refuse('not_eligible', 'run-test requires root without credentials or a non-login service user')
        group = grp.getgrgid(account.pw_gid).gr_name
        if props.get('Group', group) != group:
            raise Refuse('not_eligible', 'test group must be the primary group')
        arg = test['exec']
        exe = arg[0]
        in_bundle = lambda x: x.startswith(BUNDLE_MOUNT + '/') and x[len(BUNDLE_MOUNT) + 1:] in files
        if exe == '/bin/bash':
            if len(arg) < 2 or not in_bundle(arg[1]):
                raise Refuse('not_eligible', 'bash test must run a reviewed bundle file')
        elif exe == self.site.python:
            if account.pw_uid == 0 or len(arg) < 3 or arg[1] != '-I' or not cs.clean_root(arg[2]) or not cs.under(arg[2], (self.site.fw_lib,)):
                raise Refuse('not_eligible', 'Python test requires -I and a framework script as a non-root user')
        elif not in_bundle(exe):
            raise Refuse('not_eligible', 'test executable was not reviewed')
        runtime = min(props.get('RuntimeMaxSec', test['timeout_s']),
                      rec['started'] + meta['run_max_s'] + meta['wait_human_s'] - self.now())
        if runtime < 1:
            raise Refuse('expired', 'no time remains for the test')
        extra = self._credentials(test['credential'], user)
        for name in ('Environment', 'ReadWritePaths', 'IPAddressAllow', 'IPAddressDeny'):
            if name not in props:
                continue
            vals = props[name] if isinstance(props[name], list) else [props[name]]
            for value in vals:
                if name == 'Environment':
                    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=[-a-zA-Z0-9_./:@+,=]*', value) or value.split('=', 1)[0] in {
                            'PHASE', 'BUNDLE_DIR', 'RUN', 'UNDO_ENV', 'RUN_UNDO_DIR', 'FW_TAR', 'PATH', 'BASH_ENV', 'ENV'} or value.startswith(('LD_', 'PYTHON')):
                        raise Refuse('bad_shape', 'unsafe test environment')
                elif name == 'ReadWritePaths':
                    roots = (*self._roots(meta), *self._protected(), '/run', '/var/run', '/proc', '/sys', '/dev', '/tmp', '/var/tmp')
                    logical = value.removeprefix('-')
                    actual = str(self.fs(logical).resolve())[len(self.base):]
                    if any(cs.under(x, roots) or any(cs.under(p, (x,)) for p in roots) for x in (logical, actual)):
                        raise Refuse('not_eligible', 'test write path overlaps the protected filesystem')
                elif not re.fullmatch(r'[0-9a-fA-F:./]{2,49}|any|localhost', value):
                    raise Refuse('bad_shape', 'test IP restriction')
                extra.append(f'{name}={value}')
        if 'IPAddressAllow' in props:
            extra.append('IPAddressDeny=any')
        out = rd / 'out.log'
        properties = [*self._floor(), *self._bind_props(rd, run, meta, 'test'), *extra,
                      f'User={user}', f'Group={group}', 'CapabilityBoundingSet=', 'SupplementaryGroups=',
                      f'RuntimeMaxSec={runtime}', f'LimitFSIZE={OUT_MAX}', 'StandardInput=null',
                      f'StandardOutput=append:{out}', f'StandardError=append:{out}']
        return self.sysd.run_wait(self.unit('test', run), properties, arg, runtime + 30)

    def _ctl(self, conn, rec, meta, yes):
        try:
            if peer_uid(conn) != self.owner:
                raise Refuse('peer', 'script-ctl requires the run root')
            req = parse_ctl_request(read_line(conn, 1024, 5))
            verb = req['verb']
            if verb not in CTL_READ and not yes:
                raise Refuse('not_eligible', 'changing controls require the approved prompt')
            unit = self.unit('apply', rec['run'])
            frozen = verb not in CTL_READ
            if frozen and not self.sysd.freeze(unit):
                raise Refuse('busy', 'could not pause the apply unit for verification')
            try:
                self._authorize_ctl(req, yes, rec, meta)
                if verb == 'run-test':
                    rc, data = self._run_test(rec, meta, req['file']), b''
                else:
                    rc, data = self.sysd.ctl(ctl_command(req, rec['started']), 300)
                    if rc == 0 and verb in ('enable', 'disable'):
                        note = self.json(self.run_dir(rec['run']) / 'units.json')
                        note[verb] = sorted(set(note[verb]) | self._unit_names(req['unit']))
                        self.put(self.run_dir(rec['run']) / 'units.json', note)
            finally:
                if frozen and not self.sysd.thaw(unit):
                    raise Refuse('busy', 'could not resume the checked run')
            if rc is None:
                lines = ['refused: busy command did not complete', result(outcome='failed')]
            else:
                shown = '\n'.join(wire.public_line(x, 4096) for x in data.decode('utf-8', 'replace').split('\n')).encode()
                lines = [*chunks(shown[:16 * OUT_CHUNK]), f'EXIT {min(255, max(1 if rc else 0, rc))}',
                         result(outcome='ok' if rc == 0 else 'failed')]
        except Refuse as e:
            lines, _ = refusal(e)
        except (KeyError, OSError, ValueError, subprocess.SubprocessError):
            lines, _ = refusal(Refuse('bad_shape', 'cannot validate or run control action'))
        with contextlib.suppress(OSError):
            conn.settimeout(5)
            conn.sendall(('\n'.join(lines) + '\n').encode())

    def _changes(self, rec, meta, yes, *, final=False):
        rd = self.run_dir(rec['run'])
        before = cs.read_inventory(rd / 'inventory.before')
        ctx = cs.Context(owner=self.owner)
        if yes:
            plan = parse_plan_output(_read(rd / 'plan.out', self.owner, OUT_MAX), 126, meta['generated'])
            if plan['sha'] != rec['plan']:
                raise Refuse('plan_mismatch')
            ctx.generated = {p: plan['generated'][p] for p in meta['generated']}
            by = {row['path']: row['sha256'] for row in meta['files']}
            ctx.installs = {row['dst']: (by[row['src']], int(row['mode'], 8)) for row in meta['installs']}
            if before.packages:
                ctx.offers = cs.apt_offers
            if rec['orig']:
                original = self.run_dir(rec['orig'])
                ctx.undo_before = cs.read_inventory(original / 'inventory.before')
                ctx.undo_after = cs.read_inventory(original / 'inventory.after')
                ctx.undo_hashes = self.json(original / 'declared.before.json')
            units = self.json(rd / 'units.json')
            ctx.enabled, ctx.disabled = set(units['enable']), set(units['disable'])
        return cs.check(before, ctx, self.base,
                        rd / 'inventory.after' if final and not rec['orig'] else None)

    def _latch_changed(self, rec):
        rd = self.run_dir(rec['run'])
        before = self.json(rd / 'latch.before.json', cap=128 << 20)
        after = cs.latch(self.base, self._latch_paths())
        return before != after

    def _save_undo(self, rec, meta):
        rd = self.run_dir(rec['run'])
        stem = f"undo-{meta['name']}-{rec['run']}"
        stage = rd / 'stage'
        self._directory(stage, 0o700)
        if {p.name for p in stage.iterdir()} != {stem + '.sh', stem + '.env'}:
            raise Refuse('undo_mismatch', 'missing or unexpected undo files')
        sh = _read(stage / (stem + '.sh'), self.owner, lint.MAX_UNDO, 0o700)
        env = _read(stage / (stem + '.env'), self.owner, 32768, 0o600)
        if canon.sha256_hex(sh) != next(row['sha256'] for row in meta['files'] if row['path'] == 'undo.sh'):
            raise Refuse('undo_mismatch', 'staged undo does not equal the reviewed bytes')
        lint.check_undo_env(env)
        dst = rd / 'undo'
        dst.mkdir(mode=0o700)
        atomic(dst / 'undo.sh', sh, 0o700)
        atomic(dst / 'undo.env', env)
        install = self.fs(self.names['RUN_INSTALL_DIR'])
        self._directory(install)
        for name, data, mode in ((stem + '.sh', sh, 0o700), (stem + '.env', env, 0o600)):
            path = install / name
            if os.path.lexists(path):
                raise Refuse('undo_mismatch', 'undo destination already exists')
            atomic(path, data, mode)
        rec['saved_undo'] = {'path': f"{self.names['RUN_INSTALL_DIR']}/{stem}.sh", 'sha256': canon.sha256_hex(sh),
                             'env_sha256': canon.sha256_hex(env)}

    def _rollback_fw(self, orig_run, *, switch_run=None):
        orig = self.record(orig_run)
        if orig.get('fw_release') is None:
            return
        from jobs.script_review import fwtar, review

        old = orig['fw_root']
        if self._fw_dir() != orig['fw_release'] or not self.fs(self.site.fw_lib).is_symlink():
            raise Refuse('fw_base_moved', 'active framework has changed since the original run')
        self._safe_target(old, directory=True)
        _, old_meta = self._validate_copy(orig)
        raw = _read(self.run_dir(orig['run']) / 'review.json', self.owner, review.REVIEW_MAX, 0o600)
        if [canon.sha256_hex(raw)] != orig['reviews']:
            raise Refuse('reviews_missing')
        att = review.parse_attestation(raw)
        base = fwtar.installed_manifest(self.fs(old), old_meta['framework']['base'], site=self.site)
        if fwtar.manifest_sha256(base) != att['fw_base_sha256']:
            raise Refuse('fw_base_moved', 'the retained framework release differs from the reviewed base')
        if switch_run is not None:
            self._activate_fw(switch_run, self.fs(old))

    def _activate_fw(self, run, release):
        fw = self.fs(self.site.fw_lib)
        staged = fw.with_name(fw.name + '.' + run)
        staged.symlink_to(release.relative_to(fw.parent))
        try:
            os.replace(staged, fw)
            _fsync_dir(fw.parent)
        finally:
            staged.unlink(missing_ok=True)

    def _publish_fw(self, rec, meta):
        from jobs.script_review import fwtar

        rd = self.run_dir(rec['run'])
        raw = _read(rd / 'fw.tar', self.owner, lint.MAX_TOTAL, 0o444)
        target = meta['framework']['target']
        if self._fw_dir() != rec['fw_root'] or canon.sha256_hex(raw) != rec['fw_tar']:
            raise Refuse('fw_mismatch', 'framework base or reviewed tar moved')
        rows = fwtar.tar_manifest(raw)
        shadow = rd / 'firmware'
        if fwtar.installed_manifest(shadow, target, site=self.site, require_commit=True) != rows:
            raise Refuse('fw_mismatch', 'staged framework differs from the reviewed tar')
        # Publish from the immutable tar, not by moving a directory the script controlled.
        fw = self.fs(self.site.fw_lib)
        store = fw.with_name(fw.name + '.d')
        release = store / ('reviewed-' + target + '-' + rec['run'])
        tmp = Path(tempfile.mkdtemp(dir=store, prefix='.reviewed-'))
        try:
            tmp.chmod(0o755)
            with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
                for member in tar:
                    destination = tmp / member.name
                    if stat.S_IMODE((shadow / member.name).lstat().st_mode) != member.mode:
                        raise Refuse('fw_mismatch', 'staged framework mode differs from the reviewed tar')
                    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    atomic(destination, tar.extractfile(member).read(), member.mode)
            atomic(tmp / '.installed-commit', (target + '\n').encode(), 0o644)
            for parent, folders, _ in os.walk(tmp, topdown=False):
                for directory in folders:
                    (Path(parent) / directory).chmod(0o755)
                _fsync_dir(Path(parent))
            if os.path.lexists(release):
                raise Refuse('fw_mismatch', 'the destination release already exists')
            tmp.rename(release)
            _fsync_dir(store)
            self._activate_fw(rec['run'], release)
            rec['fw_release'] = str(release)[len(self.base):]
        finally:
            if tmp.exists():
                shutil.rmtree(tmp)

    def finish(self, rec, meta, info, text, decision):
        run, yes = rec['run'], decision == 'yes'
        current = self.record(run)
        if current['state'] != 'running':
            return current
        try:
            stopped = self.sysd.stop(self.unit('apply', run))
        except (OSError, subprocess.SubprocessError):
            stopped = False
        state, outcome, test, undo = 'interrupted', 'failed', 'skip', 'none'
        status = info.get('ExecMainStatus', '')
        if info.get('ExecMainCode') in ('exited', '1') and status.isdigit() and text.count(PROMPT) == 1:
            try:
                answer = upgrade_verbs.parse_result(text.replace(PROMPT, PROMPT + '\n', 1), int(status), run)
            except upgrade_verbs.VerbError:
                answer = None
            if answer and yes and answer['run'] == run and answer['outcome'] != 'refused':
                outcome, test, undo = answer['outcome'], answer['test'], answer['undo']
                state = ('test_failed' if outcome.startswith('test-failed-') else 'done' if outcome == 'ok' and test != 'fail' else 'error')
            elif answer and not yes and answer['outcome'] == 'refused':
                state = decision if decision in ('plan_changed', 'checks_failed') else 'stopped_unchanged'
                outcome = 'plan-changed' if state == 'plan_changed' else 'refused'
        try:
            if not stopped or decision == 'lost':
                raise Refuse('watcher_lost', 'could not establish an uninterrupted watched run')
            if self._latch_changed(rec):
                raise Refuse('protected_changed')
            report = self._changes(rec, meta, yes, final=True)
            if not report.ok:
                raise Refuse('changeset_violation', f'{len(report.unreviewed)} unexplained filesystem modifications')
            rec['changeset'] = {'changed': len(report.findings), 'pyc': len(report.pyc)}
            cs.remove_pyc(report.pyc, self.base)
            saves_undo = yes and state in ('done', 'test_failed') and meta['kind'] not in ('undo', 'check')
            if saves_undo:
                self._save_undo(rec, meta)
            elif any((self.run_dir(run) / 'stage').iterdir()):
                raise Refuse('undo_mismatch', 'unexpected staged undo files')
            if state == 'done' and meta['kind'] == 'fw-update':
                self._publish_fw(rec, meta)
            elif state == 'done' and rec['orig'] is not None:
                self._rollback_fw(rec['orig'], switch_run=run)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            reason = e.reason if isinstance(e, Refuse) else 'audit_failed'
            self.set_marker('latched', {'run': run, 'reason': reason})
            state, outcome = 'violation', 'violation'
        if state == 'test_failed' and rec['orig'] is None:
            self.set_marker('blocked', {'run': run})
        if state == 'done' and rec['orig'] is not None:
            orig = self.record(rec['orig'])
            orig.update(state='undone')
            self.save(orig)
            self.publish(orig)
            if self.marker('blocked') == {'run': orig['run']}:
                self.set_marker('blocked', None)
        rec.update(state=state, outcome=outcome, test=test, undo=undo, ended=self.now())
        self.save(rec)
        if stopped:
            self.set_marker('active', None)
        self.publish(rec, text)
        self.log.event('run_finished', run=run, state=state)
        return rec

    def watch(self, run):
        rd = self.run_dir(run)
        rec = self.record(run)
        if rec['state'] != 'running' or self.marker('active') != {'run': run}:
            raise Refuse('not_eligible', 'watcher has no active run')
        _, meta = self._validate_copy(rec)
        fifo = os.open(rd / 'answer.fifo', os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        raw = bytearray()
        unit = self.unit('apply', run)
        decision = None
        try:
            if not stat.S_ISFIFO(os.fstat(fifo).st_mode):
                raise Refuse('bad_shape', 'answer input is not a FIFO')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server, (rd / 'out.log').open('rb') as log:
                if log.read(1) or os.path.lexists(rd / 'ctl.sock'):
                    raise Refuse('watcher_lost', 'cannot restart a watcher in the middle of a run')
                server.bind(str(rd / 'ctl.sock'))
                server.listen(4)
                atomic(rd / 'watch.ready', b'')
                began, seen = time.monotonic(), False
                deadline = began + meta['run_max_s'] + meta['wait_human_s'] + 50
                while True:
                    raw.extend(log.read(OUT_MAX + 1 - len(raw)))
                    if len(raw) > OUT_MAX:
                        raise Refuse('too_big', 'run output exceeds its limit')
                    if decision is None and (at := raw.find(PROMPT_BYTES)) >= 0:
                        try:
                            before = raw[:at].decode('utf-8')
                        except UnicodeError:
                            before = ''
                        decision = decide_answer(before, rec['plan']) if raw.count(PROMPT_BYTES) == 1 else 'plan_changed'
                        if decision == 'yes' and (self._latch_changed(rec) or not self._changes(rec, meta, False).ok):
                            decision = 'checks_failed'
                        os.write(fifo, b'y\n' if decision == 'yes' else b'N\n')
                        os.close(fifo)
                        fifo = -1
                    info = self.sysd.show(unit)
                    active = info.get('ActiveState') in ('active', 'activating', 'deactivating')
                    terminal = info.get('SubState') in ('exited', 'failed', 'dead')
                    seen = seen or active
                    if terminal and (seen or info.get('ExecMainCode') not in (None, '', '0')) or time.monotonic() >= deadline:
                        break
                    if not seen and time.monotonic() > began + 25:
                        break
                    if select.select([server], [], [], .25)[0]:
                        conn, _ = server.accept()
                        with conn:
                            self._ctl(conn, rec, meta, decision == 'yes')
                raw.extend(log.read(OUT_MAX + 1 - len(raw)))
                if len(raw) > OUT_MAX:
                    raise Refuse('too_big', 'run output exceeds its limit')
        except (OSError, ValueError, subprocess.SubprocessError):
            decision, info = 'lost', {}
        finally:
            if fifo >= 0:
                os.close(fifo)
        deadline = time.monotonic() + 10
        while True:
            try:
                with self._lock():
                    self.finish(rec, meta, info, raw.decode('utf-8', 'replace'), decision)
                break
            except Refuse as exc:
                if exc.reason != 'busy' or time.monotonic() >= deadline:
                    raise
                time.sleep(.05)
        return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if os.geteuid() != 0 or len(argv) != 2 or argv[0] != 'watch' or not wire.RUN_RE.fullmatch(argv[1]):
        return 126
    os.umask(0o077)
    return Executor().watch(argv[1])


if __name__ == '__main__':
    raise SystemExit(main())
