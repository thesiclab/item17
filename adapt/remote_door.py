"""The operator's Unix socket for one checked host or Kubernetes operation."""
from __future__ import annotations

from collections import Counter
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
from socketserver import BaseRequestHandler, ThreadingMixIn, UnixStreamServer
import subprocess
import sys
import threading

if __name__ == '__main__':  # systemd uses isolated Python
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt import remote_apply, remote_hosts, remote_kube_client, remote_pods, remote_transport as transport
from adapt.approve_gate import REQUEST_RE, read_window
from adapt.approve_gate_exec import read_gate_file
from common import approve_canon as canon, config, door, paths, tiers, tiers_decide
from common.approve_verify import FileCheck, SUMMARY_CHARS, SUMMARY_LINES
from common.peer import peer_uid
from gate.verbs import secret_shaped

VERBS = {verb: mod for mod in (remote_hosts, remote_pods, remote_apply) for verb in mod.VERBS}
RUN = re.compile(r'[0-9a-f]{16}')
LINE_MAX = 64 * 1024
ASK_LIFE = 7200
ID_PROBE = 'q00000000000000-00000000'
ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tiers.TierError)
APPROVAL_ERRORS = (door.ParkUnavailable,) + ERRORS
STARTUP_ERRORS = ERRORS + (FileCheck, config.SiteError)


def scrub(text, cap):
    out = []
    for line in text.splitlines():
        clean = ''.join(c if c.isprintable() else ' ' for c in line)
        out.append('(line withheld: secret-shaped)' if secret_shaped(line) or secret_shaped(clean) else clean)
    return '\n'.join(out).encode()[:cap].decode('utf-8', 'ignore')


def lock_marker():
    try:
        marker = read_gate_file(str(Path(paths.APPROVE_GATE_STATE) / 'lockup.json'), 0)['at']
    except FileNotFoundError:
        return -1
    transport.require(type(marker) is int and marker >= 0, 'lockup_unknown')
    return marker


def immediate_allowed(row, tier, now):
    folder = Path(paths.APPROVE_GATE_STATE)
    window = read_window(folder / 'window.json', folder / 'lockup.json', 0, now)
    dec = tiers_decide.decide([row], tiers.read(paths.TIERS), window, now)
    return dec.verdict == 'run' and dec.tier == tier


def load(path):
    return canon.parse_canonical(path.read_bytes())


def refused(reason):
    return {'state': 'refused', 'reason': reason}


def reason_for(error):
    code = str(error)
    return code if type(error) is ValueError and re.fullmatch(r'[a-z][a-z0-9_]{0,50}', code) else 'unavailable'


class Door:
    def __init__(self, ctx, operator_uid, *, api=door, verbs=VERBS, marker=lock_marker, recheck=immediate_allowed):
        self.ctx, self.operator_uid = ctx, operator_uid
        self.api, self.verbs, self.marker, self.recheck = api, verbs, marker, recheck
        self.config_hash = canon.sha256_hex(canon.canonical(ctx.cfg))
        self.asks, self.runs, self.refusals = (ctx.state / p for p in ('asks', 'runs', 'refusals'))
        for folder in (self.asks, self.runs, self.refusals):
            folder.mkdir(mode=0o700, exist_ok=True)
        self.mutex = threading.Lock()
        self.pending = {p.stem for p in self.asks.glob('*.json') if load(p)['state'] == 'parked'}

    def call(self, msg):
        try:
            transport.require(isinstance(msg, dict) and type(msg.get('v')) is int and msg['v'] == 1, 'bad_shape')
            op = msg.get('op')
            if op == 'status' and msg.keys() == {'op', 'v', 'id'}:
                return self.status(msg['id'])
            if not self.mutex.acquire(blocking=False):
                return refused('busy')
            try:
                if op == 'check-all' and msg.keys() == {'op', 'v'}:
                    return self.check_all()
                transport.require(op == 'ask' and msg.keys() == {'op', 'v', 'verb', 'args'}, 'bad_shape')
                return self.ask(msg['verb'], msg['args'])
            except APPROVAL_ERRORS as e:
                reason = e.reason if isinstance(e, door.ParkRefused) else reason_for(e)
                self.record_refusal(reason, msg.get('verb'))
                return refused(reason)
            finally:
                self.mutex.release()
        except ERRORS as e:
            return refused(reason_for(e))

    def record_refusal(self, reason, verb):
        bucket = self.refusals / f'{int(self.ctx.now()) // 3600}.json'
        counts = Counter(load(bucket) if bucket.exists() else {})
        counts['reason:' + reason] += 1
        if isinstance(verb, str) and verb in self.verbs:
            counts['ask:' + verb] += 1
        transport.save(bucket, dict(counts))

    def save_ask(self, ask):
        rid = ask['request']
        transport.save(self.asks / (rid + '.json'), ask)
        if ask['state'] == 'parked':
            self.pending.add(rid)
        else:
            self.pending.discard(rid)

    def ask(self, verb, args):
        transport.require(isinstance(verb, str) and verb in self.verbs and isinstance(args, list)
                          and len(args) <= 4 and all(isinstance(a, str) and 0 < len(a) <= 512 for a in args), 'bad_shape')
        mod = self.verbs[verb]
        host = mod.validate(verb, args, self.ctx.cfg)
        # An image digest is not a credential. The full argument still goes through the verb validator.
        for arg in args:
            text = re.sub(r'@sha256:[a-f0-9]{64}$', '', arg) if verb == 'remote-docker' and args[1] == 'pull' else arg
            transport.require(not secret_shaped(text), 'secret_shaped')
        epoch = self.marker()
        target, lines, _ = mod.facts(verb, args, self.ctx)
        binding = {'v': 1, 'door': 'remote', 'verb': verb, 'args': args, 'host': host,
                   'target': target, 'config_sha256': self.config_hash}
        digest = canon.sha256_hex(canon.canonical(binding))
        summary = [scrub(s, SUMMARY_CHARS).replace('\n', ' ') or '-' for s in lines[:SUMMARY_LINES]]
        started = int(self.ctx.now())
        transport.require(self.marker() == epoch, 'lock_up')
        reply = self.api.park('remote', [mod.VERBS[verb]], digest, summary)
        ask = {'v': 1, 'binding': binding, 'args_sha256': digest, 'summary': summary, 'asked': started}
        if reply['verdict'] == 'park':
            rid = reply['request']
            path = self.asks / (rid + '.json')
            if path.exists():
                prior = load(path)
                transport.require(prior['state'] == 'parked' and prior['args_sha256'] == digest, 'request_collision')
            else:
                ask.update(state='parked', request=rid, tier=reply['tier'])
                self.save_ask(ask)
            return {'state': 'parked', 'request': rid, 'needs': reply['tier'], 'link': reply['link']}
        if reply['verdict'] != 'run':
            raise door.ParkRefused(reply['reason'])
        return self.execute(ask, reply['tier'], epoch)

    def execute(self, ask, authority, epoch):
        binding = ask['binding']
        verb, args, target = (binding[k] for k in ('verb', 'args', 'target'))
        mod = self.verbs[verb]
        rid = secrets.token_hex(8)
        runfile = self.runs / (rid + '.json')
        pending = ask.get('request')
        record = {'v': 1, 'run': rid, 'approval': pending or authority, 'authority': authority,
                  'binding': binding, 'state': 'claimed', 'asked': ask['asked'], 'started': int(self.ctx.now())}
        # Claim before a spend. An interrupted or ambiguous spend must not dispatch on a later tick.
        transport.save(runfile, record)
        if pending:
            ask.update(state='claimed', run=rid)
            self.save_ask(ask)
        try:
            state = 'target_changed'
            transport.require(binding['config_sha256'] == self.config_hash, 'config_changed')
            now_target, _, before = mod.facts(verb, args, self.ctx)
            transport.require(now_target == target, 'target_changed')
            action = (mod.prepare(verb, args, self.ctx, target, rid, before) if hasattr(mod, 'prepare')
                      else lambda: mod.run(verb, args, self.ctx, target, rid))
            record['before'] = before
            state = 'expired'
            now = int(self.ctx.now())
            transport.require(self.marker() == epoch, 'lock_up')
            if pending:
                transport.require(now - ask['asked'] < ASK_LIFE, 'request_expired')
                transport.require(self.api.use(pending, ask['args_sha256']).get('ok') is True, 'use_refused')
            else:
                transport.require(self.recheck(mod.VERBS[verb], authority, now), 'tier_or_window_changed')
            transport.require(self.marker() == epoch, 'lock_up')
            state = 'error'
            rc, output, after = action()
            record.update(state='ran' if rc == 0 else 'error', rc=rc, output=scrub(output, 4096), after=after)
        except APPROVAL_ERRORS as e:
            record.update(state=state, reason=e.reason if isinstance(e, door.ParkRefused) else reason_for(e))
        record['finished'] = int(self.ctx.now())
        transport.save(runfile, record)
        if pending:
            ask['state'] = record['state']
            self.save_ask(ask)
        return record

    def tick(self):
        with self.mutex:
            for rid in sorted(self.pending):
                ask = load(self.asks / (rid + '.json'))
                if self.ctx.now() - ask['asked'] >= ASK_LIFE:
                    ask['state'] = 'expired'
                    self.save_ask(ask)
                    continue
                try:
                    epoch = self.marker()
                    state = self.api.status(rid)['state']
                except door.ParkRefused as e:
                    if e.reason != 'not_eligible':
                        continue
                    state = 'unknown'
                except APPROVAL_ERRORS:
                    continue
                if ((state == 'granted' and ask['tier'] == 'touch') or
                        (state == 'window' and ask['tier'] == 'window')):
                    self.execute(ask, state, epoch)
                elif state not in ('parked', 'sending'):
                    ask['state'] = 'expired'
                    self.save_ask(ask)

    def status(self, ident):
        if ident is None:
            return {'asks': sorted(p.stem for p in self.asks.glob('q*.json'))[-100:],
                    'runs': [p.stem for p in sorted(self.runs.glob('*.json'), key=lambda p: p.stat().st_mtime)[-100:]]}
        if ident == '--week':
            cutoff = int(self.ctx.now()) - 7 * 86400
            counts, reasons, slowest = Counter(), Counter(), 0
            for p in self.asks.glob('q*.json'):
                ask = load(p)
                if ask['asked'] >= cutoff:
                    counts['parked'] += 1
                    counts['ask:' + ask['binding']['verb']] += 1
            for p in self.runs.glob('*.json'):
                r = load(p)
                if r['started'] < cutoff:
                    continue
                counts[r['state']] += 1
                if not REQUEST_RE.fullmatch(r['approval']):
                    counts['ask:' + r['binding']['verb']] += 1
                elif r['state'] == 'ran':
                    slowest = max(slowest, r['started'] - r['asked'])
                if r['state'] == 'ran' and r['authority'] == 'window':
                    counts['ran_in_window'] += 1
            for hour in range(cutoff // 3600, int(self.ctx.now()) // 3600 + 1):
                p = self.refusals / f'{hour}.json'
                if p.exists():
                    for key, count in load(p).items():
                        if key.startswith('reason:'):
                            reasons[key[7:]] += count
                        else:
                            counts[key] += count
            return {'counts': dict(counts), 'refusals': dict(reasons), 'slowest_grant_s': slowest}
        transport.require(isinstance(ident, str), 'bad_id')
        if REQUEST_RE.fullmatch(ident):
            ask = load(self.asks / (ident + '.json'))
            if 'run' not in ask:
                return ask
            ident = ask['run']
        transport.require(RUN.fullmatch(ident), 'bad_id')
        return load(self.runs / (ident + '.json'))

    def check_all(self):
        checks = remote_hosts.check_all(self.ctx) | remote_kube_client.check_all(self.ctx)
        try:
            self.api.status(ID_PROBE)
        except door.ParkRefused as e:
            # Public authorization can reject the UID or hide an unknown ID with the same reason.
            checks['approval_socket'] = e.reason == 'not_eligible'
        except door.ParkUnavailable:
            checks['approval_socket'] = False
        else:
            checks['approval_socket'] = False
        return {'ok': all(checks.values()), 'checks': checks}


class Handler(BaseRequestHandler):
    def handle(self):
        conn, app = self.request, self.server.remote
        try:
            if peer_uid(conn) != app.operator_uid:
                answer = refused('peer_uid')
            else:
                try:
                    answer = app.call(transport.receive(conn, LINE_MAX, 10))
                except (ValueError, TimeoutError):
                    answer = refused('bad_shape')
            response = canon.canonical(answer) + b'\n'
            conn.settimeout(10)
            conn.sendall(response if len(response) <= LINE_MAX else canon.canonical(refused('reply_too_large')) + b'\n')
        except OSError:
            pass  # A disconnected caller does not change the outcome.


class Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, app):
        self.remote = app
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(str(path), Handler)
        os.chmod(path, 0o666)  # actual authentication is SO_PEERCRED, before any read

    def verify_request(self, request, address):
        return self.slots.acquire(blocking=False)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def main():
    os.umask(0o077)
    try:
        site = config.site()
        if not site.v('remote', 'enabled'):
            return 0
        cfg = transport.load_config(paths.REMOTE_CONFIG)
        if cfg['hosts']:
            transport.trusted(cfg['known_hosts'])
        ctx = transport.Context(cfg, os.environ['CREDENTIALS_DIRECTORY'], paths.REMOTE_STATE,
                                paths.REMOTE_RUNTIME, site.prefix)
        app = Door(ctx, pwd.getpwnam(site.operator).pw_uid)
        sock = Path(paths.REMOTE_SOCKET)
        sock.unlink(missing_ok=True)
        with Server(sock, app) as server:
            def poll():
                while True:
                    ctx.sleep(5)
                    try:
                        app.tick()
                    except ERRORS as e:
                        print(f'remote tick failed: {type(e).__name__}', file=sys.stderr)

            threading.Thread(target=poll, daemon=True).start()
            server.serve_forever()
    except STARTUP_ERRORS as e:
        print(f'remote door unavailable: {reason_for(e)} ({type(e).__name__})', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
