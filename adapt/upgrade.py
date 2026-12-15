"""Turn checked upgrade proposals into Touch-approved, single-use host gate calls."""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime
import fcntl
import os
from pathlib import Path
import pwd
import re
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt import remote_transport as io
from alert.sender import TelegramSender
from common import approve_canon as canon, approve_verify, config, door, paths, upgrade_verbs as uv
from common.log import Log
from gate.verbs import secret_shaped

ROW = 'upgrade-gate-approve'
BATCH_MAX = 50
START_S = 300
DAYS = ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun')
RISKS = ('low', 'medium', 'high')
ID = re.compile(r'[0-9a-f]{64}')
ITEM = re.compile(r'[a-z0-9][a-z0-9_.-]{0,63}')
VERSION = re.compile(r'[!-~]{1,128}')
PROPOSAL_FIELDS = 'v item label host tier verb args test from to report report_sha256 risk created not_after line page'
ACTION_FACTS = {'apt-upgrade': (('pkg', 'apt_package'), ('apt-version', 'to')),
                'compose-pull-up': (('image', 'image'),), 'kube-set-image': (('image', 'image'),),
                'helm-upgrade': (('chart-version', 'to'), ('sha256', 'chart_sha256')),
                'binary-swap': (('binary-version', 'to'), ('sha256', 'asset_sha256'))}
BAD_FILE = (OSError, ValueError, approve_verify.FileCheck)
STARTUP_ERRORS = BAD_FILE + (KeyError, config.SiteError)


def text(value, cap):
    return isinstance(value, str) and 0 < len(value) <= cap and value.isprintable() and not secret_shaped(value)


def validate_config(c, prefix):
    required = set('v chat_id topic hosts known_hosts proposals_dir reports_dir proposal_owner report_owner windows'.split())
    io.require(isinstance(c, dict) and required <= c.keys() <= required | {'report_url', 'deny'}, 'config_keys')
    io.require(type(c['v']) is int and c['v'] == 1, 'config_version')
    io.require(type(c['chat_id']) is int and 0 < abs(c['chat_id']) < 2**52, 'chat_id')
    io.require(type(c['topic']) is int and 0 <= c['topic'] < 2**31, 'topic')
    for name in ('proposal_owner', 'report_owner'):
        io.require(io.word(c[name], io.USER), 'producer_user')
    for path in ('known_hosts', 'proposals_dir', 'reports_dir'):
        io.require(io.absolute(c[path]), 'config_path')
    hosts = c['hosts']
    io.require(isinstance(hosts, dict) and len(hosts) <= 32, 'hosts')
    seen = set()
    for name, host in hosts.items():
        io.require(io.word(name, io.HOST), 'host')
        if host == {'local': True, 'gate': False} and host['local'] is True and host['gate'] is False:
            continue
        io.keys(host, 'address port user gate', 'host_keys')
        io.require(type(host['gate']) is bool, 'host_gate')
        endpoint = io.endpoint(host)
        io.require(endpoint not in seen, 'duplicate_endpoint')
        seen.add(endpoint)
    windows = c['windows']
    io.keys(windows, 'tz refused', 'window_keys')
    tz = windows['tz']
    io.require(isinstance(tz, str) and len(tz) <= 80, 'timezone')
    try:
        ZoneInfo(tz)
    except (ValueError, ZoneInfoNotFoundError):
        raise ValueError('timezone') from None
    refused = windows['refused']
    io.require(isinstance(refused, list) and len(refused) <= 20, 'windows')
    for w in refused:
        io.keys(w, 'days from to why', 'window_keys')
        io.strings(w['days'], lambda d: d in DAYS, 'window_days', 7)
        io.require(w['days'], 'window_days')
        for k in ('from', 'to'):
            io.require(isinstance(w[k], str) and re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', w[k]), 'window_time')
        io.require(w['from'] < w['to'] and text(w['why'], 120), 'window_range')
    if 'report_url' in c:
        url = c['report_url']
        io.require(text(url, 200) and re.fullmatch(r'https://[A-Za-z0-9.:/_~%-]*\{report\}[A-Za-z0-9.:/_~%-]*', url)
                   and urlsplit(url).hostname is not None and '{report}' not in urlsplit(url).netloc, 'report_url')
    uv.extra_deny(c.get('deny'), prefix)
    return c


def load_config(path, prefix, *, owner=0):
    return validate_config(io.read_config(path, owner=owner), prefix)


def window_ahead(cfg, now):
    rules = cfg['windows']
    if rules['refused']:
        tz = ZoneInfo(rules['tz'])
        for offset in range(0, START_S + 1, 60):
            local = datetime.fromtimestamp(now + offset, tz)
            hm = local.strftime('%H:%M')
            for w in rules['refused']:
                if DAYS[local.weekday()] in w['days'] and w['from'] <= hm < w['to']:
                    return w['why']
    return None


def proposal(cfg, file, owner, deny):
    io.require(file.suffix == '.json' and ID.fullmatch(file.stem), 'proposal_name')
    data = approve_verify.read_checked(str(file), owner, 64 << 10)
    pid = canon.sha256_hex(data)
    io.require(pid == file.stem, 'proposal_hash')
    p = canon.parse(data)
    io.keys(p, PROPOSAL_FIELDS, 'proposal_keys')
    io.require(type(p['v']) is int and p['v'] == 1 and type(p['tier']) is int and p['tier'] in (1, 2), 'proposal_version_tier')
    io.require(io.word(p['item'], ITEM) and text(p['label'], 200), 'proposal_label')
    io.require(isinstance(p['host'], str) and p['host'] in cfg['hosts'], 'proposal_host')
    io.require(all(isinstance(p[k], str) and VERSION.fullmatch(p[k]) and not secret_shaped(p[k]) for k in ('from', 'to')),
               'proposal_versions')
    io.require(p['risk'] in RISKS and (p['test'] is None or io.word(p['test'], ITEM)), 'proposal_risk_test')
    io.require(all(io.word(p[k], ID) for k in ('report', 'report_sha256')), 'report_id')
    io.require(p['page'] == f"{cfg['reports_dir']}/{p['report']}.html", 'report_page')
    io.require(all(type(p[k]) is int and 10**9 <= p[k] < 10**10 for k in ('created', 'not_after'))
               and 0 < p['not_after'] - p['created'] <= 86400, 'proposal_deadline')
    named = {}
    verb = p['verb']
    if verb is not None:
        io.require(isinstance(verb, str) and verb in uv.FORWARD, 'proposal_verb')
        named = uv.check_middle(verb, p['args'])
        uv.build(verb, uv.make_run_id(p['created'], pid), p['args'], p['not_after'])
        io.require(not uv.denied(verb, named, deny), 'denied_action')
    else:
        io.require(p['tier'] == 2 and p['args'] in (None, []), 'proposal_verb')
    gated = p['tier'] == 1 and cfg['hosts'][p['host']]['gate']
    io.require((p['line'] in (None, '') and gated) or text(p['line'], 1500), 'operator_line')
    return dict(p, id=pid, gated=gated, named=named)


def report_binding(p, r):
    """Separate a weak/older report from a report for a different action."""
    io.require(isinstance(r, dict), 'report_shape')
    for k, value in (('id', p['report']), ('item', p['item'])):
        io.require(k not in r or r[k] == value, 'report_candidate_mismatch')
    hosts = r.get('hosts')
    if isinstance(hosts, list):
        io.require(p['host'] in hosts, 'report_host_mismatch')
    frm, to = r.get('from'), r.get('to')
    group = (isinstance(frm, str) and isinstance(to, str) and re.fullmatch(r'[0-9]{1,4} installed', frm)
             and re.fullmatch(r'week [0-9]{4}-W[0-9]{2}', to))
    known = all(k in r for k in ('id', 'item', 'from', 'to')) and isinstance(hosts, list)
    if group:
        rows = r.get('packages')
        if rows is None:
            return False
        io.require(isinstance(rows, list) and p['verb'] == 'apt-upgrade' and any(
            isinstance(row, dict) and (row.get('name'), row.get('from'), row.get('to')) ==
            (p['named']['pkg'], p['from'], p['to']) and row.get('to') == p['named']['apt-version'] for row in rows),
            'report_package_mismatch')
    else:
        for k in ('from', 'to'):
            io.require(k not in r or r[k] == p[k], 'report_version_mismatch')
        for arg, fact in ACTION_FACTS.get(p['verb'], ()):
            io.require(fact not in r or r[fact] == p['named'][arg], 'report_action_mismatch')
            known = known and fact in r
    return known and r.get('risk') in RISKS


def model_lines(entries):
    """Strip controls and withhold whole secret-shaped notes before clipping."""
    budget, lines = 400, []
    if isinstance(entries, list):
        for entry in entries:
            note = entry.get('what') if isinstance(entry, dict) else None
            if not isinstance(note, str):
                continue
            cleaned = ''.join(c if c.isprintable() else ' ' for c in note).strip()
            if cleaned:
                if secret_shaped(note) or secret_shaped(cleaned):
                    cleaned = '(line withheld: secret-shaped)'
                    if len(cleaned) > budget:
                        break
                lines.append(cleaned[:budget])
                budget -= len(lines[-1])
            if len(lines) == 3 or budget == 0:
                break
    return lines


def report(cfg, p, owner):
    file = Path(cfg['reports_dir']) / (p['report'] + '.json')
    data = approve_verify.read_checked(str(file), owner, 1 << 20)
    io.require(canon.sha256_hex(data) == p['report_sha256'], 'report_hash')
    # Report ratings and notes are display-only; the bound fields must match exact checked strings.
    r = canon.parse(data)
    bound = report_binding(p, r)
    return {'bound': bound, 'notes': model_lines(r.get('could_fail')) if bound else [],
            'risk': r['risk'] if bound else None}


def batch_hash(proposals, config_hash):
    return door.args_sha256('upgrade', ROW, {'config_sha256': config_hash, 'proposals': [
        {k: p[k] for k in ('id', 'host', 'verb', 'args', 'not_after')} for p in proposals]})


def headline(p, r):
    risk = r['risk'] or 'unverified'
    return f"{p['host']}: {p['named'].get('pkg', p['item'])} {p['from']} → {p['to']} ({risk} risk)"


def detail(p, r, cfg):
    lines = [headline(p, r), f"Proposal {p['id'][:8]}; valid until {p['not_after']} UTC seconds"]
    if r['bound'] and r['risk'] != p['risk']:
        lines.append(f"Judge and proposal disagree on risk; proposal says {p['risk']}.")
    if p['verb']:
        lines.extend((' '.join((p['verb'], *p['args'])), f"TEST: {p['test'] or 'none listed'}; undo: {uv.FORWARD[p['verb']]}"))
    lines.extend(r['notes'])
    if cfg.get('report_url'):
        lines.append(cfg['report_url'].format(report=p['report']))
    return lines


def summaries(items):
    lines = []
    if len(items) != 1:
        lines.append(f'{len(items)} checked host upgrades; see each proposal in the notification topic before approving')
    for p, r in items:
        lines.append(f"{p['id'][:8]} {headline(p, r)}")
        if len(items) == 1:
            lines.extend(r['notes'])
    return [line[:approve_verify.SUMMARY_CHARS] for line in lines[:approve_verify.SUMMARY_LINES]]


class Adapter:
    def __init__(self, cfg, state_dir, credentials, prefix, sender, *, api=door, run=subprocess.run,
                 now=time.time, owners=None, log=None, stopping=None):
        self.cfg, self.api, self.sender, self.run, self.now = cfg, api, sender, run, now
        self.state_dir, self.credentials = Path(state_dir), Path(credentials)
        self.runs = self.state_dir / 'runs'
        self.runs.mkdir(mode=0o700, exist_ok=True)
        self.state_path = self.state_dir / 'state.json'
        self.log = log or Log(f'{prefix}-upgrade')
        self.stopping = stopping if stopping is not None else threading.Event()
        self.owners = owners if owners is not None else tuple(pwd.getpwnam(cfg[k]).pw_uid for k in ('proposal_owner', 'report_owner'))
        self.deny = uv.extra_deny(cfg.get('deny'), prefix)
        self.config_hash = canon.sha256_hex(canon.canonical(cfg))
        self.skipped = {}
        if self.state_path.exists():
            self.state = canon.parse_canonical(self.state_path.read_bytes())
            self.check_state()
        else:
            self.state = {'v': 1, 'seen': {}, 'batches': {}, 'busy': {}}

    def check_state(self):
        d = self.state
        io.keys(d, 'v seen batches busy', 'upgrade_state')
        io.require(type(d['v']) is int and d['v'] == 1 and all(isinstance(d[k], dict) for k in ('seen', 'batches', 'busy')),
                   'upgrade_state')
        for pid, until in d['seen'].items():
            io.require(ID.fullmatch(pid) and type(until) is int, 'upgrade_state_seen')
        for host, until in d['busy'].items():
            io.require(io.word(host, io.HOST) and type(until) is int, 'upgrade_state_busy')
        for rid, b in d['batches'].items():
            io.keys(b, 'ids digest not_after link notices', 'upgrade_state_batch')
            io.require(re.fullmatch(r'q[0-9]{14}-[a-f0-9]{8}', rid) and io.word(b['digest'], ID)
                       and type(b['not_after']) is int, 'upgrade_state_batch')
            io.strings(b['ids'], lambda pid: io.word(pid, ID) and pid in d['seen'], 'upgrade_state_ids', BATCH_MAX)
            io.require(b['ids'], 'upgrade_state_ids')
            notices = b['notices']
            io.require(isinstance(notices, list) and len(notices) <= len(b['ids'])
                       and all(type(mid) is int and 0 < mid < 2**52 for mid in notices)
                       and isinstance(b['link'], str), 'upgrade_notice_state')

    def save(self):
        io.save(self.state_path, self.state)

    def post(self, message, reply_to=None):
        try:
            return self.sender.send_message(message, reply_to=reply_to)
        except (RuntimeError, OSError, ValueError):
            self.log.event('telegram_send_failed')
            return None

    def read(self, pid):
        p = proposal(self.cfg, Path(self.cfg['proposals_dir']) / (pid + '.json'), self.owners[0], self.deny)
        return p, report(self.cfg, p, self.owners[1])

    def ready(self, host):
        return (self.credentials / ('gate-key-' + host)).is_file() and Path(self.cfg['known_hosts']).is_file()

    def scan(self):
        """Create at most one actionable batch per scan. A notification never confers authority."""
        now = self.now()
        proposals = Path(self.cfg['proposals_dir'])
        matches = []
        ready = {host for host, entry in self.cfg['hosts'].items()
                 if entry['gate'] and self.state['busy'].get(host, 0) <= now and self.ready(host)}
        try:
            files = sorted(proposals.glob('*.json'))
        except OSError:
            self.log.event('proposal_directory_unavailable')
            return
        for file in files:
            pid = file.stem
            if self.stopping.is_set():
                return
            if not ID.fullmatch(pid) or pid in self.state['seen']:
                continue
            stamp = None
            try:
                stamp = file.lstat().st_mtime_ns
                p, r = self.read(pid)
                io.require(p['created'] <= now < p['not_after'], 'outside_proposal_lifetime')
            except BAD_FILE:
                if pid not in self.skipped or self.skipped[pid] != stamp:
                    self.skipped[pid] = stamp
                    self.log.event('proposal_refused', proposal=pid[:8])
                continue
            if p['gated'] and r['bound']:
                if len(matches) < BATCH_MAX and p['host'] in ready:
                    matches.append((p, r))
                continue
            notice = detail(p, r, self.cfg) + ['Not approved for automatic execution.']
            if p['line']:
                notice.append('Operator-run only: ' + p['line'])
            if self.post('\n'.join(notice)):
                self.state['seen'][pid] = p['not_after']
                self.save()
        if not matches or window_ahead(self.cfg, self.now()):
            return
        ps = [p for p, _ in matches]
        digest = batch_hash(ps, self.config_hash)
        try:
            answer = self.api.park('upgrade', [ROW], digest, summaries(matches))
        except door.ParkUnavailable:
            self.log.event('upgrade_park_unavailable')
            return
        if answer.get('verdict') != 'park' or answer.get('tier') != 'touch':
            self.log.event('upgrade_touch_required')
            if answer.get('verdict') == 'park':
                try:
                    self.api.cancel(answer['request'])
                except door.ParkUnavailable:
                    pass
            return
        rid = answer['request']
        ids = []
        for p in ps:
            ids.append(p['id'])
            self.state['seen'][p['id']] = p['not_after']
        batch = {'ids': ids, 'digest': digest, 'not_after': min(p['not_after'] for p in ps),
                 'link': answer['link'], 'notices': []}
        self.state['batches'][rid] = batch
        self.save()
        self.notify(rid, batch, matches)

    def notify(self, rid, batch, matches):
        # TelegramSender caps the text. Use one bounded message per member and repeat the request link.
        notices = batch['notices']
        for p, r in matches[len(notices):]:
            if self.stopping.is_set():
                return False
            mid = self.post('\n'.join([f'Upgrade approval: {rid}', batch['link'], *detail(p, r, self.cfg)]))
            if mid is None:
                return False
            notices.append(mid)
            self.save()
        return True

    def tick(self):
        for rid, b in list(self.state['batches'].items()):
            if self.stopping.is_set():
                break
            if self.now() >= b['not_after']:
                self.finish(rid, 'expired; nothing ran')
                continue
            if len(b['notices']) < len(b['ids']):
                try:
                    items = [self.read(pid) for pid in b['ids']]
                    io.require(batch_hash([p for p, _ in items], self.config_hash) == b['digest'], 'binding_changed')
                except BAD_FILE:
                    self.finish(rid, 'proposal or report changed; nothing ran')
                    continue
                if not self.notify(rid, b, items):
                    continue
            try:
                state = self.api.status(rid)['state']
            except door.ParkRefused as e:
                if e.reason == 'not_eligible':
                    self.finish(rid, 'request no longer available; nothing ran')
                continue
            except door.ParkUnavailable:
                continue
            if state == 'granted':
                self.dispatch(rid, b)
            elif state not in ('parked', 'sending'):
                self.finish(rid, 'approval is no longer available; nothing ran')
        before = self.now() - 7 * 86400
        expired = [pid for pid, until in self.state['seen'].items() if until < before]
        if expired:
            for pid in expired:
                del self.state['seen'][pid]
            self.save()

    def finish(self, rid, message):
        batch = self.state['batches'].pop(rid)
        self.save()
        try:
            self.api.cancel(rid)
        except door.ParkUnavailable:
            pass
        if batch['notices']:
            for mid in batch['notices']:
                self.post(f'{rid}: {message}', mid)
        else:
            self.post(f'{rid}: {message}')

    def dispatch(self, rid, batch):
        now = self.now()
        if window_ahead(self.cfg, now):
            return
        hosts = {}
        try:
            checked = [self.read(pid) for pid in batch['ids']]
            ps = [p for p, _ in checked]
            io.require(batch_hash(ps, self.config_hash) == batch['digest'], 'binding_changed')
            for p, r in checked:
                io.require(p['gated'] and r['bound'] and p['created'] <= now < p['not_after'], 'proposal_changed')
                hosts.setdefault(p['host'], []).append(p)
        except BAD_FILE:
            self.finish(rid, 'proposal or report changed; nothing ran')
            return
        # Allocate stable records before retiring the batch. None of these claims are dispatchable after a restart.
        if len(hosts) == 1 and not self.ready(next(iter(hosts))):
            self.finish(rid, 'sealed identity or known_hosts missing; nothing ran')
            return
        work = {}
        notices = dict(zip(batch['ids'], batch['notices']))
        for host, proposals in hosts.items():
            work[host] = []
            for p in proposals:
                token = p['id']
                run_id = uv.make_run_id(now, token)
                while (self.runs / (run_id + '.json')).exists():
                    token = canon.sha256_hex(token.encode())
                    run_id = uv.make_run_id(now, token)
                rec = {'v': 1, 'run': run_id, 'request': rid, 'proposal': p['id'], 'host': host, 'verb': p['verb'],
                       'state': 'claimed', 'claimed_at': int(now), 'message_id': notices[p['id']]}
                self.save_run(rec)
                work[host].append((p, rec))
        del self.state['batches'][rid]
        self.save()  # a lost use response is never retried
        if self.stopping.is_set() or self.now() >= batch['not_after'] or window_ahead(self.cfg, self.now()):
            spent = False
        else:
            try:
                spent = self.api.use(rid, batch['digest']).get('ok') is True
            except door.ParkUnavailable:
                spent = False
        for host, items in work.items():
            why = None if spent else 'approval not spent; no dispatch'
            for p, rec in items:
                if why is None:
                    why = self.run_one(p, rec)
                else:
                    rec.update(state='not_run', reason=why, finished=int(self.now()))
                    self.save_run(rec)
                    self.post(f"{host}: {p['label']} not run ({why}); {rec['run']}", rec['message_id'])

    def save_run(self, rec):
        io.save(self.runs / (rec['run'] + '.json'), rec)

    def run_one(self, p, rec):
        run_id, host = rec['run'], p['host']
        now = self.now()
        why = ('adapter stopping' if self.stopping.is_set() else
               'proposal expired' if now >= p['not_after'] else
               'an earlier call on this host may still be running' if self.state['busy'].get(host, 0) > now else
               'sealed identity or known_hosts unavailable' if not self.ready(host) else window_ahead(self.cfg, now))
        if why:
            rec.update(state='not_run', reason=why)
        else:
            deadline = min(p['not_after'], int(now) + START_S)
            command = uv.build(p['verb'], run_id, p['args'], deadline)
            timeout = uv.timeout(p['verb'])
            self.state['busy'][host] = deadline + timeout + 60
            self.save()
            rec.update(state='calling', not_after=deadline, command=command)
            self.save_run(rec)
            if self.stopping.is_set() or self.now() >= deadline or window_ahead(self.cfg, self.now()):
                rec.update(state='not_run', reason='start deadline, refused window or shutdown')
                del self.state['busy'][host]
            else:
                result = self.call_gate(host, command, run_id, timeout)
                rec.update(result)
                if result['exit'] not in (None, 255):
                    del self.state['busy'][host]
            self.save()
        rec['finished'] = int(self.now())
        self.save_run(rec)
        self.post(f"{host}: {p['label']}: {rec.get('reason', rec['state'])}; {run_id}", rec['message_id'])
        return None if rec['state'] == 'done' else f'preceding upgrade did not succeed ({run_id})'

    def call_gate(self, host, command, run_id, timeout):
        argv = io.ssh_args(self.cfg['hosts'][host], self.cfg['known_hosts'], self.credentials / ('gate-key-' + host), command)
        try:
            ret = self.run(argv, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, encoding='utf-8',
                           errors='replace', env={'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/bin'})
        except subprocess.TimeoutExpired:
            return {'state': 'error', 'exit': None, 'reason': 'ssh timed out; outcome unknown'}
        except OSError:
            return {'state': 'error', 'exit': None, 'reason': 'ssh could not start'}
        tail = (ret.stdout + '\n' + ret.stderr).splitlines()[-200:]
        lines = []
        for line in tail:
            clean = ''.join(c for c in line if c.isprintable())
            lines.append('(line withheld: secret-shaped)' if secret_shaped(line) or secret_shaped(clean) else clean)
        details = {'exit': ret.returncode, 'output_tail': '\n'.join(lines)[-16384:]}
        try:
            result = uv.parse_result(ret.stdout, ret.returncode, run_id)
        except uv.VerbError:
            return dict(details, state='error', reason='no valid gate result; outcome unknown')
        ok = ret.returncode == 0 and result['test'] != 'fail' and result['run'] == run_id
        return dict(details, state='done' if ok else 'error', reason=result['meaning'], result=result)

    def test(self):
        checks = {host: self.ready(host) and self.call_gate(host, 'status', '-', uv.timeout('status'))['state'] == 'done'
                  for host, entry in self.cfg['hosts'].items() if entry['gate']}
        message = ', '.join(f'{host}: {"ok" if ok else "failed"}' for host, ok in checks.items()) or 'no gated hosts'
        return int(not self.post('Upgrade status check: ' + message) or not all(checks.values()))


def main(argv=None):
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--test', action='store_true', help='check gated hosts with status and send a test notice')
    args = cli.parse_args(argv)
    try:
        site = config.site()
        if not site.v('upgrade', 'enabled'):
            return 0
        if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
            raise ValueError('process protection unavailable')
        cfg = load_config(paths.UPGRADE_CONFIG, site.prefix)
        if any(host['gate'] for host in cfg['hosts'].values()):
            io.trusted(cfg['known_hosts'])
        creds = os.environ['CREDENTIALS_DIRECTORY']
        state = Path(paths.UPGRADE_STATE)
        with (state / 'adapter.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sender = TelegramSender(str(Path(creds) / 'bot'), str(cfg['chat_id']), cfg['topic'])
            adapter = Adapter(cfg, state, creds, site.prefix, sender)
            if args.test:
                return adapter.test()
            for sig in (signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, lambda *_: adapter.stopping.set())
            while not adapter.stopping.is_set():
                adapter.tick()
                adapter.scan()
                adapter.stopping.wait(5 if adapter.state['batches'] else 30)
    except STARTUP_ERRORS as e:
        print(f'upgrade adapter unavailable ({type(e).__name__})', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
