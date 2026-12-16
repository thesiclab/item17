# SPDX-License-Identifier: Apache-2.0
"""Vault door (docs/vault.md). Provider authentication is never an export capability. Only the socket peer's
kernel identity is trusted; a read is resolved to an immutable vault/item pair *before* policy, grant spend,
and value fetch. A grant never authorizes a different field, item, caller or policy row. Value reads are Sas Mode
only (Item 17: an agent never holds a raw key; outside Sas Mode it asks the gateway to do the job).

The service runs as <prefix>-vault from <prefix>-vault.socket (two descriptors: the door socket and the root-opened
audit log). Requests are one canonical JSON line (adapt/door_wire.py), a put's value follows the line.
"""
from __future__ import annotations

import datetime as dt
import hmac
import os
from pathlib import Path
import pwd
import re
import socket
import socketserver
import sqlite3
import stat
import sys
import threading
import time
from contextlib import closing, contextmanager, nullcontext
from dataclasses import dataclass

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt import vault_policy as policy  # noqa: E402
from adapt.vault_types import Item, VaultError  # noqa: E402
from common import approve_canon as canon, config, door, paths, peer, tiers  # noqa: E402
from install import secret_guard  # noqa: E402
from sasmode import access, peer as sas_peer_check, status as sas_status  # noqa: E402

RID = re.compile(r'q[0-9]{14}-[0-9a-f]{8}')
MAX_BODY = 65536
DOOR = 'vault'
SAS_ONLY = ('Raw values are Sas Mode only. Outside Sas Mode an agent never holds a key: ask the gateway '
            'to do the job (Item 17).')


def config_path():
    return Path(paths.VAULT_ETC) / 'auth.json'


def keep_path():
    return Path(paths.VAULT_ETC) / 'keep.json'


def checker_cgroup():
    # The daily keep-check unit runs as the service's own uid in a cgroup only PID 1 can create (this uid has
    # no user manager). It may ask for keep-check and nothing else.
    return f'/system.slice/{paths.PREFIX}-vault-keep-check.service'


@dataclass(frozen=True)
class Caller:
    uid: int
    pid: int
    unit: str
    cgroup: str
    comm: str


def identify(conn, inspector=None):
    inspector = inspector or peer.PeerInspector()
    p = inspector.identify(conn)
    try:
        if p.pidfd is None or p.pidfd_source != 'SO_PEERPIDFD' or inspector.pidfd_pid(p.pidfd) != p.pid:
            raise VaultError('caller_refused')
        cg = secret_guard.caller_cgroup(p.pid)
        comm = Path(f'/proc/{p.pid}/comm').read_text().rstrip('\n')
        unit = cg.rsplit('/', 1)[-1]
        if not cg.startswith('/') or not secret_guard.UNIT_RE.fullmatch(unit) or not inspector.alive(p.pidfd) or \
                inspector.pidfd_pid(p.pidfd) != p.pid:
            raise VaultError('caller_refused')
        return Caller(p.uid, p.pid, unit, cg, comm[:64] if policy.text(comm, 64) else '?')
    finally:
        inspector.close(p.pidfd)


class SasPeer:
    """The connection's peer, pinned once, as the Sas Mode interactive session. Calling it re-checks the live
    lease and that the pinned process is still alive in its session scope."""

    def __init__(self, conn, uid, operator_uid, inspector=None):
        self.inspector = inspector or peer.PeerInspector()
        self.ident = access.interactive_peer(conn, operator_uid=operator_uid, inspector=self.inspector) \
            if uid == operator_uid else None

    def __call__(self):
        lease = sas_status.read_status()
        return (self.ident is not None and lease is not None and lease.mode == 'sas'
                and sas_peer_check.in_session(self.ident, self.inspector))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.ident is not None:
            self.inspector.close(self.ident.pidfd)


class Store:
    """No values in this database. Claims survive restarts and lost socket replies."""
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS pending(rid TEXT PRIMARY KEY, hash TEXT, uid INTEGER,
                 cg TEXT, row TEXT, tier TEXT, expires INTEGER, put_tag BLOB);
                 CREATE TABLE IF NOT EXISTS reads(cg TEXT, at INTEGER);
                 CREATE INDEX IF NOT EXISTS recent ON reads(cg,at);
                 CREATE TABLE IF NOT EXISTS missing(item TEXT PRIMARY KEY, day TEXT);''')

    @contextmanager
    def tx(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            yield db

    def rate(self, caller, now):
        with self.tx() as db:
            db.execute('DELETE FROM reads WHERE at <= ?', (now - 3600,))
            if db.execute('SELECT count(*) FROM reads WHERE cg=?', (caller.cgroup,)).fetchone()[0] >= 120:
                raise VaultError('busy')
            db.execute('INSERT INTO reads VALUES (?,?)', (caller.cgroup, now))

    def park(self, rid, h, p, row, tier, now, tag):
        with self.tx() as db:
            db.execute('DELETE FROM pending WHERE expires<=?', (now,))
            db.execute('INSERT INTO pending VALUES (?,?,?,?,?,?,?,?)', (rid, h, p.uid, p.cgroup, row, tier, now + 7200, tag))

    def binding(self, rid, h, p, row, now, tag, *, claim=False):
        with self.tx() as db:
            found = db.execute('SELECT hash,row,tier,put_tag FROM pending WHERE rid=? AND uid=? AND cg=? AND expires>?',
                               (rid, p.uid, p.cgroup, now)).fetchone()
            if found is None or (h, row) != found[:2] or not hmac.compare_digest(tag, found[3]):
                raise VaultError('grant_mismatch')
            if claim:
                db.execute('DELETE FROM pending WHERE rid=?', (rid,))
            return found[2]

    def first_missing(self, title, day):
        with self.tx() as db:
            return db.execute('INSERT INTO missing VALUES (?,?) ON CONFLICT(item) DO UPDATE SET day=excluded.day '
                              'WHERE day != excluded.day', (title, day)).rowcount != 0


class Audit:
    def __init__(self, fd, path):
        self.fd, self.path, self.lock = fd, Path(path), threading.Lock()

    def append(self, line):
        data = canon.canonical(line) + b'\n'
        with self.lock:
            if os.write(self.fd, data) != len(data):
                raise OSError('short audit write')
            os.fsync(self.fd)

    def own(self, p, since):
        out = bytearray()
        with self.lock, self.path.open('rb') as f:
            for raw in f:
                row = canon.parse_canonical(raw.rstrip(b'\n'))
                if row['ts'] >= since and (row['uid'], row['cgroup']) == (p.uid, p.cgroup):
                    out.extend(raw)
                    if len(out) > 4 * 1024 * 1024:
                        raise VaultError('too_big')
        return bytes(out)


def notify(counts):
    from alert.sender import send_alert
    send_alert({'kind': 'check', 'unit': f'{paths.PREFIX}-vault.service', 'counts': counts})


class Service:
    def __init__(self, cfg, protected, providers, store, audit, *, gate=door, keep_file=None, tiers_file=None,
                 guard_file=None, owner=0, alert=notify, clock=time.time, config_file=None, config_digest=None,
                 self_uid=None, operator_uid=None):
        self.cfg, self.protected, self.providers = cfg, protected, providers
        self.store, self.audit, self.gate = store, audit, gate
        self.keep_file = keep_file or keep_path()
        self.tiers_file = tiers_file or paths.TIERS
        self.guard_file = guard_file or secret_guard.policy_path()
        self.owner, self.alert, self.clock = owner, alert, clock
        self.config_file, self.config_digest = config_file, config_digest
        self.self_uid = os.getuid() if self_uid is None else self_uid
        self.operator_uid = pwd.getpwnam(config.site().operator).pw_uid if operator_uid is None else operator_uid
        self.inflight, self.lock, self.stale = set(), threading.Lock(), False
        # Keep a create's value out of the gate hash, database and log. A keyed comparison prevents a
        # different same-length value being substituted at spend; restart invalidates parked creates.
        self.put_key = os.urandom(32)

    def checker(self, p):
        return p.uid == self.self_uid and p.cgroup == checker_cgroup() and p.uid != self.operator_uid

    def caller(self, p, sas_peer=None):
        # Limit (docs/vault.md): the uid is the boundary. The secret-guard cgroup match below cannot tell one
        # operator workload from another, because the operator's user manager can create a scope with an allowed
        # name. It refuses units by mistake, not by an identity the operator cannot forge.
        interactive = sas_peer is not None and sas_peer()
        if p.uid != self.operator_uid and not self.checker(p):
            raise VaultError('caller_refused')
        # The protected set is a startup snapshot. Once the registry on disk differs (an enrolment in
        # progress), this process serves nothing until a restart loads it: an ID registered for a new
        # credential is never readable through a process that does not yet know it is protected.
        if self.stale or (self.config_file is not None
                          and policy.digest(self.config_file, self.owner) != self.config_digest):
            self.stale = True  # latched: a registry changed back does not make this process current again
            raise VaultError('restart_required')
        if self.checker(p) or interactive:
            return
        # The secret guard's own rule: before the close (no policy) and in log mode nothing is guarded yet.
        pol = secret_guard.load_policy(str(self.guard_file), require_root=self.owner == 0)
        if not secret_guard.decide(p.unit, pol, p.cgroup)[0]:
            raise VaultError('caller_refused')

    @contextmanager
    def exclusive(self, key):
        with self.lock:
            if key in self.inflight:
                raise VaultError('busy')
            self.inflight.add(key)
        try:
            yield
        finally:
            with self.lock:
                self.inflight.remove(key)

    def keep(self):
        return policy.Keep(self.keep_file, self.tiers_file, self.owner)

    def _skip_touch(self, sas_peer, row):
        """Sas Mode skips the ordinary touch for the verified interactive session; fixed rows still need one."""
        if sas_peer is None or not sas_peer():
            return False
        found = tiers.row(tiers.read(str(self.tiers_file), owner_uid=self.owner), row)
        return found is not None and not found['fixed']

    def decision(self, m, p, row, args, facts, event, touch=False, tag=b'', *, sas_peer=None):
        if sas_peer is not None and not sas_peer() and m['op'] == 'read':
            raise VaultError('caller_refused')
        h = door.args_sha256(DOOR, m['op'], args)
        event['row'] = row
        rid = m.get('request')
        now = int(self.clock())
        if rid is not None:
            if not isinstance(rid, str) or not RID.fullmatch(rid):
                raise VaultError('bad_args')
            event['request'] = rid
            tier = self.store.binding(rid, h, p, row, now, tag)
            event['tier'] = tier
            if touch and tier != 'touch':
                raise VaultError('not_eligible')
            status = self.gate.status(rid)['state']
            if status not in (('granted',) if tier == 'touch' else ('window', 'granted')):
                raise VaultError('not_eligible')
            self.store.binding(rid, h, p, row, now, tag, claim=True)
            self.gate.use(rid, h)  # never retried, even after ambiguous transport failure
            event['verdict'] = 'used'
            return None
        shown = door.summary(facts, m.get('reason'))
        # The operator approves what they see. A request that door.summary() would cut (more lines than it keeps, a
        # line over its width, a clipped reason) is refused, never parked or run on a partial view.
        if shown[:len(facts)] != facts or len(shown) != len(facts) + (m.get('reason') is not None) or \
                (m.get('reason') is not None and not shown[-1].endswith(': ' + m['reason'])):
            raise VaultError('cannot_show')
        if not touch and m['op'] != 'relogin' and self._skip_touch(sas_peer, row):
            event.update(tier='touch', verdict='run')
            return None
        ans = self.gate.park(DOOR, [row], h, shown)
        if ans['verdict'] == 'refused':
            raise VaultError('refused')
        tier = ans['tier']
        event['tier'] = tier
        if touch and tier != 'touch':
            if ans['verdict'] == 'park':
                self.gate.cancel(ans['request'])
            raise VaultError('not_eligible')
        if ans['verdict'] == 'park':
            rid = ans['request']
            self.store.park(rid, h, p, row, tier, now, tag)
            event.update(verdict='parked', request=rid)
            return {'ok': False, 'parked': rid, 'tier': tier}, b''
        event['verdict'] = 'run'
        return None

    def handle(self, p, m, body=b'', *, sas_peer=None):
        event = dict(ts=int(self.clock()), uid=p.uid, pid=p.pid, unit=p.unit, cgroup=p.cgroup, comm=p.comm,
                     verb='unknown', vault=None, item=None, field=None, row=None, tier=None, verdict='refused',
                     request=None, provider=None, bytes=0, reason=None)
        try:
            self.caller(p, sas_peer)
            reply, data = self._dispatch(p, m, body, event, sas_peer=sas_peer)
        except (VaultError, secret_guard.PolicyError, door.ParkUnavailable) as exc:
            why = exc.reason if isinstance(exc, VaultError) else ('caller_refused' if isinstance(exc, secret_guard.PolicyError)
                                                                  else 'gate_unavailable')
            event['verdict'] = 'not_in_vault' if why == 'not_in_vault' else 'refused'
            reply, data = {'ok': False, 'reason': why}, b''
            if why == 'not_in_vault':
                reply['text'] = f'"{event["item"]}" is not in vault {event["vault"]}.'
            elif why == 'sas_only':
                reply['text'] = SAS_ONLY
        except Exception:
            event['verdict'] = 'error'
            reply, data = {'ok': False, 'reason': 'provider_error'}, b''
        self.audit.append(event)  # no reply bytes leave the service if audit cannot be written
        counts = {'vault_refused': 1} if event['verdict'] == 'refused' else \
            {'vault_touch_read': 1} if (event['verdict'], event['tier'], event['verb']) == ('used', 'touch', 'read') else None
        if counts:
            # The audit line above is the record. A spent grant has no second chance, so an unavailable
            # alert path never withholds the value it authorized.
            try:
                self.alert(counts)
            except Exception:
                print('vault door: alert failed', file=sys.stderr)
        return reply, data

    def _dispatch(self, p, m, body, event, *, sas_peer=None):
        if not isinstance(m, dict) or type(m.get('v')) is not int or m['v'] != 1 or not isinstance(m.get('op'), str):
            raise VaultError('bad_args')
        op = m['op']
        schemas = {'read': {'vault', 'item', 'field', 'reason'}, 'list': {'vault', 'reason'},
                   'put': {'vault', 'title', 'reason', 'bytes'}, 'status': set(), 'log': {'since'},
                   'keep-check': set(), 'relogin': {'provider'}}
        if op not in schemas or (self.checker(p) and op != 'keep-check'):
            raise VaultError('unknown_verb' if op not in schemas else 'caller_refused')
        event['verb'] = op
        keys = schemas[op] | {'op', 'v'}
        if set(m) != keys and not (op in ('read', 'put', 'list', 'relogin') and set(m) == keys | {'request'}):
            raise VaultError('bad_args')
        if (op != 'put' and body) or ('reason' in m and not policy.text(m['reason'], 200)):
            raise VaultError('bad_args')
        known = policy.vaults()
        if 'vault' in m and m['vault'] not in known:
            raise VaultError('unknown_vault')
        event.update(reason=m.get('reason'), vault=m.get('vault'))
        data = b''
        if op == 'read':
            vault, selector, field = m['vault'], m['item'], m['field']
            provider, vault_id = known[vault]
            if not policy.text(selector, 128) or '/' in selector or not policy.text(field, 64):
                raise VaultError('bad_args')
            event.update(item=selector, field=field, provider=provider)
            # Only a peer pinned to the live Sas lease receives a value. Refused before the rate count, provider
            # lookup, park or spend: an approved Window or Touch grant is not redeemable outside Sas Mode either.
            if sas_peer is None or not sas_peer():
                raise VaultError('sas_only')
            self.store.rate(p, event['ts'])
            item = self.providers.resolve(vault, selector)  # metadata only, including direct-ID requests
            if not isinstance(item, Item) or item.provider != provider or not policy.opaque(item.item_id) or \
                    item.vault_id != vault_id or not policy.text(item.title, 128):
                raise VaultError('bad_config')
            object_key = policy.item_key(*item.identity)
            if object_key in self.protected:
                # Before gate/use/read, even if an old grant exists. The caller can read its own audit
                # lines, so a protected item's resolved title never enters the event: only the selector it sent.
                raise VaultError('not_exportable')
            event['item'] = item.title
            # The grant binds the canonical field ID: a 1Password label reassigned after parking resolves to a
            # different ID, a different hash and no spend. Delivery reads that ID only.
            field_id = self.providers.field(vault, item, field)
            if not policy.field_ok(provider, field_id) or field_id == '*':
                raise VaultError('bad_config')
            event['field'] = field_id
            row, entry = self.keep().row(vault, item.item_id, field_id)  # unlisted object or field: refused here
            args = {'vault': vault, 'item': list(item.identity), 'field': field_id}
            facts = [f'Read {policy.PROVIDER_LABEL[provider]} vault {vault} item "{item.title}"',
                     f'Field "{field}"' + ('' if field_id == field else f' (ID {field_id})'),
                     f'Caller: {p.unit} (uid {p.uid})']
            with self.exclusive(object_key):
                parked = self.decision(m, p, row, args, facts, event, touch=entry['deliver'] == 'door-only',
                                       sas_peer=sas_peer)
                if parked:
                    return parked
                data = self.providers.read(vault, item, field_id, f'vault door: {p.unit}: {m["reason"]}')
                if not data or not data.rstrip(b'\r\n'):
                    raise VaultError('empty_value')
                if len(data) > MAX_BODY:
                    raise VaultError('too_big')
        elif op in ('put', 'list', 'relogin'):
            if op == 'put':
                try:
                    length = len(body.decode('utf-8'))
                except UnicodeDecodeError:
                    raise VaultError('bad_args') from None
                title = m['title']
                if not isinstance(title, str) or not re.fullmatch(r'[A-Za-z0-9 ._-]{1,128}', title) or \
                        title.startswith(('-', ' ')) or title.endswith(' ') or type(m['bytes']) is not int or \
                        m['bytes'] != len(body) or length < 16 or len(body) > MAX_BODY or \
                        any(c in body for c in (b'\r', b'\n', b'\0')):
                    raise VaultError('bad_args')
                args = {'vault': m['vault'], 'title': m['title'], 'bytes': len(body)}
                event.update(item=m['title'], provider=known[m['vault']][0])
            elif op == 'list':
                args = {'vault': m['vault'], 'provider': known[m['vault']][0], 'id': known[m['vault']][1]}
                event['provider'] = known[m['vault']][0]
            else:
                if m['provider'] not in policy.PROVIDERS:
                    raise VaultError('bad_args')
                if m['provider'] != 'pass':
                    raise VaultError('unsupported_account')  # 1Password has no session to renew; before the gate
                args = {'provider': m['provider']}
                event['provider'] = 'pass'
            row = policy.ROWS[op]
            if op == 'list':
                self.store.rate(p, event['ts'])
            lock = self.exclusive(('put', m['title'].casefold())) if op == 'put' else nullcontext()
            with lock:
                tag = hmac.digest(self.put_key, body, 'sha256') if op == 'put' else b''
                parked = self.decision(m, p, row, args, [f'{op}: ' + ', '.join(str(x) for x in args.values()),
                                                         f'Caller: {p.unit} (uid {p.uid})'],
                                       event, tag=tag, sas_peer=sas_peer)
                if parked:
                    return parked
                if op == 'put':
                    data = self.providers.put(m['vault'], m['title'], body, m['reason'])
                elif op == 'list':
                    data = self.providers.list(m['vault'], m['reason'], exclude=self.protected)
                else:
                    self.providers.relogin(m['provider'])
        elif op == 'status':
            event['verdict'] = 'run'
            keep = self.keep()
            return {'ok': True, **self.providers.status(), 'key_provider': self.cfg['key_provider'],
                    'keep_count': len(keep.entries) if keep.good else 0, 'registry_sha256': self.config_digest}, b''
        elif op == 'log':
            if not policy.text(m['since'], 40):
                raise VaultError('bad_args')
            try:
                since = int(dt.datetime.fromisoformat(m['since']).timestamp())
            except (ValueError, OverflowError):
                raise VaultError('bad_args') from None
            data = self.audit.own(p, since)
        else:
            missing = self.check_missing(p)  # synchronous: the caller's reply is the sweep's result
            event.update(verdict='run')
            return {'ok': True, 'bytes': 0, 'missing': missing}, b''
        event.update(bytes=len(data), verdict=event['verdict'] if event['verdict'] == 'used' else 'run')
        return {'ok': True, 'bytes': len(data)}, data

    def check_missing(self, p):
        """Returns how many listed objects are missing today; alerts once per object per day."""
        keep = self.keep()
        if not keep.good:
            raise VaultError('bad_config')
        date = dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).date().isoformat()
        present, missing, new = {}, 0, 0
        for (vault, item_id), entry in keep.entries.items():
            if vault not in present:
                present[vault] = self.providers.ids(vault)
            if item_id in present[vault]:
                continue
            missing += 1
            if self.store.first_missing(f'{vault}/{item_id}', date):
                new += 1
                self.audit.append(dict(ts=int(self.clock()), verb='keep-check', uid=p.uid, pid=p.pid, unit=p.unit,
                                       cgroup=p.cgroup, comm=p.comm, vault=vault, item=entry['item'], field=None, row=None,
                                       tier=None, verdict='not_in_vault', request=None,
                                       provider=policy.vaults()[vault][0], bytes=0, reason=None))
        if new:
            self.alert({'keep_missing': new})
        return missing


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        svc = self.server.service
        p = Caller(-1, -1, '?', '?', '?')
        try:
            p = identify(self.connection)
            with SasPeer(self.connection, p.uid, svc.operator_uid) as sas_peer:
                reply, data = self._handle(svc, p, sas_peer)
        except (OSError, canon.CanonError, VaultError, secret_guard.PolicyError):
            reply, data = svc.handle(p, None)
        self.wfile.write(canon.canonical(reply) + b'\n')
        if data:
            self.wfile.write(data)

    def _handle(self, svc, p, sas_peer):
        svc.caller(p, sas_peer)  # never buffer (or wait for) a value from a refused caller
        raw = self.rfile.readline(16385)
        if len(raw) > 16384 or not raw.endswith(b'\n'):
            raise VaultError('bad_args')
        m = canon.parse(raw[:-1])
        n = m.get('bytes', 0) if isinstance(m, dict) and m.get('op') == 'put' else 0
        if type(n) is not int or not 0 <= n <= MAX_BODY:
            raise VaultError('bad_args')
        return svc.handle(p, m, self.rfile.read(n), sas_peer=sas_peer)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        print('vault door: request failed', file=sys.stderr)  # never quote request or child output


def main():
    from adapt.vault_providers import Providers
    os.umask(0o077)
    cfg_file = config_path()
    digest = policy.digest(cfg_file)
    cfg, protected = policy.config_file(cfg_file)
    if policy.digest(cfg_file) != digest:
        raise VaultError('bad_config')  # changed while loading
    if os.environ.get('LISTEN_PID') != str(os.getpid()):
        raise VaultError('bad_config')
    names = os.environ.get('LISTEN_FDNAMES', '').split(':')
    if sorted(names) != ['audit', 'door'] or os.environ.get('LISTEN_FDS') != '2':
        raise VaultError('bad_config')
    auditfd = 3 + names.index('audit')
    s = os.fstat(auditfd)
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != 0o640:
        raise VaultError('bad_config')
    state = Path(paths.VAULT_STATE)
    # No credential sealed yet (just installed): every provider call answers identity_missing.
    providers = Providers(cfg, state, Path(os.environ.get('CREDENTIALS_DIRECTORY') or '/nonexistent'))
    svc = Service(cfg, protected, providers, Store(state / 'policy.sqlite'), Audit(auditfd, paths.VAULT_LOG),
                  config_file=cfg_file, config_digest=digest)
    try:
        providers.startup()
    except VaultError:
        svc.alert({'vault_login_failed': 1})
    with Server(paths.VAULT_SOCKET, Handler, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3 + names.index('door'))
        server.service = svc
        # No SIGHUP handler: the daily check is a socket request from <prefix>-vault-keep-check.service, so it
        # waits for a ready listener and fails when the sweep fails.
        server.serve_forever()


if __name__ == '__main__':
    main()
