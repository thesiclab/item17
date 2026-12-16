# SPDX-License-Identifier: Apache-2.0
"""Provider transports for the vault door: Proton Pass (pass-cli) and 1Password (op). Both are optional; a vault
names its provider in site.toml. Only resolved IDs reach field reads. Authentication is service-private; stderr,
full item records and credential material never become client replies.

Credentials (systemd credentials of the door's unit, sealed with `item17 seal NAME --for adapter:<prefix>-vault`):
  vault-pass-token   Proton Pass personal access token (pass-cli login)
  vault-pass-key     Proton Pass session encryption key (key_provider "env")
  vault-op-token     1Password service account token
"""
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import threading

from adapt.vault_policy import item_key, opaque, vaults
from adapt.vault_types import Item, VaultError
from common import config


def scrub(raw):
    """Provider stderr for the service's own log: token-shaped text removed, printable ASCII, at most 400 chars."""
    text = raw.decode(errors='replace') if isinstance(raw, bytes) else str(raw)
    text = re.sub(r'ops_[A-Za-z0-9_\-+/=]{8,}|eyJ[A-Za-z0-9_\-]{8,}(\.[A-Za-z0-9_\-]*)*|[A-Za-z0-9_+/=\-]{40,}', '[redacted]', text)
    return ''.join(c if ' ' <= c <= '~' else ' ' for c in text.strip())[:400]


class Providers:
    def __init__(self, cfg, state, credentials, *, pass_cli=None, op=None, run=subprocess.run, exe_owner=0):
        site = config.site()
        self.exe_owner = exe_owner
        self.cfg, self.state, self.credentials = cfg, Path(state), Path(credentials)
        self.pass_cli = pass_cli or site.v('vault', 'pass_cli')
        self.run = run
        self.lock = threading.RLock()
        self.logged_in = False
        self.last_error = None
        self.one = OnePassword(self.credential, self.command, op or site.v('vault', 'op'))

    def credential(self, name):
        # name comes from service code, never from a client field.
        try:
            raw = (self.credentials / name).read_bytes().strip()
            if not raw or len(raw) > 65536 or b'\x00' in raw:
                raise ValueError()
            return raw.decode()
        except (OSError, ValueError):
            raise VaultError('identity_missing') from None

    def command(self, argv, env, data=None):
        # The provider gets a credential: only an executable no other user can replace.
        try:
            st = os.stat(argv[0])
            if st.st_uid != self.exe_owner or st.st_mode & 0o022:
                raise VaultError('provider_error', f'{os.path.basename(str(argv[0]))}: not root-owned or writable')
        except OSError:
            raise VaultError('provider_error', 'provider executable missing') from None
        child_env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': str(self.state), 'LANG': 'C.UTF-8', **env}
        for k in ('HTTPS_PROXY', 'HTTP_PROXY'):
            if k in os.environ:
                child_env[k] = os.environ[k]
        try:
            result = self.run(argv, env=child_env, input=data if data is not None else b'',
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            raise VaultError('provider_error', type(e).__name__) from None
        if result.returncode:
            raise VaultError('provider_error', f'{os.path.basename(str(argv[0]))} {" ".join(map(str, argv[1:3]))} '
                             f'exit {result.returncode}: stderr {scrub(result.stderr or b"")}; stdout {scrub(result.stdout or b"")}')
        return result.stdout

    def _uses(self, provider):
        return any(p == provider for p, _ in vaults().values())

    def _vault(self, name):
        try:
            return vaults()[name]
        except KeyError:
            raise VaultError('unknown_vault') from None

    # ---------------------------------------------------------------- Proton Pass
    def _pass(self, args, reason, *, authenticating=False):
        env = {'PROTON_PASS_KEY_PROVIDER': self.cfg['key_provider'],
               'PROTON_PASS_SESSION_DIR': str(self.state / 'proton-session'), 'PROTON_PASS_DISABLE_TELEMETRY': '1',
               'PROTON_PASS_NO_UPDATE_CHECK': '1', 'PROTON_PASS_AGENT_REASON': reason}
        if self.cfg['key_provider'] == 'env':
            env['PROTON_PASS_ENCRYPTION_KEY'] = self.credential('vault-pass-key')
        if authenticating:
            env['PROTON_PASS_PERSONAL_ACCESS_TOKEN'] = self.credential('vault-pass-token')
        return self.command([self.pass_cli, *args], env)

    def _login(self):
        self.logged_in = False
        try:
            self._pass(['login'], 'vault door: authenticate', authenticating=True)
        except VaultError:
            self.last_error = 'login_failed'
            raise
        self.logged_in, self.last_error = True, None

    def startup(self):
        if not self._uses('pass'):
            return
        (self.state / 'proton-session').mkdir(mode=0o700, exist_ok=True)
        with self.lock:
            try:
                self._pass(['info'], 'vault door: check login')
                self.logged_in = True
            except VaultError:
                self._login()

    def relogin(self, provider):
        if provider != 'pass' or not self._uses('pass'):
            raise VaultError('unsupported_account')  # never report success for an action that did nothing
        with self.lock:
            try:
                self._pass(['logout', '--force'], 'vault door: renew session')
            except VaultError:
                pass  # an already expired session may no longer be logged in
            self._login()

    def _query(self, args, reason):
        with self.lock:
            try:
                return self._pass(args, reason)
            except VaultError:
                self.relogin('pass')  # one login-and-read retry; never a mutation retry
                return self._pass(args, reason)

    def _pass_items(self, vid):
        data = self._query(['item', 'list', '--share-id', vid, '--output', 'json'], 'vault door: resolve metadata')
        doc = None
        try:
            doc = json.loads(data)
            result = []
            for row in doc['items']:
                # pass-cli 2.7 names the item ID 'id' (id, share_id, vault_id, state, flags, create_time,
                # modify_time, title, item_type); older answers used 'item_id'.
                iid, title = (row['id'] if 'id' in row else row['item_id']), row['title']
                if not opaque(iid) or not isinstance(title, str) or not title.isprintable() or row.get('share_id', vid) != vid:
                    raise ValueError()
                result.append(Item('pass', vid, iid, title))
            return result
        except (KeyError, TypeError, ValueError):
            # the answer's key shape only (never a value), so a pass-cli format change can be read in the log
            try:
                top = sorted(doc) if isinstance(doc, dict) else type(doc).__name__
                lst = doc.get('items') if isinstance(doc, dict) else doc
                first = sorted(lst[0]) if isinstance(lst, list) and lst and isinstance(lst[0], dict) else '-'
            except Exception:  # noqa: BLE001 - diagnostics only
                top, first = '?', '?'
            raise VaultError('provider_error', f'pass-cli item list: top keys {top}; first item keys {first}') from None

    # ---------------------------------------------------------------- both
    def items(self, vault):
        provider, vid = self._vault(vault)
        return self._pass_items(vid) if provider == 'pass' else self.one.items(vid)

    def resolve(self, vault, selector):
        matches = [item for item in self.items(vault)
                   if item.item_id == selector or item.title.casefold() == selector.casefold()]
        if len(matches) != 1:
            raise VaultError('not_in_vault' if not matches else 'ambiguous_item')
        return matches[0]

    def read(self, vault, item, field, reason):
        provider, vid = self._vault(vault)
        if (provider, vid) != (item.provider, item.vault_id):
            raise VaultError('grant_mismatch')
        if provider == 'op':
            return self.one.read(item, field)
        return self._query(['item', 'view', '--share-id', item.vault_id, '--item-id', item.item_id,
                            '--field', field], reason)

    def ids(self, vault):
        return {item.item_id for item in self.items(vault)}

    def field(self, vault, item, field):
        # Proton Pass exposes no field IDs; the name pass-cli reads is the canonical field. 1Password resolves
        # a label or ID to the one field's immutable ID.
        return field if item.provider == 'pass' else self.one.field_id(item, field)

    def list(self, vault, reason, exclude=frozenset()):
        """Titles and IDs of a vault's items, without the protected ones (their titles are inventory too)."""
        return ''.join(f'{r.title}\t{r.item_id}\n' for r in self.items(vault)
                       if item_key(*r.identity) not in exclude).encode()

    def put(self, vault, title, body, reason):
        provider, vid = self._vault(vault)
        if provider != 'op':
            raise VaultError('unsupported_account')  # pass-cli creates are not supported
        return self.one.put(vault, vid, title, body)

    def status(self):
        return {'pass': self.logged_in if self._uses('pass') else None,
                'op': (self.credentials / 'vault-op-token').is_file() if self._uses('op') else None,
                'last_error': self.last_error}


class OnePassword:
    """1Password through one service account (vault-op-token). Fields are read by their immutable ID only."""

    def __init__(self, credential, command, op):
        self.credential, self.command, self.op = credential, command, op

    def _json(self, args, data=None):
        token = self.credential('vault-op-token')
        try:
            return json.loads(self.command([self.op, *args, '--cache=false', '--format=json'],
                                           {'OP_SERVICE_ACCOUNT_TOKEN': token, 'OP_CACHE': 'false'}, data))
        except (ValueError, TypeError):
            raise VaultError('provider_error') from None

    def _field(self, vid, iid, field, *, by_id=False):
        doc = self._json(['item', 'get', iid, '--vault', vid])
        # Do not trust name fallback by the CLI or re-resolve a label after authorization.
        if not isinstance(doc, dict) or doc.get('id') != iid or doc.get('vault', {}).get('id') != vid or \
                not isinstance(doc.get('fields', []), list):
            raise VaultError('not_in_vault')
        rows = [r for r in doc.get('fields', []) if isinstance(r, dict)]
        ids = [r.get('id') for r in rows]
        matches = [r for r in rows if r.get('id') == field or (not by_id and r.get('label') == field)]
        if len(matches) != 1 or ids.count(matches[0].get('id')) != 1:
            raise VaultError('empty_value' if by_id or not matches else 'ambiguous_field')
        return matches[0]

    def _get(self, vid, iid, field, *, by_id=False):
        value = self._field(vid, iid, field, by_id=by_id).get('value')
        if not isinstance(value, str):
            raise VaultError('empty_value')
        return value.encode()

    def field_id(self, item, field):
        fid = self._field(item.vault_id, item.item_id, field).get('id')
        if not opaque(fid) or len(fid) > 64:
            raise VaultError('provider_error')
        return fid

    def items(self, vid):
        rows = self._json(['item', 'list', '--vault', vid])
        if not isinstance(rows, list):
            raise VaultError('provider_error')
        out = []
        for r in rows:
            if not isinstance(r, dict) or not opaque(r.get('id')) or r.get('vault', {}).get('id') != vid or \
                    not isinstance(r.get('title'), str) or not r['title'].isprintable():
                raise VaultError('provider_error')
            out.append(Item('op', vid, r['id'], r['title']))
        return out

    def read(self, item, field):
        value = self._get(item.vault_id, item.item_id, field, by_id=True)  # the bound field ID, never a label
        return value + b'\n' if value else b''

    def put(self, vault, vid, title, body):
        if any(r.title.casefold() == title.casefold() for r in self.items(vid)):
            raise VaultError('already_exists')
        data = json.dumps({'title': title, 'category': 'API_CREDENTIAL', 'fields': [
            {'id': 'credential', 'label': 'credential', 'type': 'CONCEALED', 'value': body.decode()}]}).encode()
        created = self._json(['item', 'create', '--vault', vid, '-'], data)
        if not isinstance(created, dict) or not opaque(created.get('id')) or created.get('vault', {}).get('id') != vid:
            raise VaultError('create_unverified')
        stored = self._get(vid, created['id'], 'credential')
        if not hmac.compare_digest(stored, body):
            raise VaultError('create_unverified')
        return (f'Saved in 1Password vault "{vault}": "{title}" (field credential, {len(body.decode())} '
                'characters, read back and matched).\n').encode()
