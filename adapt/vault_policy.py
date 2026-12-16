# SPDX-License-Identifier: Apache-2.0
"""The vault door's configuration: the site's vaults, the root-owned protected-item registry and the keep list.

Vault names and their provider IDs come from site.toml `[vault] vaults` (name = "pass:<id>" or "op:<id>"). The
registry (`<etc>/vault/auth.json`) names the provider items that hold credentials of other things (a provider login,
a sealed key's source): never exportable, whatever a keep list or a grant says. The keep list
(`<etc>/vault/keep.json`) is the membership list of readable objects.
"""
import re

from adapt.vault_types import VaultError
from common import approve_canon as canon, approve_verify as verify, config, tiers

PROVIDERS = ('pass', 'op')
PROVIDER_LABEL = {'pass': 'Proton Pass', 'op': '1Password'}
DEFAULT_FIELD = {'pass': 'password', 'op': 'credential'}
ID = re.compile(r'[a-zA-Z0-9_+=.-]{1,256}')  # opaque provider identifiers, never a path or selector
ROW = re.compile(r'vault-keep-[a-z0-9-]{1,48}')
GENERIC_ROW = 'vault-read'   # a listed object without a row of its own
ROWS = {'list': 'vault-list', 'put': 'vault-put', 'relogin': 'vault-login'}


def vaults():
    """name -> (provider, vault id), from the site config."""
    out = {}
    for name, ref in config.site().v('vault', 'vaults').items():
        provider, _, vid = ref.partition(':')
        out[name] = (provider, vid)
    return out


def text(s, limit):
    return isinstance(s, str) and 0 < len(s) <= limit and s.isprintable()


def opaque(s):
    return isinstance(s, str) and ID.fullmatch(s) is not None and s not in ('.', '..')


def item_key(provider, vault_id, item_id):
    # The object, not its access route, is protected; Proton Pass and 1Password are independent ID namespaces.
    return (provider, vault_id, item_id)


def identity(entry):
    if not isinstance(entry, dict) or set(entry) != {'provider', 'vault_id', 'item_id'} or \
            entry['provider'] not in PROVIDERS or not all(opaque(entry[k]) for k in ('vault_id', 'item_id')):
        raise VaultError('bad_config')
    return item_key(entry['provider'], entry['vault_id'], entry['item_id'])


def checked(path, owner=0):
    try:
        return verify.read_checked(str(path), owner, 65536)
    except (OSError, verify.FileCheck):
        raise VaultError('bad_config') from None


def digest(path, owner=0):
    return canon.sha256_hex(checked(path, owner))


def config_file(path, owner=0):
    """auth.json: {"v": 1, "key_provider": "env"|"fs", "protected": [item...], "retired": [item...]}, canonical.
    key_provider is Proton Pass's session key provider (env: the sealed vault-pass-key; fs: a key file in the
    door's private state). -> (doc, frozenset of protected object keys)."""
    try:
        doc = canon.parse_canonical(checked(path, owner))
    except canon.CanonError:
        raise VaultError('bad_config') from None
    if not isinstance(doc, dict) or set(doc) != {'v', 'key_provider', 'protected', 'retired'} or \
            type(doc['v']) is not int or doc['v'] != 1 or doc['key_provider'] not in ('env', 'fs') or \
            not isinstance(doc['protected'], list) or not isinstance(doc['retired'], list):
        raise VaultError('bad_config')
    protected = frozenset(identity(x) for x in doc['protected'] + doc['retired'])
    return doc, protected


def field_ok(provider, f):
    # Proton Pass has no field IDs: its canonical field is the exact name pass-cli reads. 1Password fields
    # are listed by their immutable field ID, never a label.
    return f == '*' or (text(f, 64) if provider == 'pass' else opaque(f) and len(f) <= 64)


class Keep:
    """Membership list of readable objects, keyed by (vault name, provider item ID) and canonical field IDs.
    A title is a display label only: renaming an item neither moves it to another row nor out of the list.
    An object or field that is not listed is refused before the gate; there is no generic fallback. A
    malformed file refuses every read."""
    def __init__(self, path, tiers_path, owner=0):
        self.entries = {}
        self.good = False
        try:
            known = vaults()
            raw = checked(path, owner)
            doc = canon.parse(raw)
            if canon.canonical(doc) != raw or not isinstance(doc, dict) or set(doc) != {'v', 'items'} or \
                    type(doc['v']) is not int or doc['v'] != 1 or not isinstance(doc['items'], list):
                return
            self.catalog = tiers.read(str(tiers_path), owner_uid=owner)
            for r in doc['items']:
                if not isinstance(r, dict) or set(r) != {'vault', 'item', 'item_id', 'fields', 'row', 'deliver',
                                                         'needed_by', 'decided'} or r['vault'] not in known or \
                        not text(r['item'], 128) or not opaque(r['item_id']) or (r['vault'], r['item_id']) in self.entries or \
                        not isinstance(r['fields'], list) or not r['fields'] or \
                        not all(field_ok(known[r['vault']][0], f) for f in r['fields']) or \
                        len(r['fields']) != len(set(r['fields'])) or ('*' in r['fields'] and r['fields'] != ['*']) or \
                        not isinstance(r['row'], str) or not (ROW.fullmatch(r['row']) or r['row'] == GENERIC_ROW) or \
                        not tiers.row(self.catalog, r['row']) or r['deliver'] not in ('pipe', 'door-only') or \
                        r['decided'] not in ('operator', 'proposed') or not text(r['needed_by'], 120):
                    self.entries = {}
                    return
                self.entries[(r['vault'], r['item_id'])] = r
            self.good = True
        except (canon.CanonError, VaultError, tiers.TierError, OSError, config.SiteError):
            self.entries = {}

    def row(self, vault, item_id, field):
        if not self.good:
            raise VaultError('bad_config')
        entry = self.entries.get((vault, item_id))
        if entry is None or not (field in entry['fields'] or '*' in entry['fields']):
            raise VaultError('not_listed')
        return entry['row'], entry
