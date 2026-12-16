# SPDX-License-Identifier: Apache-2.0
"""Read one 1Password field under a lease's service account."""
import json

from sasmode.providers.runtime import LIST_LIMIT, CLISession, PinnedCLI, ProviderFailure, id_ok
from sasmode.read_wire import VALUE_LIMIT


class _OpSession(CLISession):
    def authenticate(self, gate, credential):
        self._secret = credential

    def _command(self, gate, args, limit):
        env = {
            "OP_CONFIG_DIR": self._env["XDG_CONFIG_HOME"],
            "OP_CACHE": "false",
            "OP_SERVICE_ACCOUNT_TOKEN": self._credential(),
        }
        return self._execute(gate, args, limit, env)

    def check_vaults(self, gate):
        raw = self._command(gate, ("vault", "list", "--format", "json"), LIST_LIMIT)
        self._check_vault_ids(self._rows(raw), "id")

    def _list_items(self, gate, vault_id):
        raw = self._command(gate, ("item", "list", "--vault", vault_id, "--format", "json"), LIST_LIMIT)
        for row in self._rows(raw):
            vault = row.get("vault", {"id": vault_id})
            yield row.get("id"), row.get("title"), vault.get("id") if isinstance(vault, dict) else None

    def _field(self, gate, item, selector, *, by_id=False):
        reveal = ('--reveal',) if by_id else ()
        raw = self._command(gate, ("item", "get", f"--vault={item.share_id}", *reveal,
                                   "--format", "json", "--", item.item_id), LIST_LIMIT)
        try:
            result = json.loads(raw)
            if (isinstance(result, dict) and result.get('id') == item.item_id
                    and isinstance(result.get('vault'), dict) and result['vault'].get('id') == item.share_id
                    and isinstance(result.get('fields'), list)):
                # Label lookup must be unambiguous; the final read matches only the authorized ID.
                match = None
                seen = set()
                for row in result['fields']:
                    if not isinstance(row, dict) or not id_ok(row.get('id')) or row['id'] in seen:
                        break
                    seen.add(row['id'])
                    if row['id'] == selector or (not by_id and row.get('label') == selector):
                        if match is not None:
                            break
                        match = row
                else:
                    if match is not None:
                        return match
        except (ValueError, RecursionError):
            pass
        raise ProviderFailure(detail="invalid or ambiguous 1Password field")

    def field(self, gate, item, field):
        # Keep accepting only one field selector, never a comma-delimited list.
        if ',' in field:
            raise ProviderFailure(detail="1Password field selector must name one field")
        return self._field(gate, item, field)['id']

    def read_id(self, gate, item, field, reason):
        value = self._field(gate, item, field, by_id=True).get('value')
        if isinstance(value, str):
            try:
                data = value.encode('utf-8')
            except UnicodeError:
                pass
            else:
                if len(data) <= VALUE_LIMIT:
                    return data
        raise ProviderFailure(detail="invalid 1Password field value")

    def read(self, gate, item, field, reason):
        return self.read_id(gate, item, self.field(gate, item, field), reason)


class OpCLI(PinnedCLI):
    session_type = _OpSession
