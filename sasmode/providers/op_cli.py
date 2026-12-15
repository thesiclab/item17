# SPDX-License-Identifier: Apache-2.0
"""Read one 1Password field under a lease's service account."""
import json

from sasmode.providers.runtime import LIST_LIMIT, CLISession, PinnedCLI, ProviderFailure
from sasmode.read_wire import VALUE_LIMIT


# An escaped JSON string can take six bytes per byte of value, plus metadata.
_FIELD_LIMIT = 6 * VALUE_LIMIT + 8192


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

    def read(self, gate, item, field, reason):
        # op treats comma-delimited field selectors as a request for multiple
        # fields. Never let one broker read turn into such a request.
        if "," in field:
            raise ProviderFailure(detail="1Password field selector must name one field")
        raw = self._command(gate, ("item", "get", f"--vault={item.share_id}", "--fields", f"label={field}",
                                   "--reveal", "--format", "json", "--", item.item_id), _FIELD_LIMIT)
        try:
            result = json.loads(raw)
            if isinstance(result, list) and len(result) == 1:
                result = result[0]
            if isinstance(result, dict) and result.get("label") == field and isinstance(result.get("value"), str):
                value = result["value"].encode("utf-8")
                if len(value) <= VALUE_LIMIT:
                    return value
        except (ValueError, RecursionError):
            pass
        raise ProviderFailure(detail="invalid 1Password field response") from None


class OpCLI(PinnedCLI):
    session_type = _OpSession
