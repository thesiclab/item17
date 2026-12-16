# SPDX-License-Identifier: Apache-2.0
"""Read Proton Pass fields using a lease-specific CLI login and cache."""
import base64
import os
from pathlib import Path

from sasmode.providers.runtime import AUTH_LIMIT, LIST_LIMIT, CLISession, PinnedCLI, ProviderFailure
from sasmode.read_wire import VALUE_LIMIT


class _PassSession(CLISession):
    def __init__(self, executable, image, root, vaults):
        super().__init__(executable, image, root, vaults)
        self._session_dir = Path(root, "session")
        self._session_dir.mkdir(mode=0o700)
        self._secret = base64.b64encode(os.urandom(32))

    def _command(self, gate, args, reason, limit, *, pat=None):
        env = {
            "PROTON_PASS_SESSION_DIR": str(self._session_dir),
            "PROTON_PASS_KEY_PROVIDER": "env",
            "PROTON_PASS_ENCRYPTION_KEY": self._credential(),
            "PROTON_PASS_DISABLE_TELEMETRY": "1",
            "PROTON_PASS_NO_UPDATE_CHECK": "1",
            "PROTON_PASS_AGENT_REASON": reason,
        }
        if pat is not None:
            env["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] = pat
        return self._execute(gate, args, limit, env)

    def authenticate(self, gate, credential):
        self._command(gate, ("login",), "sas-mode: authenticate", AUTH_LIMIT, pat=credential)
        self._command(gate, ("info",), "sas-mode: check login", AUTH_LIMIT)

    def check_vaults(self, gate):
        raw = self._command(gate, ("vault", "list", "--output", "json"), "sas-mode: find vaults", LIST_LIMIT)
        # Share IDs are specific to a vault member. Site aliases are not provider
        # titles; accept only IDs visible to this PAT, not lookalikes by name.
        self._check_vault_ids(self._rows(raw, "vaults"), "share_id")

    def _list_items(self, gate, share):
        raw = self._command(gate, ("item", "list", f"--share-id={share}", "--output", "json"),
                            "sas-mode: resolve metadata", LIST_LIMIT)
        for row in self._rows(raw, "items"):
            uid = row.get("id", row.get("item_id"))
            if row.get("item_id", uid) != uid:
                raise ProviderFailure(detail="conflicting Proton Pass item IDs")
            yield uid, row.get("title"), row.get("share_id", share)

    @staticmethod
    def field(gate, item, field):
        return field

    def read(self, gate, item, field, reason):
        return self._command(gate, ("item", "view", f"--share-id={item.share_id}", f"--item-id={item.item_id}",
                                    f"--field={field}"), reason, VALUE_LIMIT)

    read_id = read


class PassCLI(PinnedCLI):
    session_type = _PassSession
