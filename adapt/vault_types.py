# SPDX-License-Identifier: Apache-2.0
"""Metadata shared by the vault policy and provider transports. No value-bearing fields."""
from dataclasses import dataclass


class VaultError(Exception):
    def __init__(self, reason, detail=''):
        self.reason = reason
        # Service-private diagnostics (provider stderr with token-shaped text removed, or the shape of an answer
        # that could not be read). Never part of a client reply: str() is still the reason word only.
        self.detail = detail
        super().__init__(reason)


@dataclass(frozen=True)
class Item:
    provider: str      # "pass" or "op"
    vault_id: str
    item_id: str
    title: str

    @property
    def identity(self):
        return (self.provider, self.vault_id, self.item_id)
