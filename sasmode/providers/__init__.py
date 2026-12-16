# SPDX-License-Identifier: Apache-2.0
"""Sas vault providers. A session accepts only configured vault IDs."""
from pathlib import Path

from common import config, paths
from sasmode.providers.op_cli import OpCLI
from sasmode.providers.pass_cli import PassCLI
from sasmode.providers.runtime import CleanupFailure, Item, ProviderFailure, text_ok
from sasmode.read_wire import VALUE_LIMIT

__all__ = ["CleanupFailure", "Item", "ProviderFailure", "VALUE_LIMIT", "configured", "text_ok"]


def configured():
    site = config.site()
    name = site.v("sas", "vault_provider")
    if not name:
        return None
    implementation, executable_key = {"pass": (PassCLI, "pass_cli"), "op": (OpCLI, "op")}[name]
    refs = site.v("vault", "vaults")
    vault_ids = (refs[alias].split(":", 1)[1] for alias in site.v("sas", "vaults"))
    return implementation(vault_ids, Path(paths.SAS_RUN_DIR, "provider"), executable=site.v("vault", executable_key),
                          sha256=site.v("sas", "provider_sha256"))
