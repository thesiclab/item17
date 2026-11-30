"""The login-adapter interface: the base class a site package's adapter services build on.

An adapter route (common/registry.py Adapter) names its verbs and its argument check; the service behind it logs in itself
with a credential from $CREDENTIALS_DIRECTORY, keeps its own session in memory, and exposes only those fixed verbs.
Jobs never see the login or the session. `examples/site-package/` holds a sample (a monitoring API with a token).

The Registry below answers 501 for the site's stub adapters (Adapter kind "stub": named in a manifest's `adapters`
list, not built yet).
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field


@dataclass
class Result:
    status: int
    body: dict = field(default_factory=dict)


class LoginAdapter(abc.ABC):
    """One upstream that needs a login. Implementations hold their session in memory only."""

    route: str = ""
    verbs: tuple[str, ...] = ()

    @abc.abstractmethod
    def login(self) -> None:
        """Log in with the adapter's own credential (from $CREDENTIALS_DIRECTORY)."""

    @abc.abstractmethod
    def session_valid(self) -> bool:
        """True while the held session can be used; the adapter re-logs in when False."""

    @abc.abstractmethod
    def call(self, verb: str, args: dict, caller_class: str) -> Result:
        """Run one fixed verb. `args` were validated by the gate; `caller_class` is the token's class
        (from jwt.sub) for logging and per-class verb lists."""


class StubAdapter(LoginAdapter):
    def __init__(self, route: str, verbs: tuple[str, ...] = ()):
        self.route = route
        self.verbs = verbs

    def login(self) -> None:
        raise NotImplementedError(f"{self.route}: login adapter not built in the core")

    def session_valid(self) -> bool:
        return False

    def call(self, verb: str, args: dict, caller_class: str) -> Result:
        return Result(501, {"error": f"{self.route}/{verb}: not implemented in the core", "hop": "adapter"})


def stub_routes() -> tuple[str, ...]:
    """The site's stub adapters (common/registry.py), answered 501 here."""
    from common import registry
    return registry.stub_adapters()


class Registry:
    def __init__(self, adapters: dict[str, LoginAdapter] | None = None):
        self.adapters = adapters if adapters is not None else {r: StubAdapter(r) for r in stub_routes()}

    def dispatch(self, route: str, verb: str, args: dict, caller_class: str) -> Result:
        a = self.adapters.get(route)
        if a is None:
            return Result(404, {"error": f"unknown adapter route {route}", "hop": "adapter"})
        if not isinstance(args, dict):
            return Result(400, {"error": "args must be an object", "hop": "adapter"})
        return a.call(verb, args, caller_class)
