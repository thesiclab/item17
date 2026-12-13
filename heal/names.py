"""The healer's names for the current site (common/config.py): paths, users and the unit patterns of its scope.

Computed when asked for, never at import (the site config can change between tests). Every pattern is built from the
site prefix; [heal] never adds the site's own never-touch patterns, [heal] scope the site's own unit prefixes.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass

from common import config

AGENT_CLASS = "heal-agent"
AGENT_USER = "job-" + AGENT_CLASS
UNIT_CHARS = r"[A-Za-z0-9][A-Za-z0-9:_.@-]{0,200}"
REPO_RE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")


@dataclass(frozen=True)
class Names:
    prefix: str
    config: str               # /etc/<prefix>/heal/units.toml
    lock: str
    ledger: str
    state: str
    status: str               # /srv/pub/<prefix>-heal/status.json
    case_queue: str           # the heal agent's queue
    verdict_queue: str        # the healer's own queue (the agent's verdicts)
    cases_log: str
    install_lock: str
    user: str                 # <prefix>-heal
    alert_unit: str
    mint_unit: str
    gate_unit: str
    reporter_re: re.Pattern   # <prefix>-notify-fail@<unit>.service
    listed_re: re.Pattern     # what units.toml may list
    never_re: re.Pattern      # never restarted (agentgateway, the healer, reporters, Sas Mode)
    job_re: re.Pattern
    scope_re: re.Pattern      # a failure the heal agent looks at
    case_never_re: re.Pattern
    rerun_re: re.Pattern      # the only units the hands may start for a case
    site_never: tuple[str, ...]
    repos: tuple[str, ...]    # [heal] repos: where a "fixed" verdict's pull request may be

    @property
    def services(self) -> tuple[str, ...]:
        """The framework's long-running services: the restart list when [heal] restart is empty."""
        return tuple(f"{self.prefix}-{x}.service" for x in ("alert", "mint", "gate", "adapt", "fetch"))

    @property
    def framework(self) -> tuple[str, ...]:
        return (self.alert_unit, self.mint_unit, self.gate_unit)

    def site_excluded(self, unit: str) -> bool:
        """The site's [heal] never patterns: units the healer and its agent never touch."""
        return any(fnmatch.fnmatchcase(unit, g) for g in self.site_never)

    def never(self, unit: str) -> bool:
        """Never on the restart list: the built-in patterns and the site's [heal] never."""
        return bool(self.never_re.fullmatch(unit)) or self.site_excluded(unit)


_cache: dict[tuple, Names] = {}


def get(s: "config.Site | None" = None) -> Names:
    s = s or config.site()
    p = re.escape(s.prefix)
    scope = tuple(s.v("heal", "scope"))
    never = tuple(s.v("heal", "never"))
    repos = tuple(r for r in s.v("heal", "repos") if REPO_RE.fullmatch(r))
    key = (s.prefix, s.etc, s.operator, scope, never, repos, s.v("classes", "queue_names").get(AGENT_CLASS, AGENT_CLASS))
    if key in _cache:
        return _cache[key]
    heads = "|".join([p] + [re.escape(x) for x in scope])
    sas = rf"{p}-sas(?:-.*)?\.(?:service|timer)"
    n = Names(
        prefix=s.prefix,
        config=f"{s.etc}/heal/units.toml",
        lock=f"/var/lib/{s.prefix}-heal/.lock",
        ledger=f"/var/lib/{s.prefix}-heal/ledger.jsonl",
        state=f"/var/lib/{s.prefix}-heal/state.json",
        status=f"/srv/pub/{s.prefix}-heal/status.json",
        case_queue=f"/srv/queue/{key[-1]}",
        verdict_queue=f"/srv/queue/{s.prefix}-heal",
        cases_log=f"/srv/pub/{s.prefix}-heal/cases.jsonl",
        install_lock=f"/run/{s.prefix}-lock/install.lock",
        user=f"{s.prefix}-heal",
        alert_unit=f"{s.prefix}-alert.service",
        mint_unit=f"{s.prefix}-mint.service",
        gate_unit=f"{s.prefix}-gate.service",
        reporter_re=re.compile(rf"^{p}-notify-fail@({UNIT_CHARS}\.(?:service|timer))\.service$"),
        listed_re=re.compile(rf"^{p}-[a-z0-9][a-z0-9-]{{0,80}}\.service$"),
        never_re=re.compile(rf"^(?:{p}-agw\.service|{p}-heal(?:-daily)?\.service|{p}-notify-fail@.*|{sas})$"),
        job_re=re.compile(rf"^{p}-job-[a-z0-9-]+\.service$"),
        scope_re=re.compile(rf"^(?:{heads})-{UNIT_CHARS}\.service$"),
        case_never_re=re.compile(rf"^(?:{sas}|{p}-heal(?:-daily)?\.service|{p}-notify-fail@.*"
                                 rf"|{p}-job-{AGENT_CLASS}(?:-[a-z]+)?\.service|{p}-agw-negtest\.service)$"),
        rerun_re=re.compile(rf"^(?:{p}-(?:job|export)-[a-z0-9][a-z0-9-]{{0,80}}|{p}-heal-test-[a-z0-9-]{{1,40}})"
                            rf"\.service$"),
        site_never=never,
        repos=repos,
    )
    _cache[key] = n
    return n
