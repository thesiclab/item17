"""The healer's decisions: pure functions over a snapshot of systemd, the ledger and the config.

Three repairs and nothing else:
  clear-report  reset-failed of a stale failed reporter <prefix>-notify-fail@<UNIT>.service once <UNIT> is healthy
  restart       reset-failed + start of a listed always-on unit that systemd gave up on (failed, 3 min)
  reload        daemon-reload when unit files changed on disk 10 min ago and systemd still runs the old ones
Everything else becomes ONE alert per problem (unit + invocation id), with systemd's facts only.
A one-shot unit is never started, whatever the config says: a restart needs Restart=always on the unit itself.
Never on the restart list, whatever the config says: agentgateway (the negative test stops it on purpose), the healer
itself, the failure reporters, every Sas Mode unit, and the site's own [heal] never patterns (heal/names.py).
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field

from heal import cases, names, state

REPORT_MIN_AGE = 300          # a reporter failed this long ago is never still running
HEALTHY_FOR = 120             # an always-on unit active this long counts as healthy
CLEAR_PER_DAY = 20
RESTART_MIN_FAILED = 180      # systemd's own Restart= had its chance
RESTART_GAP = 1800            # 1 restart per 30 min per unit
RESTARTS_PER_DAY = 3          # the 4th need is an alert and a hold
HOLD_QUIET = 86400            # a hold ends after 24 h with no failure seen
STILL_FAILED = 1800           # a failure not repaired is sent after 30 min (unless its report was lost: at once)
INACTIVE_FOR = 1800           # an enabled listed unit inactive this long is an alert, never a start
RELOAD_MIN_AGE = 600
RELOAD_EVERY = 21600
APT_QUIET = 600
STORM_MAX = 6
STORM_WINDOW = 3600
STORM_PAUSE = 21600
TEST_MAX = 3600               # a [test] table counts only while it expires within this many seconds


class ConfigError(Exception):
    pass


@dataclass
class Config:
    restart: tuple[str, ...]
    test_units: tuple[str, ...] = ()
    test: dict = field(default_factory=dict)   # active test overrides (empty outside an install TEST)

    def knob(self, name: str, default: int) -> int:
        v = self.test.get(name)
        return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= default else default

    @property
    def listed(self) -> tuple[str, ...]:
        return self.restart + self.test_units

    @property
    def test_id(self) -> str:
        """The install TEST's own id: ledger lines of an earlier TEST never count toward this one's limits."""
        v = self.test.get("id")
        return v if isinstance(v, str) else ""

    @property
    def ignore_install_lock(self) -> bool:
        return self.test.get("ignore_install_lock") is True


def check_unit_list(units, what: str) -> tuple[str, ...]:
    if not isinstance(units, list) or not all(isinstance(u, str) for u in units):
        raise ConfigError(f"{what} must be a list of unit names")
    n = names.get()
    for u in units:
        if not n.listed_re.fullmatch(u):
            raise ConfigError(f"{what}: not a plain {n.prefix}-*.service name: {u!r}")
        if n.never(u):
            raise ConfigError(f"{what}: {u} may never be restarted by the healer")
    if len(set(units)) != len(units):
        raise ConfigError(f"{what}: a unit is listed twice")
    return tuple(units)


def parse_config(text: str, now: float) -> Config:
    try:
        d = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"units.toml does not parse: {e}") from None
    extra = set(d) - {"restart", "test"}
    if extra:
        raise ConfigError(f"units.toml: unknown keys {sorted(extra)}")
    restart = check_unit_list(d.get("restart", []), "restart")
    t = d.get("test")
    if t is None:
        return Config(restart)
    if not isinstance(t, dict):
        raise ConfigError("[test] must be a table")
    allowed = {"expires", "id", "units", "report_min_age", "healthy_for", "min_failed", "restart_gap", "restarts_per_day", "reload_min_age", "reload_every",
               "apt_quiet", "ignore_install_lock"}
    if set(t) - allowed:
        raise ConfigError(f"[test]: unknown keys {sorted(set(t) - allowed)}")
    units = check_unit_list(t.get("units", []), "[test] units")
    if "id" in t and not (isinstance(t["id"], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", t["id"])):
        raise ConfigError("[test] id must be a short name")
    for u in units:
        if not u.startswith(f"{names.get().prefix}-heal-test"):
            raise ConfigError(f"[test] units must be {names.get().prefix}-heal-test*.service")
    exp = t.get("expires")
    if not isinstance(exp, int) or not now < exp <= now + TEST_MAX:
        return Config(restart)   # an expired or far-future test table is ignored: a leftover cannot loosen anything
    return Config(restart, units, dict(t))


def _js_globs(globs: tuple[str, ...]) -> str:
    """The site's [heal] never patterns as one JavaScript regex alternative ("(?!)" never matches)."""
    if not globs:
        return "(?!)"
    parts = ["".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in g) for g in globs]
    return "^(?:" + "|".join(parts) + ")$"


def render_polkit(units: tuple[str, ...], site=None) -> str:
    """The polkit rule: <prefix>-heal may start or reset-failed exactly the listed units,
    reset-failed reporters, and reload systemd; NO to every other action of that user; other users untouched.
    For a heal case (heal/cases.py) it may also reset-failed a unit in the brain's scope and start a one-shot
    job or export (a rerun the brain asked for); never a Sas Mode unit, never stop, disable, mask or any other verb."""
    n = names.get(site)
    for u in units:
        if not n.listed_re.fullmatch(u) or n.never(u):
            raise ConfigError(f"refusing to render a rule for {u!r}")
    lst = ", ".join(f'"{u}"' for u in units)
    p = re.escape(n.prefix)
    return "\n".join([
        f"// Written by the healer's installer from {n.config} (heal/policy.py render_polkit).",
        f"// The healer (user {n.user}, timer-driven, no input) may: start or reset-failed the listed always-on units,",
        f"// reset-failed a failure reporter {n.prefix}-notify-fail@<unit>.service, run daemon-reload, and for a heal case",
        "// (heal/cases.py) reset-failed a unit in scope or start a one-shot job or export. Nothing else.",
        "polkit.addRule(function(action, subject) {",
        f'    if (subject.user !== "{n.user}") {{',
        "        return undefined;",
        "    }",
        f"    var listed = [{lst}];",
        '    if (action.id === "org.freedesktop.systemd1.reload-daemon") {',
        "        return polkit.Result.YES;",
        "    }",
        '    if (action.id === "org.freedesktop.systemd1.manage-units") {',
        '        var unit = action.lookup("unit");',
        '        var verb = action.lookup("verb");',
        '        if ((verb === "start" || verb === "reset-failed") && listed.indexOf(unit) >= 0) {',
        "            return polkit.Result.YES;",
        "        }",
        '        if (verb === "reset-failed" && typeof unit === "string" &&',
        f"            /^{p}-notify-fail@[A-Za-z0-9][A-Za-z0-9:_.@-]{{0,200}}\\.(service|timer)\\.service$/.test(unit)) {{",
        "            return polkit.Result.YES;",
        "        }",
        f"        var scope = /{n.scope_re.pattern}/;",
        f"        var never = /{n.case_never_re.pattern}|{_js_globs(n.site_never)}/;",
        f"        var rerun = /{n.rerun_re.pattern}/;",
        '        if (typeof unit === "string" && !never.test(unit) &&',
        '            ((verb === "reset-failed" && scope.test(unit)) || (verb === "start" && rerun.test(unit)))) {',
        "            return polkit.Result.YES;",
        "        }",
        "    }",
        "    return polkit.Result.NO;",
        "});",
        "",
    ])


@dataclass
class Action:
    verb: str                      # clear-report | restart | reload | alert | hold | storm
    unit: str = ""
    key: str = ""                  # dedupe key of an alert
    fields: dict = field(default_factory=dict)


@dataclass
class Memory:
    """What the ledger and the state file say (heal/ledger.py builds it)."""
    alerted: set = field(default_factory=set)                 # alert keys already sent
    clears_24h: int = 0
    restarts: dict = field(default_factory=dict)              # unit -> list of restart times (24 h)
    repairs_1h: int = 0                                       # restarts + reloads in the last hour (not test)
    last_reload: float = 0.0
    holds: dict = field(default_factory=dict)                 # unit -> {"since": t, "last_failed": t}
    storm_until: float = 0.0


@dataclass
class Snapshot:
    now: float
    units: dict                    # name -> props (failed units, listed units, their targets, mint, gate, alert)
    failed: list
    reload: dict                   # name -> props of NeedDaemonReload=yes units
    reload_newest: float | None    # newest mtime among their files
    package_run: str = ""          # why G1 holds ("" = no package run)
    install_run: bool = False      # G2: the install lock is held
    case_after: int | None = None  # a failed unit in the brain's scope is a case after this long


def _age(now: float, t: float | None) -> float:
    return now - t if t is not None else 0.0


def alert_fields(unit: str, p: dict, action: str, apt: list, restarts: int | None = None) -> dict:
    f = {"unit": unit, "cause": state.classify(p, apt), "action": action}
    since = state.ts(p, "StateChangeTimestamp")
    if since is not None:
        f["since"] = int(since)
    try:
        f["exit_code"] = int(p.get("ExecMainStatus", ""))
    except ValueError:
        pass
    if restarts is not None:
        f["restarts"] = restarts
    else:
        try:
            f["restarts"] = int(p.get("NRestarts", ""))
        except ValueError:
            pass
    return f


def healthy(p: dict | None, after: float | None, now: float, healthy_for: int = HEALTHY_FOR) -> bool:
    """An always-on unit active for HEALTHY_FOR; a one-shot unit inactive with Result=success and last started
    after `after` (the reporter's failure)."""
    if not p or p.get("LoadState") != "loaded":
        return False
    if p.get("Restart") == "always":
        t = state.ts(p, "ActiveEnterTimestamp")
        return p.get("ActiveState") == "active" and t is not None and now - t >= healthy_for
    started = state.ts(p, "InactiveExitTimestamp") or state.ts(p, "ExecMainStartTimestamp")
    if p.get("ActiveState") == "active" and p.get("Type") not in ("oneshot",):
        return started is not None and after is not None and started > after
    return (p.get("ActiveState") == "inactive" and p.get("Result") == "success" and started is not None
            and after is not None and started > after)


def decide(s: Snapshot, mem: Memory, cfg: Config, apt: list) -> list[Action]:
    now, acts = s.now, []
    gated = bool(s.package_run) or (s.install_run and not cfg.ignore_install_lock)
    storm = mem.storm_until > now
    n = names.get()
    alert_p = s.units.get(n.alert_unit, {})
    alert_up = alert_p.get("ActiveState") == "active"
    min_failed = cfg.knob("min_failed", RESTART_MIN_FAILED)
    gap = cfg.knob("restart_gap", RESTART_GAP)
    per_day = cfg.knob("restarts_per_day", RESTARTS_PER_DAY)
    repairs = 0   # restarts and reloads decided in this scan (count toward the storm)
    clears = mem.clears_24h

    def alert(unit: str, p: dict, action: str, key: str, restarts: int | None = None) -> None:
        if key in mem.alerted:
            return
        mem.alerted.add(key)
        acts.append(Action("alert", unit, key, alert_fields(unit, p, action, apt, restarts)))

    for u in s.failed:
        p = s.units.get(u, {})
        inv = p.get("InvocationID", "") or str(int(state.ts(p, "StateChangeTimestamp") or 0))
        failed_for = _age(now, state.ts(p, "StateChangeTimestamp"))
        m = n.reporter_re.fullmatch(u)
        if m:
            target = m.group(1)
            tp = s.units.get(target)
            lost = p.get("ExecMainStatus") == "69"
            if healthy(tp, state.ts(p, "StateChangeTimestamp"), now, cfg.knob("healthy_for", HEALTHY_FOR)):
                if failed_for < cfg.knob("report_min_age", REPORT_MIN_AGE) or not alert_up or gated:
                    continue
                if clears >= CLEAR_PER_DAY:
                    alert(u, p, "clear-limit", f"clear-limit:{u}:{inv}")
                    continue
                clears += 1
                acts.append(Action("clear-report", u, fields={"target": target, "lost": lost,
                                                              "failed_at": state.ts(p, "StateChangeTimestamp")}))
            elif lost and tp is not None:
                # the original failure never reached the operator: send it now, with its cause (keyed on the target's run)
                tinv = tp.get("InvocationID", "") or inv
                alert(target, tp, "lost-report", f"alert:{target}:{tinv}")
            continue
        if p.get("LoadState") == "not-found":
            if failed_for >= STILL_FAILED:
                alert(u, p, "unit-gone", f"alert:{u}:{inv}")
            continue
        listed = u in cfg.listed
        if listed and p.get("Restart") == "always":
            hold = mem.holds.get(u)
            if hold:
                hold["last_failed"] = now
                continue
            if failed_for < min_failed:
                continue
            if p.get("NeedDaemonReload") == "yes":
                continue   # the reload below runs first; the next scan restarts on the new file
            if n.job_re.fullmatch(u):
                down = [d for d in (n.mint_unit, n.gate_unit)
                        if s.units.get(d, {}).get("ActiveState") != "active"]
                if down:
                    alert(u, p, "waiting-" + down[0].split(".")[0].split("-")[1], f"alert:{u}:{inv}")
                    continue
            times = [t for t in mem.restarts.get(u, []) if now - t < 86400]
            if len(times) >= per_day:
                acts.append(Action("hold", u))
                alert(u, p, "holding", f"alert:{u}:{inv}", restarts=len(times))
                continue
            if times and now - max(times) < gap:
                continue
            if gated or storm:
                continue
            if mem.repairs_1h + repairs >= STORM_MAX:
                acts.append(Action("storm"))
                storm = True
                continue
            repairs += 1
            acts.append(Action("restart", u, fields={"n": len(times) + 1}))
            continue
        # not repairable: a one-shot job, an unlisted unit, or a listed unit without Restart=always (with the brain
        # installed, one in its scope goes to it after a minute instead of to the operator after 30)
        wait = s.case_after if s.case_after is not None and cases.in_scope(u) else STILL_FAILED
        if failed_for >= wait:
            action = "none-one-shot" if p.get("Type") == "oneshot" or p.get("Restart") in ("no", "") else "not-listed"
            alert(u, p, action, f"alert:{u}:{inv}")

    # listed always-on units stopped (not failed): never started; 30 min inactive and enabled is an alert
    for u in cfg.listed:
        p = s.units.get(u)
        if not p or u in s.failed:
            continue
        if (p.get("ActiveState") == "inactive" and p.get("UnitFileState") == "enabled"
                and _age(now, state.ts(p, "InactiveEnterTimestamp")) >= INACTIVE_FOR):
            alert(u, p, "inactive", f"inactive:{u}:{p.get('InactiveEnterTimestamp', '')}")

    # reload
    if s.reload and not gated and not storm:
        min_age = cfg.knob("reload_min_age", RELOAD_MIN_AGE)
        every = cfg.knob("reload_every", RELOAD_EVERY)
        newest = s.reload_newest
        if (newest is not None and now - newest >= min_age and now - mem.last_reload >= every):
            if mem.repairs_1h + repairs >= STORM_MAX:
                acts.append(Action("storm"))
            else:
                acts.append(Action("reload", "systemd", fields={"units": sorted(s.reload)[:20]}))
    return acts
