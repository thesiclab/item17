"""migrate/<class>.toml: what `item17 migrate <class>` moves. Validated strictly.

    schema = 1
    class = "scores"

    [old]
    kind = "user-timer"                      # user-timer | system-unit | cron
    units = ["scores.service", "scores.timer"]   # user-timer, system-unit: the old units (timers are disabled at cutover)
    cron = "*/5 * * * * /home/operator/jobs/scores/run"   # cron: the exact crontab line of the operator (commented out)
    log_unit = "scores.service"             # the old unit whose journal holds the runs to compare with (default: the
                                            # first .service in units; cron: none, the TEST is judged by its exit code)

    [[state]]                                # copied once before the TEST, owner the job user
    from = "the operator's job tree/scores/state"             # "~" is the operator's home
    to = "/var/lib/scores/state"             # must be under /var/lib/<class>/

    [windows]
    refuse = ["06:55-07:10"]                 # local HH:MM-HH:MM in which the move is refused (the job's own run time)

    [test]
    compare = "scores"                       # a compare rule of the site package; "" = exit code only
    timeout_sec = 600
    use_main_unit = false                    # a class without helpers.test: migrate refuses unless this is true, and
                                             # then the TEST is one run of the class's PRODUCTION unit with its full
                                             # scope while the old job is still live (it can post twice)
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field

from common import config

UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,128}\.(service|timer|path|socket)$")
CLASS_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
WINDOW_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$")
KINDS = ("user-timer", "system-unit", "cron")
TOP = {"schema", "class", "old", "state", "windows", "test"}
OLD = {"kind", "units", "cron", "log_unit"}


class RecordError(Exception):
    pass


@dataclass
class Record:
    job_class: str
    kind: str
    units: list[str]
    cron: str
    log_unit: str
    state: list[tuple[str, str]] = field(default_factory=list)
    refuse: list[str] = field(default_factory=list)
    compare: str = ""
    timeout_sec: int = 600
    use_main_unit: bool = False

    @property
    def timers(self) -> list[str]:
        return [u for u in self.units if u.endswith((".timer", ".path"))]

    @property
    def services(self) -> list[str]:
        return [u for u in self.units if u.endswith(".service")]


def _abs(p: str, home: str, where: str) -> str:
    if p.startswith("~/") or p == "~":
        p = home.rstrip("/") + p[1:]
    if not p.startswith("/") or ".." in p.split("/") or not re.fullmatch(r"/[A-Za-z0-9._/@+-]*", p):
        raise RecordError(f"{where}: {p!r} must be an absolute plain path")
    return p.rstrip("/") or "/"


def parse(doc: dict, source: str = "migrate.toml", s: "config.Site | None" = None) -> Record:
    s = s or config.site()

    def bad(why):
        raise RecordError(f"{source}: {why}")

    unknown = set(doc) - TOP
    if unknown:
        bad(f"unknown keys {sorted(unknown)}")
    if doc.get("schema") != 1:
        bad("schema must be 1")
    cls = doc.get("class")
    if not isinstance(cls, str) or not CLASS_RE.fullmatch(cls):
        bad("class must be a class name")
    old = doc.get("old")
    if not isinstance(old, dict):
        bad("[old] is required")
    if set(old) - OLD:
        bad(f"[old] unknown keys {sorted(set(old) - OLD)}")
    kind = old.get("kind")
    if kind not in KINDS:
        bad(f"[old] kind must be one of {KINDS}")
    units = old.get("units", [])
    if not isinstance(units, list) or not all(isinstance(u, str) and UNIT_RE.fullmatch(u) for u in units):
        bad("[old] units must be unit names")
    cron = old.get("cron", "")
    if kind == "cron":
        if not isinstance(cron, str) or not cron.strip() or "\n" in cron or len(cron) > 500:
            bad("[old] cron must be the exact crontab line (one line)")
        if units:
            bad("[old] units is for user-timer and system-unit; a cron job has none")
    else:
        if cron:
            bad("[old] cron is only for kind = \"cron\"")
        if not units:
            bad("[old] units is required for this kind")
    log_unit = old.get("log_unit") or next((u for u in units if u.endswith(".service")), "")
    if log_unit and not UNIT_RE.fullmatch(log_unit):
        bad("[old] log_unit must be a unit name")
    state = []
    for i, st in enumerate(doc.get("state", [])):
        if not isinstance(st, dict) or set(st) != {"from", "to"}:
            bad(f"[[state]] {i}: needs exactly from and to")
        frm = _abs(st["from"], s.operator_home, f"{source} [[state]] {i} from")
        to = _abs(st["to"], s.operator_home, f"{source} [[state]] {i} to")
        if not to.startswith(f"/var/lib/{cls}/"):
            bad(f"[[state]] {i}: to must be under /var/lib/{cls}/")
        state.append((frm, to))
    win = doc.get("windows", {})
    if set(win) - {"refuse"}:
        bad("[windows] takes only refuse")
    refuse = win.get("refuse", [])
    if not isinstance(refuse, list) or not all(isinstance(w, str) and WINDOW_RE.fullmatch(w) for w in refuse):
        bad("[windows] refuse must be HH:MM-HH:MM strings")
    test = doc.get("test", {})
    if set(test) - {"compare", "timeout_sec", "use_main_unit"}:
        bad("[test] takes compare, timeout_sec and use_main_unit")
    compare = test.get("compare", cls if kind != "cron" else "")
    if not isinstance(compare, str) or (compare and not CLASS_RE.fullmatch(compare)):
        bad("[test] compare must be a rule name or \"\"")
    timeout = test.get("timeout_sec", 600)
    if not isinstance(timeout, int) or not 30 <= timeout <= 86400:
        bad("[test] timeout_sec must be 30..86400")
    use_main = test.get("use_main_unit", False)
    if not isinstance(use_main, bool):
        bad("[test] use_main_unit must be true or false")
    return Record(cls, kind, list(units), cron, log_unit, state, list(refuse), compare, timeout, use_main)


def load(path: str, s: "config.Site | None" = None) -> Record:
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise RecordError(f"{path}: {e}") from None
    r = parse(doc, path, s)
    base = os.path.basename(path)
    if base not in ("migrate.toml", f"{r.job_class}.toml"):
        raise RecordError(f"{path}: file name must be migrate.toml or {r.job_class}.toml")
    return r
