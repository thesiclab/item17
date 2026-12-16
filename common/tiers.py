"""The tier list (docs/approve.md): one file that says which level each action has.

`/etc/<prefix>/approve/tiers.json`, owner root, mode 0644, canonical JSON (common/approve_canon.py). Only the root
executor writes it: after a verified touch to loosen a row, or at once to tighten one. Every door and the session
hook read it. This module is the file format and the pure edits; it decides nothing about a live action. The
decision (`decide`, which rows apply, whether the window is open) is common/tiers_decide.py.

Shape:
    {"v": 1, "rows": [<row>, ...]}            rows sorted by id, ids unique
    row = {"id", "area", "action", "what", "tier", "fixed", "set_by", "count_14d", "history"}
      tier      free | window | touch
      fixed     true for the rows that make up the approval system itself: they stay Touch
                and can never be loosened, or one bad touch could switch off every later touch
      set_by    operator | agent-pick | agent-pick-operator-pattern | answers (the seed) | touch:<label> | master |
                tighten:<who>  (the last change)
      count_14d int or null (from the catalog; shown on the page)
      history   at most HISTORY_MAX entries {"at", "from", "to", "by", "record_sha256"} (record_sha256 null for a
                free tightening)

Standard library only.
"""

from __future__ import annotations

import os
import re
import stat

from common import approve_canon as canon

VERSION = 1
TIERS = ("free", "window", "touch")          # loosest first
ROW_KEYS = frozenset(("id", "area", "action", "what", "tier", "fixed", "set_by", "count_14d", "history"))
HISTORY_KEYS = frozenset(("at", "from", "to", "by", "record_sha256"))
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SET_BY_RE = re.compile(r"^(operator|agent-pick|agent-pick-operator-pattern|answers|master|touch:[a-z0-9-]{1,32}|"
                       r"tighten:[a-z0-9-]{1,32})$")
TEXT_MAX = 600
HISTORY_MAX = 20                 # 256 rows x 20 entries stays well under FILE_MAX
FILE_MAX = 1024 * 1024
ROWS_MAX = 2000


class TierError(Exception):
    """reason: one of bad_shape, fixed_row, not_loosening, tier_moved, unknown_row, no_change."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def rank(t: str) -> int:
    return TIERS.index(t)


def is_loosen(frm: str, to: str) -> bool:
    return rank(to) < rank(frm)


def _int_or_null(x) -> bool:
    return x is None or (isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2 ** 40)


def _text(x) -> bool:
    return isinstance(x, str) and len(x) <= TEXT_MAX and x.isprintable()


def check(doc) -> dict:
    """The whole file, strictly. Returns the doc; raises TierError(bad_shape)."""
    bad = TierError("bad_shape", "tiers.json")
    if not isinstance(doc, dict) or set(doc) != {"v", "rows"} or doc["v"] != VERSION or \
            isinstance(doc["v"], bool) or not isinstance(doc["rows"], list) or len(doc["rows"]) > ROWS_MAX:
        raise bad
    ids = []
    for r in doc["rows"]:
        if not isinstance(r, dict) or set(r) != ROW_KEYS:
            raise TierError("bad_shape", "row keys")
        if not isinstance(r["id"], str) or not ID_RE.fullmatch(r["id"]):
            raise TierError("bad_shape", "row id")
        if r["tier"] not in TIERS or not isinstance(r["fixed"], bool):
            raise TierError("bad_shape", f"row {r['id']}: tier or fixed")
        if r["fixed"] and r["tier"] != "touch":
            raise TierError("bad_shape", f"row {r['id']}: a fixed row is Touch")
        if not all(_text(r[k]) for k in ("area", "action", "what")):
            raise TierError("bad_shape", f"row {r['id']}: text")
        if not isinstance(r["set_by"], str) or not SET_BY_RE.fullmatch(r["set_by"]):
            raise TierError("bad_shape", f"row {r['id']}: set_by")
        if not _int_or_null(r["count_14d"]):
            raise TierError("bad_shape", f"row {r['id']}: count_14d")
        h = r["history"]
        if not isinstance(h, list) or len(h) > HISTORY_MAX:
            raise TierError("bad_shape", f"row {r['id']}: history")
        for e in h:
            if not isinstance(e, dict) or set(e) != HISTORY_KEYS or e["from"] not in TIERS or \
                    e["to"] not in TIERS or not isinstance(e["at"], int) or isinstance(e["at"], bool) or \
                    not isinstance(e["by"], str) or not SET_BY_RE.fullmatch(e["by"]) or \
                    not (e["record_sha256"] is None or (isinstance(e["record_sha256"], str) and
                                                        canon.HEX64_RE.fullmatch(e["record_sha256"]))):
                raise TierError("bad_shape", f"row {r['id']}: history entry")
        ids.append(r["id"])
    if ids != sorted(ids) or len(set(ids)) != len(ids):
        raise TierError("bad_shape", "rows must be sorted by id, ids unique")
    return doc


def parse(b: bytes) -> dict:
    """Canonical bytes only (a hand edit that is not canonical is refused, like every approval state file)."""
    try:
        doc = canon.parse_canonical(bytes(b))
    except canon.CanonError:
        raise TierError("bad_shape", "tiers.json is not canonical JSON") from None
    return check(doc)


def dumps(doc: dict) -> bytes:
    """The bytes every writer stores; never more than a reader accepts (FILE_MAX)."""
    data = canon.canonical(check(doc))
    if len(data) > FILE_MAX:
        raise TierError("bad_shape", f"tiers.json would pass {FILE_MAX} bytes")
    return data


def read(path: str, owner_uid: int = 0) -> dict:
    """A checked file (no link followed, regular, one link, owner `owner_uid`, no group or other write, size cap)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as e:
        raise TierError("bad_shape", f"tiers.json unreadable ({type(e).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner_uid or st.st_mode & 0o022 or \
                st.st_size > FILE_MAX:
            raise TierError("bad_shape", "tiers.json owner, mode, links or size")
        data = b""
        while len(data) <= FILE_MAX:
            c = os.read(fd, 65536)
            if not c:
                break
            data += c
    finally:
        os.close(fd)
    if len(data) > FILE_MAX:
        raise TierError("bad_shape", "tiers.json size")
    return parse(data)


def row(doc: dict, row_id: str) -> dict | None:
    for r in doc["rows"]:
        if r["id"] == row_id:
            return r
    return None


def change(doc: dict, row_id: str, to: str, *, by: str, record_sha256: str | None, now: int,
           expect_from: str | None = None) -> tuple[dict, dict]:
    """A new doc with one row moved to `to`, and the history entry. Pure: the caller writes it.
    Loosening needs a record hash (the verified touch); tightening must not carry one. A fixed row never loosens.
    expect_from: the tier the request saw (tier_moved when the row moved since)."""
    if to not in TIERS:
        raise TierError("bad_shape", "tier")
    if not isinstance(by, str) or not SET_BY_RE.fullmatch(by):
        raise TierError("bad_shape", "by")
    check(doc)
    out = canon.parse(canon.canonical(doc))        # a deep copy through the one canonical form
    r = row(out, row_id)
    if r is None:
        raise TierError("unknown_row", row_id)
    frm = r["tier"]
    if expect_from is not None and expect_from != frm:
        raise TierError("tier_moved", f"{row_id} is {frm} now, not {expect_from}")
    if frm == to:
        raise TierError("no_change", f"{row_id} is {to} already")
    loosen = is_loosen(frm, to)
    if loosen:
        if r["fixed"]:
            raise TierError("fixed_row", f"{row_id} is part of the approval system and stays Touch")
        if record_sha256 is None or not canon.HEX64_RE.fullmatch(record_sha256) or by.startswith("tighten:"):
            raise TierError("not_loosening", "loosening needs a verified touch")
    elif record_sha256 is not None or not by.startswith("tighten:"):
        raise TierError("bad_shape", "a tightening is free and carries no record")
    entry = {"at": int(now), "from": frm, "to": to, "by": by, "record_sha256": record_sha256}
    r["tier"] = to
    r["set_by"] = by
    r["history"] = (r["history"] + [entry])[-HISTORY_MAX:]
    if len(canon.canonical(out)) > FILE_MAX:
        raise TierError("bad_shape", "the tier list would pass its size limit")
    return check(out), entry


def add_rows(doc: dict, rows: list, *, now: int) -> dict:
    """A new doc with `rows` (full shape) added, untouched: `fixed` must be literally false and `history`
    literally empty (the input carries the plain editable row, it is not normalized away): `fixed: true`
    refuses `fixed_row`, anything else malformed refuses `bad_shape`. Also refuses `bad_shape` for a row that
    fails `check` and `no_change` for an id that exists (in `doc` or twice in `rows`), so a caller bug never
    re-levels a row the operator already placed; an existing row is never edited and `set_by` stays the input row's own
    label (callers drop existing ids first)."""
    if not isinstance(now, int) or isinstance(now, bool):
        raise TierError("bad_shape", "now")
    if not isinstance(rows, list):
        raise TierError("bad_shape", "rows")
    check(doc)
    out = canon.parse(canon.canonical(doc))        # a deep copy through the one canonical form
    have = {r["id"] for r in out["rows"]}
    new = []
    for r in rows:
        if not isinstance(r, dict) or set(r) != ROW_KEYS:
            raise TierError("bad_shape", "row keys")
        if r["fixed"] is True:
            raise TierError("fixed_row", f"{r['id']!r}: a new row is never part of the approval system")
        if r["fixed"] is not False or r["history"] != []:
            raise TierError("bad_shape", f"{r['id']!r}: fixed must be false and history empty")
        rr = dict(r)
        rr["history"] = []                         # a fresh empty list: the doc never aliases caller input
        check({"v": VERSION, "rows": [rr]})        # the one row validator, on this row alone
        if rr["id"] in have:
            raise TierError("no_change", f"{rr['id']} exists already")
        have.add(rr["id"])
        new.append(rr)
    if not new:
        return out
    out["rows"] = sorted(out["rows"] + new, key=lambda x: x["id"])
    if len(out["rows"]) > ROWS_MAX:
        raise TierError("bad_shape", "too many rows")
    if len(canon.canonical(out)) > FILE_MAX:
        raise TierError("bad_shape", "the tier list would pass its size limit")
    return check(out)


def remove_rows(doc: dict, ids: list) -> dict:
    """A new doc without the rows `ids` (a door's own rows, when the door is removed). An id that is not there is
    skipped; a fixed row is never removed (`fixed_row`)."""
    check(doc)
    drop = set(ids)
    for r in doc["rows"]:
        if r["id"] in drop and r["fixed"]:
            raise TierError("fixed_row", f"{r['id']!r} is part of the approval system")
    out = canon.parse(canon.canonical(doc))
    out["rows"] = [r for r in out["rows"] if r["id"] not in drop]
    return check(out)


# ------------------------------------------------------------------ the seed (the catalog and the answers file)


CATALOG_KEYS = frozenset(("id", "area", "action", "what", "tier", "set_by"))


def _catalog_row(c: dict, fixed: bool, set_by: str | None = None) -> dict:
    if not isinstance(c, dict) or not CATALOG_KEYS <= set(c):
        raise TierError("bad_shape", "catalog row keys")
    tier = c["tier"]
    if fixed and tier != "touch":
        raise TierError("bad_shape", f"catalog row {c.get('id')}: a fixed row must be Touch in the catalog")
    return {"id": c["id"], "area": str(c["area"])[:TEXT_MAX], "action": str(c["action"])[:TEXT_MAX],
            "what": str(c["what"])[:TEXT_MAX], "tier": tier, "fixed": fixed, "set_by": set_by or c["set_by"],
            "count_14d": c.get("count_14d"), "history": []}


ANSWERS_KEYS = frozenset(("v", "note", "fixed", "add", "split", "set"))
SITE_ANSWER_KEYS = ANSWERS_KEYS - {"v", "note"}


def _check_answers(answers: dict) -> None:
    if not isinstance(answers, dict) or set(answers) != ANSWERS_KEYS or answers["v"] != 1 or \
            not all(isinstance(answers[k], list) for k in SITE_ANSWER_KEYS) or \
            not all(isinstance(i, str) for i in answers["fixed"]):
        raise TierError("bad_shape", "catalog or answers")


def with_site_answers(answers: dict, overrides: dict) -> dict:
    """Add site choices without removing the framework's fixed Touch rows."""
    _check_answers(answers)
    if set(overrides) - SITE_ANSWER_KEYS:
        raise TierError("bad_shape", "tiers.answers accepts only fixed, add, split and set")
    if any(not isinstance(v, list) for v in overrides.values()):
        raise TierError("bad_shape", "tiers.answers entries must be lists")
    return {**answers, **{k: answers[k] + v for k, v in overrides.items()}}


def seed(catalog: list, answers: dict) -> dict:
    """Build tiers.json from framework rows and answers, including any site choices:
      fixed: [ids]                       rows that stay Touch for good (the approval system's own actions)
      add:   [rows with id, area, action, what and tier]   new rows
      split: [{"from": id, "into": [rows]}]   one non-fixed row becomes several
      set:   [{"id", "tier"}]            a tier set by an answer (set_by "answers")
    Every id named must exist (or, for add, must not); the result is checked like the installed file."""
    if not isinstance(catalog, list):
        raise TierError("bad_shape", "catalog or answers")
    _check_answers(answers)
    fixed = set(answers["fixed"])
    by_id: dict[str, dict] = {}
    for c in catalog:
        if not isinstance(c, dict) or not isinstance(c.get("id"), str) or c["id"] in by_id:
            raise TierError("bad_shape", "catalog ids")
        by_id[c["id"]] = dict(c)
    for sp in answers["split"]:
        if not isinstance(sp, dict) or set(sp) != {"from", "into"} or not isinstance(sp["from"], str) or \
                sp["from"] not in by_id or sp["from"] in fixed or not isinstance(sp["into"], list):
            raise TierError("bad_shape", "split must name a non-fixed catalog row and a list of replacement rows")
        del by_id[sp["from"]]
        for n in sp["into"]:
            if not isinstance(n, dict) or not isinstance(n.get("id"), str) or n["id"] in by_id:
                raise TierError("bad_shape", "split must supply rows with new ids")
            by_id[n["id"]] = dict(n, set_by="answers")
    for n in answers["add"]:
        if not isinstance(n, dict) or not isinstance(n.get("id"), str) or n["id"] in by_id:
            raise TierError("bad_shape", "add must supply rows with new ids")
        by_id[n["id"]] = dict(n, set_by="answers")
    for st in answers["set"]:
        if not isinstance(st, dict) or set(st) != {"id", "tier"} or not isinstance(st["id"], str) or \
                st["id"] not in by_id or st["tier"] not in TIERS:
            raise TierError("bad_shape", "set must name an existing row and a tier")
        by_id[st["id"]].update(tier=st["tier"], set_by="answers")
    unknown = fixed - set(by_id)
    if unknown:
        raise TierError("bad_shape", f"fixed rows not in the list: {sorted(unknown)}")
    rows = [_catalog_row(by_id[i], i in fixed) for i in sorted(by_id)]
    return check({"v": VERSION, "rows": rows})


def counts(doc: dict) -> dict:
    out = {t: 0 for t in TIERS}
    for r in doc["rows"]:
        out[r["tier"]] += 1
    return out
