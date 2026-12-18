"""Display format for tiers projected from installed door definitions."""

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
