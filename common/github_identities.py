"""GitHub access grants (no credentials), shared by the mint, Gate and gateway."""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from dataclasses import dataclass

from common import paths

SCOPE = "github"
CLASSIC_CREDENTIAL = "github-classic"
MACHINE_CREDENTIAL = "github-machine"
SESSION_CLASS_PREFIX = "github-user-"
SESSION_UNIT = "github-session"

_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_CLASS = re.compile(r"[a-z][a-z0-9-]{1,30}[a-z0-9]")
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.\\-]*(?:@[A-Za-z0-9_.\\-]+)?\.service")
_LOGIN = re.compile(r"(?=.{1,39}\Z)[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*")
_REPOSITORY = re.compile(r"[A-Za-z0-9._-]{1,100}")

# Leave 4096 encoded bytes for the JWT header, signature and all non-grant claims.
# Minting checks the actual token too, including site-specific issuer/audience values.
_GRANT_JSON_BUDGET = (16 * 1024 - 4096) * 3 // 4


class IdentityError(ValueError):
    pass


@dataclass(frozen=True)
class UnitGrant:
    unit: str
    user: str
    tctx: dict[str, list[str]]


@dataclass(frozen=True)
class Machine:
    owner: str
    login: str
    users: tuple[str, ...]


@dataclass(frozen=True)
class Identities:
    users: dict[str, str]
    units: dict[str, UnitGrant]
    machine: Machine | None = None
    review_guard: tuple[str, ...] = ()

    @property
    def guarded_owners(self) -> tuple[str, ...]:
        """The machine's owner is guarded even if absent from the standalone review guard."""
        owners = set(self.review_guard)
        if self.machine:
            owners.add(self.machine.owner)
        return tuple(sorted(owners))

    @property
    def git_users(self) -> tuple[str, ...]:
        return tuple(sorted(set(self.users) | {g.user for g in self.units.values() if "git" in g.tctx["lanes"]}))


def session_class(user: str) -> str:
    return SESSION_CLASS_PREFIX + user


def valid_repo(repo: str) -> bool:
    owner, _, name = repo.partition("/")
    return bool(_LOGIN.fullmatch(owner) and _REPOSITORY.fullmatch(name) and name not in {".", ".."})


def _account(value) -> bool:
    return isinstance(value, str) and value != "root" and bool(_USER.fullmatch(value))


def _table(value, keys: set[str], where: str) -> dict:
    if not isinstance(value, dict) or value.keys() - keys:
        raise IdentityError(f"{where}: expected a table with keys from {', '.join(sorted(keys))}")
    return value


def _entries(value, valid, where: str) -> list[str]:
    if (not isinstance(value, list) or not value
            or not all(isinstance(entry, str) and valid(entry) for entry in value)
            or len({entry.lower() for entry in value}) != len(value)):
        raise IdentityError(f"{where}: expected a nonempty list of distinct valid entries")
    return list(value)


_PARAMETERS = {
    "lanes": {"git", "api", "graphql"}.__contains__,
    "repos": valid_repo,
    "orgs": _LOGIN.fullmatch,
    "authors": _LOGIN.fullmatch,
    "calls": {"release"}.__contains__,
}


def parse(raw: dict) -> Identities:
    _table(raw, {"users", "units", "machine", "review_guard"}, "GitHub identities")
    users, units = raw.get("users", {}), raw.get("units", {})
    if not isinstance(users, dict) or not isinstance(units, dict):
        raise IdentityError("GitHub identities: users and units must be tables")
    for user, profile in users.items():
        if not _account(user) or profile not in ("operator", "crew"):
            raise IdentityError("GitHub identities.users: expected non-root account names with operator or crew profiles")

    grants = {}
    claimed_units = set()
    for cls, row in units.items():
        if not isinstance(cls, str) or not _CLASS.fullmatch(cls) or cls.startswith(SESSION_CLASS_PREFIX):
            raise IdentityError(f"GitHub identities.units: invalid or reserved class name {cls!r}")
        where = f"GitHub identities.units.{cls}"
        _table(row, {"unit", "user", *_PARAMETERS}, where)
        unit, user = row.get("unit"), row.get("user")
        if (not isinstance(unit, str) or len(unit) > 134 or not _SERVICE.fullmatch(unit)
                or unit in claimed_units):
            raise IdentityError(f"{where}.unit: expected a distinct service unit name")
        if not _account(user) or user in users:
            raise IdentityError(f"{where}.user: expected a non-root account not listed in [users]")
        tctx = {key: _entries(row.get(key), validate, f"{where}.{key}")
                for key, validate in _PARAMETERS.items() if key == "lanes" or key in row}
        lanes = set(tctx["lanes"])
        expected = set()
        if lanes & {"api", "git"}:
            expected.add("repos")
        if "graphql" in lanes:
            expected.update(("orgs", "authors"))
        if tctx.keys() - {"lanes", "calls"} != expected:
            raise IdentityError(f"{where}: git/api require repos; graphql requires both orgs and authors")
        if "calls" in tctx and (lanes != {"api"} or len(tctx["repos"]) != 1):
            raise IdentityError(f"{where}.calls: release reads require one repository and only the api lane")
        if len(json.dumps({SCOPE: tctx}, separators=(",", ":")).encode("ascii")) > _GRANT_JSON_BUDGET:
            raise IdentityError(f"{where}: GitHub grant exceeds token size budget")
        claimed_units.add(unit)
        grants[cls] = UnitGrant(unit, user, tctx)

    machine = None
    if "machine" in raw:
        where = "GitHub identities.machine"
        row = _table(raw["machine"], {"owner", "login", "users"}, where)
        owner, login = row.get("owner"), row.get("login")
        if not isinstance(owner, str) or not _LOGIN.fullmatch(owner):
            raise IdentityError(f"{where}.owner: expected a GitHub organization name")
        if not isinstance(login, str) or not _LOGIN.fullmatch(login) or login.lower() == owner.lower():
            raise IdentityError(f"{where}.login: expected a different GitHub account name from owner")
        members = _entries(row.get("users"), lambda user: users.get(user) == "operator", f"{where}.users")
        machine = Machine(owner.lower(), login, tuple(sorted(members)))

    review_guard = ()
    if "review_guard" in raw:
        where = "GitHub identities.review_guard"
        row = _table(raw["review_guard"], {"owners"}, where)
        owners = _entries(row.get("owners"), _LOGIN.fullmatch, f"{where}.owners")
        review_guard = tuple(sorted(owner.lower() for owner in owners))
    return Identities(dict(users), grants, machine, review_guard)


def load(path: str | os.PathLike | None = None, *, owner: int = 0) -> Identities | None:
    """A missing file disables GitHub; an unsafe or invalid file is an error."""
    if path is None:
        path = paths.GITHUB_IDENTITIES
    if not path:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise IdentityError(f"{path}: cannot open GitHub identities ({exc.strerror})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
            raise IdentityError("expected a regular file owned by the system administrator and not group or world writable")
        with open(fd, "rb", closefd=False) as stream:
            return parse(tomllib.load(stream))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise IdentityError(f"{path}: cannot read GitHub identities as TOML") from None
    except IdentityError as exc:
        raise IdentityError(f"{path}: {exc}") from None
    finally:
        os.close(fd)
