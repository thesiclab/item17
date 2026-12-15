"""i17-mint: per-run transaction tokens for systemd job units.

Socket 1, /run/i17-mint/mint.sock: the target of `LoadCredential=run-token:/run/i17-mint/mint.sock`.
systemd (the per-unit executor, uid 0) binds an abstract address "\\0<random>/unit/<unit>/<cred>",
connects, and reads until EOF. We answer with a JWT, or with nothing (and a log line) on refusal.

Rule, all must hold:
  1. SO_PEERCRED uid == 0                          (the address is wire data anyone can bind)
  2. the peer pid is pinned (SO_PEERPIDFD; pidfd_open only if allowed) and still alive after we
     read its cgroup                                (pid reuse)
  3. the service component of the pid's cgroup == the unit in the address   (root elsewhere)
  4. the unit belongs to an installed manifest or a GitHub unit grant  (unknown unit)
  5. neither this address nonce nor this executor pid has been served before (replay)
  6. the class's user exists, with the manifest's uid when it sets one

Socket 2, /run/i17-mint/refresh.sock: one JSON line in, one out.
  {"op": "refresh", "token": T}                                 -> {"token": T2}
  {"op": "narrow", "token": T, "scope": [...], "tctx": {...}, "ttl": N} -> {"token": T3}
  {"op": "issue"}                                               -> {"token": T}
  {"op": "issue-github"}                                        -> {"token": T}
The issue op is the operator's door pass (common/doors.py). The issue-github op gives a separate pass to a
configured GitHub user. Both passes last five minutes and cannot be refreshed. Run tokens can be refreshed only
by the uid that owns them and only if that uid and unit still belong to their class. A refresh carries the scope
and tctx installed now, not the old token's copy; a narrowed manifest token must still fit the current grant.
Tokens signed by the previous key (the JWKS holds the newest two) still refresh after a key rotation.
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import socket
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

<<<<<<< HEAD
from common import github_identities, tokens  # noqa: E402
=======
from common import config, tokens  # noqa: E402
>>>>>>> origin/dev
from common.log import Log  # noqa: E402
from common.peer import PeerError, PeerInspector, parse_systemd_address  # noqa: E402
from common import paths  # noqa: E402
from manifest.schema import ManifestError, ManifestIndex, resolve_private  # noqa: E402

CREDENTIAL_ID = "run-token"
SESSION_TTL = 300      # a door pass: the session asks for a fresh one per call, it is never refreshed


class Refused(Exception):
    pass


class ReplayCache:
    """Remembers served nonces and executor pids for `window` seconds (bounded)."""

    def __init__(self, window: int = 3600, limit: int = 100_000, clock: Callable[[], float] = time.time):
        self.window, self.limit, self.clock = window, limit, clock
        self._d: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def check_and_add(self, *keys: str) -> bool:
        now = self.clock()
        with self._lock:
            while self._d and (next(iter(self._d.values())) < now - self.window or len(self._d) > self.limit):
                self._d.popitem(last=False)
            if any(k in self._d for k in keys):
                return False
            for k in keys:
                self._d[k] = now
            return True


def systemctl_invocation_id(unit: str) -> str | None:
    """InvocationID of the unit's current activation, readable without privilege over D-Bus.
    ASSUMPTION (not yet verified as root): the property is already set while the executor
    is setting up credentials (unit state 'activating')."""
    try:
        out = subprocess.run(
            ["systemctl", "show", "-p", "InvocationID", "--value", "--", unit],
            capture_output=True, text=True, timeout=2, check=False,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out if len(out) == 32 and all(c in "0123456789abcdef" for c in out) else None


def passwd_uid(user: str) -> int | None:
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return None


def _passwd_user(uid: int) -> str | None:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


@dataclass(frozen=True)
class _GitHubRun:
    job_class: str
    uid: int
    grant: github_identities.UnitGrant


class Mint:
    def __init__(
        self,
        signer: tokens.Signer,
        index: ManifestIndex,
        inspector: PeerInspector | None = None,
        invocation_id: Callable[[str], str | None] = systemctl_invocation_id,
        uid_of: Callable[[str], int | None] = passwd_uid,
        log: Log | None = None,
        clock: Callable[[], float] = time.time,
        allow_pidfd_open_fallback: bool = False,
        expect_executor: str | None = None,
        keyset: tokens.KeySet | None = None,
        github: github_identities.Identities | None = None,
        user_of: Callable[[int], str | None] = _passwd_user,
    ):
        self.signer = signer
        # verification keys: the newest signing key plus the previous one after a rotation (main passes both), so a
        # rotation does not strand the refresh chains of tokens signed just before it
        self.keyset = keyset or signer.keyset()
        self.index = index
        self.inspector = inspector or PeerInspector()
        self.invocation_id = invocation_id
        self.uid_of = uid_of
        self.log = log or Log(f"{paths.PREFIX}-mint")
        self.clock = clock
        self.allow_fallback = allow_pidfd_open_fallback
        self.expect_executor = expect_executor  # e.g. /usr/lib/systemd/systemd-executor (needs ptrace access; off by default)
        self.replay = ReplayCache(clock=clock)
        self.github = github
        self.user_of = user_of
        self._github_units: dict[str, tuple[str, github_identities.UnitGrant]] = {}
        if github is not None:
            for cls in index.by_class:
                if cls.startswith(github_identities.SESSION_CLASS_PREFIX):
                    raise github_identities.IdentityError(f"manifest class {cls} uses the reserved GitHub user prefix")
            for cls, grant in github.units.items():
                if cls in index.by_class or index.for_unit(grant.unit) is not None:
                    raise github_identities.IdentityError(
                        f"GitHub grant {cls}/{grant.unit} collides with a manifest class or unit")
                self._github_units[grant.unit] = (cls, grant)

    # ------------------------------------------------------------ credential socket

    def authorize(self, conn: socket.socket, addr) -> tuple:
        try:
            claim = parse_systemd_address(addr)
        except PeerError as e:
            raise Refused(str(e))
        if claim.credential != CREDENTIAL_ID:
            raise Refused(f"credential id {claim.credential!r} is not {CREDENTIAL_ID}")
        ident = self.inspector.identify(conn)
        try:
            if ident.uid != 0:
                raise Refused(f"peer uid {ident.uid} is not 0 (spoofed systemd address for {claim.unit})")
            if ident.pidfd is None or (ident.pidfd_source != "SO_PEERPIDFD" and not self.allow_fallback):
                raise Refused(f"cannot pin peer pid {ident.pid} ({ident.pidfd_source})")
            try:
                cg_unit = self.inspector.cgroup_unit_pinned(ident)
            except PeerError as e:
                raise Refused(str(e))
            if cg_unit != claim.unit:
                raise Refused(f"peer pid {ident.pid} is in {cg_unit or 'no service'}, address names {claim.unit}")
            if self.expect_executor:
                exe = self.inspector.exe(ident.pid)
                if exe != self.expect_executor:
                    raise Refused(f"peer exe {exe!r} is not {self.expect_executor}")
            github = self._github_units.get(claim.unit)
            if github is not None:
                cls, grant = github
                uid = self.uid_of(grant.user)
                if uid is None or uid <= 0 or self.user_of(uid) != grant.user:
                    raise Refused(f"no non-root uid for GitHub service user {grant.user}")
                m = _GitHubRun(cls, uid, grant)
            else:
                m = self.index.for_unit(claim.unit)
                if m is None:
                    raise Refused(f"no manifest for unit {claim.unit}")
                real_uid = self.uid_of(m.user)
                if real_uid != m.uid:
                    raise Refused(f"user {m.user} has uid {real_uid}, manifest says {m.uid}")
            if not self.replay.check_and_add(f"n:{claim.nonce}", f"p:{claim.unit}:{ident.pid}"):
                raise Refused(f"replay: nonce or executor pid {ident.pid} already served for {claim.unit}")
            return m, claim, ident
        finally:
            self.inspector.close(ident.pidfd)

    def mint_for(self, m, unit: str) -> str:
        txn = self.invocation_id(unit) or None
        if isinstance(m, _GitHubRun):
            req = tokens.MintRequest(
                job_class=m.job_class, unit=unit, uid=m.uid, scope=[github_identities.SCOPE],
                tctx={github_identities.SCOPE: m.grant.tctx}, txn=txn,
            )
        else:
            req = tokens.MintRequest(
                job_class=m.job_class, unit=unit, uid=m.uid, scope=m.scope_for(unit),
                tctx=resolve_private(m.job_class, m.tctx_for(unit)), ttl=m.ttl,
                txn=txn, max_lifetime=m.max_lifetime,
            )
        return self.signer.sign(tokens.build_claims(req, now=int(self.clock())))

    def handle_credential(self, conn: socket.socket, addr) -> str | None:
        try:
            m, claim, ident = self.authorize(conn, addr)
        except Refused as e:
            self.log.event("refuse", socket="mint", reason=str(e))
            return None
        try:
            tok = self.mint_for(m, claim.unit)
        except (ManifestError, tokens.TokenError) as e:
            self.log.event("refuse", socket="mint", reason=str(e))
            return None
        if m.rotating_credential and len(tok) > config.RUN_TOKEN_BYTES:
            self.log.event("refuse", socket="mint", reason="rotating unit run-token exceeds its credential budget")
            return None
        self.log.event("mint", unit=claim.unit, cls=m.job_class, uid=m.uid, pid=ident.pid)
        return tok

    # ------------------------------------------------------------ refresh / narrow socket

    def issue_session(self, caller_uid: int, req: dict) -> dict:
        """{"op": "issue"} from the operator's own uid: a short pass for the operator's session, scoped to the doors
        installed now (common/doors.py). Nobody else gets one; a door's route admits only this identity."""
        from common import config, doors
        if set(req) != {"op"}:
            raise Refused("bad issue request")
        operator = config.site().operator
        if self.uid_of(operator) != caller_uid:
            raise Refused(f"uid {caller_uid} is not the operator {operator}: no door pass")
        names = doors.door_names()
        if not names:
            raise Refused("no door is installed")
        claims = tokens.build_claims(tokens.MintRequest(
            job_class=doors.session_class(operator), unit=doors.SESSION_UNIT, uid=caller_uid, scope=names, tctx={},
            ttl=SESSION_TTL, max_lifetime=SESSION_TTL), now=int(self.clock()))
        self.log.event("issue", cls=claims["sub"], uid=caller_uid, txn=claims["txn"])
        return {"token": self.signer.sign(claims), "exp": claims["exp"]}

    def _issue_github(self, caller_uid: int, req: dict) -> dict:
        if set(req) != {"op"}:
            raise Refused("bad issue-github request")
        if caller_uid <= 0 or self.github is None:
            raise Refused("caller has no GitHub session grant")
        user = self.user_of(caller_uid)
        if user is None or user not in self.github.users:
            raise Refused("caller has no GitHub session grant")
        claims = tokens.build_claims(tokens.MintRequest(
            job_class=github_identities.session_class(user), unit=github_identities.SESSION_UNIT,
            uid=caller_uid, scope=[github_identities.SCOPE], tctx={}, ttl=SESSION_TTL, max_lifetime=SESSION_TTL,
        ), now=int(self.clock()))
        self.log.event("issue-github", cls=claims["sub"], uid=caller_uid, txn=claims["txn"])
        return {"token": self.signer.sign(claims), "exp": claims["exp"]}

    def _refresh_github(self, cls: str, grant: github_identities.UnitGrant, claims: dict, op: str) -> dict:
        if op != "refresh" or "act" in claims:
            raise Refused("a GitHub service token cannot be narrowed")
        if claims["exp"] <= self.clock():
            raise Refused("GitHub service token expired")
        uid = claims["uid"]
        if (uid <= 0 or self.uid_of(grant.user) != uid or self.user_of(uid) != grant.user
                or claims.get("req_wl") != grant.unit or tokens.scopes(claims) != {github_identities.SCOPE}):
            raise Refused("GitHub service grant no longer matches the token's unit, uid or scope")
        try:
            new = tokens.refreshed_claims(claims, now=int(self.clock()), ttl=tokens.DEFAULT_TTL,
                                          tctx={github_identities.SCOPE: grant.tctx})
            token = self.signer.sign(new)
        except tokens.TokenError as e:
            raise Refused(str(e))
        self.log.event(op, cls=cls, uid=uid, txn=claims["txn"])
        return {"token": token, "exp": new["exp"]}

    def handle_request(self, caller_uid: int, req: dict) -> dict:
        op = req.get("op")
        if op == "issue":
            return self.issue_session(caller_uid, req)
        if op == "issue-github":
            return self._issue_github(caller_uid, req)
        tok = req.get("token")
        if op not in ("refresh", "narrow") or not isinstance(tok, str):
            raise Refused("bad request")
        try:
            claims = tokens.verify(tok, self.keyset, now=self.clock())
        except tokens.TokenError as e:
            raise Refused(f"token: {e}")
        if claims["uid"] != caller_uid:
            raise Refused(f"caller uid {caller_uid} != token uid {claims['uid']}")
        if claims.get("req_wl") == github_identities.SESSION_UNIT:
            raise Refused("a GitHub session pass cannot be refreshed or narrowed")
        cls = tokens.job_class(claims)
        if self.github is not None and (grant := self.github.units.get(cls)) is not None:
            return self._refresh_github(cls, grant, claims, op)
        m = self.index.by_class.get(cls)
        if m is None or m.uid != claims["uid"]:
            raise Refused("class no longer installed or uid changed")
        now = int(self.clock())
        try:
            if op == "refresh":
                scope, tctx = self.current_grant(m, claims)
                new = tokens.refreshed_claims(claims, now=now, ttl=m.ttl, scope=scope, tctx=tctx,
                                              max_lifetime=m.max_lifetime)
            else:
                scope = req.get("scope")
                if not isinstance(scope, list) or not all(isinstance(s, str) for s in scope):
                    raise Refused("narrow: scope must be a list")
                tctx = req.get("tctx")
                if tctx is not None and not isinstance(tctx, dict):
                    raise Refused("narrow: tctx must be an object")
                ttl = req.get("ttl")
                if ttl is not None and (not isinstance(ttl, int) or isinstance(ttl, bool)):
                    raise Refused("narrow: ttl must be an integer")
                new = tokens.narrowed_claims(claims, scope, tctx, ttl, now=now)
            token = self.signer.sign(new)
        except tokens.TokenError as e:
            raise Refused(str(e))
        self.log.event(op, cls=m.job_class, uid=caller_uid, txn=claims.get("txn"))
        return {"token": token, "exp": new["exp"]}

    def current_grant(self, m, claims: dict) -> tuple[list[str], dict]:
        """The scope and tctx a refresh of this token carries: what the installed manifest grants the token's unit now.
        A narrowed token keeps its own narrower values, but only while they still fit that grant."""
        unit = claims.get("req_wl")
        if not isinstance(unit, str) or self.index.for_unit(unit) is not m:
            raise Refused(f"unit {unit!r} is no longer a unit of class {m.job_class}")
        try:
            scope, tctx = m.scope_for(unit), resolve_private(m.job_class, m.tctx_for(unit))
        except ManifestError as e:
            raise Refused(str(e))
        if "act" not in claims:
            return scope, tctx
        try:
            tokens.check_narrowed_fits(claims, scope, tctx)
        except tokens.TokenError as e:
            raise Refused(f"{e}; the class's grant changed, narrow again from a fresh token")
        return sorted(tokens.scopes(claims)), claims.get("tctx", {})

    def serve_request_conn(self, conn: socket.socket, peer_uid: int | None = None) -> None:
        conn.settimeout(5)
        try:
            uid = peer_uid if peer_uid is not None else self.inspector.credentials(conn)[1]
            data = b""
            while b"\n" not in data and len(data) < 32768:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            try:
                req = json.loads(data.split(b"\n", 1)[0] or b"{}")
                if not isinstance(req, dict):
                    raise ValueError
            except ValueError:
                raise Refused("bad json")
            resp = self.handle_request(uid, req)
        except (Refused, tokens.TokenError) as e:
            self.log.event("refuse", socket="refresh", reason=str(e))
            resp = {"error": str(e)}
        except OSError:
            return
        try:
            conn.sendall(json.dumps(resp).encode() + b"\n")
        except OSError:
            pass


class RefreshAdmission:
    """Bounds the refresh socket's worker threads: at most `total` open requests, at most `per_uid` of them from one uid
    (the socket is 0666; a request holds its worker for up to the 5 s read timeout)."""

    def __init__(self, total: int = 64, per_uid: int = 8):
        self.total, self.per_uid = total, per_uid
        self._open: dict[int, int] = {}
        self._lock = threading.Lock()

    def take(self, uid: int) -> bool:
        with self._lock:
            if sum(self._open.values()) >= self.total or self._open.get(uid, 0) >= self.per_uid:
                return False
            self._open[uid] = self._open.get(uid, 0) + 1
            return True

    def give(self, uid: int) -> None:
        with self._lock:
            n = self._open.get(uid, 0) - 1
            if n > 0:
                self._open[uid] = n
            else:
                self._open.pop(uid, None)


def _listen(path: str, mode: int) -> socket.socket:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # no os.umask juggling: it is process-wide and races other threads. The socket is created with the
    # unit's UMask (0022: nobody but the owner may connect) and then set to its final mode.
    s.bind(path)
    os.chmod(path, mode)
    s.listen(64)
    return s


def serve(mint: Mint, mint_path: str, refresh_path: str, stop: threading.Event | None = None,
          admit: "RefreshAdmission | None" = None) -> None:
    """mint.sock 0600 (root connects regardless of mode); refresh.sock 0666 (uid checked per call)."""
    stop = stop or threading.Event()
    ms = _listen(mint_path, 0o600)
    rs = _listen(refresh_path, 0o666)
    ms.settimeout(0.5)
    rs.settimeout(0.5)

    def loop_mint():
        while not stop.is_set():
            try:
                conn, addr = ms.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(5)
                tok = mint.handle_credential(conn, addr)
                if tok:
                    try:
                        conn.sendall(tok.encode())
                    except OSError:
                        pass

    admit = admit or RefreshAdmission()

    def loop_refresh():
        while not stop.is_set():
            try:
                conn, _ = rs.accept()
            except socket.timeout:
                continue
            except OSError as e:     # EMFILE and the like: keep serving, never let the refresh loop end
                mint.log.event("refuse", socket="refresh", reason=f"accept: {e.strerror or e}")
                time.sleep(0.1)
                continue
            # the caller's uid is read before any thread exists, so one uid cannot take every worker
            try:
                uid = mint.inspector.credentials(conn)[1]
            except OSError:
                conn.close()
                continue
            if not admit.take(uid):
                mint.log.event("refuse", socket="refresh", reason=f"too many open requests (uid {uid})")
                conn.close()
                continue

            def run(c=conn, u=uid):
                try:
                    mint.serve_request_conn(c, peer_uid=u)
                finally:
                    c.close()
                    admit.give(u)
            try:
                threading.Thread(target=run, daemon=True).start()
            except RuntimeError:     # no thread could be started: drop this one connection, keep the loop
                admit.give(uid)
                conn.close()
                mint.log.event("refuse", socket="refresh", reason="no worker thread available")

    t = threading.Thread(target=loop_refresh, daemon=True)
    t.start()
    try:
        loop_mint()
    finally:
        ms.close()
        rs.close()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-mint")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="create a new signing key (never overwrites) and rewrite the JWKS")
    k.add_argument("--key-dir", default=paths.MINT_KEY_DIR)
    k.add_argument("--jwks", default=paths.JWKS_PATH)
    s = sub.add_parser("serve")
    s.add_argument("--key-dir", default=paths.MINT_KEY_DIR)
    s.add_argument("--jwks", default=paths.JWKS_PATH)
    s.add_argument("--manifests", default=paths.MANIFEST_DIR)
    s.add_argument("--mint-socket", default=paths.MINT_SOCKET)
    s.add_argument("--refresh-socket", default=paths.REFRESH_SOCKET)
    s.add_argument("--allow-pidfd-open-fallback", action="store_true")
    a = ap.parse_args(argv)

    os.makedirs(a.key_dir, mode=0o700, exist_ok=True)
    keys = sorted(f for f in os.listdir(a.key_dir) if f.endswith(".pem"))
    if a.cmd == "keygen":
        key = tokens.generate_key()
        name = time.strftime("%Y%m%dT%H%M%S") + ".pem"
        tokens.write_private_key(os.path.join(a.key_dir, name), key)
        keys.append(name)
    if not keys:
        print("no signing key; run `keygen` first", file=sys.stderr)
        return 1
    loaded = [tokens.load_private_key(os.path.join(a.key_dir, f)) for f in keys]
    # JWKS holds the newest key plus the previous one, so a rotation never breaks live tokens
    tokens.write_jwks(a.jwks, [k.public_key() for k in loaded[-2:]])
    if a.cmd == "keygen":
        print(f"key {keys[-1]} written; JWKS {a.jwks} holds {min(2, len(loaded))} key(s)")
        return 0
    index = ManifestIndex.from_dir(a.manifests)
    signer = tokens.Signer(loaded[-1])
    # verify with the same keys the JWKS publishes (newest plus previous), sign with the newest
    verify_keys = tokens.KeySet({tokens.kid_for(k.public_key()): k.public_key() for k in loaded[-2:]})
    try:
        mint = Mint(signer, index, allow_pidfd_open_fallback=a.allow_pidfd_open_fallback, keyset=verify_keys,
                    github=github_identities.load())
    except github_identities.IdentityError as e:
        print(str(e), file=sys.stderr)
        return 2
    mint.log.event("start", classes=len(index.by_class), units=len(index.by_unit), kid=mint.signer.kid)
    serve(mint, a.mint_socket, a.refresh_socket)
    return 0


if __name__ == "__main__":
    sys.exit(main())
