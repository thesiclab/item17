"""Check registration answers, maintain the enrolled key list, and check/spend the recovery phrase (docs/approve.md).

The relying party comes from the site config ([approve] rp_id); the files sit at the site's paths
(common/paths.py: APPROVE_ETC, APPROVE_STATE), under an optional simulation prefix the desk tools pass in."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import stat
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from common import approve_canon as canon
from common import approve_verify as av
from common import config, paths

OWNER_UID = OWNER_GID = 0
_N, _R, _P = 2**17, 8, 1
_MAXMEM = 256 * 1024**2


class EnrollRefused(Exception):
    """reason: one of bad_shape, bad_type, bad_challenge, bad_origin, cross_origin, bad_rpid, no_up, no_uv, bad_alg,
    already_enrolled, unknown_credential, last_credential, master_wrong, master_locked, master_unset, master_spent,
    too_big. detail: a short fixed text for the log (never the password, never key material)."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class NewCredential:
    id: str               # b64u credential id, as the authenticator gave it
    alg: int              # -7 (ES256) or -8 (EdDSA)
    spki_der: bytes       # SubjectPublicKeyInfo, DER (P-256 uncompressed or Ed25519)
    spki_sha256: str      # hex64 of spki_der; its first 8 hex are the fingerprint shown to the operator
    aaguid: str
    be: bool
    bs: bool
    kind: str             # platform, security-key, desk, or mobile


@dataclass(frozen=True)
class MasterStatus:
    set: bool             # a master password exists and has not been spent
    created: int | None
    spent_at: int | None  # set after a use: the old password stops working until a new one is set at the desk
    locked_until: int     # guess limit: 0 or the time the lockout ends


def _require(ok, reason="bad_shape", detail=""):
    if not ok:
        raise EnrollRefused(reason, detail)


class _CBOR:
    """The registration subset: integers, byte/text strings and maps, all definite length."""

    def __init__(self, data):
        _require(isinstance(data, bytes) and len(data) <= 8192)
        self.data, self.pos = data, 0

    def take(self, size):
        end = self.pos + size
        _require(end <= len(self.data))
        chunk = self.data[self.pos:end]
        self.pos = end
        return chunk

    def item(self, depth):
        _require(depth <= 8)
        major, n = divmod(self.take(1)[0], 32)
        if n >= 24:
            _require(n <= 27)
            n = int.from_bytes(self.take(1 << (n - 24)), "big")
        if major == 0:
            return n
        if major == 1:
            return -1-n
        if major == 2:
            return self.take(n)
        if major == 3:
            try:
                return self.take(n).decode("utf-8")
            except UnicodeError:
                raise EnrollRefused("bad_shape", "CBOR string") from None
        _require(major == 5 and n <= (len(self.data) - self.pos) // 2)
        out = {}
        for _ in range(n):
            key = self.item(depth + 1)
            _require(type(key) in (int, str, bytes) and key not in out)
            out[key] = self.item(depth + 1)
        return out

    def one(self):
        value = self.item(1)
        _require(self.pos == len(self.data))
        return value


def _b64u(text, lo, hi):
    _require(isinstance(text, str) and lo <= len(text) <= hi)
    try:
        return canon.b64u_decode(text)
    except canon.CanonError:
        raise EnrollRefused("bad_shape", "base64url") from None


def _standard64(text, limit):
    _require(isinstance(text, str) and 0 < len(text) <= 4*((limit+2)//3))
    try:
        data = base64.b64decode(text, validate=True)
    except ValueError:
        raise EnrollRefused("bad_shape", "base64") from None
    _require(len(data) <= limit and base64.b64encode(data).decode("ascii") == text)
    return data


def _rp_hash(rp_id):
    _require(isinstance(rp_id, str) and rp_id, "bad_rpid")
    try:
        return hashlib.sha256(rp_id.encode()).digest()
    except UnicodeError:
        raise EnrollRefused("bad_rpid") from None


def _attested(ad, raw_id, rp_id, *, desk, allow_hmac_secret=False):
    _require(type(ad) is bytes and len(ad) >= 55)
    _require(ad[:32] == _rp_hash(rp_id), "bad_rpid")
    flags = ad[32]
    _require(flags & av.FLAG_UP, "no_up")
    _require(desk or flags & av.FLAG_UV, "no_uv")
    be, bs = bool(flags & av.FLAG_BE), bool(flags & av.FLAG_BS)
    _require(flags & av.FLAG_AT and (be or not bs) and not (desk and be))
    end = 55 + int.from_bytes(ad[53:55], "big")
    _require(ad[55:end] == raw_id)
    decoder = _CBOR(ad[end:])
    cose = decoder.item(1)
    if flags & av.FLAG_ED:
        # CTAP2 makeCredential reports hmac-secret:true. This is not proof of
        # PRF support: the operator caller still has to verify a fresh assertion.
        _require(allow_hmac_secret and decoder.data[decoder.pos:] == b"\xa1\x6bhmac-secret\xf5")
    else:
        _require(decoder.pos == len(decoder.data))
    _require(isinstance(cose, dict), "bad_alg")
    alg, x = cose.get(3), cose.get(-2)
    _require(isinstance(x, bytes) and len(x) == 32, "bad_alg")
    if (cose.get(1), alg, cose.get(-1)) == (2, av.ALG_ES256, 1):
        y = cose.get(-3)
        _require(set(cose) == {1, 3, -1, -2, -3} and isinstance(y, bytes) and len(y) == 32, "bad_alg")
        der = av.SPKI_P256_PREFIX + x + y
    elif (cose.get(1), alg, cose.get(-1)) == (1, av.ALG_EDDSA, 6):
        _require(set(cose) == {1, 3, -1, -2}, "bad_alg")
        der = av.SPKI_ED25519_PREFIX + x
    else:
        raise EnrollRefused("bad_alg")
    _require(av.spki_matches_alg(der, alg), "bad_alg")
    return NewCredential(canon.b64u_encode(raw_id), alg, der, canon.sha256_hex(der),
                         str(uuid.UUID(bytes=ad[37:53])), be, bs,
                         "desk" if desk else "platform" if be else "security-key")


def parse_new_credential(credential_id: str, attestation_object: str, client_data_json: str, *, challenge: bytes,
                         rp_id: str, origin: str, allow_hmac_secret: bool = False) -> NewCredential:
    raw_id = _b64u(credential_id, 16, 1023)
    try:
        c = canon.parse(_b64u(client_data_json, 1, 4096))
    except canon.CanonError:
        raise EnrollRefused("bad_shape", "client data JSON") from None
    _require(isinstance(c, dict))
    _require(c.get("type") == "webauthn.create", "bad_type")
    _require(isinstance(challenge, bytes) and c.get("challenge") == canon.b64u_encode(challenge), "bad_challenge")
    _require(isinstance(origin, str) and c.get("origin") == origin, "bad_origin")
    _require(c.get("crossOrigin", False) is False and "topOrigin" not in c, "cross_origin")
    obj = _CBOR(_b64u(attestation_object, 1, 8192)).one()
    _require(isinstance(obj, dict) and set(obj) == {"fmt", "attStmt", "authData"}
             and obj["fmt"] == "none" and obj["attStmt"] == {})
    return _attested(obj["authData"], raw_id, rp_id, desk=False, allow_hmac_secret=allow_hmac_secret)


def parse_desk_credential(authenticator_data_b64: str, credential_id_b64: str, *, rp_id: str,
                          allow_hmac_secret: bool = False) -> NewCredential:
    ad = _standard64(authenticator_data_b64, 8192)
    raw_id = _standard64(credential_id_b64, 767)
    _require(len(raw_id) >= 12 and isinstance(rp_id, str))
    # Raw data starts with the RP hash, which itself may look like a CBOR header.
    if ad[:32] != _rp_hash(rp_id) and ad[0] >> 5 == 2:
        try:
            ad = _CBOR(ad).one()
        except EnrollRefused:
            # A raw answer for the wrong RP may start with a byte-string header too.
            if ad[53:55] == len(raw_id).to_bytes(2, "big") and ad[55:55+len(raw_id)] == raw_id:
                raise EnrollRefused("bad_rpid") from None
            raise
    return _attested(ad, raw_id, rp_id, desk=True, allow_hmac_secret=allow_hmac_secret)


@contextmanager
def _parent(path):
    """Pin a trusted parent directory; don't follow symlinks in any component."""
    path = os.fspath(path)
    parts = path.split("/")
    _require(parts[0] == "" and len(parts) > 1 and all(p not in ("", ".", "..") and "\0" not in p for p in parts[1:]))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for i, part in enumerate(parts[1:-1], 2):
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
            st = os.fstat(fd)
            # Allow /tmp on the way to a private simulation prefix, never as the final parent.
            sticky = i < len(parts)-1 and st.st_uid == 0 and st.st_mode & stat.S_ISVTX
            _require(st.st_uid in (0, OWNER_UID) and (not st.st_mode & 0o022 or sticky),
                     detail="unsafe folder")
        yield fd, parts[-1]
    finally:
        os.close(fd)


def _checked(path, limit, *, private=False):
    try:
        with _parent(path) as (dfd, name):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            try:
                st = os.fstat(fd)
                _require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == OWNER_UID
                         and not st.st_mode & 0o022 and st.st_size <= limit, detail="unsafe file")
                if private:
                    _require(st.st_gid == OWNER_GID and stat.S_IMODE(st.st_mode) == 0o600, detail="private file")
                with os.fdopen(fd, "rb", closefd=False) as f:
                    data = f.read(st.st_size + 1)
                _require(len(data) == st.st_size, detail="file changed")
                return data
            finally:
                os.close(fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise EnrollRefused("bad_shape", "unreadable file") from None


def atomic_json(path, doc, mode, checker=None):
    """Publish canonical JSON only after checking the bytes read back from the fsynced temp file."""
    data = canon.canonical(doc)
    with _parent(path) as (dfd, name):
        tmp = ".enroll-" + secrets.token_hex(16)
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            with os.fdopen(fd, "w+b") as f:
                os.fchown(fd, OWNER_UID, OWNER_GID)
                os.fchmod(fd, mode)
                f.write(data)
                f.flush()
                os.fsync(fd)
                if checker:
                    f.seek(0)
                    checker(f.read())
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            os.fsync(dfd)
        finally:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except FileNotFoundError:
                pass


def _json(data, *, canonical=True):
    try:
        doc = canon.parse_canonical(data) if canonical else canon.parse(data)
    except canon.CanonError:
        raise EnrollRefused("bad_shape", "invalid JSON") from None
    _require(isinstance(doc, dict))
    return doc


def _load_keys(data, rp):
    _require(len(data) <= av.APPROVERS_MAX, "too_big")
    try:
        av.load_approvers(data, rp)
    except av.Refused as e:
        raise EnrollRefused("bad_shape", e.detail) from None


def _approvers(path, *, first=False):
    raw = _checked(path, av.APPROVERS_MAX)
    _require(raw is not None or first, "unknown_credential")
    rp = config.site().v("approve", "rp_id") or av.MOBILE_RP
    if raw is None:
        return {"v": 1, "rp_id": rp, "credentials": []}
    doc = _json(raw)
    _load_keys(raw, rp)
    doc["rp_id"] = rp
    return doc


def _revoked(path, cid):
    """The executor's revoked.json, found beside the approvers file's own prefix (a simulation root or none)."""
    suffix = paths.APPROVE_ETC + "/approvers.json"
    path = os.fspath(path)
    _require(path.endswith(suffix), detail="cannot locate executor state")
    raw = _checked(path[:-len(suffix)] + paths.APPROVE_STATE + "/exec/revoked.json", av.STATE_FILE_MAX,
                   private=True)
    if raw is None:
        return False
    doc = _json(raw)
    try:
        av._check_state("revoked.json", doc)
    except av.Refused:
        raise EnrollRefused("bad_shape", "revoked state") from None
    return any(e["credential_id"] == cid for e in doc["revoked"])


def add_credential(approvers_path: str, new: NewCredential, label: str, now: int, *, enrolled_by: str) -> dict:
    _require(isinstance(label, str) and av.LABEL_RE.fullmatch(label) and enrolled_by in ("page", "desk", "mobile"))
    _require((new.kind == ("platform" if new.be else "security-key") and enrolled_by != "mobile")
             or (new.kind == "desk" and enrolled_by == "desk" and not new.be)
             or (new.kind == "mobile" and enrolled_by == "mobile" and not new.be))
    _require(not new.bs or new.be)
    _require(av.spki_matches_alg(new.spki_der, new.alg), "bad_alg")
    doc = _approvers(approvers_path, first=enrolled_by in ("desk", "mobile"))
    keys = doc["credentials"]
    _require(not any(c["label"] == label or c["id"] == new.id for c in keys)
             and not _revoked(approvers_path, new.id), "already_enrolled")
    entry = dict(id=new.id, label=label, kind=new.kind, alg=new.alg, spki_pem=av._der_to_pem(new.spki_der).decode(),
                 spki_sha256=new.spki_sha256, aaguid=new.aaguid, be=new.be, bs_at_enroll=new.bs, enrolled=now,
                 enrolled_by=enrolled_by, proven=dict(av.PROVENANCE)[enrolled_by])
    keys.append(entry)
    atomic_json(approvers_path, doc, 0o644, lambda b: _load_keys(b, doc["rp_id"]))
    return entry


def remove_credential(approvers_path: str, target_id: str, *, allow_last: bool) -> dict:
    doc = _approvers(approvers_path)
    keys = doc["credentials"]
    for i, entry in enumerate(keys):
        if entry["id"] == target_id:
            _require(allow_last is True or len(keys) > 1, "last_credential")
            del keys[i]
            atomic_json(approvers_path, doc, 0o644, lambda b: _load_keys(b, doc["rp_id"]))
            return entry
    raise EnrollRefused("unknown_credential")


def _timestamp(value):
    return type(value) is int and value >= 0


def _master(raw):
    d = _json(raw)
    _require(set(d) == {"v", "kdf", "n", "r", "p", "salt_b64u", "hash_b64u", "created", "spent_at"}
             and type(d["v"]) is int and d["v"] == 1 and d["kdf"] == "scrypt"
             and _timestamp(d["created"]) and (d["spent_at"] is None or _timestamp(d["spent_at"])))
    n, r, p = d["n"], d["r"], d["p"]
    _require(all(type(v) is int for v in (n, r, p)) and n >= _N and not n & (n-1) and r >= _R and p >= _P
             and 128*r*(n+p+2) <= _MAXMEM and n*r*p <= 4*_N*_R, detail="scrypt cost")
    _b64u(d["salt_b64u"], 22, 22)
    _b64u(d["hash_b64u"], 43, 43)
    return d


def _attempts(raw):
    d = _json(raw)
    _require(set(d) == {"v", "wrong", "locked_until"} and type(d["v"]) is int and d["v"] == 1
             and isinstance(d["wrong"], list) and len(d["wrong"]) < 5 and all(map(_timestamp, d["wrong"]))
             and _timestamp(d["locked_until"]))
    return d


def _read_attempts(path):
    raw = _checked(path, 4096, private=True)
    return _attempts(raw) if raw is not None else {"v": 1, "wrong": [], "locked_until": 0}


def _read_master(path):
    raw = _checked(path, 4096, private=True)
    return _master(raw) if raw is not None else None


def _unspent(path):
    d = _read_master(path)
    _require(d is not None, "master_unset")
    _require(d["spent_at"] is None, "master_spent")
    return d


def _derive(d, password):
    _require(isinstance(password, str) and 1 <= len(password) <= av.MASTER_MAX and password.isprintable(),
             detail="password form")
    normalized = " ".join(w for w in password.split(" ") if w)
    return hashlib.scrypt(normalized.encode("utf-8"), salt=canon.b64u_decode(d["salt_b64u"]),
                          n=d["n"], r=d["r"], p=d["p"], dklen=32, maxmem=_MAXMEM)


def master_matches(doc, password) -> bool:
    """Compare against an already checked master document without recording a guess."""
    return hmac.compare_digest(_derive(doc, password), canon.b64u_decode(doc["hash_b64u"]))


def set_master(master_path, password, now):
    _require(isinstance(password, str) and password.strip(" "), detail="empty password")
    _read_master(master_path)   # don't overwrite a malformed or unsafe file
    d = dict(v=1, kdf="scrypt", n=_N, r=_R, p=_P, salt_b64u=canon.b64u_encode(secrets.token_bytes(16)),
             created=now, spent_at=None)
    d["hash_b64u"] = canon.b64u_encode(_derive(d, password))
    atomic_json(master_path, d, 0o600, _master)


def master_status(master_path: str, attempts_path: str, now: int) -> MasterStatus:
    master = _read_master(master_path)
    lock = _read_attempts(attempts_path)["locked_until"]
    return MasterStatus(master is not None and master["spent_at"] is None, master and master["created"],
                        master and master["spent_at"], lock if lock > now else 0)


def master_check(master_path: str, attempts_path: str, password: str, now: int) -> None:
    attempts = _read_attempts(attempts_path)
    _require(attempts["locked_until"] <= now, "master_locked")
    master = _unspent(master_path)
    right = master_matches(master, password)
    wrong = [] if right else [t for t in attempts["wrong"] if t >= now - 3600] + [now]
    lock = now + 3600 if len(wrong) >= 5 else 0
    attempts.update(wrong=[] if lock else wrong, locked_until=lock)
    atomic_json(attempts_path, attempts, 0o600, _attempts)
    _require(right, "master_locked" if lock else "master_wrong")


def master_spend(master_path: str, now: int, what: str) -> None:
    d = _unspent(master_path)
    _require(_timestamp(now), detail="spend time")
    d["spent_at"] = now
    atomic_json(master_path, d, 0o600, _master)

def master_prove_and_spend(master_path: str, attempts_path: str, password: str, now: int, what: str) -> None:
    """The desk removal of the last key: prove the typed phrase, then spend it before the caller commits anything,
    the executor's order. master_unset/master_spent are raised explicitly first so the desk tool's message is
    exact; master_check then counts the attempt (5-in-an-hour lock, space normalization unchanged) and only a right
    phrase is spent. A failed spend propagates and the caller must not commit. The phrase is never logged,
    returned or kept."""
    _unspent(master_path)
    master_check(master_path, attempts_path, password, now)
    master_spend(master_path, now, what)
