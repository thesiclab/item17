"""What the executor verifies before it acts on an approval (docs/approve.md).

Standard library plus the /usr/bin/openssl binary (file arguments only, no shell, empty environment). It holds no
secret, and it never checks a recovery phrase itself: the executor hands that to the enrolment module
(common/approve_enroll.py), which owns master.json and its guess limits.

The WebAuthn part implements W3C Web Authentication Level 3, section 7.2 "Verifying an Authentication Assertion",
for ES256 (-7) and EdDSA/Ed25519 (-8) only, with user verification required except for desk assertions that the
touch service co-signs.

Two phases, so a replay changes nothing:

  v = verify(envelope_bytes, cfg, approvers, state, expect, now)
        steps 1-4 and 7: no side effects, no lock. Raises Refused(reason). A recovery-phrase envelope (proof
        "master") skips steps 2-4 (there is no assertion) and returns Verified with the typed phrase in memory; the
        caller checks it with the enrolment module before commit.
  with state.locked() as lock:
      done = commit(v, state, lock, now)
        inside the one state lock, in this order: expiry and revocation again, nonce (step 6), counter (step 5,
        assertion proofs only), the key-remove checks that need state; then the nonce file and the counters file
        are written and fsynced (and revoked.json for kind key-remove) before the lock is released and before the
        caller starts anything. Raises Refused(reason) and then writes nothing.

Any parse error, missing field, unknown value, unreadable file or unexpected condition refuses; nothing here proceeds
on doubt. The caller logs the refusal and sends an alert when Refused.alert is set (clone_signal).
"""

from __future__ import annotations

import base64
import errno
import fcntl
import hashlib
import os
import re
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field

from common import approve_canon as canon

VERSION = 2                 # record v2 (a subject), envelope v2 (a proof)

OPENSSL = "/usr/bin/openssl"
CHALLENGE_PREFIX = b"item17-approve/v2\n"
ENROLL_PREFIX = b"item17-approve-enroll/v1\n"
MOBILE_RP = "item17.invalid"  # record binding on hosts that have not configured a browser RP
MOBILE_PROOF_KEYS = frozenset(("kind", "credential_id", "signature"))
# One touch for several waiting items: the assertion signs SHA-256(BATCH_PREFIX + challenge_1 + ... + challenge_n),
# each challenge_i = challenge_of(record_i). Only the kinds in BATCH_KINDS may be approved this way (a touch item whose
# row is fixed, tier changes and keys stay one touch each); every member is still its own envelope with its own nonce,
# verified and committed on its own.
BATCH_PREFIX = b"item17-approve-batch/v1\n"
BATCH_MAX = 20
BATCH_KINDS = ("touch", "window-open")
BATCH_KEEP_S = 300             # how long the batch's counter is remembered (every member record lives at most 300 s)

KINDS = ("touch", "window-open", "key-add", "key-remove", "sas-on")
GATE_KINDS = KINDS
SUBJECT_KINDS = ("touch", "window-open", "key-add", "sas-on")
SAS_CARD_TEXT = {
    "full": ("For one hour your agent is root on this laptop. It can read sealed keys and change anything, and changes "
             "can last after the hour ends. Everything is logged."),
    "short": "Sas Mode on: touch YubiKey",
}


def sas_card_text(card, terms=None):
    if terms is None:
        return SAS_CARD_TEXT[card]
    action = "Renew Sas Mode" if terms.purpose == "renew" else "Turn Sas Mode on"
    warning = (" Your agent can use root and read sealed keys during the lease. "
               "Changes can last after it ends. Everything is logged.") if card == "full" else ""
    return f"{action} for {terms.minutes} minutes.{warning}"
TIERS = ("free", "window", "touch")          # loosest first
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")   # the site's host label ([operator] host_label)
ALG_ES256 = -7
ALG_EDDSA = -8
ALGS = (ALG_ES256, ALG_EDDSA)

RECORD_LIFE_S = 300
NONCE_KEEP_S = 7 * 86400
ENVELOPE_MAX = 16384
KEY_ADD_ENVELOPE_MAX = 32768   # kind key-add carries the new key's attestation (at most 8 KiB + 4 KiB, base64url)
APPROVERS_MAX = 65536          # the only limit on enrolled keys (any number, about 100 fit)
STATE_FILE_MAX = 4 * 1024 * 1024
LOCK_WAIT_S = 10.0
OPENSSL_TIMEOUT_S = 10
MASTER_MAX = 256               # the typed recovery phrase, characters (24 EFF words of up to 9 letters + spaces = 239)
SUMMARY_LINES = 12
ACTIONS_MAX = 8                # the rows one parked call may match (common/tiers_decide.decide)
SUMMARY_CHARS = 300
WINDOW_S_RANGE = (600, 12 * 3600)

REQUEST_RE = re.compile(r"^q[0-9]{14}-[0-9a-f]{8}$")
LABEL_RE = re.compile(r"^[a-z0-9-]{1,32}$")
ROW_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
DOOR_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
HEX64_RE = canon.HEX64_RE
HEX32_RE = canon.HEX32_RE

# DER prefixes of the only two SubjectPublicKeyInfo shapes accepted (RFC 5480 P-256 uncompressed, RFC 8410 Ed25519)
SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")

# authenticator data flags (WebAuthn L3 section 6.1)
FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT, FLAG_ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80

REASONS = frozenset((
    "bad_shape bad_version wrong_host expired not_yet bad_challenge bad_type bad_origin cross_origin top_origin "
    "bad_rpid no_up no_uv be_changed unknown_credential revoked bad_alg bad_signature clone_signal nonce_used "
    "rate busy too_big not_eligible last_credential record_replaced "
    "master_wrong master_locked master_unset master_spent fixed_row not_loosening tier_moved already_enrolled "
    "row_refused grant_used grant_expired grant_mismatch window_closed key_mismatch "
    "desk_only desk_sig sas_on sas_off length_invalid length_below_min length_over_max").split())

RECORD_KEYS = frozenset(("v", "kind", "request", "host", "target_credential", "subject", "issued", "not_after",
                         "nonce", "rp_id", "origin"))
ASSERTION_KEYS = frozenset(("credential_id", "authenticator_data", "client_data_json", "signature", "user_handle"))
NEW_KEY_KEYS = frozenset(("credential_id", "attestation_object", "client_data_json"))
CREDENTIAL_KEYS = frozenset(("id", "label", "kind", "alg", "spki_pem", "spki_sha256", "aaguid", "be",
                             "bs_at_enroll", "enrolled", "enrolled_by", "proven"))
# who enrolled a key: the desk tool (a key enrolled at the terminal) or the page (a key added with another factor or
# the recovery phrase); the executor refuses any other pair, and the whole file with it
PROVENANCE = (("desk", "enroll-desk"), ("page", "page-add"), ("mobile", "enroll-mobile"))


class Refused(Exception):
    """A refusal. reason is one of REASONS; detail is a short fixed text for logs (never secret material)."""

    def __init__(self, reason: str, detail: str = "", alert: bool = False):
        if reason not in REASONS:   # a programming error must still refuse, never pass
            detail = f"unknown reason {reason}"
            reason = "bad_shape"
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail
        self.alert = alert


# ------------------------------------------------------------------ inputs the caller provides


@dataclass(frozen=True)
class Config:
    """This executor's own settings (site config [approve]). A record's window subject must match window_s."""
    host: str
    rp_id: str
    origin: str
    window_s: int = 28800

    def check(self) -> None:
        if not _is_str(self.host) or not HOST_RE.fullmatch(self.host) or not _is_str(self.rp_id) or \
                not self.rp_id or self.origin != "https://" + self.rp_id or \
                not (_is_int(self.window_s) and WINDOW_S_RANGE[0] <= self.window_s <= WINDOW_S_RANGE[1]):
            raise Refused("bad_shape", "executor config")


@dataclass(frozen=True)
class Credential:
    id: str                 # b64u, as enrolled ("master" for the master password, never an enrolled id)
    label: str
    kind: str               # platform | security-key | desk | master
    alg: int                # -7 | -8 (0 for the master password)
    spki_der: bytes
    be: bool


MASTER = Credential(id="master", label="master", kind="master", alg=0, spki_der=b"", be=False)


@dataclass
class Expect:
    """What the executor computed itself for this request. Fields not used by the record's kind stay None.

    touch:  fixed (the action's row is fixed, or unknown: True); read only for a batch proof, which needs False
    window-open, key-add, key-remove: nothing
    """
    fixed: bool | None = None


@dataclass
class Verified:
    record: dict
    record_bytes: bytes
    challenge: bytes
    credential: Credential
    sign_count: int
    uv: bool
    be: bool
    bs: bool
    approver_ids: list = field(default_factory=list)   # every id enrolled here (kind key-remove counts what remains)
    proof: str = "webauthn"                       # webauthn | desk | master | mobile
    master_password: str | None = field(default=None, repr=False)   # proof master only; never logged
    new_key: dict | None = None                   # kind key-add: the new key's attestation, as relayed
    batch: str | None = None                      # a batch proof: hex of the batch challenge it signed


@dataclass
class Committed:
    nonce: str
    credential_label: str
    already_revoked: bool = False
    previous_count: int | None = None


# ------------------------------------------------------------------ small checks


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and -canon.INT_MAX < x < canon.INT_MAX


def _is_str(x) -> bool:
    return isinstance(x, str)


def _hex64(x) -> bool:
    return isinstance(x, str) and bool(HEX64_RE.fullmatch(x))


def _b64u(x, lo: int, hi: int) -> bytes:
    if not isinstance(x, str) or not lo <= len(x) <= hi:
        raise Refused("bad_shape", "base64url length")
    try:
        return canon.b64u_decode(x)
    except canon.CanonError:
        raise Refused("bad_shape", "base64url") from None


def challenge_of(record: dict) -> bytes:
    """SHA-256(CHALLENGE_PREFIX + canonical(record)), 32 bytes."""
    return hashlib.sha256(CHALLENGE_PREFIX + canon.canonical(record)).digest()


def enroll_challenge(token: str) -> bytes:
    """The create() challenge of a new key (desk or page): SHA-256(ENROLL_PREFIX + token)."""
    return hashlib.sha256(ENROLL_PREFIX + token.encode("ascii")).digest()


def batch_challenge(challenges: list) -> bytes:
    """The challenge a batch proof signs: SHA-256(BATCH_PREFIX + the member challenges, in order), 32 bytes."""
    return hashlib.sha256(BATCH_PREFIX + b"".join(challenges)).digest()


def parse_batch(x) -> list:
    """A proof's "batch": 1..BATCH_MAX distinct base64url challenges of 32 bytes each (43 characters)."""
    if not isinstance(x, list) or not 1 <= len(x) <= BATCH_MAX:
        raise Refused("bad_shape", "batch")
    out = [_b64u(c, 43, 43) for c in x]
    if any(len(c) != 32 for c in out) or len(set(out)) != len(out):
        raise Refused("bad_shape", "batch")
    return out


def subject_id8(subject) -> str:
    """The 8 hex a gate request id ends in: the first 8 hex of SHA-256 of the canonical subject."""
    return hashlib.sha256(canon.canonical(subject)).hexdigest()[:8]



# ------------------------------------------------------------------ envelope and record (step 1)


@dataclass
class Envelope:
    record: dict
    record_bytes: bytes
    proof: str                       # webauthn | desk | master | mobile
    assertion: dict | None
    master_password: str | None
    new_key: dict | None
    desk_sig: bytes | None = None
    batch: list | None = None        # the member challenges (raw 32 bytes each) of a batch proof, in order
    mobile: dict | None = None


def _printable(s, lo: int, hi: int) -> bool:
    return isinstance(s, str) and lo <= len(s) <= hi and s.isprintable()


def envelope_limit(record: dict) -> int:
    return KEY_ADD_ENVELOPE_MAX if record.get("kind") == "key-add" else ENVELOPE_MAX


def parse_envelope(b: bytes) -> Envelope:
    """Envelope v2: canonical JSON {"v":2,"record":{...},"proof":{...}} plus, for kind key-add only, "new_key".
    Proofs carry a WebAuthn assertion, a desk assertion and co-signature, a mobile signature, or the master password.
    At most 16 KiB; kind key-add at most 32 KiB."""
    if not isinstance(b, (bytes, bytearray)):
        raise Refused("bad_shape", "envelope type")
    # Fast rejection only. The parsed record must also qualify for the larger cap.
    if len(b) > KEY_ADD_ENVELOPE_MAX or (len(b) > ENVELOPE_MAX and b'"new_key":' not in b):
        raise Refused("too_big", "envelope")
    try:
        env = canon.parse_canonical(bytes(b))
    except canon.CanonError:
        raise Refused("bad_shape", "envelope not canonical JSON") from None
    if not isinstance(env, dict) or not ({"v", "record", "proof"} <= set(env) <= {"v", "record", "proof",
                                                                                     "new_key"}):
        raise Refused("bad_shape", "envelope keys")
    if env["v"] != VERSION or not _is_int(env["v"]):
        raise Refused("bad_version", "envelope")
    rec, proof = env["record"], env["proof"]
    if not isinstance(rec, dict) or not isinstance(proof, dict):
        raise Refused("bad_shape", "envelope members")
    is_add = rec.get("kind") == "key-add"
    if is_add != ("new_key" in env):
        raise Refused("bad_shape", "new_key belongs to kind key-add only")
    if len(b) > envelope_limit(rec):
        raise Refused("too_big", "envelope")
    new_key = None
    if is_add:
        nk = env["new_key"]
        if not isinstance(nk, dict) or set(nk) != NEW_KEY_KEYS:
            raise Refused("bad_shape", "new_key keys")
        _b64u(nk["credential_id"], 16, 1023)
        _b64u(nk["attestation_object"], 1, 8192)
        _b64u(nk["client_data_json"], 1, 4096)
        new_key = nk
    batch = parse_batch(proof["batch"]) if "batch" in proof else None
    pkeys = set(proof) - {"batch"}
    if proof.get("kind") == "webauthn" and pkeys == {"kind", "assertion"} and isinstance(proof["assertion"], dict):
        return Envelope(rec, canon.canonical(rec), "webauthn", proof["assertion"], None, new_key, None, batch)
    if proof.get("kind") == "desk" and pkeys == {"kind", "assertion", "desk_sig"}:
        assertion = proof["assertion"]
        if not isinstance(assertion, dict) or set(assertion) != ASSERTION_KEYS:
            raise Refused("bad_shape", "assertion keys")
        sig = _b64u(proof["desk_sig"], 86, 86)  # 64 bytes in unpadded, canonical base64url
        return Envelope(rec, canon.canonical(rec), "desk", assertion, None, new_key, sig, batch)
    if proof.get("kind") == "mobile":
        parse_mobile_proof(proof)
        return Envelope(rec, canon.canonical(rec), "mobile", None, None, new_key, mobile=proof)
    if proof.get("kind") == "master" and set(proof) == {"kind", "password"} and \
            _printable(proof["password"], 1, MASTER_MAX):
        return Envelope(rec, canon.canonical(rec), "master", None, proof["password"], new_key)
    raise Refused("bad_shape", "envelope proof")


def parse_mobile_proof(proof: dict) -> tuple[str, bytes]:
    if not isinstance(proof, dict) or proof.keys() != MOBILE_PROOF_KEYS or proof["kind"] != "mobile":
        raise Refused("bad_shape", "mobile proof")
    cid = proof["credential_id"]
    _b64u(cid, 43, 43)
    return cid, _b64u(proof["signature"], 11, 96)


def check_mobile_proof(proof: dict, challenge: bytes, approvers: dict[str, Credential],
                       state: State) -> Credential:
    cid, signature = parse_mobile_proof(proof)
    cred = approvers.get(cid)
    if cred is None or cred.kind != "mobile":
        raise Refused("unknown_credential")
    if cid in revoked_ids(state):
        raise Refused("revoked")
    verify_signature(ALG_ES256, cred.spki_der, challenge, signature)
    return cred


def check_subject(kind: str, subj, cfg: Config) -> None:
    """The subject of each kind: exactly these keys, these shapes (key-remove has none)."""
    bad = Refused("bad_shape", f"record subject for kind {kind}")
    if kind not in SUBJECT_KINDS:
        if subj is not None:
            raise bad
        return
    if not isinstance(subj, dict):
        raise bad
    if kind == "touch":
        # actions: every row the parked call matched (the executor and the service judge a batch over all of them);
        # action: the one row the grant names, one of them
        acts = subj.get("actions")
        if set(subj) != {"action", "actions", "args_sha256", "door", "summary"} or \
                not isinstance(acts, list) or not 1 <= len(acts) <= ACTIONS_MAX or \
                not all(isinstance(a, str) and ROW_RE.fullmatch(a) for a in acts) or len(set(acts)) != len(acts) or \
                subj["action"] not in acts or \
                not _hex64(subj["args_sha256"]) or not isinstance(subj["door"], str) or \
                not DOOR_RE.fullmatch(subj["door"]):
            raise bad
        summary = subj["summary"]
        if not isinstance(summary, list) or not 1 <= len(summary) <= SUMMARY_LINES or \
                not all(_printable(x, 1, SUMMARY_CHARS) for x in summary):
            raise bad
    elif kind == "window-open":
        if set(subj) != {"window_s"} or not _is_int(subj["window_s"]) or subj["window_s"] != cfg.window_s:
            raise bad
    elif kind == "key-add":
        if set(subj) != {"credential_id", "spki_sha256", "label", "enroll_token"} or \
                not _hex64(subj["spki_sha256"]) or not isinstance(subj["label"], str) or \
                not LABEL_RE.fullmatch(subj["label"]) or not isinstance(subj["enroll_token"], str) or \
                not TOKEN_RE.fullmatch(subj["enroll_token"]):
            raise bad
        _b64u(subj["credential_id"], 16, 1023)
    elif kind == "sas-on":
        fields = {"action", "card", "text"}
        terms = None
        if "terms" in subj:
            from sasmode.lease import Terms

            try:
                terms = Terms.parse(subj["terms"])
            except ValueError:
                raise bad from None
            fields.add("terms")
        if set(subj) != fields or subj["action"] != "sas-on" or \
                not isinstance(subj["card"], str) or subj["card"] not in SAS_CARD_TEXT or \
                subj["text"] != sas_card_text(subj["card"], terms):
            raise bad


def check_record(rec: dict, cfg: Config, now: int) -> None:
    """Step 1: exactly the record keys with their types; v; host; rp_id and origin; time window."""
    if not isinstance(rec, dict) or set(rec) != RECORD_KEYS:
        raise Refused("bad_shape", "record keys")
    if not _is_int(rec["v"]):
        raise Refused("bad_shape", "record v")
    if rec["v"] != VERSION:
        raise Refused("bad_version", "record")
    kind = rec["kind"]
    if kind not in KINDS:
        raise Refused("bad_shape", "record kind")

    if not isinstance(rec["host"], str) or rec["host"] != cfg.host:
        raise Refused("wrong_host")

    req, target = rec["request"], rec["target_credential"]
    if not isinstance(req, str) or not REQUEST_RE.fullmatch(req):
        raise Refused("bad_shape", "record request")
    if kind == "key-remove":
        raw = _b64u(target, 16, 1023)
        if req[-8:] != hashlib.sha256(raw).hexdigest()[:8]:
            raise Refused("bad_shape", "key-remove request id does not name the credential")
    elif target is not None:
        raise Refused("bad_shape", "record target_credential")

    check_subject(kind, rec["subject"], cfg)
    if kind in SUBJECT_KINDS and req[-8:] != subject_id8(rec["subject"]):
        raise Refused("bad_shape", "request id does not name the subject")

    # time and nonce
    issued, not_after, nonce = rec["issued"], rec["not_after"], rec["nonce"]
    if not _is_int(issued) or not _is_int(not_after):
        raise Refused("bad_shape", "record times")
    if not issued < not_after <= issued + RECORD_LIFE_S:
        raise Refused("bad_shape", "record life")
    if not isinstance(nonce, str) or not HEX32_RE.fullmatch(nonce):
        raise Refused("bad_shape", "record nonce")

    # relying party
    if not isinstance(rec["rp_id"], str) or rec["rp_id"] != cfg.rp_id:
        raise Refused("bad_rpid", "record rp_id")
    if not isinstance(rec["origin"], str) or rec["origin"] != cfg.origin or rec["origin"] != "https://" + cfg.rp_id:
        raise Refused("bad_origin", "record origin")

    check_time(rec, now)


def check_time(rec: dict, now: int) -> None:
    if not _is_int(now):
        raise Refused("bad_shape", "clock")
    if now < rec["issued"]:
        raise Refused("not_yet")
    if now >= rec["not_after"]:
        raise Refused("expired")


def parse_assertion(asr: dict) -> dict:
    """The assertion shape and limits; returns the decoded bytes."""
    if not isinstance(asr, dict) or set(asr) != ASSERTION_KEYS:
        raise Refused("bad_shape", "assertion keys")
    out = {
        "credential_id": asr["credential_id"],
        "credential_raw": _b64u(asr["credential_id"], 16, 1023),
        "authenticator_data": _b64u(asr["authenticator_data"], 50, 2048),
        "client_data_json": _b64u(asr["client_data_json"], 1, 4096),
        "signature": _b64u(asr["signature"], 1, 512),
    }
    if asr["user_handle"] is not None:
        _b64u(asr["user_handle"], 0, 128)
    return out


# ------------------------------------------------------------------ client data and authenticator data (steps 2, 3)


def check_client_data(cdj: bytes, challenge: bytes, origin: str, *, desk: bool = False) -> None:
    """Section 7.2 steps on C: UTF-8 decode (a leading BOM is stripped per the spec note), JSON parse, type,
    challenge, origin, crossOrigin, topOrigin. topOrigin present is always refused: this relying party never
    expects to be framed."""
    if cdj.startswith(b"\xef\xbb\xbf"):
        cdj = cdj[3:]
    try:
        c = canon.parse(cdj)
    except canon.CanonError:
        raise Refused("bad_shape", "clientDataJSON") from None
    if not isinstance(c, dict):
        raise Refused("bad_shape", "clientDataJSON")
    if (desk and c.get("item17_desk") is not True) or (not desk and "item17_desk" in c):
        raise Refused("bad_shape", "clientDataJSON desk marker")
    if c.get("type") != "webauthn.get":
        raise Refused("bad_type")
    if not isinstance(c.get("challenge"), str) or c["challenge"] != canon.b64u_encode(challenge):
        raise Refused("bad_challenge")
    if not isinstance(c.get("origin"), str) or c["origin"] != origin:
        raise Refused("bad_origin")
    if "crossOrigin" in c and c["crossOrigin"] is not False:
        raise Refused("cross_origin")
    if "topOrigin" in c:
        raise Refused("top_origin")


def check_authenticator_data(ad: bytes, rp_id: str, *, require_uv: bool = True, allow_hmac_secret: bool = False,
                             require_hmac_secret: bool = False) -> tuple[int, int]:
    """Check the RP and signed flags. The operator browser PRF allows hmac-secret; the desk ceremony requires it."""
    if len(ad) < 37:
        raise Refused("bad_shape", "authenticatorData too short")
    if ad[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise Refused("bad_rpid", "rpIdHash")
    flags = ad[32]
    if flags & FLAG_AT:
        raise Refused("bad_shape", "authenticatorData has attested data")
    if require_hmac_secret or (allow_hmac_secret and flags & FLAG_ED):
        # CTAP hmac-secret returns a single encrypted 32-byte result (48
        # including the protocol 2 IV). Keep these signed bytes intact.
        ext = ad[37:]
        prefix = b"\xa1\x6bhmac-secret\x58"
        if (not flags & FLAG_ED or len(ext) not in (len(prefix) + 33, len(prefix) + 49)
                or not ext.startswith(prefix) or ext[len(prefix)] != len(ext) - len(prefix) - 1):
            raise Refused("bad_shape", "expected signed hmac-secret extension")
    elif flags & FLAG_ED or len(ad) != 37:
        raise Refused("bad_shape", "authenticatorData has unsolicited extensions")
    if not flags & FLAG_UP:
        raise Refused("no_up")
    if require_uv and not flags & FLAG_UV:
        raise Refused("no_uv")
    if flags & FLAG_BS and not flags & FLAG_BE:
        raise Refused("bad_shape", "BS set without BE")
    return flags, int.from_bytes(ad[33:37], "big")


# ------------------------------------------------------------------ approvers


def pem_to_der(pem: str) -> bytes:
    lines = pem.strip().split("\n")
    if len(lines) < 3 or lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise Refused("bad_shape", "public key PEM")
    body = "".join(ln.strip() for ln in lines[1:-1])
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", body) or len(body) % 4:
        raise Refused("bad_shape", "public key PEM")
    try:
        return base64.b64decode(body, validate=True)
    except ValueError:
        raise Refused("bad_shape", "public key PEM") from None


def spki_matches_alg(der: bytes, alg: int) -> bool:
    if alg == ALG_ES256:
        return len(der) == 91 and der.startswith(SPKI_P256_PREFIX)
    if alg == ALG_EDDSA:
        return len(der) == 44 and der.startswith(SPKI_ED25519_PREFIX)
    return False


def load_approvers(b: bytes, rp_id: str, *, sas_labels: bool = False) -> dict[str, Credential]:
    """Parse a checked approvers file. Sas's dedicated root-private registry allows free-text labels.
    A credential whose alg is not -7 or -8 is kept with its alg so that an assertion by it refuses bad_alg."""
    if not isinstance(b, (bytes, bytearray)) or len(b) > APPROVERS_MAX:
        raise Refused("bad_shape", "approvers size")
    try:
        doc = canon.parse(bytes(b))
    except canon.CanonError:
        raise Refused("bad_shape", "approvers JSON") from None
    if not isinstance(doc, dict) or set(doc) != {"v", "rp_id", "credentials"}:
        raise Refused("bad_shape", "approvers keys")
    if doc["v"] != 1 or not _is_int(doc["v"]):
        raise Refused("bad_version", "approvers")
    creds = doc["credentials"]
    if not isinstance(creds, list):        # no count cap: the 64 KiB file size is the limit
        raise Refused("bad_shape", "approvers credentials")
    # Changing between mobile-only and browser backup does not change a mobile key's relying-party binding.
    if doc["rp_id"] != rp_id and not (
            MOBILE_RP in (doc["rp_id"], rp_id) and isinstance(doc["rp_id"], str) and doc["rp_id"]
            and all(isinstance(c, dict) and c.get("kind") == "mobile" for c in creds)):
        raise Refused("bad_rpid", "approvers rp_id")
    out: dict[str, Credential] = {}
    for c in creds:
        if not isinstance(c, dict) or set(c) != CREDENTIAL_KEYS:
            raise Refused("bad_shape", "approvers credential keys")
        _b64u(c["id"], 16, 1023)
        if c["id"] in out:
            raise Refused("bad_shape", "approvers duplicate id")
        if not (_printable(c["label"], 1, 80) if sas_labels else
                isinstance(c["label"], str) and LABEL_RE.fullmatch(c["label"])):
            raise Refused("bad_shape", "approvers label")
        if c["kind"] not in ("platform", "security-key", "desk", "mobile"):
            raise Refused("bad_shape", "approvers kind")
        if not _is_int(c["alg"]):
            raise Refused("bad_shape", "approvers alg")
        if not isinstance(c["spki_pem"], str) or not _hex64(c["spki_sha256"]):
            raise Refused("bad_shape", "approvers key")
        der = pem_to_der(c["spki_pem"])
        if hashlib.sha256(der).hexdigest() != c["spki_sha256"]:
            raise Refused("bad_shape", "approvers spki_sha256")
        if c["alg"] in ALGS and not spki_matches_alg(der, c["alg"]):
            raise Refused("bad_shape", "approvers key type does not match alg")
        if not isinstance(c["aaguid"], str) or len(c["aaguid"]) > 64:
            raise Refused("bad_shape", "approvers aaguid")
        if not isinstance(c["be"], bool) or not isinstance(c["bs_at_enroll"], bool) or not _is_int(c["enrolled"]):
            raise Refused("bad_shape", "approvers flags")
        if (c["enrolled_by"], c["proven"]) not in PROVENANCE:
            raise Refused("bad_shape", "approvers provenance")
        if c["kind"] == "desk" and (c["enrolled_by"] != "desk" or c["be"]):
            raise Refused("bad_shape", "desk credential provenance or backup eligibility")
        if (c["kind"] == "mobile") != (c["enrolled_by"] == "mobile") or (
                c["kind"] == "mobile" and (c["alg"] != ALG_ES256 or c["be"] or c["bs_at_enroll"] or c["aaguid"]
                                           or c["id"] != canon.b64u_encode(hashlib.sha256(der).digest()))):
            raise Refused("bad_shape", "mobile credential provenance or key")
        if c["label"] in {x.label for x in out.values()}:
            raise Refused("bad_shape", "approvers duplicate label")
        out[c["id"]] = Credential(c["id"], c["label"], c["kind"], c["alg"], der, c["be"])
    return out


# ------------------------------------------------------------------ signature (openssl, file arguments only)


def _der_to_pem(der: bytes) -> bytes:
    body = base64.b64encode(der).decode("ascii")
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) +
            "\n-----END PUBLIC KEY-----\n").encode("ascii")


def verify_signature(alg: int, spki_der: bytes, data: bytes, sig: bytes) -> None:
    """Section 7.2: sig over authData || SHA-256(cData) with the stored public key. Refused bad_signature unless
    openssl ran and said the signature verifies."""
    if alg not in ALGS:
        raise Refused("bad_alg")
    if not spki_matches_alg(spki_der, alg):
        raise Refused("bad_shape", "key type does not match alg")
    if alg == ALG_EDDSA and len(sig) != 64:
        raise Refused("bad_signature", "Ed25519 signature length")
    if alg == ALG_ES256 and not (8 <= len(sig) <= 72 and sig[0] == 0x30):
        raise Refused("bad_signature", "ES256 signature is not DER")
    if not os.path.isfile(OPENSSL):
        raise Refused("bad_shape", "openssl missing")
    d = tempfile.mkdtemp(prefix="approve_verify_")
    try:
        os.chmod(d, 0o700)
        paths = {}
        for name, content in (("pub.pem", _der_to_pem(spki_der)), ("data.bin", data), ("sig.bin", sig)):
            p = os.path.join(d, name)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(content)
            paths[name] = p
        if alg == ALG_ES256:
            argv = [OPENSSL, "dgst", "-sha256", "-verify", paths["pub.pem"], "-signature", paths["sig.bin"],
                    paths["data.bin"]]
            ok_text = b"Verified OK"
        else:
            argv = [OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", paths["pub.pem"], "-rawin",
                    "-in", paths["data.bin"], "-sigfile", paths["sig.bin"]]
            ok_text = b"Signature Verified Successfully"
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env={}, cwd=d,
                               timeout=OPENSSL_TIMEOUT_S, check=False)
        except (OSError, subprocess.SubprocessError):
            raise Refused("bad_shape", "openssl did not run") from None
        if p.returncode != 0 or p.stdout.strip() != ok_text:
            raise Refused("bad_signature")
    finally:
        for name in ("pub.pem", "data.bin", "sig.bin"):
            try:
                os.unlink(os.path.join(d, name))
            except FileNotFoundError:
                pass
        os.rmdir(d)


# ------------------------------------------------------------------ checked files


class FileCheck(Exception):
    def __init__(self, why: str, missing: bool = False):
        super().__init__(why)
        self.missing = missing


def read_checked(path: str, owner_uid: int, max_bytes: int, *, private: bool = False) -> bytes:
    """Walk from / without symlinks. Check the owner, link count, mode, size and regular file type."""
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        raise FileCheck("path")
    parts = [p for p in path.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts) or path != "/" + "/".join(parts):
        raise FileCheck("path")   # one spelling only: no trailing slash, no empty component
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for p in parts[:-1]:
            try:
                nfd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            except FileNotFoundError:
                raise FileCheck("missing", missing=True) from None
            except OSError as e:
                raise FileCheck(f"folder {errno.errorcode.get(e.errno, e.errno)}") from None
            os.close(dfd)
            dfd = nfd
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
        except FileNotFoundError:
            raise FileCheck("missing", missing=True) from None
        except OSError as e:
            raise FileCheck(f"open {errno.errorcode.get(e.errno, e.errno)}") from None
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileCheck("not a regular file")
        if st.st_nlink != 1:
            raise FileCheck("link count")
        if st.st_uid != owner_uid:
            raise FileCheck("owner")
        if st.st_mode & (0o077 if private else 0o022):
            raise FileCheck("not private" if private else "group or other write")
        if st.st_size > max_bytes:
            raise FileCheck("size")
        chunks, total = [], 0
        while True:
            c = os.read(fd, 65536)
            if not c:
                break
            total += len(c)
            if total > max_bytes:
                raise FileCheck("size")
            chunks.append(c)
        return b"".join(chunks)
    finally:
        os.close(fd)


# ------------------------------------------------------------------ state, under one flock


class StateLock:
    def __init__(self, state: "State"):
        self.state = state
        self.fd: int | None = None

    @property
    def held(self) -> bool:
        return self.fd is not None


class State:
    """The executor's state folder (/var/lib/<prefix>-approve/exec).
    Owned by this process's euid, no group or other access. Files missing are read as their empty form; a file
    that exists but fails any check refuses."""

    NAMES = ("used_nonces.json", "counters.json", "revoked.json", "batches.json")

    def __init__(self, path: str):
        self.path = path

    def _dirfd(self) -> int:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            raise Refused("bad_shape", "state folder") from None
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            os.close(fd)
            raise Refused("bad_shape", "state folder owner or mode")
        return fd

    def locked(self):
        return _LockCtx(self)

    def read(self, name: str):
        if name not in self.NAMES:
            raise Refused("bad_shape", "state name")
        dfd = self._dirfd()
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
            except FileNotFoundError:
                return _empty(name)
            except OSError:
                raise Refused("bad_shape", f"state {name} unreadable") from None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid() or \
                        st.st_mode & 0o077 or st.st_size > STATE_FILE_MAX:
                    raise Refused("bad_shape", f"state {name} owner, mode or size")
                b = b""
                while True:
                    c = os.read(fd, 65536)
                    if not c:
                        break
                    b += c
                    if len(b) > STATE_FILE_MAX:
                        raise Refused("bad_shape", f"state {name} size")
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
        try:
            doc = canon.parse_canonical(b)
        except canon.CanonError:
            raise Refused("bad_shape", f"state {name} not canonical JSON") from None
        _check_state(name, doc)
        return doc

    def write(self, lock: StateLock, name: str, doc) -> None:
        """Atomic: temp file, fsync, rename, fsync folder. Only under the lock."""
        if lock is None or not lock.held or lock.state is not self:
            raise Refused("bad_shape", "state written without the lock")
        _check_state(name, doc)
        data = canon.canonical(doc)
        if len(data) > STATE_FILE_MAX:   # the reader refuses such a file: refuse it here and keep the old one
            raise Refused("too_big", f"state {name} would pass {STATE_FILE_MAX} bytes")
        dfd = self._dirfd()
        tmp = f".{name}.tmp.{os.getpid()}"
        try:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=dfd)
            try:
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    view = view[n:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            os.fsync(dfd)
        finally:
            os.close(dfd)


class _LockCtx:
    def __init__(self, state: State):
        self.state = state
        self.lock = StateLock(state)

    def __enter__(self) -> StateLock:
        dfd = self.state._dirfd()
        try:
            fd = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        except OSError:
            os.close(dfd)
            raise Refused("bad_shape", "state lock file") from None
        os.close(dfd)
        deadline = time.monotonic() + LOCK_WAIT_S
        while True:   # waiting for the lock is not a retry: nothing has been changed yet
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(fd)
                    raise Refused("busy", "state lock held") from None
                time.sleep(0.02)
            except OSError:
                os.close(fd)
                raise Refused("bad_shape", "state lock") from None
        self.lock.fd = fd
        return self.lock

    def __exit__(self, *exc) -> None:
        fd, self.lock.fd = self.lock.fd, None
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _empty(name: str):
    return {
        "used_nonces.json": {"v": 1, "nonces": {}},
        "counters.json": {"v": 1, "credentials": {}},
        "revoked.json": {"v": 1, "revoked": []},
        "batches.json": {"v": 1, "batches": {}},
    }[name]


def _check_state(name: str, d) -> None:
    bad = Refused("bad_shape", f"state {name} shape")
    if not isinstance(d, dict) or d.get("v") != 1 or not _is_int(d.get("v")):
        raise bad
    if name == "used_nonces.json":
        if set(d) != {"v", "nonces"} or not isinstance(d["nonces"], dict):
            raise bad
        for k, v in d["nonces"].items():
            if not HEX32_RE.fullmatch(k) or not _is_int(v):
                raise bad
    elif name == "counters.json":
        if set(d) != {"v", "credentials"} or not isinstance(d["credentials"], dict):
            raise bad
        for k, v in d["credentials"].items():
            if not canon.B64U_RE.fullmatch(k) or not isinstance(v, dict) or set(v) != {"count", "last"} or \
                    not _is_int(v["count"]) or not _is_int(v["last"]) or not 0 <= v["count"] < 2 ** 32:
                raise bad
    elif name == "revoked.json":
        if set(d) != {"v", "revoked"} or not isinstance(d["revoked"], list):
            raise bad
        for e in d["revoked"]:
            if not isinstance(e, dict) or set(e) != {"credential_id", "at", "by", "record_nonce"} or \
                    not isinstance(e["credential_id"], str) or not canon.B64U_RE.fullmatch(e["credential_id"]) or \
                    not _is_int(e["at"]) or e["by"] not in ("page", "desk", "mobile") or \
                    not (e["record_nonce"] is None or (isinstance(e["record_nonce"], str)
                                                       and HEX32_RE.fullmatch(e["record_nonce"]))):
                raise bad
    elif name == "batches.json":
        if set(d) != {"v", "batches"} or not isinstance(d["batches"], dict) or len(d["batches"]) > 1000:
            raise bad
        for k, e in d["batches"].items():
            if not HEX64_RE.fullmatch(k) or not isinstance(e, dict) or set(e) != {"credential_id", "count", "until"} or \
                    not isinstance(e["credential_id"], str) or not canon.B64U_RE.fullmatch(e["credential_id"]) or \
                    not _is_int(e["count"]) or not 0 <= e["count"] < 2 ** 32 or not _is_int(e["until"]):
                raise bad
    else:
        raise bad


def revoked_ids(state: State) -> set[str]:
    return {e["credential_id"] for e in state.read("revoked.json")["revoked"]}


# ------------------------------------------------------------------ phase one: pure checks


def verify(envelope: bytes, cfg: Config, approvers: dict[str, Credential], state: State, expect: Expect,
           now: int, *, desk_spki_der: bytes | None = None) -> Verified:
    """Steps 1, 2, 3, 4 and 7 (parts that need no state). No lock, no writes. Raises Refused.
    Proof master (the recovery phrase): steps 2-4 do not apply; the typed phrase travels in Verified.master_password
    and the caller checks it (common/approve_enroll.master_check) before commit."""
    cfg.check()
    if not isinstance(expect, Expect) or not isinstance(approvers, dict):
        raise Refused("bad_shape", "caller inputs")
    env = parse_envelope(envelope)
    rec = env.record
    check_record(rec, cfg, now)                                                   # step 1
    chal = challenge_of(rec)
    signed_chal, batch_hex = chal, None
    if env.batch is not None:
        if env.proof == "master" or rec["kind"] not in BATCH_KINDS:
            raise Refused("not_eligible", "this kind needs a touch of its own")
        if rec["kind"] == "touch" and expect.fixed is not False:
            raise Refused("fixed_row", "a fixed row needs a touch of its own")
        if chal not in env.batch:
            raise Refused("bad_challenge", "the record is not in the batch")
        signed_chal = batch_challenge(env.batch)
        batch_hex = signed_chal.hex()
    if env.proof == "master":
        if rec["kind"] == "sas-on":
            raise Refused("not_eligible", "Sas Mode needs a key of its own")
        _check_kind_pure(rec, MASTER, approvers)                          # step 7
        return Verified(record=rec, record_bytes=env.record_bytes, challenge=chal, credential=MASTER,
                        sign_count=0, uv=False, be=False, bs=False,
                        approver_ids=sorted(approvers), proof="master", master_password=env.master_password,
                        new_key=env.new_key)
    if env.proof == "mobile":
        cred = check_mobile_proof(env.mobile, chal, approvers, state)
        _check_kind_pure(rec, cred, approvers)
        return Verified(record=rec, record_bytes=env.record_bytes, challenge=chal, credential=cred,
                        sign_count=0, uv=False, be=False, bs=False,
                        approver_ids=sorted(approvers), proof="mobile", new_key=env.new_key)
    a = parse_assertion(env.assertion)
    desk = env.proof == "desk"
    cred = approvers.get(a["credential_id"])                                      # step 4
    if cred is None:
        raise Refused("unknown_credential")
    if cred.id in revoked_ids(state):
        raise Refused("revoked")
    if cred.alg not in ALGS:
        raise Refused("bad_alg")
    if cred.kind == "mobile":
        raise Refused("unknown_credential")
    if desk != (cred.kind == "desk"):
        raise Refused("desk_only")
    check_client_data(a["client_data_json"], signed_chal, cfg.origin, desk=desk)
    flags, count = check_authenticator_data(a["authenticator_data"], cfg.rp_id, require_uv=not desk)
    be = bool(flags & FLAG_BE)
    if be != cred.be or (desk and be):
        raise Refused("be_changed")
    if desk:
        from common import approve_desk

        if not isinstance(desk_spki_der, bytes) or not spki_matches_alg(desk_spki_der, ALG_EDDSA):
            raise Refused("desk_sig")
        message = approve_desk.desk_message(a["credential_raw"], a["authenticator_data"], a["client_data_json"])
        try:
            verify_signature(ALG_EDDSA, desk_spki_der, message, env.desk_sig)
        except Refused:
            raise Refused("desk_sig") from None
    signed = a["authenticator_data"] + hashlib.sha256(a["client_data_json"]).digest()
    verify_signature(cred.alg, cred.spki_der, signed, a["signature"])

    _check_kind_pure(rec, cred, approvers)                                 # step 7
    return Verified(record=rec, record_bytes=env.record_bytes, challenge=chal, credential=cred, sign_count=count,
                    uv=bool(flags & FLAG_UV), be=be, bs=bool(flags & FLAG_BS),
                    approver_ids=sorted(approvers), proof=env.proof, new_key=env.new_key, batch=batch_hex)


def _check_kind_pure(rec: dict, cred: Credential, approvers: dict) -> None:
    kind = rec["kind"]
    if kind == "key-remove":
        target = rec["target_credential"]
        if target not in approvers:
            raise Refused("unknown_credential", "the key to remove is not enrolled here")
        if target == cred.id:
            raise Refused("last_credential", "a key cannot approve its own removal: use another key or the "
                          "recovery phrase")
    if kind == "key-add":
        if rec["subject"]["credential_id"] in approvers:
            raise Refused("already_enrolled", "that key is enrolled already")
        if rec["subject"]["label"] in {c.label for c in approvers.values()}:
            raise Refused("already_enrolled", "that label is taken")


# ------------------------------------------------------------------ phase two: inside the state lock


def commit(v: Verified, state: State, lock: StateLock, now: int) -> Committed:
    """Steps 6 and 5 plus a repeat of the expiry and revocation checks, under the lock the caller holds, then the
    nonce and counter written and fsynced. Refused: nothing is written. A recovery-phrase proof has no counter
    (step 5 is skipped); mobile proofs have no WebAuthn counter either."""
    if not isinstance(v, Verified) or lock is None or not lock.held or lock.state is not state:
        raise Refused("bad_shape", "commit without the state lock")
    rec, cred = v.record, v.credential
    kind = rec["kind"]
    master = v.proof == "master"
    counted = v.proof in ("webauthn", "desk")
    if (v.proof not in ("master", "webauthn", "desk", "mobile") or master != (cred is MASTER)
            or (v.proof == "desk") != (cred.kind == "desk") or (v.proof == "mobile") != (cred.kind == "mobile")):
        raise Refused("bad_shape", "proof and credential disagree")
    check_time(rec, now)                                               # step 1 again
    revoked = state.read("revoked.json")
    rev_ids = {e["credential_id"] for e in revoked["revoked"]}
    if not master and cred.id in rev_ids:                              # step 4 again
        raise Refused("revoked")

    nonces = state.read("used_nonces.json")                            # step 6
    if rec["nonce"] in nonces["nonces"]:
        raise Refused("nonce_used")

    counters = state.read("counters.json") if counted else None        # step 5
    prev = counters["credentials"].get(cred.id) if counted else None
    stored = prev["count"] if prev else 0
    # a batch proof: every member carries the same assertion, so its count may equal the stored one exactly when an
    # earlier member of THIS batch (same batch challenge, same credential, same count) was committed here
    batches = state.read("batches.json") if v.batch is not None else None
    if batches is not None and (v.batch is None or not HEX64_RE.fullmatch(v.batch) or not counted or
                                kind not in BATCH_KINDS):
        raise Refused("bad_shape", "batch in commit")
    seen = batches["batches"].get(v.batch) if batches is not None else None
    same_batch = seen is not None and seen["credential_id"] == cred.id and seen["count"] == v.sign_count and \
        seen["until"] >= now
    if counted and kind != "key-remove" and not same_batch:
        new = v.sign_count
        if (stored != 0 or new != 0) and new <= stored:
            raise Refused("clone_signal", alert=True)

    already = False                                                    # step 7, the parts that need state
    if kind == "key-remove":
        target = rec["target_credential"]
        if target in rev_ids:
            already = True
        elif not master and not [c for c in v.approver_ids if c != target and c not in rev_ids]:
            raise Refused("last_credential")

    if already:
        return Committed(nonce=rec["nonce"], credential_label=cred.label, already_revoked=True,
                         previous_count=stored)

    keep_after = now - NONCE_KEEP_S
    pruned = {n: na for n, na in nonces["nonces"].items() if na >= keep_after}
    pruned[rec["nonce"]] = rec["not_after"]
    state.write(lock, "used_nonces.json", {"v": 1, "nonces": pruned})  # nonce file first
    if kind == "key-remove":
        lst = list(revoked["revoked"]) + [{"credential_id": rec["target_credential"], "at": now, "by": "page",
                                           "record_nonce": rec["nonce"]}]
        state.write(lock, "revoked.json", {"v": 1, "revoked": lst})
        if counted and v.sign_count > stored:   # a delayed removal is accepted; its counter is still observed
            cs = dict(counters["credentials"])
            cs[cred.id] = {"count": v.sign_count, "last": now}
            state.write(lock, "counters.json", {"v": 1, "credentials": cs})
    elif counted and not same_batch:
        if batches is not None:   # before the counter: a crash between the two leaves the batch's members usable
            bs = {k: e for k, e in batches["batches"].items() if e["until"] >= now}
            bs[v.batch] = {"credential_id": cred.id, "count": v.sign_count, "until": now + BATCH_KEEP_S}
            state.write(lock, "batches.json", {"v": 1, "batches": bs})
        cs = dict(counters["credentials"])
        cs[cred.id] = {"count": v.sign_count, "last": now}
        state.write(lock, "counters.json", {"v": 1, "credentials": cs})
    return Committed(nonce=rec["nonce"], credential_label=cred.label, previous_count=stored)
