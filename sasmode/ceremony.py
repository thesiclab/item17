# SPDX-License-Identifier: Apache-2.0
"""The enrolled-device boundary and one in-memory Sas On ceremony."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
import threading
from typing import TYPE_CHECKING

from common import approve_canon as canon, approve_desk as desk, approve_verify as av
from common import config, paths
from sasmode import status
if TYPE_CHECKING:
    from sasmode.envelope import Envelope
    from sasmode.factors import VerifiedPRF

POLICIES = {"desk-touch": "desk", "web-touch-uv": "security-key", "web-fingerprint-only": "platform"}
MAX_DEVICES = 8


def enabled() -> bool:
    return bool(config.site().v("sas", "vault_provider"))


@dataclass(frozen=True, slots=True)
class Choice:
    credential: av.Credential
    policy: str
    rp_id: str
    origin: str

    @property
    def desk(self) -> bool:
        return self.policy == "desk-touch"


class Registry:
    def __init__(self, *, approval_dir=None, path=None, envelopes=None, owner=0):
        self.approval_dir = approval_dir
        self.path = path
        self.envelopes = envelopes
        self.owner = owner

    @contextmanager
    def locked(self):
        fd = status.root_directory(self.approval_dir or paths.APPROVE_ETC)
        try:
            # The publisher takes this directory exclusively during stop and publication.
            # Never wait for enrollment with the approval queue locked.
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def _read(self, *, recovery=False) -> dict:
        raw = av.read_checked(self.path or paths.SAS_DEVICES, self.owner, av.APPROVERS_MAX, private=True)
        doc = canon.parse_canonical(raw)
        fields = {"v", "rp_id", "credentials", "tpm_sealed_sha256"}
        if (not isinstance(doc, dict) or type(doc.get("v")) is not int
                or not ((doc["v"] == 2 and set(doc) == fields | {"tpm_pcrs"}
                         and isinstance(doc["tpm_pcrs"], list))
                        or (recovery and doc["v"] == 1 and set(doc) == fields))
                or not isinstance(doc["rp_id"], str) or not isinstance(doc["credentials"], list)
                or not 1 <= len(doc["credentials"]) <= MAX_DEVICES or not av._hex64(doc["tpm_sealed_sha256"])):
            raise ValueError("invalid Sas Mode registry")
        return doc

    def tpm(self, *, recovery=False):
        from sasmode.factors import SystemdTPM

        doc = self._read(recovery=recovery)
        if recovery:
            # Terminal recovery uses the original pinned blob's TPM policy.
            # It must publish a fresh seal under the current policy, never a live lease.
            return SystemdTPM(tuple(doc.get("tpm_pcrs", ())), bytes.fromhex(doc["tpm_sealed_sha256"]))
        return SystemdTPM.from_site(doc["tpm_sealed_sha256"], enrolled_pcrs=tuple(doc["tpm_pcrs"]))

    def choices(self, rp_id: str, origin: str, ordinary: dict, state: av.State) -> dict[str, Choice]:
        doc = self._read()
        del doc["tpm_sealed_sha256"], doc["tpm_pcrs"]
        doc["v"] = 1  # the ordinary approver loader consumes version 1
        policies = []
        for entry in doc["credentials"]:
            if not isinstance(entry, dict):
                raise ValueError("invalid Sas Mode device")
            policy = entry.pop("policy", None)
            if not isinstance(policy, str) or policy not in POLICIES or POLICIES[policy] != entry.get("kind"):
                raise ValueError("Sas Mode device policy not commissioned")
            if entry.get("be") is not False or entry.get("bs_at_enroll") is not False:
                raise ValueError("Sas Mode devices must be non-backup-eligible")
            policies.append(policy)
        devices = av.load_approvers(canon.canonical(doc), rp_id, sas_labels=True)
        if devices.keys() & ordinary.keys():
            raise ValueError("Sas Mode requires dedicated credentials")
        revoked = av.revoked_ids(state)
        return {cid: Choice(cred, policy, rp_id, origin) for (cid, cred), policy in zip(devices.items(), policies)
                if cid not in revoked and cred.alg in av.ALGS}

    def envelope(self, choice: Choice) -> Envelope:
        cid = canon.b64u_decode(choice.credential.id)
        return self.device_envelope(hashlib.sha256(cid).hexdigest())

    def device_envelope(self, factor_id: str) -> Envelope:
        from sasmode.envelope import Envelope, FactorType

        if not av._hex64(factor_id):
            raise ValueError("invalid Sas Mode factor ID")
        target = os.path.join(self.envelopes or paths.SAS_ENVELOPES, factor_id + ".bin")
        envelope = Envelope.decode(av.read_checked(target, self.owner, 66 * 1024, private=True))
        meta = envelope.metadata
        if (meta.installation_id != paths.PREFIX or meta.factor_type is not FactorType.PRF
                or meta.factor_id != factor_id):
            raise ValueError("wrong Sas Mode device envelope")
        return envelope


def _verify(choice: Choice, challenge: bytes, assertion: dict, result: str, desk_sig: bytes | None,
            desk_key: bytes | None, *, local_enrollment=False) -> tuple[VerifiedPRF, int, int]:
    from sasmode.factors import VerifiedPRF

    cred = choice.credential
    match cred:
        case av.Credential(be=False) if POLICIES.get(choice.policy) == cred.kind:
            pass
        case _:
            raise av.Refused("not_eligible", "wrong Sas Mode device policy")
    a = av.parse_assertion(assertion)
    if a["credential_id"] != cred.id:
        raise av.Refused("unknown_credential", "not the selected Sas Mode device")
    ad, cdj = a["authenticator_data"], a["client_data_json"]
    av.check_client_data(cdj, challenge, choice.origin, desk=choice.desk)
    flags, count = av.check_authenticator_data(ad, choice.rp_id, require_uv=not choice.desk,
                                                 allow_hmac_secret=not choice.desk,
                                                 require_hmac_secret=choice.desk)
    if flags & av.FLAG_BE:
        raise av.Refused("be_changed")
    if choice.desk and flags & av.FLAG_UV:
        raise av.Refused("not_eligible", "Sas desk touch requires the presence-only factor")
    output = av._b64u(result, 43, 43)
    if choice.desk and not local_enrollment:
        if desk_sig is None or desk_key is None or not av.spki_matches_alg(desk_key, av.ALG_EDDSA):
            raise av.Refused("desk_sig")
        try:
            av.verify_signature(av.ALG_EDDSA, desk_key, desk.prf_message(a["credential_raw"], ad, cdj, output),
                                desk_sig)
        except av.Refused:
            raise av.Refused("desk_sig") from None
    av.verify_signature(cred.alg, cred.spki_der, ad + hashlib.sha256(cdj).digest(), a["signature"])
    # A web PRF result travels alongside the assertion on the confidential signer channel.
    # The broker authenticates the factor itself when opening the selected envelope.
    return VerifiedPRF(challenge, a["credential_raw"], output), flags, count


def verify_prf(choice: Choice, challenge: bytes, body: dict, *, desk_key: bytes | None = None,
               local_enrollment: bool = False) -> VerifiedPRF:
    """Verify commissioning proof. Local enrollment evaluates its desk key directly as root."""
    keys = {"assertion", "prf"} | ({"desk_sig"} if choice.desk and not local_enrollment else set())
    if not isinstance(body, dict) or set(body) != keys:
        raise av.Refused("bad_shape", "Sas Mode device proof")
    sig = av._b64u(body["desk_sig"], 86, 86) if "desk_sig" in body else None
    proof, _flags, _count = _verify(choice, challenge, body["assertion"], body["prf"], sig, desk_key,
                                    local_enrollment=local_enrollment)
    return proof


def verify_record(env: av.Envelope, cfg: av.Config, choice: Choice, challenge: bytes, now: int,
                  desk_key: bytes | None) -> tuple[av.Verified, VerifiedPRF]:
    """Authenticate the chosen key and return public counter data separately from the factor."""
    av.check_record(env.record, cfg, now)
    if env.prf is None or env.proof != ("desk" if choice.desk else "webauthn"):
        raise av.Refused("not_eligible", "Sas Mode needs the selected device's PRF proof")
    proof, flags, count = _verify(choice, challenge, env.assertion, env.prf, env.desk_sig, desk_key)
    verified = av.Verified(record=env.record, record_bytes=env.record_bytes, challenge=challenge,
                           credential=choice.credential, sign_count=count, uv=bool(flags & av.FLAG_UV),
                           be=False, bs=False, proof=env.proof)
    return verified, proof


@dataclass(frozen=True, slots=True)
class Ticket:
    record: dict
    choice: Choice
    challenge: bytes
    deadline: int
    session: tuple[str, int, int]

    @property
    def activation(self) -> str:
        return self.record["subject"]["activation"]


class Ceremony:
    """One outstanding activation, never restored from the persisted approval queue."""

    def __init__(self, *, clock_ns=status.boottime_ns):
        self.clock = clock_ns
        self.pending = None
        self.lock = threading.RLock()
        self.ticket = self.starting = None
        self.cancelled = False
        self.stopping = 0

    def issue(self, record: dict, choice: Choice, envelope: Envelope, session) -> Ticket:
        from sasmode.challenge import ChallengeError, PendingChallenge, TTL

        with self.lock:
            if self.stopping or self.starting is not None:
                raise av.Refused("busy", "Sas Mode transition in progress")
            if self.pending is None:
                self.pending = PendingChallenge(clock_ns=self.clock)
            challenge = av.challenge_of(record)
            ticket = Ticket(record, choice, challenge, self.clock() + TTL * 10**9, session)
            try:
                self.pending.issue(envelope, activation_id=ticket.activation, challenge=challenge)
            except ChallengeError:
                raise av.Refused("busy", "Sas Mode is waiting for its selected device") from None
            self.ticket = ticket
            return ticket

    def find(self, request: str) -> Ticket | None:
        with self.lock:
            t = self.ticket
            return t if t is not None and t.record["request"] == request and self.clock() < t.deadline else None

    def discard(self, request: str) -> None:
        with self.lock:
            if self.ticket is not None and self.ticket.record["request"] == request:
                self.pending.cancel()
                self.ticket = None

    @contextmanager
    def claim(self, record: dict):
        # The first attempt at this record spends the ticket even if its proof is bad.
        with self.lock:
            ticket = self.ticket
            if ticket is None or ticket.record != record:
                raise av.Refused("record_replaced", "no matching Sas Mode challenge")
            if self.clock() >= ticket.deadline:
                self.pending.cancel()
                self.ticket = None
                raise av.Refused("expired", "Sas Mode challenge expired")
            self.ticket = None
            self.starting = ticket
            self.cancelled = False
        try:
            yield ticket
        finally:
            with self.lock:
                self.pending.cancel()
                self.starting = None

    def consume(self, ticket: Ticket, proof: VerifiedPRF, envelope: Envelope) -> bytes:
        from sasmode.challenge import ChallengeError

        with self.lock:
            if self.cancelled:
                raise av.Refused("expired", "Sas Mode was turned off or locked up")
            try:
                return self.pending.consume(proof, envelope, activation_id=ticket.activation)
            except ChallengeError:
                raise av.Refused("expired", "Sas Mode challenge expired or enrollment changed") from None

    def current(self, ticket: Ticket) -> bool:
        with self.lock:
            return self.starting is ticket and not self.cancelled

    @contextmanager
    def committing(self, ticket):
        """Cancellation and the broker's readiness commit are mutually exclusive."""
        with self.lock:
            if not self.current(ticket):
                raise OSError("Sas Mode activation cancelled")
            yield

    @contextmanager
    def stop(self):
        # Invalidate admission before stopping systemd, including while start() waits for readiness.
        with self.lock:
            self.stopping += 1
            self.cancelled = True
            if self.pending is not None:
                self.pending.cancel()
            self.ticket = None
        try:
            yield
        finally:
            with self.lock:
                self.stopping -= 1
