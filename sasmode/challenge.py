# SPDX-License-Identifier: Apache-2.0
"""One short-lived Sas-on challenge bound to a single enrollment and activation."""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass

from .envelope import Envelope, FactorType
from .factors import PRF_CHALLENGE_SIZE, VerifiedPRF
from .status import NS, boottime_ns

TTL = 120


class ChallengeError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class _Pending:
    nonce: bytes
    envelope: Envelope
    activation_id: str
    deadline: int


class PendingChallenge:
    """Restart drops outstanding authorization; no factor share is stored here."""

    def __init__(self, *, clock_ns=boottime_ns):
        self._clock = clock_ns
        self._lock = threading.Lock()
        self._pending: _Pending | None = None

    def cancel(self) -> None:
        with self._lock:
            self._pending = None

    def _live(self, now: int) -> _Pending | None:
        if self._pending is not None and now >= self._pending.deadline:
            self._pending = None
        return self._pending

    def issue(self, envelope: Envelope, *, activation_id: str, challenge: bytes | None = None) -> bytes:
        if envelope.metadata.factor_type is not FactorType.PRF or not activation_id:
            raise ChallengeError("invalid PRF activation")
        if challenge is not None and (type(challenge) is not bytes or len(challenge) != PRF_CHALLENGE_SIZE):
            raise ChallengeError("invalid PRF challenge")
        with self._lock:
            now = self._clock()
            if self._live(now) is not None:
                raise ChallengeError("challenge already pending")
            nonce = secrets.token_bytes(PRF_CHALLENGE_SIZE) if challenge is None else challenge
            self._pending = _Pending(nonce, envelope, activation_id, now + TTL * NS)
            return nonce

    def consume(self, proof: VerifiedPRF, envelope: Envelope, *, activation_id: str) -> bytes:
        if type(proof) is not VerifiedPRF:
            raise ChallengeError("verified PRF proof required")
        with self._lock:
            pending = self._live(self._clock())
            if pending is None or not secrets.compare_digest(pending.nonce, proof.challenge):
                raise ChallengeError("no matching pending challenge")
            # A valid proof for this nonce burns it even if the enrollment or activation changed.
            self._pending = None
            if (pending.activation_id != activation_id or pending.envelope != envelope
                    or envelope.metadata.factor_id != proof.factor_id):
                raise ChallengeError("challenge scope changed")
            return proof.output
