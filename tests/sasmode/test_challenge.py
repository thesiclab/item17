# SPDX-License-Identifier: Apache-2.0
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from sasmode.challenge import TTL, ChallengeError, PendingChallenge
from sasmode.envelope import Envelope
from sasmode.factors import VerifiedPRF
from sasmode.status import NS


class ChallengeTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.pending = PendingChallenge(clock_ns=lambda: self.now)
        self.proof = VerifiedPRF(bytes(32), b"desk credential", b"F" * 32)
        self.envelope = self.proof.seal("test", 1, b"credential", b"T" * 32)

    def test_activation_envelope_and_device_are_all_bound(self):
        for activation, envelope, proof in (
            ("wrong", self.envelope, self.proof),
            ("act", replace(self.envelope, metadata=replace(self.envelope.metadata, generation=2)), self.proof),
            ("act", replace(self.envelope, nonce=b"N" * 12), self.proof),
            ("act", self.envelope, replace(self.proof, credential_id=b"wrong")),
        ):
            with self.subTest(activation=activation, envelope=envelope, proof=proof):
                self.pending.issue(self.envelope, activation_id="act", challenge=self.proof.challenge)
                with self.assertRaises(ChallengeError):
                    self.pending.consume(proof, envelope, activation_id=activation)
                with self.assertRaises(ChallengeError):
                    self.pending.consume(self.proof, self.envelope, activation_id="act")

    def test_old_or_expired_proofs_cannot_consume_a_new_nonce(self):
        old = self.pending.issue(self.envelope, activation_id="old", challenge=self.proof.challenge)
        self.now += TTL * NS
        with self.assertRaises(ChallengeError):
            self.pending.consume(replace(self.proof, challenge=old), self.envelope, activation_id="old")
        proof = replace(self.proof, challenge=b"N" * 32)
        self.pending.issue(self.envelope, activation_id="new", challenge=proof.challenge)
        with self.assertRaises(ChallengeError):
            self.pending.consume(self.proof, self.envelope, activation_id="new")
        self.assertEqual(self.pending.consume(proof, self.envelope, activation_id="new"), proof.output)
        with self.assertRaises(ChallengeError):
            self.pending.consume(proof, self.envelope, activation_id="new")

    def test_concurrent_finish_returns_at_most_one_share(self):
        proof = replace(self.proof, challenge=self.pending.issue(self.envelope, activation_id="act"))
        loaded = Envelope.decode(self.envelope.encode())
        barrier = threading.Barrier(2)

        def finish(_):
            barrier.wait(timeout=3)
            try:
                return self.pending.consume(proof, loaded, activation_id="act")
            except ChallengeError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(finish, range(2)), [None, proof.output])
