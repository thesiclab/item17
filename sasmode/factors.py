# SPDX-License-Identifier: Apache-2.0
"""Sas factors and the systemd credential boundary for the TPM share."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import config, paths

from .envelope import (NONCE_SIZE, RECOVERY_PAYLOAD_SIZE, SALT_SIZE, SHARE_SIZE, Envelope,
                       EnvelopeError, FactorType, Metadata, TPMUnsealer, require_bytes)
from .status import root_directory

PRF_CHALLENGE_SIZE = 32
MAX_PASSPHRASE_SIZE = 1024
_MAX_SEAL_SIZE = 64 * 1024


def prf_input() -> bytes:
    return config.site().v("sas", "prf_input").encode("ascii")


def hmac_secret_salt() -> bytes:
    """WebAuthn PRF's domain separation for the corresponding CTAP hmac-secret input."""
    return hashlib.sha256(b"WebAuthn PRF\x00" + prf_input()).digest()


@dataclass(frozen=True, slots=True)
class VerifiedPRF:
    """Output of a trusted ceremony, never a proof parser. Keep the extension output confidential."""

    challenge: bytes
    credential_id: bytes
    output: bytes = field(repr=False)

    def __post_init__(self) -> None:
        require_bytes(self.challenge, PRF_CHALLENGE_SIZE, PRF_CHALLENGE_SIZE, "PRF challenge")
        require_bytes(self.credential_id, 1, 1023, "credential ID")
        require_bytes(self.output, SHARE_SIZE, SHARE_SIZE, "PRF output")

    @property
    def factor_id(self) -> str:
        return hashlib.sha256(self.credential_id).hexdigest()

    def seal(self, installation_id: str, generation: int, credential: bytes, tpm_share: bytes) -> Envelope:
        metadata = Metadata(installation_id, generation, self.factor_id, FactorType.PRF)
        return Envelope.seal(metadata, credential, tpm_share, self.output)


@dataclass(frozen=True, slots=True)
class SystemdTPM:
    """Seal T under the site policy. Decrypt only the blob pinned by enrollment."""

    pcrs: tuple[int, ...]
    sealed_sha256: bytes | None = None

    def __post_init__(self) -> None:
        if (type(self.pcrs) is not tuple or len(self.pcrs) > 24
                or any(type(pcr) is not int or not 0 <= pcr <= 23 for pcr in self.pcrs)
                or tuple(sorted(set(self.pcrs))) != self.pcrs):
            raise EnvelopeError("TPM PCRs must be unique, sorted and in 0..23")
        if self.sealed_sha256 is not None:
            require_bytes(self.sealed_sha256, 32, 32, "TPM seal pin")

    @classmethod
    def from_site(cls, pin: bytes | str | None = None, *, enrolled_pcrs=None) -> SystemdTPM:
        policy = config.site().v("sas", "tpm_pcrs")
        pcrs = tuple(int(pcr) for pcr in policy.split("+")) if policy else ()
        if isinstance(pin, str):
            if not re.fullmatch(r"[0-9a-f]{64}", pin):
                raise EnvelopeError("invalid TPM seal pin")
            pin = bytes.fromhex(pin)
        if pin is not None and (enrolled_pcrs is None or cls(enrolled_pcrs).pcrs != pcrs):
            raise EnvelopeError("TPM PCR policy differs from enrollment")
        return cls(pcrs, pin)

    def seal(self, share: bytes) -> bytes:
        require_bytes(share, SHARE_SIZE, SHARE_SIZE, "TPM share")
        if self.pcrs:
            pcrs = "+".join(map(str, self.pcrs))
            flags = ("--with-key=host+tpm2", "--tpm2-device=auto", f"--tpm2-pcrs={pcrs}",
                     "--tpm2-public-key-pcrs=")
        else:
            flags = ("--with-key=host",)
        data = self._run("encrypt", share, *flags)
        require_bytes(data, 1, _MAX_SEAL_SIZE, "TPM seal")
        return data

    def unseal(self) -> bytes:
        if self.sealed_sha256 is None:
            raise EnvelopeError("TPM seal pin is required")
        return self.unseal_blob(self._read_seal())

    def unseal_blob(self, data: bytes) -> bytes:
        if self.sealed_sha256 is None:
            raise EnvelopeError("TPM seal pin is required")
        require_bytes(data, 1, _MAX_SEAL_SIZE, "TPM seal")
        # systemd-creds decrypts according to the blob's policy. Do not let
        # swapping the on-disk credential silently downgrade that policy.
        if not hmac.compare_digest(hashlib.sha256(data).digest(), self.sealed_sha256):
            raise EnvelopeError("TPM seal pin mismatch")
        options = ("--tpm2-device=auto", "--newline=no") if self.pcrs else ("--newline=no",)
        share = self._run("decrypt", data, *options)
        require_bytes(share, SHARE_SIZE, SHARE_SIZE, "TPM share")
        return share

    @staticmethod
    def _read_seal() -> bytes:
        seal = Path(paths.SAS_TPM_SHARE)
        try:
            parent = root_directory(seal.parent)
            try:
                fd = os.open(seal.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                with os.fdopen(fd, "rb") as stream:
                    st = os.fstat(fd)
                    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                            or st.st_mode & 0o7077 or not 1 <= st.st_size <= _MAX_SEAL_SIZE):
                        raise EnvelopeError("invalid TPM seal file")
                    return stream.read(_MAX_SEAL_SIZE + 1)
            finally:
                os.close(parent)
        except OSError:
            raise EnvelopeError("TPM seal unavailable") from None

    @staticmethod
    def _run(operation: str, data: bytes, *options: str) -> bytes:
        name = f"{paths.PREFIX}-sas-tpm-share"
        try:
            result = subprocess.run(
                ["/usr/bin/systemd-creds", f"--name={name}", *options, operation, "-", "-"],
                input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={"LANG": "C"}, timeout=120, check=True,
            )
        except (OSError, subprocess.SubprocessError):
            raise EnvelopeError("TPM credential operation failed") from None
        return result.stdout


def _recovery_metadata(metadata: Metadata) -> bytes:
    if metadata.factor_type is not FactorType.PASSPHRASE:
        raise EnvelopeError("wrong factor type")
    return metadata.encode()


@dataclass(frozen=True, slots=True)
class PassphraseFactor:
    """Recovery unwrap still requires the systemd-sealed share."""

    passphrase: bytes = field(repr=False)

    def __post_init__(self) -> None:
        require_bytes(self.passphrase, 1, MAX_PASSPHRASE_SIZE, "passphrase")

    def _key(self, salt: bytes) -> bytes:
        return hashlib.scrypt(self.passphrase, salt=salt, n=2**17, r=8, p=1, dklen=32, maxmem=256 * 1024**2)

    def seal(self, metadata: Metadata, credential: bytes, tpm_share: bytes) -> Envelope:
        encoded = _recovery_metadata(metadata)
        share = secrets.token_bytes(SHARE_SIZE)
        salt, nonce = secrets.token_bytes(SALT_SIZE), secrets.token_bytes(NONCE_SIZE)
        payload = share + hashlib.sha256(encoded).digest()
        factor = salt + nonce + AESGCM(self._key(salt)).encrypt(nonce, payload, encoded)
        return Envelope.seal(metadata, credential, tpm_share, share, factor_ciphertext=factor)

    def open(self, envelope: Envelope, tpm: TPMUnsealer) -> bytes:
        encoded = _recovery_metadata(envelope.metadata)
        data = envelope.factor_ciphertext
        end = SALT_SIZE + NONCE_SIZE
        try:
            payload = AESGCM(self._key(data[:SALT_SIZE])).decrypt(data[SALT_SIZE:end], data[end:], encoded)
        except InvalidTag:
            raise EnvelopeError("passphrase factor authentication failed") from None
        require_bytes(payload, RECOVERY_PAYLOAD_SIZE, RECOVERY_PAYLOAD_SIZE, "recovery plaintext")
        if not hmac.compare_digest(payload[SHARE_SIZE:], hashlib.sha256(encoded).digest()):
            raise EnvelopeError("factor metadata mismatch")
        return envelope.unwrap(tpm, payload[:SHARE_SIZE])
