# SPDX-License-Identifier: Apache-2.0
"""Versioned, installation-bound envelopes for a Sas provider credential."""
from __future__ import annotations

import re
import secrets
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SHARE_SIZE = SALT_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
RECOVERY_PAYLOAD_SIZE = SHARE_SIZE + 32  # factor share and SHA-256 of the metadata
MAX_CREDENTIAL_SIZE = 64 * 1024
_RECOVERY_SIZE = SALT_SIZE + NONCE_SIZE + RECOVERY_PAYLOAD_SIZE + TAG_SIZE
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_META_MAGIC, _ENVELOPE_MAGIC = b"ISM\x01", b"ISE\x01"
_PURPOSE_VAULT = _SUITE_HKDF_SHA256_AES256_GCM = 1
# Metadata: magic, generation, purpose, suite, factor, installation and factor ID lengths.
_META = struct.Struct(">4sQBBBBB")
# Envelope: magic and lengths, then metadata, salt, nonce, credential ciphertext, factor ciphertext.
_HEADER = struct.Struct(">4sHII")
_MAX_METADATA = _META.size + 128
MAX_ENVELOPE_SIZE = (_HEADER.size + _MAX_METADATA + SALT_SIZE + NONCE_SIZE
                     + MAX_CREDENTIAL_SIZE + TAG_SIZE + _RECOVERY_SIZE)


class EnvelopeError(ValueError):
    """Malformed, mismatched or unauthenticated envelope or factor."""


class FactorType(IntEnum):
    PASSPHRASE = 1
    PRF = 4


def require_bytes(value: bytes, minimum: int, maximum: int, description: str) -> None:
    if type(value) is not bytes or not minimum <= len(value) <= maximum:
        raise EnvelopeError(f"invalid {description}")


def _check_factor(kind: FactorType, ciphertext: bytes) -> None:
    size = _RECOVERY_SIZE if kind is FactorType.PASSPHRASE else 0
    require_bytes(ciphertext, size, size, "factor ciphertext")


@dataclass(frozen=True, slots=True)
class Metadata:
    installation_id: str
    generation: int
    factor_id: str
    factor_type: FactorType

    def __post_init__(self) -> None:
        if any(type(s) is not str or not _ID.fullmatch(s) for s in (self.installation_id, self.factor_id)):
            raise EnvelopeError("invalid metadata ID")
        if type(self.generation) is not int or not 1 <= self.generation < 2**64:
            raise EnvelopeError("invalid generation")
        if type(self.factor_type) is not FactorType:
            raise EnvelopeError("invalid factor type")

    def encode(self) -> bytes:
        installation, factor = self.installation_id.encode("ascii"), self.factor_id.encode("ascii")
        return (_META.pack(_META_MAGIC, self.generation, _PURPOSE_VAULT, _SUITE_HKDF_SHA256_AES256_GCM,
                           self.factor_type, len(installation), len(factor)) + installation + factor)

    @classmethod
    def decode(cls, data: bytes) -> Metadata:
        require_bytes(data, _META.size + 2, _MAX_METADATA, "metadata length")
        magic, generation, purpose, suite, factor, ilen, flen = _META.unpack_from(data)
        if (magic, purpose, suite) != (_META_MAGIC, _PURPOSE_VAULT, _SUITE_HKDF_SHA256_AES256_GCM):
            raise EnvelopeError("unsupported metadata version, purpose or suite")
        if not (1 <= ilen <= 64 and 1 <= flen <= 64 and _META.size + ilen + flen == len(data)):
            raise EnvelopeError("invalid metadata ID lengths")
        end = _META.size + ilen
        try:
            installation, identifier = data[_META.size:end].decode("ascii"), data[end:].decode("ascii")
            kind = FactorType(factor)
        except ValueError:
            raise EnvelopeError("invalid metadata encoding") from None
        return cls(installation, generation, identifier, kind)


class TPMUnsealer(Protocol):
    def unseal(self) -> bytes: ...


class TPMSealer(TPMUnsealer, Protocol):
    def seal(self, share: bytes) -> bytes: ...


def seal_new_tpm_share(tpm: TPMSealer) -> tuple[bytes, bytes]:
    share = secrets.token_bytes(SHARE_SIZE)
    return share, tpm.seal(share)


def _wrapping_key(tpm_share: bytes, factor: bytes, salt: bytes, metadata: bytes) -> bytes:
    require_bytes(tpm_share, SHARE_SIZE, SHARE_SIZE, "TPM share")
    # Keep the domain independent of the configured site prefix. Metadata is
    # bound twice: here in the KDF and as the authenticated data in AES-GCM.
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"item17/sas-wrap/v1\x00" + metadata).derive(tpm_share + factor)


@dataclass(frozen=True, slots=True)
class Envelope:
    metadata: Metadata
    salt: bytes
    nonce: bytes
    credential_ciphertext: bytes
    factor_ciphertext: bytes

    def __post_init__(self) -> None:
        if type(self.metadata) is not Metadata:
            raise EnvelopeError("invalid metadata")
        require_bytes(self.salt, SALT_SIZE, SALT_SIZE, "envelope salt")
        require_bytes(self.nonce, NONCE_SIZE, NONCE_SIZE, "envelope nonce")
        require_bytes(self.credential_ciphertext, TAG_SIZE + 1, MAX_CREDENTIAL_SIZE + TAG_SIZE,
                      "credential ciphertext")
        _check_factor(self.metadata.factor_type, self.factor_ciphertext)

    def encode(self) -> bytes:
        metadata = self.metadata.encode()
        return b"".join((_HEADER.pack(_ENVELOPE_MAGIC, len(metadata), len(self.credential_ciphertext),
                                      len(self.factor_ciphertext)), metadata, self.salt, self.nonce,
                         self.credential_ciphertext, self.factor_ciphertext))

    @classmethod
    def decode(cls, data: bytes) -> Envelope:
        require_bytes(data, _HEADER.size, MAX_ENVELOPE_SIZE, "envelope length")
        magic, mlen, clen, flen = _HEADER.unpack_from(data)
        if magic != _ENVELOPE_MAGIC:
            raise EnvelopeError("unsupported envelope version")
        if not (_META.size + 2 <= mlen <= _MAX_METADATA and TAG_SIZE + 1 <= clen <= MAX_CREDENTIAL_SIZE + TAG_SIZE
                and flen in (0, _RECOVERY_SIZE)
                and len(data) == _HEADER.size + mlen + SALT_SIZE + NONCE_SIZE + clen + flen):
            raise EnvelopeError("invalid envelope field lengths")
        salt = _HEADER.size + mlen
        nonce = salt + SALT_SIZE
        credential = nonce + NONCE_SIZE
        factor = credential + clen
        return cls(Metadata.decode(data[_HEADER.size:salt]), data[salt:nonce], data[nonce:credential],
                   data[credential:factor], data[factor:])

    @classmethod
    def seal(cls, metadata: Metadata, credential: bytes, tpm_share: bytes, factor_share: bytes,
             *, factor_ciphertext: bytes = b"") -> Envelope:
        require_bytes(credential, 1, MAX_CREDENTIAL_SIZE, "credential plaintext")
        require_bytes(factor_share, SHARE_SIZE, SHARE_SIZE, "factor share")
        if type(metadata) is not Metadata:
            raise EnvelopeError("invalid metadata")
        _check_factor(metadata.factor_type, factor_ciphertext)
        encoded = metadata.encode()
        salt, nonce = secrets.token_bytes(SALT_SIZE), secrets.token_bytes(NONCE_SIZE)
        key = _wrapping_key(tpm_share, factor_share, salt, encoded)
        return cls(metadata, salt, nonce, AESGCM(key).encrypt(nonce, credential, encoded), factor_ciphertext)

    def unwrap(self, tpm: TPMUnsealer, factor_share: bytes) -> bytes:
        # Check F before paying for the hardware operation.
        require_bytes(factor_share, SHARE_SIZE, SHARE_SIZE, "factor share")
        metadata = self.metadata.encode()
        key = _wrapping_key(tpm.unseal(), factor_share, self.salt, metadata)
        try:
            return AESGCM(key).decrypt(self.nonce, self.credential_ciphertext, metadata)
        except InvalidTag:
            raise EnvelopeError("credential authentication failed") from None
