"""Per-issuer revocation status list (brief Section 6.5): a 2-bit-per-entry
bitstring (ACTIVE / SUSPENDED / REVOKED), zlib-compressed, signed by the
issuer under the STATUS_LIST domain tag, and version-anchored on the ledger
(STATUS_LIST_PUBLISHED). Verifiers fetch the *entire* list rather than asking
"is cert at index N revoked?", so the issuer/ledger learns nothing about
which specific certificate is being checked.
"""

from __future__ import annotations

import zlib
from enum import IntEnum

from credsys.credential import domain_tags
from credsys.crypto.provider import CryptoProvider, RSAKeyData

_BITS_PER_ENTRY = 2


class StatusBit(IntEnum):
    ACTIVE = 0
    SUSPENDED = 1
    REVOKED = 2


class StatusList:
    """Fixed-capacity 2-bit-per-entry bitstring. Grows are not supported --
    issuers size their list for expected volume (a new list_id is created
    when one fills up, tracked off-chain).
    """

    def __init__(self, size: int) -> None:
        self._size = size
        self._bits = bytearray((size * _BITS_PER_ENTRY + 7) // 8)

    @property
    def size(self) -> int:
        return self._size

    def get(self, index: int) -> StatusBit:
        self._check_index(index)
        bit_offset = index * _BITS_PER_ENTRY
        byte_idx, shift = divmod(bit_offset, 8)
        value = (self._bits[byte_idx] >> shift) & 0b11
        return StatusBit(value)

    def set(self, index: int, status: StatusBit) -> None:
        self._check_index(index)
        bit_offset = index * _BITS_PER_ENTRY
        byte_idx, shift = divmod(bit_offset, 8)
        self._bits[byte_idx] &= ~(0b11 << shift) & 0xFF
        self._bits[byte_idx] |= (int(status) & 0b11) << shift

    def _check_index(self, index: int) -> None:
        if not (0 <= index < self._size):
            raise IndexError(f"status list index {index} out of range [0, {self._size})")

    def to_compressed_bytes(self) -> bytes:
        return zlib.compress(bytes(self._bits))

    @classmethod
    def from_compressed_bytes(cls, data: bytes, size: int) -> StatusList:
        raw = zlib.decompress(data)
        expected_len = (size * _BITS_PER_ENTRY + 7) // 8
        if len(raw) != expected_len:
            raise ValueError("decompressed status list size does not match declared capacity")
        obj = cls(size)
        obj._bits = bytearray(raw)
        return obj


def status_list_hash(provider: CryptoProvider, compressed_bytes: bytes) -> bytes:
    return provider.sha256(compressed_bytes)


def sign_status_list(
    provider: CryptoProvider,
    issuer_key: RSAKeyData,
    list_id: str,
    version: int,
    compressed_bytes: bytes,
) -> bytes:
    payload = {
        "list_id": list_id,
        "version": version,
        "list_hash": status_list_hash(provider, compressed_bytes).hex(),
    }
    digest = domain_tags.domain_hash(provider, domain_tags.STATUS_LIST, payload)
    return provider.rsa_pss_sign(issuer_key, digest)


def verify_status_list_signature(
    provider: CryptoProvider,
    issuer_public_key: RSAKeyData,
    list_id: str,
    version: int,
    compressed_bytes: bytes,
    signature: bytes,
) -> bool:
    payload = {
        "list_id": list_id,
        "version": version,
        "list_hash": status_list_hash(provider, compressed_bytes).hex(),
    }
    digest = domain_tags.domain_hash(provider, domain_tags.STATUS_LIST, payload)
    return provider.rsa_pss_verify(issuer_public_key, digest, signature)
