"""HKDF, from scratch, per RFC 5869, built on scratch HMAC-SHA256."""

from __future__ import annotations

from credsys.crypto.scratch.hmac_ import hmac_digest
from credsys.crypto.scratch.sha256 import SHA256, sha256

_HASH_LEN = SHA256.digest_size


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 Section 2.2: PRK = HMAC-Hash(salt, IKM)."""
    if not salt:
        salt = b"\x00" * _HASH_LEN
    return hmac_digest(salt, ikm, sha256)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 Section 2.3: expand PRK into `length` bytes of output keying material."""
    if length > 255 * _HASH_LEN:
        raise ValueError("HKDF output length too large")
    n = -(-length // _HASH_LEN)  # ceil division
    t = b""
    okm = b""
    for i in range(1, n + 1):
        t = hmac_digest(prk, t + info + bytes([i]), sha256)
        okm += t
    return okm[:length]


def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """Full HKDF-Extract-then-Expand (RFC 5869 Section 2)."""
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)
