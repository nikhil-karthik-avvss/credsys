"""HMAC, from scratch, per RFC 2104 / FIPS 198-1.

Generic over any scratch hash object exposing block_size, digest_size and a
(data: bytes) -> object constructor that supports update()/digest().
"""

from __future__ import annotations

from typing import Protocol


class _HashCtor(Protocol):
    def __call__(self, data: bytes = b"") -> _Hasher: ...


class _Hasher(Protocol):
    digest_size: int
    block_size: int

    def update(self, data: bytes) -> _Hasher: ...
    def digest(self) -> bytes: ...


def hmac_digest(key: bytes, message: bytes, hash_ctor: _HashCtor) -> bytes:
    """RFC 2104 Section 2 HMAC construction: H((K' ^ opad) || H((K' ^ ipad) || m))."""
    block_size = hash_ctor().block_size
    if len(key) > block_size:
        key = hash_ctor(key).digest()
    key = key + b"\x00" * (block_size - len(key))

    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)

    inner = hash_ctor(ipad + message).digest()
    return hash_ctor(opad + inner).digest()


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time-in-length byte comparison (own loop, not hmac.compare_digest)."""
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b, strict=True):
        result |= x ^ y
    return result == 0
