"""MGF1 mask generation function, RFC 8017 Appendix B.2.1, over scratch SHA-256.
Shared by pss.py and oaep.py.
"""

from __future__ import annotations

from credsys.crypto.scratch.sha256 import sha256

_HASH_LEN = 32


def mgf1(seed: bytes, mask_len: int) -> bytes:
    if mask_len > (2**32) * _HASH_LEN:
        raise ValueError("mask too long")
    t = b""
    counter = 0
    while len(t) < mask_len:
        c = counter.to_bytes(4, "big")
        t += sha256(seed + c).digest()
        counter += 1
    return t[:mask_len]
