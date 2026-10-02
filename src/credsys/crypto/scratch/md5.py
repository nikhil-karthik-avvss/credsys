"""MD5 message digest, from scratch, per RFC 1321.

Educational implementation only: MD5 is cryptographically broken (collision
attacks are practical) and this code is not constant-time. Used in this
project only for the syllabus MD5 experiment and the collision-weakness demo
(attacks/10_hash_weakness.py) -- never for anything security-relevant.
"""

from __future__ import annotations

_S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]

# RFC 1321 3.4: K[i] = floor(abs(sin(i + 1)) * 2**32), i in [0, 63]
import math as _math  # noqa: E402

_K = [int(abs(_math.sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64)]

_MASK32 = 0xFFFFFFFF


def _lrot(x: int, n: int) -> int:
    x &= _MASK32
    return ((x << n) | (x >> (32 - n))) & _MASK32


class MD5:
    """Streaming MD5 hasher mirroring hashlib's update()/digest() interface."""

    digest_size = 16
    block_size = 64

    def __init__(self, data: bytes = b"") -> None:
        self._a0 = 0x67452301
        self._b0 = 0xEFCDAB89
        self._c0 = 0x98BADCFE
        self._d0 = 0x10325476
        self._buffer = b""
        self._length = 0
        self.update(data)

    def update(self, data: bytes) -> MD5:
        self._length += len(data)
        self._buffer += data
        while len(self._buffer) >= 64:
            self._process_block(self._buffer[:64])
            self._buffer = self._buffer[64:]
        return self

    def _process_block(self, block: bytes) -> None:
        m = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]
        a, b, c, d = self._a0, self._b0, self._c0, self._d0
        for i in range(64):
            if i < 16:
                f = (b & c) | (~b & d)
                g = i
            elif i < 32:
                f = (d & b) | (~d & c)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | (~d & _MASK32))
                g = (7 * i) % 16
            f = (f + a + _K[i] + m[g]) & _MASK32
            a, d, c = d, c, b
            b = (b + _lrot(f, _S[i])) & _MASK32
        self._a0 = (self._a0 + a) & _MASK32
        self._b0 = (self._b0 + b) & _MASK32
        self._c0 = (self._c0 + c) & _MASK32
        self._d0 = (self._d0 + d) & _MASK32

    def digest(self) -> bytes:
        padded = self._pad(self._buffer, self._length)
        saved = (self._a0, self._b0, self._c0, self._d0)
        for i in range(0, len(padded), 64):
            self._process_block(padded[i : i + 64])
        result = (
            self._a0.to_bytes(4, "little")
            + self._b0.to_bytes(4, "little")
            + self._c0.to_bytes(4, "little")
            + self._d0.to_bytes(4, "little")
        )
        self._a0, self._b0, self._c0, self._d0 = saved
        return result

    @staticmethod
    def _pad(buffer: bytes, total_length: int) -> bytes:
        bit_len = (total_length * 8) & 0xFFFFFFFFFFFFFFFF
        data = buffer + b"\x80"
        while len(data) % 64 != 56:
            data += b"\x00"
        data += bit_len.to_bytes(8, "little")
        return data

    def hexdigest(self) -> str:
        return self.digest().hex()


def md5(data: bytes = b"") -> MD5:
    return MD5(data)
