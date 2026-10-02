"""SHA-1 message digest, from scratch, per FIPS 180-4 Section 6.1.

Educational only: SHA-1 is cryptographically weakened (collision attacks are
practical, SHAttered 2017). Used here for the syllabus SHA-1 experiment and
as the PRF for the scratch TOTP implementation (RFC 6238 permits SHA-1).
Not constant-time; not for production use.
"""

from __future__ import annotations

_MASK32 = 0xFFFFFFFF


def _lrot(x: int, n: int) -> int:
    x &= _MASK32
    return ((x << n) | (x >> (32 - n))) & _MASK32


class SHA1:
    """Streaming SHA-1 hasher mirroring hashlib's update()/digest() interface."""

    digest_size = 20
    block_size = 64

    def __init__(self, data: bytes = b"") -> None:
        self._h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
        self._buffer = b""
        self._length = 0
        self.update(data)

    def update(self, data: bytes) -> SHA1:
        self._length += len(data)
        self._buffer += data
        while len(self._buffer) >= 64:
            self._process_block(self._buffer[:64])
            self._buffer = self._buffer[64:]
        return self

    def _process_block(self, block: bytes) -> None:
        w = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 64, 4)]
        for i in range(16, 80):
            w.append(_lrot(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
        a, b, c, d, e = self._h
        for i in range(80):
            if i < 20:
                f = (b & c) | (~b & d & _MASK32)
                k = 0x5A827999
            elif i < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
            elif i < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6
            temp = (_lrot(a, 5) + f + e + k + w[i]) & _MASK32
            e, d, c, b, a = d, c, _lrot(b, 30), a, temp
        self._h = [(x + y) & _MASK32 for x, y in zip(self._h, (a, b, c, d, e), strict=True)]

    def digest(self) -> bytes:
        padded = self._pad(self._buffer, self._length)
        saved = list(self._h)
        for i in range(0, len(padded), 64):
            self._process_block(padded[i : i + 64])
        result = b"".join(x.to_bytes(4, "big") for x in self._h)
        self._h = saved
        return result

    @staticmethod
    def _pad(buffer: bytes, total_length: int) -> bytes:
        bit_len = (total_length * 8) & 0xFFFFFFFFFFFFFFFF
        data = buffer + b"\x80"
        while len(data) % 64 != 56:
            data += b"\x00"
        data += bit_len.to_bytes(8, "big")
        return data

    def hexdigest(self) -> str:
        return self.digest().hex()


def sha1(data: bytes = b"") -> SHA1:
    return SHA1(data)
