"""SHA-256 message digest, from scratch, per FIPS 180-4 Section 6.2.

This is the hash used throughout the system proper (Merkle tree, PoW,
domain-tagged signature hashing, HMAC/HKDF) when CREDSYS_CRYPTO=scratch.
Not constant-time; not for production use -- see crypto/scratch package docstring.
"""

from __future__ import annotations

_MASK32 = 0xFFFFFFFF

# FIPS 180-4 4.2.2: first 32 bits of the fractional parts of the cube roots
# of the first 64 primes.
_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

# FIPS 180-4 5.3.3: first 32 bits of the fractional parts of the square roots
# of the first 8 primes.
_H0 = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]


def _rrot(x: int, n: int) -> int:
    x &= _MASK32
    return ((x >> n) | (x << (32 - n))) & _MASK32


class SHA256:
    """Streaming SHA-256 hasher mirroring hashlib's update()/digest() interface."""

    digest_size = 32
    block_size = 64

    def __init__(self, data: bytes = b"") -> None:
        self._h = list(_H0)
        self._buffer = b""
        self._length = 0
        self.update(data)

    def update(self, data: bytes) -> SHA256:
        self._length += len(data)
        self._buffer += data
        while len(self._buffer) >= 64:
            self._process_block(self._buffer[:64])
            self._buffer = self._buffer[64:]
        return self

    def _process_block(self, block: bytes) -> None:
        w = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = _rrot(w[i - 15], 7) ^ _rrot(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rrot(w[i - 2], 17) ^ _rrot(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & _MASK32)
        a, b, c, d, e, f, g, h = self._h
        for i in range(64):
            s1 = _rrot(e, 6) ^ _rrot(e, 11) ^ _rrot(e, 25)
            ch = (e & f) ^ (~e & g & _MASK32)
            temp1 = (h + s1 + ch + _K[i] + w[i]) & _MASK32
            s0 = _rrot(a, 2) ^ _rrot(a, 13) ^ _rrot(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (s0 + maj) & _MASK32
            h, g, f, e = g, f, e, (d + temp1) & _MASK32
            d, c, b, a = c, b, a, (temp1 + temp2) & _MASK32
        self._h = [
            (x + y) & _MASK32
            for x, y in zip(self._h, (a, b, c, d, e, f, g, h), strict=True)
        ]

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


def sha256(data: bytes = b"") -> SHA256:
    return SHA256(data)
