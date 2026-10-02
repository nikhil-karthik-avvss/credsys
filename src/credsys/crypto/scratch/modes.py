"""Block cipher chaining modes (CBC, CTR) and PKCS#7 padding, from scratch,
per NIST SP 800-38A. Works with any block cipher object exposing
encrypt_block()/decrypt_block() and a fixed 16-byte block (AES) or 8-byte
block (DES/3DES, via the `block_size` parameter).

The project's AEAD (encrypt-then-MAC) lives in aead.py, built on CTR mode
here plus scratch HMAC-SHA256.
"""

from __future__ import annotations

from typing import Protocol


class _BlockCipher(Protocol):
    def encrypt_block(self, block: bytes) -> bytes: ...
    def decrypt_block(self, block: bytes) -> bytes: ...


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("invalid padded data length")
    pad_len = data[-1]
    if pad_len == 0 or pad_len > block_size:
        raise ValueError("invalid PKCS#7 padding")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-pad_len]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def cbc_encrypt(cipher: _BlockCipher, iv: bytes, plaintext: bytes, block_size: int = 16) -> bytes:
    if len(iv) != block_size:
        raise ValueError(f"IV must be {block_size} bytes")
    padded = pkcs7_pad(plaintext, block_size)
    out = b""
    prev = iv
    for i in range(0, len(padded), block_size):
        block = _xor(padded[i : i + block_size], prev)
        enc = cipher.encrypt_block(block)
        out += enc
        prev = enc
    return out


def cbc_decrypt(cipher: _BlockCipher, iv: bytes, ciphertext: bytes, block_size: int = 16) -> bytes:
    if len(iv) != block_size:
        raise ValueError(f"IV must be {block_size} bytes")
    if len(ciphertext) % block_size != 0 or not ciphertext:
        raise ValueError("ciphertext length must be a nonzero multiple of block size")
    out = b""
    prev = iv
    for i in range(0, len(ciphertext), block_size):
        block = ciphertext[i : i + block_size]
        dec = _xor(cipher.decrypt_block(block), prev)
        out += dec
        prev = block
    return pkcs7_unpad(out, block_size)


def ctr_keystream(cipher: _BlockCipher, nonce: bytes, length: int, block_size: int = 16) -> bytes:
    """CTR mode keystream (SP 800-38A Appendix B): nonce is block_size//2 bytes,
    concatenated with a big-endian counter filling the rest of the block.
    """
    counter_bytes = block_size - len(nonce)
    if counter_bytes < 1:
        raise ValueError("nonce too long for block size")
    out = b""
    counter = 0
    while len(out) < length:
        block = nonce + counter.to_bytes(counter_bytes, "big")
        out += cipher.encrypt_block(block)
        counter += 1
    return out[:length]


def ctr_encrypt(cipher: _BlockCipher, nonce: bytes, data: bytes, block_size: int = 16) -> bytes:
    keystream = ctr_keystream(cipher, nonce, len(data), block_size)
    return _xor(data, keystream)


def ctr_decrypt(cipher: _BlockCipher, nonce: bytes, data: bytes, block_size: int = 16) -> bytes:
    return ctr_encrypt(cipher, nonce, data, block_size)  # CTR decrypt == encrypt
