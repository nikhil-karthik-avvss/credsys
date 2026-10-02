"""System AEAD: AES-256-CTR + HMAC-SHA256, encrypt-then-MAC, from scratch.

This is the only symmetric construction the system proper relies on (DES/3DES
and raw CBC are lab-only, never used for real confidentiality). Encryption
and MAC keys are separated via HKDF from a single master key so that a single
32-byte key can drive both without key reuse across primitives (RFC 5869
"multiple algorithms" guidance).

Wire format: nonce(8) || ciphertext || tag(32). The 8-byte CTR nonce is
random per encryption; with AES-256-CTR and a 64-bit random nonce birthday
collisions across a single key become a real (if remote) risk past ~2^32
messages -- documented in LIMITATIONS.md, not a concern for this project's
scale.
"""

from __future__ import annotations

from credsys.crypto.scratch.aes import AES
from credsys.crypto.scratch.hkdf import hkdf
from credsys.crypto.scratch.hmac_ import constant_time_compare, hmac_digest
from credsys.crypto.scratch.randutil import random_bytes
from credsys.crypto.scratch.sha256 import sha256

_TAG_SIZE = 32
_NONCE_SIZE = 8
_AES_BLOCK = 16


class AEADAuthenticationError(ValueError):
    """Raised when the MAC tag does not verify; ciphertext must not be trusted."""


def _derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    enc_key = hkdf(b"", master_key, b"credsys/1/aead-enc", 32)
    mac_key = hkdf(b"", master_key, b"credsys/1/aead-mac", 32)
    return enc_key, mac_key


def seal(master_key: bytes, plaintext: bytes, associated_data: bytes = b"") -> bytes:
    """Encrypt-then-MAC: nonce || AES-256-CTR(plaintext) || HMAC-SHA256(nonce||ct||ad)."""
    if len(master_key) != 32:
        raise ValueError("AEAD master key must be 32 bytes")
    enc_key, mac_key = _derive_keys(master_key)
    nonce = random_bytes(_NONCE_SIZE)
    aes = AES(enc_key)
    ciphertext = _ctr_xor(aes, nonce, plaintext)
    tag = hmac_digest(mac_key, nonce + ciphertext + associated_data, sha256)
    return nonce + ciphertext + tag


def open_(master_key: bytes, sealed: bytes, associated_data: bytes = b"") -> bytes:
    """Verify-then-decrypt. Raises AEADAuthenticationError on any tampering."""
    if len(master_key) != 32:
        raise ValueError("AEAD master key must be 32 bytes")
    if len(sealed) < _NONCE_SIZE + _TAG_SIZE:
        raise AEADAuthenticationError("sealed message too short")
    nonce = sealed[:_NONCE_SIZE]
    tag = sealed[-_TAG_SIZE:]
    ciphertext = sealed[_NONCE_SIZE:-_TAG_SIZE]
    enc_key, mac_key = _derive_keys(master_key)
    expected_tag = hmac_digest(mac_key, nonce + ciphertext + associated_data, sha256)
    if not constant_time_compare(tag, expected_tag):
        raise AEADAuthenticationError("AEAD tag verification failed: ciphertext rejected")
    aes = AES(enc_key)
    return _ctr_xor(aes, nonce, ciphertext)


def _ctr_xor(aes: AES, nonce: bytes, data: bytes) -> bytes:
    counter_bytes = _AES_BLOCK - len(nonce)
    out = bytearray()
    counter = 0
    pos = 0
    while pos < len(data):
        block = nonce + counter.to_bytes(counter_bytes, "big")
        keystream = aes.encrypt_block(block)
        chunk = data[pos : pos + _AES_BLOCK]
        out.extend(b ^ k for b, k in zip(chunk, keystream, strict=False))
        pos += _AES_BLOCK
        counter += 1
    return bytes(out)
