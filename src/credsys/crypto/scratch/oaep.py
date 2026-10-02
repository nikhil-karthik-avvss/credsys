"""RSA-OAEP encryption, from scratch, per RFC 8017 Section 7.1, MGF1-SHA256.

Used wherever the system needs to encrypt a short secret directly to an RSA
public key (e.g. the holder-verifier DH transcript bootstrap in some
deployments); the bulk AEAD for documents/claims is always aead.py, not OAEP.
"""

from __future__ import annotations

from credsys.crypto.scratch.hmac_ import constant_time_compare
from credsys.crypto.scratch.mgf import mgf1
from credsys.crypto.scratch.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    i2osp,
    os2ip,
    rsa_private_op,
    rsa_public_op,
)
from credsys.crypto.scratch.sha256 import sha256

_HASH_LEN = 32
_EMPTY_LABEL_HASH = sha256(b"").digest()


class OAEPDecryptionError(ValueError):
    """Raised on any OAEP decryption failure. Deliberately generic (RFC 8017
    Section 7.1.2 step 6 warns against distinguishing error causes, to avoid
    Manger/Bleichenbacher-style padding oracles).
    """


def rsa_oaep_encrypt(key: RSAPublicKey, plaintext: bytes, seed: bytes | None = None) -> bytes:
    k = (key.bit_length + 7) // 8
    max_len = k - 2 * _HASH_LEN - 2
    if len(plaintext) > max_len:
        raise ValueError(f"plaintext too long for OAEP with this key size (max {max_len} bytes)")
    ps = b"\x00" * (max_len - len(plaintext))
    db = _EMPTY_LABEL_HASH + ps + b"\x01" + plaintext
    if seed is None:
        from credsys.crypto.scratch.randutil import random_bytes

        seed = random_bytes(_HASH_LEN)
    if len(seed) != _HASH_LEN:
        raise ValueError("OAEP seed must be exactly the hash length")
    db_mask = mgf1(seed, k - _HASH_LEN - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask, strict=True))
    seed_mask = mgf1(masked_db, _HASH_LEN)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask, strict=True))
    em = b"\x00" + masked_seed + masked_db
    m = os2ip(em)
    c = rsa_public_op(key, m)
    return i2osp(c, k)


def rsa_oaep_decrypt(key: RSAPrivateKey, ciphertext: bytes) -> bytes:
    k = (key.bit_length + 7) // 8
    if len(ciphertext) != k or k < 2 * _HASH_LEN + 2:
        raise OAEPDecryptionError("decryption error")
    try:
        c = os2ip(ciphertext)
        m = rsa_private_op(key, c)
        em = i2osp(m, k)
    except ValueError as exc:
        raise OAEPDecryptionError("decryption error") from exc

    if em[0] != 0x00:
        raise OAEPDecryptionError("decryption error")
    masked_seed = em[1 : 1 + _HASH_LEN]
    masked_db = em[1 + _HASH_LEN :]
    seed_mask = mgf1(masked_db, _HASH_LEN)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask, strict=True))
    db_mask = mgf1(seed, k - _HASH_LEN - 1)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask, strict=True))

    label_hash = db[:_HASH_LEN]
    rest = db[_HASH_LEN:]
    one_idx = rest.find(b"\x01")
    valid = constant_time_compare(label_hash, _EMPTY_LABEL_HASH)
    valid = valid and one_idx != -1 and rest[:one_idx] == b"\x00" * one_idx
    if not valid:
        raise OAEPDecryptionError("decryption error")
    return rest[one_idx + 1 :]
