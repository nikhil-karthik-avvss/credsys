"""RSA-PSS signatures, from scratch, per RFC 8017 Section 8.1 / 9.1 (EMSA-PSS),
with MGF1-SHA256. This is the only signing scheme used by the system proper
(certificate headers, ledger transactions, checkpoints, DH transcripts --
each with its own domain-separation tag applied before hashing, upstream of
this module).
"""

from __future__ import annotations

from credsys.crypto.scratch.hmac_ import constant_time_compare
from credsys.crypto.scratch.mgf import mgf1
from credsys.crypto.scratch.randutil import random_bytes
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


class PSSVerificationError(ValueError):
    pass


def _emsa_pss_encode(message_hash: bytes, em_bits: int, salt_len: int = _HASH_LEN) -> bytes:
    """RFC 8017 Section 9.1.1 EMSA-PSS-ENCODE."""
    em_len = (em_bits + 7) // 8
    if em_len < _HASH_LEN + salt_len + 2:
        raise ValueError("RSA modulus too short for RSA-PSS with this hash/salt length")
    salt = random_bytes(salt_len)
    m_prime = b"\x00" * 8 + message_hash + salt
    h = sha256(m_prime).digest()
    ps = b"\x00" * (em_len - salt_len - _HASH_LEN - 2)
    db = ps + b"\x01" + salt
    db_mask = mgf1(h, em_len - _HASH_LEN - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask, strict=True))
    # Clear the leftmost bits that don't fit in em_bits (RFC 8017 Section 9.1.1 step 11).
    extra_bits = em_len * 8 - em_bits
    if extra_bits:
        masked_db = bytes([masked_db[0] & (0xFF >> extra_bits)]) + masked_db[1:]
    return masked_db + h + b"\xbc"


def _emsa_pss_verify(
    message_hash: bytes, em: bytes, em_bits: int, salt_len: int = _HASH_LEN
) -> bool:
    """RFC 8017 Section 9.1.2 EMSA-PSS-VERIFY."""
    em_len = (em_bits + 7) // 8
    if em_len < _HASH_LEN + salt_len + 2:
        return False
    if len(em) != em_len or em[-1] != 0xBC:
        return False
    masked_db = em[: em_len - _HASH_LEN - 1]
    h = em[em_len - _HASH_LEN - 1 : em_len - 1]
    extra_bits = em_len * 8 - em_bits
    if extra_bits and (masked_db[0] & (0xFF << (8 - extra_bits)) & 0xFF):
        return False
    db_mask = mgf1(h, em_len - _HASH_LEN - 1)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask, strict=True))
    if extra_bits:
        db = bytes([db[0] & (0xFF >> extra_bits)]) + db[1:]
    zero_len = em_len - _HASH_LEN - salt_len - 2
    if db[:zero_len] != b"\x00" * zero_len:
        return False
    if db[zero_len] != 0x01:
        return False
    salt = db[zero_len + 1 :]
    if len(salt) != salt_len:
        return False
    m_prime = b"\x00" * 8 + message_hash + salt
    h_prime = sha256(m_prime).digest()
    return constant_time_compare(h, h_prime)


def rsa_pss_sign(key: RSAPrivateKey, message: bytes) -> bytes:
    message_hash = sha256(message).digest()
    em_bits = key.bit_length - 1
    em = _emsa_pss_encode(message_hash, em_bits)
    m = os2ip(em)
    s = rsa_private_op(key, m)
    return i2osp(s, (key.bit_length + 7) // 8)


def rsa_pss_verify(key: RSAPublicKey, message: bytes, signature: bytes) -> bool:
    """Never raises on malformed input -- always returns True/False, per RFC 8017
    guidance that verification failures must not leak details via exceptions.
    """
    k = (key.bit_length + 7) // 8
    if len(signature) != k:
        return False
    try:
        s = os2ip(signature)
        if s >= key.n:
            return False
        m = rsa_public_op(key, s)
        em_bits = key.bit_length - 1
        em_len = (em_bits + 7) // 8
        em = i2osp(m, em_len)
    except ValueError:
        return False
    message_hash = sha256(message).digest()
    return _emsa_pss_verify(message_hash, em, em_bits)
