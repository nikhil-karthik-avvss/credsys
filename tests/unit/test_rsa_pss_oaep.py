import contextlib

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from credsys.crypto.scratch.oaep import OAEPDecryptionError, rsa_oaep_decrypt, rsa_oaep_encrypt
from credsys.crypto.scratch.pss import rsa_pss_sign, rsa_pss_verify
from credsys.crypto.scratch.rsa import (
    RSAPrivateKey,
    generate_keypair,
    rsa_private_op,
    rsa_public_op,
    textbook_rsa_demo,
)


def test_raw_rsa_roundtrip(fast_rsa_key: RSAPrivateKey) -> None:
    m = 424242
    c = rsa_public_op(fast_rsa_key.public_key, m)
    assert rsa_private_op(fast_rsa_key, c) == m


def test_pss_sign_verify_roundtrip(fast_rsa_key: RSAPrivateKey) -> None:
    msg = b"a certificate header hash would go here"
    sig = rsa_pss_sign(fast_rsa_key, msg)
    assert rsa_pss_verify(fast_rsa_key.public_key, msg, sig)


def test_pss_rejects_tampered_message(fast_rsa_key: RSAPrivateKey) -> None:
    msg = b"original message"
    sig = rsa_pss_sign(fast_rsa_key, msg)
    assert not rsa_pss_verify(fast_rsa_key.public_key, b"tampered message", sig)


def test_pss_rejects_wrong_key(fast_rsa_key: RSAPrivateKey, fast_rsa_key2: RSAPrivateKey) -> None:
    msg = b"message"
    sig = rsa_pss_sign(fast_rsa_key, msg)
    assert not rsa_pss_verify(fast_rsa_key2.public_key, msg, sig)


def test_pss_rejects_malformed_signature_without_raising(fast_rsa_key: RSAPrivateKey) -> None:
    assert rsa_pss_verify(fast_rsa_key.public_key, b"msg", b"not a valid signature") is False
    assert rsa_pss_verify(fast_rsa_key.public_key, b"msg", b"") is False


def test_pss_cross_verify_scratch_sign_library_verify(fast_rsa_key: RSAPrivateKey) -> None:
    msg = b"cross-library verification"
    sig = rsa_pss_sign(fast_rsa_key, msg)
    pub = rsa.RSAPublicNumbers(e=fast_rsa_key.e, n=fast_rsa_key.n).public_key()
    pub.verify(
        sig, msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()
    )


def test_pss_cross_verify_library_sign_scratch_verify(fast_rsa_key: RSAPrivateKey) -> None:
    msg = b"cross-library verification, other direction"
    pub_numbers = rsa.RSAPublicNumbers(e=fast_rsa_key.e, n=fast_rsa_key.n)
    priv_numbers = rsa.RSAPrivateNumbers(
        p=fast_rsa_key.p, q=fast_rsa_key.q, d=fast_rsa_key.d,
        dmp1=fast_rsa_key.dp, dmq1=fast_rsa_key.dq, iqmp=fast_rsa_key.qinv,
        public_numbers=pub_numbers,
    )
    lib_priv = priv_numbers.private_key()
    lib_sig = lib_priv.sign(
        msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()
    )
    assert rsa_pss_verify(fast_rsa_key.public_key, msg, lib_sig)


def test_oaep_roundtrip(fast_rsa_key: RSAPrivateKey) -> None:
    pt = b"a short secret under the OAEP max length"
    ct = rsa_oaep_encrypt(fast_rsa_key.public_key, pt)
    assert rsa_oaep_decrypt(fast_rsa_key, ct) == pt


def test_oaep_rejects_tampered_ciphertext(fast_rsa_key: RSAPrivateKey) -> None:
    pt = b"secret"
    ct = bytearray(rsa_oaep_encrypt(fast_rsa_key.public_key, pt))
    ct[5] ^= 0xFF
    with pytest.raises(OAEPDecryptionError):
        rsa_oaep_decrypt(fast_rsa_key, bytes(ct))


def test_oaep_rejects_oversized_plaintext(fast_rsa_key: RSAPrivateKey) -> None:
    with pytest.raises(ValueError):
        rsa_oaep_encrypt(fast_rsa_key.public_key, b"x" * 200)


@given(data=st.binary(max_size=10))
@settings(max_examples=10, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_oaep_fuzz_never_raises_unexpected_type(fast_rsa_key: RSAPrivateKey, data: bytes) -> None:
    ct = bytearray(rsa_oaep_encrypt(fast_rsa_key.public_key, b"fixed plaintext"))
    if data:
        ct[0] ^= data[0] or 1
    with contextlib.suppress(OAEPDecryptionError):
        rsa_oaep_decrypt(fast_rsa_key, bytes(ct))


def test_textbook_rsa_malleability() -> None:
    """Demonstrates why textbook RSA must never be used directly: ciphertexts
    are multiplicatively malleable (c1*c2 mod n encrypts m1*m2 mod n).
    """
    key = generate_keypair(1024)
    m1, m2 = 7, 9
    c1 = textbook_rsa_demo(key.public_key, m1)
    c2 = textbook_rsa_demo(key.public_key, m2)
    forged_c = (c1 * c2) % key.n
    forged_m = rsa_private_op(key, forged_c)
    assert forged_m == (m1 * m2) % key.n
