import os

import pytest
from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch.aes import AES
from credsys.crypto.scratch.modes import (
    cbc_decrypt,
    cbc_encrypt,
    ctr_decrypt,
    ctr_encrypt,
    pkcs7_pad,
    pkcs7_unpad,
)

# NIST SP 800-38A F.2.1 CBC-AES128 example
_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_PT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
)
_CT_CBC = bytes.fromhex(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
)


def test_cbc_sp80038a_vector() -> None:
    aes = AES(_KEY)
    ct = cbc_encrypt(aes, _IV, _PT)
    assert ct[: len(_CT_CBC)] == _CT_CBC  # trailing block is padding, ignore
    assert cbc_decrypt(aes, _IV, ct) == _PT


def test_pkcs7_roundtrip() -> None:
    for n in range(0, 33):
        data = os.urandom(n)
        padded = pkcs7_pad(data, 16)
        assert len(padded) % 16 == 0
        assert pkcs7_unpad(padded, 16) == data


def test_pkcs7_rejects_bad_padding() -> None:
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x00" * 16, 16)
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x01\x02" + b"\x00" * 14, 16)


@given(data=st.binary(max_size=200))
def test_cbc_roundtrip_random(data: bytes) -> None:
    aes = AES(os.urandom(16))
    iv = os.urandom(16)
    ct = cbc_encrypt(aes, iv, data)
    assert cbc_decrypt(aes, iv, ct) == data


@given(data=st.binary(max_size=200))
def test_ctr_roundtrip_random(data: bytes) -> None:
    aes = AES(os.urandom(32))
    nonce = os.urandom(8)
    ct = ctr_encrypt(aes, nonce, data)
    assert ctr_decrypt(aes, nonce, ct) == data
    assert len(ct) == len(data)


def test_ctr_differential_vs_cryptography() -> None:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    from cryptography.hazmat.primitives.ciphers import modes as lib_modes

    key = os.urandom(32)
    nonce = os.urandom(8)
    data = os.urandom(50)
    aes = AES(key)
    mine = ctr_encrypt(aes, nonce, data)
    full_nonce = nonce + (0).to_bytes(8, "big")
    enc = Cipher(algorithms.AES(key), lib_modes.CTR(full_nonce)).encryptor()
    theirs = enc.update(data) + enc.finalize()
    assert mine == theirs


def test_cbc_rejects_tampered_ciphertext_length() -> None:
    aes = AES(os.urandom(16))
    with pytest.raises(ValueError):
        cbc_decrypt(aes, os.urandom(16), b"notablockmultiple")
