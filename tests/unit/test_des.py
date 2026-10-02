import json
import os
import warnings
from pathlib import Path

import pytest

from credsys.crypto.scratch.des import DES, TripleDES, is_weak_key

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "vectors" / "des_nist.json").read_text()
)


@pytest.mark.parametrize("case", VECTORS["cases"])
def test_nist_vector(case: dict) -> None:
    key = bytes.fromhex(case["key_hex"])
    pt = bytes.fromhex(case["plaintext_hex"])
    ct = bytes.fromhex(case["ciphertext_hex"])
    des = DES(key)
    assert des.encrypt_block(pt) == ct
    assert des.decrypt_block(ct) == pt


def test_weak_keys_detected() -> None:
    assert is_weak_key(bytes.fromhex("0101010101010101"))
    assert is_weak_key(bytes.fromhex("FEFEFEFEFEFEFEFE"))
    assert not is_weak_key(bytes.fromhex("133457799BBCDFF1"))


def test_differential_vs_cryptography() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        for _ in range(20):
            key = os.urandom(8)
            block = os.urandom(8)
            mine = DES(key).encrypt_block(block)
            enc = Cipher(algorithms.TripleDES(key * 3), modes.ECB()).encryptor()
            theirs = enc.update(block) + enc.finalize()
            assert mine == theirs


def test_triple_des_roundtrip() -> None:
    k1, k2, k3 = os.urandom(8), os.urandom(8), os.urandom(8)
    tdes = TripleDES(k1, k2, k3)
    block = os.urandom(8)
    ct = tdes.encrypt_block(block)
    assert tdes.decrypt_block(ct) == block
    # with k3 omitted, defaults to EDE2 (k3=k1)
    tdes2 = TripleDES(k1, k2)
    ct2 = tdes2.encrypt_block(block)
    assert tdes2.decrypt_block(ct2) == block


def test_rejects_bad_key_length() -> None:
    with pytest.raises(ValueError):
        DES(b"short")
