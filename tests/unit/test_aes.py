import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch.aes import AES, SBOX, _generate_sbox

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "vectors" / "aes_fips197.json").read_text()
)


def test_sbox_generated_matches_known_values() -> None:
    # Spot-check against FIPS 197 Figure 7 published S-box.
    assert SBOX[0x00] == 0x63
    assert SBOX[0x01] == 0x7C
    assert SBOX[0x53] == 0xED
    assert SBOX[0xFF] == 0x16
    assert _generate_sbox() == SBOX  # deterministic regeneration


@pytest.mark.parametrize("case", VECTORS["cases"])
def test_fips197_single_block_vectors(case: dict) -> None:
    key = bytes.fromhex(case["key_hex"])
    pt = bytes.fromhex(case["plaintext_hex"])
    ct = bytes.fromhex(case["ciphertext_hex"])
    aes = AES(key)
    assert aes.encrypt_block(pt) == ct
    assert aes.decrypt_block(ct) == pt


@given(key=st.sampled_from([16, 24, 32]).flatmap(lambda n: st.binary(min_size=n, max_size=n)))
def test_decrypt_inverts_encrypt(key: bytes) -> None:
    block = os.urandom(16)
    aes = AES(key)
    assert aes.decrypt_block(aes.encrypt_block(block)) == block


@given(key=st.sampled_from([16, 24, 32]).flatmap(lambda n: st.binary(min_size=n, max_size=n)))
def test_differential_vs_cryptography_ecb(key: bytes) -> None:
    block = os.urandom(16)
    mine = AES(key).encrypt_block(block)
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    theirs = enc.update(block) + enc.finalize()
    assert mine == theirs


def test_rejects_bad_key_length() -> None:
    with pytest.raises(ValueError):
        AES(b"short")


def test_rejects_bad_block_length() -> None:
    aes = AES(os.urandom(16))
    with pytest.raises(ValueError):
        aes.encrypt_block(b"short")
