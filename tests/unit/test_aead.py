import contextlib
import os

import pytest
from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch.aead import AEADAuthenticationError, open_, seal


@given(data=st.binary(max_size=300), ad=st.binary(max_size=50))
def test_seal_open_roundtrip(data: bytes, ad: bytes) -> None:
    key = os.urandom(32)
    sealed = seal(key, data, ad)
    assert open_(key, sealed, ad) == data


def test_tampered_ciphertext_rejected() -> None:
    key = os.urandom(32)
    sealed = bytearray(seal(key, b"hello world"))
    sealed[10] ^= 0xFF
    with pytest.raises(AEADAuthenticationError):
        open_(key, bytes(sealed))


def test_tampered_tag_rejected() -> None:
    key = os.urandom(32)
    sealed = bytearray(seal(key, b"hello world"))
    sealed[-1] ^= 0xFF
    with pytest.raises(AEADAuthenticationError):
        open_(key, bytes(sealed))


def test_wrong_key_rejected() -> None:
    sealed = seal(os.urandom(32), b"secret")
    with pytest.raises(AEADAuthenticationError):
        open_(os.urandom(32), sealed)


def test_wrong_associated_data_rejected() -> None:
    key = os.urandom(32)
    sealed = seal(key, b"secret", associated_data=b"ctx-a")
    with pytest.raises(AEADAuthenticationError):
        open_(key, sealed, associated_data=b"ctx-b")


def test_rejects_short_sealed_message() -> None:
    with pytest.raises(AEADAuthenticationError):
        open_(os.urandom(32), b"short")


def test_rejects_bad_key_length() -> None:
    with pytest.raises(ValueError):
        seal(b"short", b"data")


@given(n_flips=st.integers(min_value=1, max_value=3))
def test_fuzzed_bitflips_never_raise_unexpected_type(n_flips: int) -> None:
    key = os.urandom(32)
    sealed = bytearray(seal(key, b"a reasonably long plaintext message" * 3))
    import random

    for _ in range(n_flips):
        idx = random.randrange(len(sealed))
        sealed[idx] ^= 1 << random.randrange(8)
    with contextlib.suppress(AEADAuthenticationError):
        open_(key, bytes(sealed))
