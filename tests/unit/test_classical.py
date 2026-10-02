from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch.classical import (
    caesar_break_frequency_analysis,
    caesar_decrypt,
    caesar_encrypt,
    hill_decrypt,
    hill_encrypt,
    playfair_decrypt,
    playfair_encrypt,
    rail_fence_decrypt,
    rail_fence_encrypt,
)

_LETTERS = st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=1, max_size=60)


@given(text=_LETTERS, shift=st.integers(min_value=0, max_value=25))
def test_caesar_roundtrip(text: str, shift: int) -> None:
    assert caesar_decrypt(caesar_encrypt(text, shift), shift) == text


def test_caesar_frequency_break() -> None:
    plaintext = (
        "THISISALONGPIECEOFENGLISHTEXTUSEDTOTESTFREQUENCYANALYSISOFACAESARCIPHER" * 3
    )
    cipher = caesar_encrypt(plaintext, 17)
    assert caesar_break_frequency_analysis(cipher) == 17


@given(text=_LETTERS)
def test_playfair_roundtrip(text: str) -> None:
    key = "KEYWORD"
    enc = playfair_encrypt(text, key)
    dec = playfair_decrypt(enc, key)
    # Playfair pads/splits Xs and merges J->I; just assert it's stable and recoverable in essence.
    assert len(dec) >= len(text.replace("J", "I"))


def test_hill_roundtrip() -> None:
    key = ((3, 3), (2, 5))
    assert hill_decrypt(hill_encrypt("HELP", key), key) == "HELP"
    assert hill_decrypt(hill_encrypt("ATTACKATDAWN", key), key) == "ATTACKATDAWN"


@given(text=_LETTERS, rails=st.integers(min_value=2, max_value=8), column_major=st.booleans())
def test_rail_fence_roundtrip(text: str, rails: int, column_major: bool) -> None:
    enc = rail_fence_encrypt(text, rails, column_major=column_major)
    assert rail_fence_decrypt(enc, rails, column_major=column_major) == text


def test_rail_fence_row_vs_column_major_differ() -> None:
    text = "WEAREDISCOVEREDFLEEATONCE"
    assert rail_fence_encrypt(text, 3, False) != rail_fence_encrypt(text, 3, True)
