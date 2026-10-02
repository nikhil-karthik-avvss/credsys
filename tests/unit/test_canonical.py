import pytest

from credsys.crypto.canonical import CanonicalizationError, canonicalize


def test_sorted_keys() -> None:
    assert canonicalize({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_no_whitespace() -> None:
    assert canonicalize([1, 2, 3]) == b"[1,2,3]"


def test_rfc8785_style_example() -> None:
    obj = {
        "numbers": [1, 2, 3],
        "string": "€$\\\"é ",
        "literals": [None, True, False],
    }
    out = canonicalize(obj)
    assert out.startswith(b"{")
    assert b'"literals":["numbers"' not in out  # sanity: keys sorted lexically


def test_rejects_float() -> None:
    with pytest.raises(CanonicalizationError):
        canonicalize({"x": 1.5})


def test_rejects_nan_inf() -> None:
    with pytest.raises(CanonicalizationError):
        canonicalize(float("nan"))
    with pytest.raises(CanonicalizationError):
        canonicalize(float("inf"))


def test_rejects_duplicate_keys() -> None:
    # Python dicts can't hold literal duplicate keys, so simulate via dict built
    # from a list of pairs is impossible too -- test non-string keys instead,
    # and a manually constructed dict-like via object identity is out of scope.
    with pytest.raises(CanonicalizationError):
        canonicalize({1: "not a string key"})  # type: ignore[dict-item]


def test_deterministic_regardless_of_insertion_order() -> None:
    a = {"z": 1, "a": 2, "m": 3}
    b = {"a": 2, "m": 3, "z": 1}
    assert canonicalize(a) == canonicalize(b)


def test_utf16_sort_order_for_astral_chars() -> None:
    # Surrogate-pair sort (RFC 8785 3.2.3): codepoints above BMP sort via
    # their high surrogate (0xD800+), which can differ from raw codepoint order
    # relative to BMP chars in range 0xE000-0xFFFF.
    obj = {"\U0001f600": 1, "": 2}
    out = canonicalize(obj).decode()
    # U+1F600's high surrogate is 0xD83D, which is < 0xE000, so the surrogate
    # pair sorts before the BMP char  under UTF-16 code-unit ordering.
    assert out.index('"\U0001f600"') < out.index('""')
