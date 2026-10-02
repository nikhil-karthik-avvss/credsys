from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch.numtheory import egcd, generate_prime, is_probable_prime, modinv

_KNOWN_PRIMES = [2, 3, 5, 7, 11, 97, 7919, 104729]
_KNOWN_COMPOSITES = [1, 4, 6, 8, 9, 100, 7921, 999999999999999999999999999 + 1]


def test_known_primes() -> None:
    for p in _KNOWN_PRIMES:
        assert is_probable_prime(p)


def test_known_composites() -> None:
    for c in _KNOWN_COMPOSITES:
        assert not is_probable_prime(c)


def test_generate_prime_is_prime_and_right_size() -> None:
    for bits in (64, 128):
        p = generate_prime(bits)
        assert p.bit_length() == bits
        assert is_probable_prime(p)


@given(a=st.integers(min_value=1, max_value=10**12), b=st.integers(min_value=1, max_value=10**12))
def test_egcd_bezout_identity(a: int, b: int) -> None:
    g, x, y = egcd(a, b)
    assert a * x + b * y == g


@given(m=st.integers(min_value=2, max_value=10**9))
def test_modinv_roundtrip(m: int) -> None:
    a = (m - 1) if m > 2 else 1  # coprime-ish guess; verify via try
    g, _, _ = egcd(a % m, m)
    if g != 1:
        return
    inv = modinv(a, m)
    assert (a * inv) % m == 1
