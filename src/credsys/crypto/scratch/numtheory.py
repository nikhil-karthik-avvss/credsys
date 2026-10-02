"""Number theory primitives for RSA/DH: Miller-Rabin primality testing, egcd,
modular inverse, and prime generation. All randomness goes through randutil.random_bytes.
"""

from __future__ import annotations

from credsys.crypto.scratch.randutil import random_bytes

_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
    239, 241, 251,
]


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclidean algorithm: returns (g, x, y) with a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Modular multiplicative inverse of a mod m. Raises ValueError if gcd(a, m) != 1."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m}")
    return x % m


def _random_int_bits(bits: int) -> int:
    """Uniform random integer with exactly `bits` bits (top bit set)."""
    nbytes = (bits + 7) // 8
    extra = nbytes * 8 - bits
    raw = random_bytes(nbytes)
    value = int.from_bytes(raw, "big") >> extra
    value |= 1 << (bits - 1)  # force top bit so it has exactly `bits` bits
    return value


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test, FIPS 186-4 Appendix C.3.1 style.

    Small-prime trial division first (fast rejection of obvious composites),
    then `rounds` rounds of Miller-Rabin with random bases (>=40 as required
    for RSA-scale primes per the project brief).
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = 2 + (int.from_bytes(random_bytes(32), "big") % (n - 3))
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int, rounds: int = 40) -> int:
    """Generate a random `bits`-bit probable prime via rejection sampling."""
    while True:
        candidate = _random_int_bits(bits) | 1  # force odd
        if is_probable_prime(candidate, rounds):
            return candidate
