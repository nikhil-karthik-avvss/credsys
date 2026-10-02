"""RSA key generation and core primitive, from scratch, per RFC 8017 (PKCS#1 v2.2).

Key generation uses Miller-Rabin (>=40 rounds) prime generation, e=65537,
and CRT parameters for fast private-key operations. The raw/"textbook" RSA
primitive here (`rsa_encrypt`/`rsa_decrypt`) is deliberately not used for
anything in the system proper -- see `textbook_rsa_demo` and attacks/11 for
why (malleability: RSA is a deterministic trapdoor permutation with no
semantic security on its own). Real encryption/signing go through oaep.py
and pss.py.

2048-bit keys are the project default; 1024-bit is permitted only in fast
test configurations (see tests), clearly slower-but-insecure for anything real.
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.crypto.scratch.numtheory import egcd, generate_prime, modinv

_DEFAULT_E = 65537


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int = _DEFAULT_E

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int  # d mod (p-1)
    dq: int  # d mod (q-1)
    qinv: int  # q^-1 mod p

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()


def generate_keypair(bits: int = 2048, e: int = _DEFAULT_E) -> RSAPrivateKey:
    """RFC 8017 Appendix A.1.2-style key generation, p and q each bits//2 long,
    ensuring gcd(e, lambda(n)) == 1 (here phi(n), which also guarantees CRT works).
    """
    if bits < 512:
        raise ValueError("RSA keys below 512 bits are not supported even for demos")
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        g, _, _ = egcd(e, phi)
        if g != 1:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = modinv(e, phi)
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = modinv(q, p)
        return RSAPrivateKey(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)


def rsa_public_op(key: RSAPublicKey, m: int) -> int:
    """RFC 8017 Section 5.1.1 RSAEP: c = m^e mod n."""
    if not (0 <= m < key.n):
        raise ValueError("message representative out of range")
    return pow(m, key.e, key.n)


def rsa_private_op(key: RSAPrivateKey, c: int) -> int:
    """RFC 8017 Section 5.1.2 RSADP via CRT (Garner's algorithm)."""
    if not (0 <= c < key.n):
        raise ValueError("ciphertext representative out of range")
    m1 = pow(c, key.dp, key.p)
    m2 = pow(c, key.dq, key.q)
    h = (key.qinv * (m1 - m2)) % key.p
    return m2 + h * key.q


def i2osp(x: int, length: int) -> bytes:
    """RFC 8017 Section 4.1: integer to octet string, big-endian, fixed length."""
    if x < 0 or x >= 256**length:
        raise ValueError("integer too large for the given length")
    return x.to_bytes(length, "big")


def os2ip(data: bytes) -> int:
    """RFC 8017 Section 4.2: octet string to integer, big-endian."""
    return int.from_bytes(data, "big")


def textbook_rsa_demo(key: RSAPublicKey, m: int) -> int:
    """Deliberately-unpadded ("textbook") RSA encryption, for the malleability
    demo only (attacks/11_textbook_rsa_malleability.py): c = m^e mod n with NO
    padding. Demonstrates c1*c2 mod n == (m1*m2)^e mod n -- an attacker can
    forge the ciphertext of a chosen-multiple plaintext without the key.
    Never use this for real confidentiality or integrity.
    """
    return rsa_public_op(key, m)
