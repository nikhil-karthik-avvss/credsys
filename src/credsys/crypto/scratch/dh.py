"""Diffie-Hellman over RFC 3526 Group 14 (2048-bit MODP), from scratch.

Includes peer public-value validation (RFC 3526 Section 3 / NIST SP 800-56A
partial check for safe-prime groups) and session-key derivation via scratch
HKDF. Unauthenticated DH is vulnerable to man-in-the-middle (demonstrated in
attacks/12_dh_mitm.py); the fix used throughout this project is to sign the
DH transcript with RSA-PSS (see dh_authenticated.py / PROTOCOLS.md).
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.crypto.scratch.hkdf import hkdf
from credsys.crypto.scratch.randutil import random_bytes

# RFC 3526 Section 3: 2048-bit MODP Group (Group 14).
P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(P_HEX, 16)
G = 2
Q = (P - 1) // 2  # P is a safe prime: P = 2Q + 1, Q prime.


@dataclass(frozen=True)
class DHKeyPair:
    private: int
    public: int


def generate_keypair(bits: int = 256) -> DHKeyPair:
    """Generate an ephemeral DH keypair. Private exponent is `bits` random bits
    (RFC 3526 groups permit a shorter private exponent than |p|; 256 bits
    gives >128-bit security against Pollard's kangaroo for this group).
    """
    private = int.from_bytes(random_bytes(bits // 8), "big") % (P - 2) + 2
    public = pow(G, private, P)
    return DHKeyPair(private=private, public=public)


def validate_public_value(y: int) -> bool:
    """RFC 3526 Section 3 validation for safe-prime groups: 2 <= y <= p-2, and
    y^q mod p == 1 (y lies in the order-q subgroup -- rejects small-subgroup
    and invalid-curve-analogue attacks).
    """
    if not (2 <= y <= P - 2):
        return False
    return pow(y, Q, P) == 1


def compute_shared_secret(own_private: int, peer_public: int) -> int:
    if not validate_public_value(peer_public):
        raise ValueError("invalid peer DH public value: failed RFC 3526 group validation")
    return pow(peer_public, own_private, P)


def derive_session_key(shared_secret: int, info: bytes, length: int = 32) -> bytes:
    """HKDF over the shared secret's fixed-width big-endian encoding."""
    secret_bytes = shared_secret.to_bytes((P.bit_length() + 7) // 8, "big")
    return hkdf(salt=b"", ikm=secret_bytes, info=info, length=length)
