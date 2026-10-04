"""Argon2id password hashing (brief Section 7), via argon2-cffi.

Parameters follow the OWASP Password Storage Cheat Sheet's Argon2id baseline
(as of 2024): time_cost=3, memory_cost=64 MiB, parallelism=4. Each hash
embeds its own random salt and the parameters used, so verification doesn't
need them passed separately and a future parameter bump doesn't break
verifying older hashes.
"""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_HASHER = PasswordHasher(
    time_cost=3, memory_cost=64 * 1024, parallelism=4, hash_len=32, salt_len=16
)


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        return _HASHER.verify(stored_hash, password)
    except VerifyMismatchError:
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True if `stored_hash` was produced with weaker-than-current parameters
    (e.g. after an OWASP baseline bump) and should be re-hashed on next login.
    """
    return _HASHER.check_needs_rehash(stored_hash)
