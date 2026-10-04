"""TOTP MFA enrollment/verification (brief Section 7: mandatory for
issuer_checker and admin roles), built on the scratch RFC 6238 implementation.
"""

from __future__ import annotations

from credsys.crypto.scratch.randutil import random_bytes
from credsys.crypto.scratch.totp import verify_totp

MFA_REQUIRED_ROLES = frozenset({"issuer_checker", "admin"})
_SECRET_SIZE = 20  # 160 bits, standard TOTP secret size


def generate_mfa_secret() -> bytes:
    return random_bytes(_SECRET_SIZE)


def verify_mfa_code(secret: bytes, code: str) -> bool:
    return verify_totp(secret, code)


def role_requires_mfa(role: str) -> bool:
    return role in MFA_REQUIRED_ROLES
