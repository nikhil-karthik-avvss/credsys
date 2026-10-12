"""User accounts shared by the JSON API and the server-rendered UI: Argon2id
password hashes, TOTP MFA enrolment for privileged roles, and the issuer
organisation a staff account belongs to.

Self-registration is limited to the holder and verifier roles; every
privileged role (issuer staff, admin, auditor) is created by an admin.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from credsys.auth import mfa as mfa_mod
from credsys.auth.passwords import hash_password, verify_password
from credsys.auth.rbac import Role

SELF_SERVICE_ROLES = frozenset({Role.HOLDER.value, Role.VERIFIER.value})
ISSUER_ROLES = frozenset({Role.ISSUER_MAKER.value, Role.ISSUER_CHECKER.value})
_USER_ID_RE = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")


class AccountError(ValueError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class User:
    user_id: str
    password_hash: str
    role: str
    issuer_id: str | None = None
    mfa_secret: bytes | None = None


class AccountService:
    def __init__(self) -> None:
        self.users: dict[str, User] = {}

    def get(self, user_id: str) -> User | None:
        return self.users.get(user_id)

    def register(
        self, user_id: str, password: str, role: str, issuer_id: str | None = None
    ) -> User:
        if not _USER_ID_RE.match(user_id):
            raise AccountError("user_id may only contain letters, digits and . _ @ -")
        if role not in {r.value for r in Role}:
            raise AccountError(f"unknown role {role!r}")
        if len(password) < 8:
            raise AccountError("password must be at least 8 characters")
        if user_id in self.users:
            raise AccountError("user already exists", status_code=409)
        if role in ISSUER_ROLES and not issuer_id:
            raise AccountError("issuer staff accounts must belong to an issuer (issuer_id)")
        if role not in ISSUER_ROLES:
            issuer_id = None
        mfa_secret = mfa_mod.generate_mfa_secret() if mfa_mod.role_requires_mfa(role) else None
        user = User(
            user_id=user_id, password_hash=hash_password(password), role=role,
            issuer_id=issuer_id, mfa_secret=mfa_secret,
        )
        self.users[user_id] = user
        return user

    def authenticate(self, user_id: str, password: str) -> User | None:
        user = self.users.get(user_id)
        if user is None:
            # Burn comparable time on unknown users (no enumeration by timing).
            verify_password(password, _DUMMY_HASH)
            return None
        return user if verify_password(password, user.password_hash) else None

    def verify_mfa(self, user_id: str, code: str) -> User | None:
        user = self.users.get(user_id)
        if user is None or user.mfa_secret is None:
            return None
        return user if mfa_mod.verify_mfa_code(user.mfa_secret, code) else None

    def by_role(self, role: str) -> list[User]:
        return sorted((u for u in self.users.values() if u.role == role), key=lambda u: u.user_id)


_DUMMY_HASH = hash_password("credsys-dummy-password-for-timing")
