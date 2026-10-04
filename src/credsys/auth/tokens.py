"""Minimal JWT-like access tokens (HMAC-SHA256-signed, via CryptoProvider so it
honors CREDSYS_CRYPTO=scratch) and refresh tokens with rotation + reuse
detection (brief Section 7). Not a general JWT library -- no alg-negotiation,
no asymmetric option -- deliberately narrow to this project's needs.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field

from credsys.crypto.provider import CryptoProvider

ACCESS_TOKEN_TTL_SECONDS = 15 * 60
REFRESH_TOKEN_TTL_SECONDS = 14 * 24 * 60 * 60


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


@dataclass(frozen=True)
class AccessTokenClaims:
    sub: str
    role: str
    iat: int
    exp: int
    jti: str


def issue_access_token(
    provider: CryptoProvider,
    hmac_key: bytes,
    sub: str,
    role: str,
    now: int | None = None,
    ttl_seconds: int = ACCESS_TOKEN_TTL_SECONDS,
) -> str:
    now = int(time.time()) if now is None else now
    header = {"alg": "HS256-credsys", "typ": "JWT"}
    payload = {
        "sub": sub, "role": role, "iat": now, "exp": now + ttl_seconds, "jti": uuid.uuid4().hex,
    }
    header_b64 = _b64url_encode(json.dumps(header).encode())
    payload_b64 = _b64url_encode(json.dumps(payload).encode())
    signing_input = f"{header_b64}.{payload_b64}"
    sig = provider.hmac_sha256(hmac_key, signing_input.encode())
    return f"{signing_input}.{_b64url_encode(sig)}"


def verify_access_token(
    provider: CryptoProvider, hmac_key: bytes, token: str, now: int | None = None
) -> AccessTokenClaims | None:
    now = int(time.time()) if now is None else now
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    expected_sig = provider.hmac_sha256(hmac_key, f"{header_b64}.{payload_b64}".encode())
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception:
        return None
    if not _constant_time_eq(expected_sig, actual_sig):
        return None
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception:
        return None
    if payload.get("exp", 0) <= now:
        return None
    try:
        return AccessTokenClaims(
            sub=payload["sub"], role=payload["role"], iat=payload["iat"],
            exp=payload["exp"], jti=payload["jti"],
        )
    except KeyError:
        return None


def _constant_time_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b, strict=True):
        result |= x ^ y
    return result == 0


class ReuseDetectedError(ValueError):
    """Raised when an already-rotated refresh token is presented again --
    signals likely token theft; the caller should treat this as a security
    incident and has already had the whole token family revoked.
    """


@dataclass
class _RefreshRecord:
    user_id: str
    family_id: str
    used: bool
    expires_at: float
    revoked: bool = False


@dataclass
class RefreshTokenStore:
    """Server-side refresh token state: each issued token belongs to a
    "family" (the original login); rotating a token issues a new one in the
    same family and marks the old one used. Presenting a used-and-not-current
    token again means a previous token leaked (someone else rotated it, or an
    attacker replayed an old one) -- the whole family is revoked.
    """

    _tokens: dict[str, _RefreshRecord] = field(default_factory=dict)

    def issue(self, user_id: str, now: float | None = None) -> str:
        now = time.time() if now is None else now
        token = secrets.token_urlsafe(32)
        family_id = uuid.uuid4().hex
        self._tokens[token] = _RefreshRecord(
            user_id=user_id, family_id=family_id, used=False,
            expires_at=now + REFRESH_TOKEN_TTL_SECONDS,
        )
        return token

    def rotate(self, token: str, now: float | None = None) -> str:
        """Returns a new refresh token for the same user/family. Raises
        ReuseDetectedError (and revokes the family) if `token` was already
        used, revoked, unknown, or expired.
        """
        now = time.time() if now is None else now
        record = self._tokens.get(token)
        if record is None or record.revoked or record.used or record.expires_at <= now:
            if record is not None:
                self._revoke_family(record.family_id)
            raise ReuseDetectedError("refresh token reuse or invalid token detected")
        record.used = True
        new_token = secrets.token_urlsafe(32)
        self._tokens[new_token] = _RefreshRecord(
            user_id=record.user_id, family_id=record.family_id, used=False,
            expires_at=now + REFRESH_TOKEN_TTL_SECONDS,
        )
        return new_token

    def _revoke_family(self, family_id: str) -> None:
        for record in self._tokens.values():
            if record.family_id == family_id:
                record.revoked = True

    def user_for(self, token: str) -> str | None:
        record = self._tokens.get(token)
        if record is None or record.revoked or record.used:
            return None
        return record.user_id

    def revoke_all_for_user(self, user_id: str) -> None:
        for record in self._tokens.values():
            if record.user_id == user_id:
                record.revoked = True
