"""TOTP, from scratch, per RFC 6238 (built on scratch HMAC-SHA1, RFC 4226 HOTP)."""

from __future__ import annotations

import time

from credsys.crypto.scratch.hmac_ import hmac_digest
from credsys.crypto.scratch.sha1 import sha1


def _hotp(key: bytes, counter: int, digits: int = 6) -> str:
    """RFC 4226 Section 5.3 HOTP algorithm."""
    msg = counter.to_bytes(8, "big")
    h = hmac_digest(key, msg, sha1)
    offset = h[-1] & 0x0F
    truncated = (
        ((h[offset] & 0x7F) << 24)
        | (h[offset + 1] << 16)
        | (h[offset + 2] << 8)
        | h[offset + 3]
    )
    return str(truncated % (10**digits)).zfill(digits)


def totp_now(key: bytes, time_step: int = 30, digits: int = 6, t0: int = 0) -> str:
    return totp_at(key, int(time.time()), time_step=time_step, digits=digits, t0=t0)


def totp_at(key: bytes, timestamp: int, time_step: int = 30, digits: int = 6, t0: int = 0) -> str:
    counter = (timestamp - t0) // time_step
    return _hotp(key, counter, digits)


def verify_totp(
    key: bytes,
    code: str,
    timestamp: int | None = None,
    time_step: int = 30,
    digits: int = 6,
    window: int = 1,
) -> bool:
    """Accepts `code` if it matches any step within +/- `window` steps of now,
    to tolerate clock drift (common TOTP practice; RFC 6238 Section 5.2).
    """
    if timestamp is None:
        timestamp = int(time.time())
    for offset in range(-window, window + 1):
        if totp_at(key, timestamp + offset * time_step, time_step, digits) == code:
            return True
    return False
