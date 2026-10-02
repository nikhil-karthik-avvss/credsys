"""Shared fixtures for unit tests. RSA keygen is expensive, so a session-scoped
1024-bit key (explicitly flagged fast-test-only, never used for production
claims) is reused across tests that don't need a fresh key.
"""

from __future__ import annotations

import pytest

from credsys.crypto.scratch.rsa import RSAPrivateKey, generate_keypair


@pytest.fixture(scope="session")
def fast_rsa_key() -> RSAPrivateKey:
    """1024-bit RSA key for fast tests only -- never use this size for real
    credentials (brief Section 3.2: 1024 bits allowed only in fast tests).
    """
    return generate_keypair(1024)


@pytest.fixture(scope="session")
def fast_rsa_key2() -> RSAPrivateKey:
    return generate_keypair(1024)
