import time

import pytest

from credsys.auth.tokens import (
    RefreshTokenStore,
    ReuseDetectedError,
    issue_access_token,
    verify_access_token,
)
from credsys.crypto.scratch_provider import ScratchProvider

provider = ScratchProvider()


def test_access_token_roundtrip() -> None:
    key = provider.random_bytes(32)
    token = issue_access_token(provider, key, "alice", "holder")
    claims = verify_access_token(provider, key, token)
    assert claims is not None
    assert claims.sub == "alice"
    assert claims.role == "holder"


def test_access_token_expired_rejected() -> None:
    key = provider.random_bytes(32)
    now = int(time.time())
    token = issue_access_token(provider, key, "alice", "holder", now=now - 1000, ttl_seconds=60)
    assert verify_access_token(provider, key, token, now=now) is None


def test_access_token_tampered_payload_rejected() -> None:
    key = provider.random_bytes(32)
    token = issue_access_token(provider, key, "alice", "holder")
    header_b64, payload_b64, sig_b64 = token.split(".")
    tampered = f"{header_b64}.{payload_b64}x.{sig_b64}"
    assert verify_access_token(provider, key, tampered) is None


def test_access_token_wrong_key_rejected() -> None:
    key1, key2 = provider.random_bytes(32), provider.random_bytes(32)
    token = issue_access_token(provider, key1, "alice", "holder")
    assert verify_access_token(provider, key2, token) is None


def test_access_token_malformed_rejected() -> None:
    key = provider.random_bytes(32)
    assert verify_access_token(provider, key, "not.a.token.at.all") is None
    assert verify_access_token(provider, key, "") is None


def test_refresh_rotation_happy_path() -> None:
    store = RefreshTokenStore()
    t1 = store.issue("alice")
    t2 = store.rotate(t1)
    assert store.user_for(t2) == "alice"
    assert store.user_for(t1) is None  # old token no longer valid


def test_refresh_reuse_detected_and_family_revoked() -> None:
    store = RefreshTokenStore()
    t1 = store.issue("alice")
    t2 = store.rotate(t1)  # legitimate rotation
    with pytest.raises(ReuseDetectedError):
        store.rotate(t1)  # t1 reused (e.g. stolen and replayed) -> detected
    # Entire family revoked as a result, including the legitimately rotated t2.
    assert store.user_for(t2) is None
    with pytest.raises(ReuseDetectedError):
        store.rotate(t2)


def test_refresh_unknown_token_rejected() -> None:
    store = RefreshTokenStore()
    with pytest.raises(ReuseDetectedError):
        store.rotate("not-a-real-token")


def test_revoke_all_for_user() -> None:
    store = RefreshTokenStore()
    t1 = store.issue("alice")
    store.revoke_all_for_user("alice")
    assert store.user_for(t1) is None
