import pytest

from credsys.credential.status_list import (
    StatusBit,
    StatusList,
    sign_status_list,
    verify_status_list_signature,
)
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider

provider = ScratchProvider()


def test_default_all_active() -> None:
    sl = StatusList(100)
    assert all(sl.get(i) == StatusBit.ACTIVE for i in range(100))


def test_set_and_get_each_bit_value() -> None:
    sl = StatusList(10)
    sl.set(3, StatusBit.SUSPENDED)
    sl.set(7, StatusBit.REVOKED)
    assert sl.get(3) == StatusBit.SUSPENDED
    assert sl.get(7) == StatusBit.REVOKED
    assert sl.get(0) == StatusBit.ACTIVE
    assert sl.get(9) == StatusBit.ACTIVE


def test_out_of_range_raises() -> None:
    sl = StatusList(5)
    with pytest.raises(IndexError):
        sl.get(5)
    with pytest.raises(IndexError):
        sl.set(-1, StatusBit.REVOKED)


def test_compress_decompress_roundtrip() -> None:
    sl = StatusList(1000)
    sl.set(42, StatusBit.REVOKED)
    sl.set(999, StatusBit.SUSPENDED)
    compressed = sl.to_compressed_bytes()
    restored = StatusList.from_compressed_bytes(compressed, 1000)
    assert restored.get(42) == StatusBit.REVOKED
    assert restored.get(999) == StatusBit.SUSPENDED
    assert restored.get(0) == StatusBit.ACTIVE


def test_sign_and_verify_status_list() -> None:
    issuer_key = provider.rsa_generate(1024)
    sl = StatusList(50)
    sl.set(1, StatusBit.REVOKED)
    compressed = sl.to_compressed_bytes()
    sig = sign_status_list(provider, issuer_key, "list-1", 1, compressed)
    assert verify_status_list_signature(
        provider, RSAKeyData(n=issuer_key.n, e=issuer_key.e), "list-1", 1, compressed, sig
    )


def test_tampered_list_fails_verification() -> None:
    issuer_key = provider.rsa_generate(1024)
    sl = StatusList(50)
    compressed = sl.to_compressed_bytes()
    sig = sign_status_list(provider, issuer_key, "list-1", 1, compressed)

    tampered_sl = StatusList(50)
    tampered_sl.set(5, StatusBit.REVOKED)
    tampered_compressed = tampered_sl.to_compressed_bytes()
    assert not verify_status_list_signature(
        provider, RSAKeyData(n=issuer_key.n, e=issuer_key.e), "list-1", 1, tampered_compressed, sig
    )


def test_version_bump_invalidates_old_signature_context() -> None:
    issuer_key = provider.rsa_generate(1024)
    sl = StatusList(50)
    compressed = sl.to_compressed_bytes()
    sig_v1 = sign_status_list(provider, issuer_key, "list-1", 1, compressed)
    assert not verify_status_list_signature(
        provider, RSAKeyData(n=issuer_key.n, e=issuer_key.e), "list-1", 2, compressed, sig_v1
    )
