import os

import pytest
from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.library_provider import LibraryProvider
from credsys.crypto.provider import get_provider
from credsys.crypto.scratch_provider import ScratchProvider

scratch = ScratchProvider()
library = LibraryProvider()


def test_get_provider_default_is_library(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CREDSYS_CRYPTO", raising=False)
    assert isinstance(get_provider(), LibraryProvider)


def test_get_provider_scratch_explicit() -> None:
    assert isinstance(get_provider("scratch"), ScratchProvider)


def test_get_provider_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CREDSYS_CRYPTO", "scratch")
    assert isinstance(get_provider(), ScratchProvider)


def test_get_provider_rejects_unknown() -> None:
    with pytest.raises(ValueError):
        get_provider("quantum")


@given(data=st.binary(max_size=300))
def test_sha256_matches_across_providers(data: bytes) -> None:
    assert scratch.sha256(data) == library.sha256(data)


@given(data=st.binary(max_size=300))
def test_sha1_md5_match_across_providers(data: bytes) -> None:
    assert scratch.sha1(data) == library.sha1(data)
    assert scratch.md5(data) == library.md5(data)


@given(key=st.binary(max_size=64), msg=st.binary(max_size=200))
def test_hmac_matches_across_providers(key: bytes, msg: bytes) -> None:
    assert scratch.hmac_sha256(key, msg) == library.hmac_sha256(key, msg)


@given(ikm=st.binary(min_size=1, max_size=64))
def test_hkdf_matches_across_providers(ikm: bytes) -> None:
    salt, info = b"salt", b"info"
    assert scratch.hkdf_sha256(salt, ikm, info, 32) == library.hkdf_sha256(salt, ikm, info, 32)


@given(data=st.binary(max_size=200))
def test_aes_ctr_keystream_matches_across_providers(data: bytes) -> None:
    key = os.urandom(32)
    nonce = os.urandom(8)
    assert scratch.aes_encrypt(key, nonce, data) == library.aes_encrypt(key, nonce, data)


def test_des_matches_across_providers() -> None:
    for _ in range(10):
        key = os.urandom(8)
        block = os.urandom(8)
        assert scratch.des_encrypt_block(key, block) == library.des_encrypt_block(key, block)


def test_full_flow_round_trips_under_both_providers() -> None:
    for provider in (scratch, library):
        key = os.urandom(32)
        ct = provider.aead_seal(key, b"a credential claim payload")
        assert provider.aead_open(key, ct) == b"a credential claim payload"

        rsa_key = provider.rsa_generate(1024)
        sig = provider.rsa_pss_sign(rsa_key, b"header hash")
        assert provider.rsa_pss_verify(rsa_key, b"header hash", sig)
        assert not provider.rsa_pss_verify(rsa_key, b"tampered", sig)

        oaep_ct = provider.rsa_oaep_encrypt(rsa_key, b"short secret")
        assert provider.rsa_oaep_decrypt(rsa_key, oaep_ct) == b"short secret"

        a = provider.dh_generate()
        b = provider.dh_generate()
        assert provider.dh_shared(a.private, b.public) == provider.dh_shared(b.private, a.public)


def test_dh_shared_secret_interoperates_across_providers() -> None:
    """Both providers implement the same RFC 3526 group, so a keypair from one
    provider can complete DH with a keypair from the other (a real client
    switching providers mid-deployment must still be able to interop)."""
    a = scratch.dh_generate()
    b = library.dh_generate()
    assert scratch.dh_shared(a.private, b.public) == library.dh_shared(b.private, a.public)
