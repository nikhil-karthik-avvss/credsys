from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch_provider import ScratchProvider
from credsys.storage.envelope import derive_master_key, open_document, seal_document

provider = ScratchProvider()


@given(data=st.binary(max_size=500))
def test_seal_open_roundtrip(data: bytes) -> None:
    master_key = derive_master_key(provider, b"a strong passphrase", b"fixed-salt")
    envelope = seal_document(provider, master_key, data)
    assert open_document(provider, master_key, envelope) == data


def test_wrong_master_key_fails() -> None:
    master_key = derive_master_key(provider, b"passphrase-a", b"salt")
    other_key = derive_master_key(provider, b"passphrase-b", b"salt")
    envelope = seal_document(provider, master_key, b"secret document")
    try:
        open_document(provider, other_key, envelope)
        raise AssertionError("expected failure with wrong master key")
    except ValueError:
        pass


def test_each_document_gets_a_distinct_data_key() -> None:
    master_key = derive_master_key(provider, b"passphrase", b"salt")
    e1 = seal_document(provider, master_key, b"same plaintext")
    e2 = seal_document(provider, master_key, b"same plaintext")
    assert e1.wrapped_data_key != e2.wrapped_data_key
    assert e1.sealed_document != e2.sealed_document


def test_associated_data_binding() -> None:
    master_key = derive_master_key(provider, b"passphrase", b"salt")
    envelope = seal_document(provider, master_key, b"secret", associated_data=b"cert-1")
    try:
        open_document(provider, master_key, envelope, associated_data=b"cert-2")
        raise AssertionError("expected AD mismatch to fail")
    except ValueError:
        pass
    assert open_document(provider, master_key, envelope, associated_data=b"cert-1") == b"secret"


def test_derive_master_key_deterministic_for_same_inputs() -> None:
    k1 = derive_master_key(provider, b"pw", b"salt")
    k2 = derive_master_key(provider, b"pw", b"salt")
    assert k1 == k2
    assert len(k1) == 32
