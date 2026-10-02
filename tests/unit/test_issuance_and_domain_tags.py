import pytest

from credsys.credential import domain_tags
from credsys.credential.issuance import sign_header, verify_header_signature
from credsys.credential.model import CredentialHeader
from credsys.crypto.library_provider import LibraryProvider
from credsys.crypto.provider import CryptoProvider
from credsys.crypto.scratch_provider import ScratchProvider


def _header(**overrides: object) -> CredentialHeader:
    data = {
        "cert_id": "cert-1",
        "issuer_id": "ORG-0001",
        "key_id": "ORG-0001-KEY-01",
        "schema": {"type": "degree_certificate", "version": "1.0"},
        "holder_pub": "fingerprint:deadbeef",
        "claims_root": "ab" * 32,
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": None,
        "status_list": {"list_id": "list-1", "index": 0},
    }
    data.update(overrides)
    return CredentialHeader(**data)


@pytest.mark.parametrize("provider", [ScratchProvider(), LibraryProvider()])
def test_header_sign_verify_roundtrip(provider: CryptoProvider) -> None:
    key = provider.rsa_generate(1024)
    header = _header()
    sig = sign_header(provider, key, header)
    assert verify_header_signature(provider, key, header, sig)


@pytest.mark.parametrize("provider", [ScratchProvider(), LibraryProvider()])
def test_tampered_header_field_invalidates_signature(provider: CryptoProvider) -> None:
    key = provider.rsa_generate(1024)
    header = _header()
    sig = sign_header(provider, key, header)
    tampered = _header(claims_root="ff" * 32)
    assert not verify_header_signature(provider, key, tampered, sig)


def test_domain_separation_across_message_types() -> None:
    """A signature produced under one domain tag must not verify under another,
    even over the same underlying payload bytes (brief Section 4.2).
    """
    provider = ScratchProvider()
    key = provider.rsa_generate(1024)
    payload = {"a": 1, "b": "same bytes for both"}

    header_digest = domain_tags.domain_hash(provider, domain_tags.CERT_HEADER, payload)
    tx_digest = domain_tags.domain_hash(provider, domain_tags.LEDGER_TX, payload)
    assert header_digest != tx_digest

    sig = provider.rsa_pss_sign(key, header_digest)
    assert provider.rsa_pss_verify(key, header_digest, sig)
    assert not provider.rsa_pss_verify(key, tx_digest, sig)


def test_all_domain_tags_are_distinct() -> None:
    tags = [
        domain_tags.CERT_HEADER,
        domain_tags.LEDGER_TX,
        domain_tags.CHECKPOINT,
        domain_tags.DH_TRANSCRIPT,
        domain_tags.STATUS_LIST,
        domain_tags.PROOF_OF_POSSESSION,
        domain_tags.WITNESS_HEAD,
        domain_tags.APPROVAL_TOKEN,
        domain_tags.SIGNER_LOG_ENTRY,
    ]
    assert len(tags) == len(set(tags))
