"""Unit tests for each verification result code (brief Section 8)."""

from __future__ import annotations

from credsys.credential.commitments import Claim, commit_claims, salt_claims
from credsys.credential.issuance import header_hash, sign_header
from credsys.credential.model import CredentialHeader
from credsys.credential.verify import (
    EXPIRED,
    ISSUER_UNTRUSTED,
    KEY_REVOKED_AT_ISSUANCE,
    LEDGER_INCONSISTENT,
    NEEDS_REVALIDATION,
    NOT_ANCHORED,
    NOT_YET_VALID,
    SIGNATURE_INVALID,
    VERIFIED_NO_HOLDER_BINDING,
    verify_credential,
)
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.chain import CertRecord, KeyRecord, State

provider = ScratchProvider()


def _header(**overrides: object) -> CredentialHeader:
    data = {
        "cert_id": "cert-1", "issuer_id": "ORG-0001", "key_id": "ORG-0001-KEY-01",
        "schema": {"type": "degree_certificate", "version": "1.0"},
        "holder_pub": "fp", "claims_root": "bb" * 32,
        "valid_from": "2020-01-01T00:00:00Z", "valid_until": "2099-01-01T00:00:00Z",
        "status_list": {"list_id": "list-1", "index": 0},
    }
    data.update(overrides)
    return CredentialHeader(**data)


def _basic_setup() -> tuple[State, object, CredentialHeader, bytes]:
    issuer_key = provider.rsa_generate(1024)
    state = State()
    state.issuers.add("ORG-0001")
    state.keys["ORG-0001-KEY-01"] = KeyRecord(
        issuer_id="ORG-0001", public_key=RSAKeyData(n=issuer_key.n, e=issuer_key.e)
    )
    claims = [Claim("degree", "BSc")]
    salted = salt_claims(claims)
    root = commit_claims(salted)
    header = _header(claims_root=root.hex())
    sig = sign_header(provider, issuer_key, header)
    h_hash = header_hash(provider, header).hex()
    state.certs["cert-1"] = CertRecord(
        issuer_id="ORG-0001", key_id="ORG-0001-KEY-01", header_hash=h_hash,
        claims_root=header.claims_root, anchored_height=5,
    )
    return state, issuer_key, header, sig


def test_verified_no_holder_binding_when_no_pop_presented() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == VERIFIED_NO_HOLDER_BINDING


def test_issuer_untrusted_for_unknown_key() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    unknown_header = _header(key_id="UNKNOWN-KEY")
    report = verify_credential(
        provider, unknown_header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == ISSUER_UNTRUSTED


def test_untrusted_issuer_valid_signature_is_not_verified() -> None:
    """A self-signed credential from an unregistered key must never read
    VERIFIED, even though its own signature is perfectly valid (forgery demo,
    brief Section 9 attack #1).
    """
    forger_key = provider.rsa_generate(1024)
    state = State()  # empty: no issuers/keys registered at all
    claims_root = commit_claims(salt_claims([Claim("degree", "Forged")]))
    header = _header(issuer_id="FORGED-ORG", key_id="FORGED-KEY", claims_root=claims_root.hex())
    sig = sign_header(provider, forger_key, header)
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == ISSUER_UNTRUSTED


def test_signature_invalid_for_tampered_header() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    tampered = _header(claims_root="ff" * 32)
    report = verify_credential(
        provider, tampered, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == SIGNATURE_INVALID


def test_not_anchored_when_cert_missing() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    del state.certs["cert-1"]
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == NOT_ANCHORED


def test_not_anchored_when_claims_root_mismatch() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    state.certs["cert-1"].claims_root = "00" * 32  # DB/ledger tampering simulation
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == NOT_ANCHORED


def test_key_revoked_at_issuance() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    state.keys["ORG-0001-KEY-01"].effective_revocation_height = 3  # before anchoring height 5
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == KEY_REVOKED_AT_ISSUANCE


def test_needs_revalidation_for_suspected_compromise() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    state.keys["ORG-0001-KEY-01"].suspected_compromise_height = 4  # before anchoring height 5
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == NEEDS_REVALIDATION


def test_expired_credential() -> None:
    state, issuer_key, _unused_header, _unused_sig = _basic_setup()
    claims_root = commit_claims(salt_claims([Claim("degree", "BSc")]))
    header = _header_expired(claims_root.hex())
    sig = sign_header(provider, issuer_key, header)
    h_hash = header_hash(provider, header).hex()
    state.certs["cert-1"].header_hash = h_hash
    state.certs["cert-1"].claims_root = header.claims_root
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == EXPIRED


def _header_expired(claims_root_hex: str) -> CredentialHeader:
    return _header(
        claims_root=claims_root_hex, valid_from="2000-01-01T00:00:00Z",
        valid_until="2001-01-01T00:00:00Z",
    )


def test_not_yet_valid_credential() -> None:
    state, issuer_key, _unused_header, _unused_sig = _basic_setup()
    claims_root = commit_claims(salt_claims([Claim("degree", "BSc")]))
    header = _header(
        claims_root=claims_root.hex(), valid_from="2099-01-01T00:00:00Z", valid_until=None
    )
    sig = sign_header(provider, issuer_key, header)
    h_hash = header_hash(provider, header).hex()
    state.certs["cert-1"].header_hash = h_hash
    state.certs["cert-1"].claims_root = header.claims_root
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == NOT_YET_VALID


def test_witness_mismatch_yields_ledger_inconsistent() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        witness_mismatch=True,
    )
    assert report.result == LEDGER_INCONSISTENT


def test_offline_mode_adds_staleness_warning_instead_of_failing() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        anchored_height_is_final=lambda h: False, offline=True,
    )
    assert report.result == VERIFIED_NO_HOLDER_BINDING
    assert report.stale_warning is not None


def test_non_offline_unfinalized_anchoring_fails_not_anchored() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        anchored_height_is_final=lambda h: False, offline=False,
    )
    assert report.result == NOT_ANCHORED


def test_database_status_tampering_does_not_affect_ledger_derived_result() -> None:
    """Brief Section 9 attack #3: flipping a DB field must not matter here --
    this pipeline only ever reads chain_state (the ledger-derived view), which
    has no such field to flip in the first place.
    """
    state, _issuer_key, header, sig = _basic_setup()
    assert not hasattr(state.certs["cert-1"], "db_status_field")
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    assert report.result == VERIFIED_NO_HOLDER_BINDING


def test_integrity_failed_for_tampered_disclosure() -> None:
    from dataclasses import replace

    from credsys.credential.commitments import Claim, build_disclosure, salt_claims

    state, issuer_key, _unused_header, _unused_sig = _basic_setup()
    claims = [Claim("degree", "BSc")]
    salted = salt_claims(claims)
    root = commit_claims(salted)
    header = _header(claims_root=root.hex())
    sig = sign_header(provider, issuer_key, header)
    state.certs["cert-1"].header_hash = header_hash(provider, header).hex()
    state.certs["cert-1"].claims_root = header.claims_root

    disclosure = build_disclosure(salted, "degree")
    forged = replace(disclosure, claim=Claim("degree", "PhD"))
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        disclosures=[forged],
    )
    assert report.result == "INTEGRITY_FAILED"


def test_pop_failed_for_wrong_holder_key() -> None:
    from credsys.credential.presentation import NonceStore, respond_to_challenge

    state, _issuer_key, header, sig = _basic_setup()
    real_holder = provider.rsa_generate(1024)
    attacker = provider.rsa_generate(1024)
    store = NonceStore()
    nonce = store.issue(provider, "verifier-1")
    forged_pop = respond_to_challenge(provider, attacker, nonce, "cert-1", "verifier-1")
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        pop_response=forged_pop, nonce_store=store,
        holder_public_key=RSAKeyData(n=real_holder.n, e=real_holder.e),
    )
    assert report.result == "POP_FAILED"


def test_ledger_inconsistent_when_status_list_unavailable() -> None:
    state, _issuer_key, header, sig = _basic_setup()
    report = verify_credential(
        provider, header, sig, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        status_list_lookup=lambda list_id: None,
    )
    assert report.result == LEDGER_INCONSISTENT
