import pytest

from credsys.crypto.scratch.dh import (
    P,
    compute_shared_secret,
    derive_session_key,
    generate_keypair,
    validate_public_value,
)
from credsys.crypto.scratch.dh_authenticated import sign_transcript, verify_transcript
from credsys.crypto.scratch.rsa import generate_keypair as rsa_generate_keypair


def test_shared_secret_agreement() -> None:
    alice = generate_keypair()
    bob = generate_keypair()
    s_alice = compute_shared_secret(alice.private, bob.public)
    s_bob = compute_shared_secret(bob.private, alice.public)
    assert s_alice == s_bob


def test_derived_session_keys_match_and_are_32_bytes() -> None:
    alice = generate_keypair()
    bob = generate_keypair()
    s = compute_shared_secret(alice.private, bob.public)
    k = derive_session_key(s, b"ctx")
    k2 = derive_session_key(compute_shared_secret(bob.private, alice.public), b"ctx")
    assert k == k2
    assert len(k) == 32


def test_different_info_gives_different_keys() -> None:
    alice = generate_keypair()
    bob = generate_keypair()
    s = compute_shared_secret(alice.private, bob.public)
    assert derive_session_key(s, b"ctx-a") != derive_session_key(s, b"ctx-b")


@pytest.mark.parametrize("bad_y", [0, 1, P - 1, P, P + 5])
def test_rejects_invalid_public_values(bad_y: int) -> None:
    assert not validate_public_value(bad_y)


def test_rejects_invalid_peer_public_in_shared_secret() -> None:
    alice = generate_keypair()
    with pytest.raises(ValueError):
        compute_shared_secret(alice.private, 1)


def test_authenticated_transcript_detects_mitm_substitution() -> None:
    """Models the MITM fix (attacks/12): both parties sign (A, B); a MITM that
    substitutes its own public value cannot forge a valid signature over the
    transcript containing the victim's real public value without the victim's key.
    """
    signing_key = rsa_generate_keypair(1024)
    alice = generate_keypair()
    bob = generate_keypair()
    sig = sign_transcript(signing_key, alice.public, bob.public)
    assert verify_transcript(signing_key.public_key, alice.public, bob.public, sig)

    mallory = generate_keypair()
    # Mallory substitutes her own public value for Bob's; the old signature,
    # bound to Bob's real public value, must not verify against the new transcript.
    assert not verify_transcript(signing_key.public_key, alice.public, mallory.public, sig)
