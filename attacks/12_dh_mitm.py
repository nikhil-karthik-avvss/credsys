"""Attack 12: Diffie-Hellman man-in-the-middle, and the authenticated fix.

Unauthenticated DH: Mallory intercepts Alice's and Bob's public values and
substitutes her own, establishing two independent shared secrets (A<->Mallory
and Mallory<->Bob) without either party noticing. Fix: sign the (A, B)
transcript with RSA-PSS (credential/domain_tags.DH_TRANSCRIPT) -- Mallory
cannot forge a valid signature over a transcript containing her own
substituted public value.
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.crypto.scratch.dh import compute_shared_secret, generate_keypair
from credsys.crypto.scratch.dh_authenticated import sign_transcript, verify_transcript
from credsys.crypto.scratch.rsa import generate_keypair as rsa_generate_keypair


def run() -> AttackResult:
    alice = generate_keypair()
    bob = generate_keypair()
    mallory = generate_keypair()

    # --- Unauthenticated MITM succeeds -----------------------------------
    # Mallory intercepts and substitutes her own public value both ways.
    alice_secret_with_mallory = compute_shared_secret(alice.private, mallory.public)
    mallory_secret_with_alice = compute_shared_secret(mallory.private, alice.public)
    mitm_succeeds = alice_secret_with_mallory == mallory_secret_with_alice
    # Alice believes she shares a secret with "Bob" but actually shares it with Mallory.

    # --- Authenticated fix: sign the transcript ----------------------------
    bob_signing_key = rsa_generate_keypair(1024)

    # Bob signs the transcript he believes is (Alice, Bob).
    bob_sig = sign_transcript(bob_signing_key, alice.public, bob.public)
    # Mallory tries to splice her substituted public value into Bob's signed transcript.
    mitm_detected = not verify_transcript(
        bob_signing_key.public_key, alice.public, mallory.public, bob_sig
    )
    # The genuine transcript still verifies correctly.
    genuine_still_works = verify_transcript(
        bob_signing_key.public_key, alice.public, bob.public, bob_sig
    )

    detected = mitm_succeeds and mitm_detected and genuine_still_works
    return AttackResult(
        name="12 Diffie-Hellman MITM",
        description=(
            "Mallory substitutes her DH public value; authenticated transcript "
            "signing catches it."
        ),
        expected="unauthenticated DH is MITM'able; signed-transcript DH detects the substitution",
        actual=(
            f"unauthenticated_mitm_succeeds={mitm_succeeds}, "
            f"authenticated_fix_detects_mitm={mitm_detected}, "
            f"genuine_transcript_still_verifies={genuine_still_works}"
        ),
        detected=detected,
    )


if __name__ == "__main__":
    report(run())
