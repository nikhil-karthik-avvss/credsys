"""Attack 11: Textbook RSA malleability vs RSA-PSS/OAEP.

Textbook (unpadded) RSA is a deterministic trapdoor permutation: an attacker
who can observe c1=E(m1) and c2=E(m2) can compute c1*c2 mod n and obtain a
VALID ciphertext for m1*m2 mod n, without the private key. RSA-PSS
(signing) and RSA-OAEP (encryption) are immune because of the randomized
padding each applies before the RSA primitive.
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.crypto.scratch.oaep import rsa_oaep_encrypt
from credsys.crypto.scratch.pss import rsa_pss_sign, rsa_pss_verify
from credsys.crypto.scratch.rsa import generate_keypair, rsa_private_op, textbook_rsa_demo


def run() -> AttackResult:
    key = generate_keypair(1024)

    # --- Textbook RSA malleability: forge m1*m2 without the private key ---
    m1, m2 = 7, 9
    c1 = textbook_rsa_demo(key.public_key, m1)
    c2 = textbook_rsa_demo(key.public_key, m2)
    forged_c = (c1 * c2) % key.n
    forged_m = rsa_private_op(key, forged_c)
    textbook_malleable = forged_m == (m1 * m2) % key.n

    # --- RSA-PSS: the same multiplicative trick on signatures is meaningless
    # (signatures aren't ciphertexts you can multiply to combine messages).
    sig1 = rsa_pss_sign(key, b"message one")
    sig2 = rsa_pss_sign(key, b"message two")
    forged_sig_attempt = (int.from_bytes(sig1, "big") * int.from_bytes(sig2, "big")) % key.n
    forged_sig_bytes = forged_sig_attempt.to_bytes((key.bit_length + 7) // 8, "big")
    combined_msg = b"message one message two"
    pss_forgery_fails = not rsa_pss_verify(key.public_key, combined_msg, forged_sig_bytes)

    # --- RSA-OAEP: randomized padding means encrypt(m1) is never algebraically
    # related to encrypt(m2) in a way that multiplying ciphertexts helps.
    ct1 = rsa_oaep_encrypt(key.public_key, b"7")
    ct2 = rsa_oaep_encrypt(key.public_key, b"9")
    oaep_forged = (int.from_bytes(ct1, "big") * int.from_bytes(ct2, "big")) % key.n
    oaep_forged_bytes = oaep_forged.to_bytes((key.bit_length + 7) // 8, "big")
    from credsys.crypto.scratch.oaep import OAEPDecryptionError, rsa_oaep_decrypt

    oaep_forgery_fails = False
    try:
        rsa_oaep_decrypt(key, oaep_forged_bytes)
    except OAEPDecryptionError:
        oaep_forgery_fails = True

    detected = textbook_malleable and pss_forgery_fails and oaep_forgery_fails
    return AttackResult(
        name="11 Textbook RSA malleability",
        description="Multiply two textbook-RSA ciphertexts/signatures to forge a third.",
        expected="textbook RSA is malleable; PSS and OAEP both resist the same trick",
        actual=(
            f"textbook_malleable={textbook_malleable}, pss_resists={pss_forgery_fails}, "
            f"oaep_resists={oaep_forgery_fails}"
        ),
        detected=detected,
    )


if __name__ == "__main__":
    report(run())
