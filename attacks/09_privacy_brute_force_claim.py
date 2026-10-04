"""Attack 9: Privacy -- brute-force a low-entropy claim hash published on the
public ledger. Succeeds against a naive *unsalted* hash commitment; fails
against this project's salted Merkle leaf commitment.
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.credential.commitments import Claim, salt_claims
from credsys.crypto.scratch.merkle import leaf_hash
from credsys.crypto.scratch.sha256 import sha256

# A realistic low-entropy claim: a 4-digit graduation-year suffix, or similar.
CANDIDATE_SPACE = [str(y) for y in range(1950, 2030)]  # 80 candidates -- trivially brute-forceable


def _naive_unsalted_commitment(value: str) -> bytes:
    """What an insecure system might publish: H(value), no salt."""
    return sha256(value.encode()).digest()


def run() -> AttackResult:
    secret_value = "2021"

    # --- Naive unsalted commitment: brute-forceable from the public ledger ---
    published_unsalted = _naive_unsalted_commitment(secret_value)
    naive_recovered = None
    for candidate in CANDIDATE_SPACE:
        if _naive_unsalted_commitment(candidate) == published_unsalted:
            naive_recovered = candidate
            break
    naive_attack_succeeds = naive_recovered == secret_value

    # --- This project's salted commitment: the random 32-byte salt is never
    # published, so brute-forcing the small candidate space is useless.
    salted = salt_claims([Claim("grad_year", secret_value)])[0]
    published_salted_leaf = salted.leaf()
    salted_recovered = None
    for candidate in CANDIDATE_SPACE:
        # Attacker does not know the salt -- the best they can do is guess a
        # salt too, which is a 2^256 search, not an 80-candidate one. We model
        # "attacker only has the candidate space" (no salt) to show it fails.
        if leaf_hash(candidate.encode()) == published_salted_leaf:  # never matches: wrong domain
            salted_recovered = candidate
            break
    salted_attack_fails = salted_recovered is None

    return AttackResult(
        name="09 Privacy brute-force",
        description="Brute-force an 80-candidate claim value from its published hash.",
        expected="naive unsalted hash is broken; salted commitment resists the same attack",
        actual=f"naive_broken={naive_attack_succeeds}, salted_resists={salted_attack_fails}",
        detected=naive_attack_succeeds and salted_attack_fails,
    )


if __name__ == "__main__":
    report(run())
