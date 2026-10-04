"""Attack 7: Stolen certificate -- a copied PDF/QR presented without the
holder's private key. Expected: POP_FAILED.
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.credential.presentation import NonceStore, respond_to_challenge, verify_pop
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider


def run() -> AttackResult:
    provider = ScratchProvider()
    real_holder_key = provider.rsa_generate(1024)
    thief_key = provider.rsa_generate(1024)  # thief has the PDF/QR but not the wallet

    store = NonceStore()
    nonce = store.issue(provider, "verifier-1")
    # Thief can read cert_id off the stolen PDF/QR, but can only sign with their own key.
    forged_response = respond_to_challenge(provider, thief_key, nonce, "cert-1", "verifier-1")

    ok = verify_pop(
        provider, RSAKeyData(n=real_holder_key.n, e=real_holder_key.e), forged_response, store
    )
    return AttackResult(
        name="07 Stolen certificate",
        description="Thief presents a copied PDF/QR but cannot answer the holder PoP challenge.",
        expected="POP_FAILED",
        actual="POP_FAILED" if not ok else "POP_SUCCEEDED (vulnerable!)",
        detected=not ok,
    )


if __name__ == "__main__":
    report(run())
