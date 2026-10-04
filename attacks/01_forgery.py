"""Attack 1: Forgery -- self-signed credential from an unregistered key.

Expected: ISSUER_UNTRUSTED (a perfectly valid signature from a key no one
registered on the ledger must never read VERIFIED).
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.credential.commitments import Claim, commit_claims, salt_claims
from credsys.credential.issuance import sign_header
from credsys.credential.model import CredentialHeader
from credsys.credential.verify import ISSUER_UNTRUSTED, verify_credential
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.chain import State


def run() -> AttackResult:
    provider = ScratchProvider()
    forger_key = provider.rsa_generate(1024)  # attacker's own, never registered anywhere
    state = State()  # empty ledger: no issuers, no keys

    claims_root = commit_claims(salt_claims([Claim("degree", "Forged PhD")]))
    header = CredentialHeader(
        cert_id="forged-cert-1", issuer_id="NOT-A-REAL-UNIVERSITY", key_id="FORGER-KEY-01",
        schema={"type": "degree_certificate", "version": "1.0"}, holder_pub="attacker-fp",
        claims_root=claims_root.hex(), valid_from="2020-01-01T00:00:00Z", valid_until=None,
        status_list={"list_id": "list-1", "index": 0},
    )
    signature = sign_header(provider, forger_key, header)  # perfectly valid signature

    report_obj = verify_credential(
        provider, header, signature, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    return AttackResult(
        name="01 Forgery",
        description="Attacker signs their own credential with their own (unregistered) key.",
        expected=ISSUER_UNTRUSTED,
        actual=report_obj.result,
        detected=report_obj.result == ISSUER_UNTRUSTED,
    )


if __name__ == "__main__":
    report(run())
