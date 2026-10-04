"""Attack 2: Document tampering -- alter one claim after signing.

Expected: SIGNATURE_INVALID (the header's claims_root is signed; changing a
claim changes the Merkle root, which no longer matches the signature).
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.credential.commitments import Claim, commit_claims, salt_claims
from credsys.credential.issuance import header_hash, sign_header
from credsys.credential.model import CredentialHeader
from credsys.credential.verify import SIGNATURE_INVALID, verify_credential
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.chain import CertRecord, KeyRecord, State


def run() -> AttackResult:
    provider = ScratchProvider()
    issuer_key = provider.rsa_generate(1024)
    state = State()
    state.issuers.add("ORG-0001")
    state.keys["ORG-0001-KEY-01"] = KeyRecord(
        issuer_id="ORG-0001", public_key=RSAKeyData(n=issuer_key.n, e=issuer_key.e)
    )

    original_claims = [Claim("degree", "BSc Computer Science")]
    salted = salt_claims(original_claims)
    root = commit_claims(salted)
    header = CredentialHeader(
        cert_id="cert-tamper-1", issuer_id="ORG-0001", key_id="ORG-0001-KEY-01",
        schema={"type": "degree_certificate", "version": "1.0"}, holder_pub="fp",
        claims_root=root.hex(), valid_from="2020-01-01T00:00:00Z", valid_until=None,
        status_list={"list_id": "list-1", "index": 0},
    )
    signature = sign_header(provider, issuer_key, header)
    state.certs["cert-tamper-1"] = CertRecord(
        issuer_id="ORG-0001", key_id="ORG-0001-KEY-01",
        header_hash=header_hash(provider, header).hex(),
        claims_root=header.claims_root, anchored_height=1,
    )

    # Attacker swaps the claims_root to point at a forged claim set (e.g.
    # upgraded grade), keeping the old signature.
    forged_root = commit_claims(salt_claims([Claim("degree", "PhD Astrophysics")]))
    tampered_data = {**header.model_dump(by_alias=True), "claims_root": forged_root.hex()}
    tampered_header = CredentialHeader(**tampered_data)

    result = verify_credential(
        provider, tampered_header, signature, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    return AttackResult(
        name="02 Document tampering",
        description="Attacker swaps claims_root in the header to a forged claim set.",
        expected=SIGNATURE_INVALID,
        actual=result.result,
        detected=result.result == SIGNATURE_INVALID,
    )


if __name__ == "__main__":
    report(run())
