"""Attack 3: Database tampering -- flip an off-chain DB status/claims field.

Expected: verification is UNAFFECTED (still VERIFIED_NO_HOLDER_BINDING,
despite the DB being "lied to"), because the pipeline only ever reads the
ledger-derived ChainState, which has no mutable status field to flip.
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.credential.commitments import Claim, commit_claims, salt_claims
from credsys.credential.issuance import header_hash, sign_header
from credsys.credential.model import CredentialHeader
from credsys.credential.verify import VERIFIED_NO_HOLDER_BINDING, verify_credential
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.chain import CertRecord, KeyRecord, State


class _FakeOffChainDB:
    """Simulates a SQLite convenience-cache row an attacker has write access to."""

    def __init__(self) -> None:
        self.status = "ACTIVE"

    def mark_revoked_in_db_only(self) -> None:
        self.status = "ACTIVE"  # attacker *tries* to keep showing ACTIVE after a real revoke
        # (the point: whatever this object says, verify_credential never reads it)


def run() -> AttackResult:
    provider = ScratchProvider()
    issuer_key = provider.rsa_generate(1024)
    state = State()
    state.issuers.add("ORG-0001")
    state.keys["ORG-0001-KEY-01"] = KeyRecord(
        issuer_id="ORG-0001", public_key=RSAKeyData(n=issuer_key.n, e=issuer_key.e)
    )
    claims_root = commit_claims(salt_claims([Claim("degree", "BSc")]))
    header = CredentialHeader(
        cert_id="cert-db-1", issuer_id="ORG-0001", key_id="ORG-0001-KEY-01",
        schema={"type": "degree_certificate", "version": "1.0"}, holder_pub="fp",
        claims_root=claims_root.hex(), valid_from="2020-01-01T00:00:00Z", valid_until=None,
        status_list={"list_id": "list-1", "index": 0},
    )
    signature = sign_header(provider, issuer_key, header)
    state.certs["cert-db-1"] = CertRecord(
        issuer_id="ORG-0001", key_id="ORG-0001-KEY-01",
        header_hash=header_hash(provider, header).hex(), claims_root=header.claims_root,
        anchored_height=1,
    )

    fake_db = _FakeOffChainDB()
    fake_db.mark_revoked_in_db_only()  # attacker edits the DB row directly

    result = verify_credential(
        provider, header, signature, state, verifier_clock_rfc3339="2026-01-01T00:00:00Z"
    )
    return AttackResult(
        name="03 Database tampering",
        description="Attacker edits an off-chain DB status field directly.",
        expected=VERIFIED_NO_HOLDER_BINDING,
        actual=result.result,
        detected=result.result == VERIFIED_NO_HOLDER_BINDING,
    )


if __name__ == "__main__":
    report(run())
