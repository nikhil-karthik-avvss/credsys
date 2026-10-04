"""Attack 8: Key compromise + backdating -- an attacker with a stolen issuer
key anchors a credential. Because issuance time = anchoring block height
(not the issuer's claimed `valid_from`), the thief cannot backdate around a
revocation: anchoring at/after the revoked height is rejected outright.
"""

from __future__ import annotations

import uuid

from attacks.common import AttackResult, report
from credsys.credential.commitments import Claim, commit_claims, salt_claims
from credsys.credential.issuance import sign_header
from credsys.credential.model import CredentialHeader
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.chain import ChainError, KeyRecord, State, apply_tx
from credsys.ledger.tx import Transaction, TxType, sign_tx


def run() -> AttackResult:
    provider = ScratchProvider()
    issuer_key = provider.rsa_generate(1024)  # stolen key
    state = State()
    state.issuers.add("ORG-0001")
    key_record = KeyRecord(
        issuer_id="ORG-0001", public_key=RSAKeyData(n=issuer_key.n, e=issuer_key.e),
        effective_revocation_height=10,  # revoked once the theft was discovered, at height 10
    )
    state.keys["ORG-0001-KEY-01"] = key_record

    claims_root = commit_claims(salt_claims([Claim("degree", "Backdated Forgery")]))
    header = CredentialHeader(
        cert_id="cert-backdated-1", issuer_id="ORG-0001", key_id="ORG-0001-KEY-01",
        schema={"type": "degree_certificate", "version": "1.0"}, holder_pub="fp",
        claims_root=claims_root.hex(),
        valid_from="2015-01-01T00:00:00Z",  # thief claims this was issued years ago
        valid_until=None, status_list={"list_id": "list-1", "index": 0},
    )
    sign_header(provider, issuer_key, header)  # thief CAN sign -- has the stolen key

    tx = sign_tx(
        provider, issuer_key,
        Transaction(
            tx_id=str(uuid.uuid4()), type=TxType.CERT_ANCHORED,
            payload={
                "cert_id": header.cert_id, "header_hash": "aa" * 32,
                "claims_root": header.claims_root, "issuer_id": "ORG-0001",
                "key_id": "ORG-0001-KEY-01", "status_index": 0,
            },
            prev_event_hash=None, nonce=str(uuid.uuid4()), signer_id="ORG-0001-KEY-01",
        ),
    )

    # Thief tries to anchor at height 12 -- AFTER the revocation height (10).
    rejected_after_revocation = False
    try:
        apply_tx(provider, state, tx, height=12)
    except ChainError:
        rejected_after_revocation = True

    return AttackResult(
        name="08 Key compromise + backdating",
        description=(
            "Thief with a stolen (now-revoked) issuer key tries to anchor a "
            "'backdated' credential."
        ),
        expected="anchoring attempt after the revocation height is rejected",
        actual=f"rejected={rejected_after_revocation}",
        detected=rejected_after_revocation,
    )


if __name__ == "__main__":
    report(run())
