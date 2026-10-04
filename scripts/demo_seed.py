#!/usr/bin/env python3
"""Seeds and runs a full credsys demo flow end to end, printing each step
(brief Section 15: `credsys demo full-flow` -- issue, anchor, verify,
disclose, revoke, re-verify). Uses the scratch crypto provider by default so
the demo also exercises the from-scratch lab implementations.
"""

from __future__ import annotations

import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from credsys.credential.commitments import Claim, build_disclosure, commit_claims, salt_claims  # noqa: E402
from credsys.credential.issuance import header_hash, sign_header  # noqa: E402
from credsys.credential.model import CredentialHeader  # noqa: E402
from credsys.credential.presentation import NonceStore, respond_to_challenge  # noqa: E402
from credsys.credential.status_list import StatusBit, StatusList, sign_status_list  # noqa: E402
from credsys.credential.verify import StatusListBundle, verify_credential  # noqa: E402
from credsys.crypto.provider import RSAKeyData, get_provider  # noqa: E402
from credsys.ledger import trust_registry  # noqa: E402
from credsys.ledger.block import Block  # noqa: E402
from credsys.ledger.chain import Chain  # noqa: E402
from credsys.ledger.pow import mine  # noqa: E402
from credsys.ledger.tx import Transaction, TxType, sign_tx  # noqa: E402


def step(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> int:
    provider = get_provider("scratch")
    step("1. Seed 3 admins (k-of-n trust registry)")
    admins = {f"admin-{i}": provider.rsa_generate(1024) for i in (1, 2, 3)}
    admin_pubs = {aid: RSAKeyData(n=k.n, e=k.e) for aid, k in admins.items()}
    chain = Chain(admin_public_keys=admin_pubs, provider=provider)
    print(f"admins: {list(admins)}, chain genesis hash: {chain.tip.hash[:16]}...")

    step("2. Register issuer ORG-0001 with 2-of-3 admin approval")
    issuer_key = provider.rsa_generate(1024)
    issuer_id, key_id = "ORG-0001", "ORG-0001-KEY-01"
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]

    def make_tx(ttype, payload, signer_id, signing_key):
        tx = Transaction(
            tx_id=str(uuid.uuid4()), type=ttype, payload=payload, prev_event_hash=None,
            nonce=str(uuid.uuid4()), signer_id=signer_id,
        )
        return sign_tx(provider, signing_key, tx)

    reg_payload = {"issuer_id": issuer_id}
    reg_tx = make_tx(
        TxType.ISSUER_REGISTERED,
        {**reg_payload, "approvals": trust_registry.build_approvals(
            provider, TxType.ISSUER_REGISTERED.value, reg_payload, approving
        )},
        "relayer", admins["admin-1"],
    )
    key_payload = {"issuer_id": issuer_id, "key_id": key_id, "n": issuer_key.n, "e": issuer_key.e}
    key_tx = make_tx(
        TxType.KEY_ADDED,
        {**key_payload, "approvals": trust_registry.build_approvals(
            provider, TxType.KEY_ADDED.value, key_payload, approving
        )},
        "relayer", admins["admin-1"],
    )
    block1 = Block(
        height=1, timestamp=int(time.time()), prev_hash=chain.tip.hash, txs=(reg_tx, key_tx),
        difficulty=8, miner_id="demo-miner",
    ).with_merkle_root()
    chain.add_block(mine(block1, max_attempts=5_000_000))
    print(f"issuer registered, chain height: {chain.tip.height}")

    step("3. Issue a credential (commit claims, sign header)")
    claims = [Claim("degree", "BSc Computer Science"), Claim("grade", "A")]
    salted = salt_claims(claims)
    claims_root = commit_claims(salted)
    header = CredentialHeader(
        cert_id="cert-demo-1", issuer_id=issuer_id, key_id=key_id,
        schema={"type": "degree_certificate", "version": "1.0"}, holder_pub="holder-fp",
        claims_root=claims_root.hex(), valid_from="2020-01-01T00:00:00Z",
        valid_until="2099-01-01T00:00:00Z", status_list={"list_id": "list-1", "index": 0},
    )
    signature = sign_header(provider, issuer_key, header)
    print(f"header signed, cert_id={header.cert_id}")

    step("4. Anchor the credential on the ledger")
    anchor_payload = {
        "cert_id": header.cert_id, "header_hash": header_hash(provider, header).hex(),
        "claims_root": header.claims_root, "issuer_id": issuer_id, "key_id": key_id,
        "status_index": 0,
    }
    anchor_tx = make_tx(TxType.CERT_ANCHORED, anchor_payload, key_id, issuer_key)
    block2 = Block(
        height=2, timestamp=int(time.time()) + 1, prev_hash=chain.tip.hash, txs=(anchor_tx,),
        difficulty=8, miner_id="demo-miner",
    ).with_merkle_root()
    chain.add_block(mine(block2, max_attempts=5_000_000))
    print(f"anchored at height {chain.state.certs['cert-demo-1'].anchored_height}")

    step("5. Verify with selective disclosure + holder proof-of-possession")
    status_list = StatusList(10)
    compressed = status_list.to_compressed_bytes()
    sl_sig = sign_status_list(provider, issuer_key, "list-1", 1, compressed)
    issuer_pub = RSAKeyData(n=issuer_key.n, e=issuer_key.e)

    def status_lookup(list_id):
        return StatusListBundle(status_list, issuer_pub, compressed, 1, sl_sig)

    holder_key = provider.rsa_generate(1024)
    nonce_store = NonceStore()
    nonce = nonce_store.issue(provider, "demo-verifier")
    pop = respond_to_challenge(provider, holder_key, nonce, header.cert_id, "demo-verifier")
    disclosure = build_disclosure(salted, "degree")

    report = verify_credential(
        provider, header, signature, chain.state, disclosures=[disclosure],
        status_list_lookup=status_lookup, verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        pop_response=pop, nonce_store=nonce_store,
        holder_public_key=RSAKeyData(n=holder_key.n, e=holder_key.e),
    )
    print(f"verification result: {report.result}")
    for s in report.steps:
        print(f"  [{s.outcome:8s}] {s.name}: {s.detail}")

    step("6. Revoke and re-verify")
    status_list.set(0, StatusBit.REVOKED)
    compressed2 = status_list.to_compressed_bytes()
    sl_sig2 = sign_status_list(provider, issuer_key, "list-1", 2, compressed2)

    def status_lookup2(list_id):
        return StatusListBundle(status_list, issuer_pub, compressed2, 2, sl_sig2)

    nonce2 = nonce_store.issue(provider, "demo-verifier")
    pop2 = respond_to_challenge(provider, holder_key, nonce2, header.cert_id, "demo-verifier")
    report2 = verify_credential(
        provider, header, signature, chain.state, status_list_lookup=status_lookup2,
        verifier_clock_rfc3339="2026-01-01T00:00:00Z", pop_response=pop2, nonce_store=nonce_store,
        holder_public_key=RSAKeyData(n=holder_key.n, e=holder_key.e),
    )
    print(f"post-revocation verification result: {report2.result}")

    print("\nDemo complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
