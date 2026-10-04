"""Full integration test (brief M9 gate): issue -> anchor -> verify -> present
(selective disclosure + PoP) -> revoke -> re-verify, run under BOTH crypto
providers. Exercises credential/model, commitments, issuance, ledger/chain,
status_list, presentation and verify together.
"""

from __future__ import annotations

import time

import pytest

from credsys.credential.commitments import Claim, build_disclosure, commit_claims, salt_claims
from credsys.credential.issuance import sign_header
from credsys.credential.model import CredentialHeader
from credsys.credential.presentation import NonceStore, respond_to_challenge
from credsys.credential.status_list import StatusBit, StatusList, sign_status_list
from credsys.credential.verify import REVOKED, VERIFIED, StatusListBundle, verify_credential
from credsys.crypto.library_provider import LibraryProvider
from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger import trust_registry
from credsys.ledger.block import Block
from credsys.ledger.chain import Chain
from credsys.ledger.pow import mine
from credsys.ledger.tx import Transaction, TxType, sign_tx

KEY_BITS = 1024  # fast-test size; never used for real credentials


def _make_tx(provider, ttype, payload, signer_id, signing_key, nonce=None):
    import uuid

    tx = Transaction(
        tx_id=str(uuid.uuid4()), type=ttype, payload=payload, prev_event_hash=None,
        nonce=nonce or str(uuid.uuid4()), signer_id=signer_id,
    )
    return sign_tx(provider, signing_key, tx)


def _mined_block(chain, txs):
    block = Block(
        height=chain.tip.height + 1, timestamp=int(time.time()) + chain.tip.height + 1,
        prev_hash=chain.tip.hash, txs=txs, difficulty=8, miner_id="miner",
    ).with_merkle_root()
    return mine(block, max_attempts=5_000_000)


@pytest.mark.parametrize("provider", [ScratchProvider(), LibraryProvider()])
def test_full_flow_issue_anchor_verify_disclose_revoke_reverify(provider: CryptoProvider) -> None:
    # --- Setup: admins, issuer, holder --------------------------------
    admins = {f"admin-{i}": provider.rsa_generate(KEY_BITS) for i in (1, 2, 3)}
    admin_pubs = {aid: RSAKeyData(n=k.n, e=k.e) for aid, k in admins.items()}
    chain = Chain(admin_public_keys=admin_pubs, provider=provider)

    issuer_key = provider.rsa_generate(KEY_BITS)
    issuer_id, key_id = "ORG-0001", "ORG-0001-KEY-01"
    holder_key = provider.rsa_generate(KEY_BITS)

    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    reg_tx = _make_tx(
        provider, TxType.ISSUER_REGISTERED,
        {
            "issuer_id": issuer_id,
            "approvals": trust_registry.build_approvals(
                provider, TxType.ISSUER_REGISTERED.value, {"issuer_id": issuer_id}, approving
            ),
        },
        "relayer", admins["admin-1"],
    )
    key_payload = {"issuer_id": issuer_id, "key_id": key_id, "n": issuer_key.n, "e": issuer_key.e}
    key_tx = _make_tx(
        provider, TxType.KEY_ADDED,
        {
            **key_payload,
            "approvals": trust_registry.build_approvals(
                provider, TxType.KEY_ADDED.value, key_payload, approving
            ),
        },
        "relayer", admins["admin-1"],
    )
    chain.add_block(_mined_block(chain, (reg_tx, key_tx)))

    # --- Issue: build claims, commit, sign header ----------------------
    claims = [Claim("degree", "BSc Computer Science"), Claim("grade", "A")]
    salted = salt_claims(claims)
    claims_root = commit_claims(salted)

    header = CredentialHeader(
        cert_id="cert-1", issuer_id=issuer_id, key_id=key_id,
        schema={"type": "degree_certificate", "version": "1.0"},
        holder_pub="holder-fingerprint", claims_root=claims_root.hex(),
        valid_from="2020-01-01T00:00:00Z", valid_until="2099-01-01T00:00:00Z",
        status_list={"list_id": "list-1", "index": 0},
    )
    signature = sign_header(provider, issuer_key, header)

    from credsys.credential.issuance import header_hash

    anchor_payload = {
        "cert_id": header.cert_id, "header_hash": header_hash(provider, header).hex(),
        "claims_root": header.claims_root, "issuer_id": issuer_id, "key_id": key_id,
        "status_index": 0,
    }
    anchor_tx = _make_tx(provider, TxType.CERT_ANCHORED, anchor_payload, key_id, issuer_key)
    chain.add_block(_mined_block(chain, (anchor_tx,)))

    # --- Status list: all active ---------------------------------------
    status_list = StatusList(10)
    compressed = status_list.to_compressed_bytes()
    sl_sig = sign_status_list(provider, issuer_key, "list-1", 1, compressed)

    def lookup_active(list_id: str) -> StatusListBundle | None:
        return StatusListBundle(
            status_list=status_list, issuer_public_key=RSAKeyData(n=issuer_key.n, e=issuer_key.e),
            compressed_bytes=compressed, version=1, signature=sl_sig,
        )

    # --- Verify: full VERIFIED with PoP and selective disclosure --------
    nonce_store = NonceStore()
    nonce = nonce_store.issue(provider, "verifier-1")
    pop = respond_to_challenge(provider, holder_key, nonce, "cert-1", "verifier-1")
    disclosure = build_disclosure(salted, "degree")

    report = verify_credential(
        provider, header, signature, chain.state,
        disclosures=[disclosure],
        status_list_lookup=lookup_active,
        verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        pop_response=pop, nonce_store=nonce_store,
        holder_public_key=RSAKeyData(n=holder_key.n, e=holder_key.e),
    )
    assert report.result == VERIFIED, report.steps

    # --- Revoke and re-verify -> REVOKED --------------------------------
    status_list.set(0, StatusBit.REVOKED)
    compressed2 = status_list.to_compressed_bytes()
    sl_sig2 = sign_status_list(provider, issuer_key, "list-1", 2, compressed2)

    def lookup_revoked(list_id: str) -> StatusListBundle | None:
        return StatusListBundle(
            status_list=status_list, issuer_public_key=RSAKeyData(n=issuer_key.n, e=issuer_key.e),
            compressed_bytes=compressed2, version=2, signature=sl_sig2,
        )

    nonce2 = nonce_store.issue(provider, "verifier-1")
    pop2 = respond_to_challenge(provider, holder_key, nonce2, "cert-1", "verifier-1")
    report2 = verify_credential(
        provider, header, signature, chain.state,
        status_list_lookup=lookup_revoked,
        verifier_clock_rfc3339="2026-01-01T00:00:00Z",
        pop_response=pop2, nonce_store=nonce_store,
        holder_public_key=RSAKeyData(n=holder_key.n, e=holder_key.e),
    )
    assert report2.result == REVOKED, report2.steps
