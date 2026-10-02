import time

import pytest

from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.block import Block
from credsys.ledger.chain import Chain, ChainError
from credsys.ledger.pow import mine
from credsys.ledger.tx import TxType

from .ledger_helpers import (
    TEST_DIFFICULTY,
    make_admin_action_tx,
    make_tx,
    mined_block,
    setup_chain_with_admins,
    setup_chain_with_issuer,
)

provider = ScratchProvider()


def test_genesis_block_is_valid_starting_point() -> None:
    admin_key = provider.rsa_generate(1024)
    chain = Chain({"admin-1": RSAKeyData(n=admin_key.n, e=admin_key.e)}, provider)
    assert chain.tip.height == 0


def test_issuer_registration_and_key_add() -> None:
    chain, _admins, _issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    assert issuer_id in chain.state.issuers
    assert key_id in chain.state.keys


def test_cert_anchoring_and_duplicate_rejected() -> None:
    chain, _admins, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    payload = {
        "cert_id": "cert-1", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
        "issuer_id": issuer_id, "key_id": key_id, "status_index": 0,
    }
    tx = make_tx(provider, TxType.CERT_ANCHORED, payload, key_id, issuer_key)
    chain.add_block(mined_block(chain, (tx,)))
    assert chain.state.certs["cert-1"].anchored_height == 2

    # Rule: no CERT_ANCHORED twice for the same cert_id.
    tx2 = make_tx(provider, TxType.CERT_ANCHORED, payload, key_id, issuer_key)
    with pytest.raises(ChainError, match="already anchored"):
        chain.add_block(mined_block(chain, (tx2,)))


# --- k-of-n trust registry (brief Section 5.5) -------------------------------


def test_single_admin_cannot_register_issuer() -> None:
    chain, admins = setup_chain_with_admins(provider)
    one_admin = [("admin-1", admins["admin-1"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, one_admin)
    with pytest.raises(ChainError, match="requires 2 distinct valid admin approvals"):
        chain.add_block(mined_block(chain, (tx,)))


def test_two_of_three_admins_can_register_issuer() -> None:
    chain, admins = setup_chain_with_admins(provider)
    two_admins = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, two_admins
    )
    chain.add_block(mined_block(chain, (tx,)))
    assert "ORG-X" in chain.state.issuers


def test_same_admin_signing_twice_does_not_satisfy_threshold() -> None:
    chain, admins = setup_chain_with_admins(provider)
    same_admin_twice = [("admin-1", admins["admin-1"]), ("admin-1", admins["admin-1"])]
    tx = make_admin_action_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, same_admin_twice
    )
    with pytest.raises(ChainError, match="requires 2 distinct valid admin approvals"):
        chain.add_block(mined_block(chain, (tx,)))


def test_forged_approval_signature_does_not_count() -> None:
    chain, admins = setup_chain_with_admins(provider)
    impostor_key = provider.rsa_generate(1024)
    # "admin-2"'s approval is actually signed by an unrelated key.
    mixed = [("admin-1", admins["admin-1"]), ("admin-2", impostor_key)]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, mixed)
    with pytest.raises(ChainError, match="requires 2 distinct valid admin approvals"):
        chain.add_block(mined_block(chain, (tx,)))


def test_admins_cannot_issue_certificates() -> None:
    """Separation of duties (brief Section 5.5): an admin key is never
    registered as an issuer key, so it cannot sign a CERT_ANCHORED tx.
    """
    chain, admins = setup_chain_with_admins(provider)
    tx = make_tx(
        provider,
        TxType.CERT_ANCHORED,
        {
            "cert_id": "cert-1", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
            "issuer_id": "ORG-X", "key_id": "admin-1", "status_index": 0,
        },
        "admin-1",
        admins["admin-1"],
    )
    with pytest.raises(ChainError, match="not registered to any issuer"):
        chain.add_block(mined_block(chain, (tx,)))


# --- One test per block validation rule (brief Section 5.1) -----------------


def test_rule_prev_hash_must_match_tip() -> None:
    chain, admins, _k, issuer_id, _kid = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    bad_block = Block(
        height=chain.tip.height + 1, timestamp=int(time.time()) + 100,
        prev_hash="00" * 32, txs=(tx,), difficulty=TEST_DIFFICULTY, miner_id="m",
    ).with_merkle_root()
    mined = mine(bad_block, max_attempts=5_000_000)
    with pytest.raises(ChainError, match="prev_hash"):
        chain.add_block(mined)


def test_rule_pow_target_enforced() -> None:
    chain, admins, _k, _i, _kid = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    block = Block(
        height=chain.tip.height + 1, timestamp=int(time.time()) + 100,
        prev_hash=chain.tip.hash, txs=(tx,), difficulty=TEST_DIFFICULTY, miner_id="m",
    ).with_merkle_root()
    unmined = block.with_nonce_and_hash(0)  # almost certainly fails an 8-bit target
    from credsys.ledger.pow import hash_meets_target

    if hash_meets_target(bytes.fromhex(unmined.hash), TEST_DIFFICULTY):
        pytest.skip("nonce=0 happened to satisfy the target; flaky guard")
    with pytest.raises(ChainError, match="proof-of-work"):
        chain.add_block(unmined)


def test_rule_merkle_root_must_match_txs() -> None:
    chain, admins, _k, _i, _kid = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    block = Block(
        height=chain.tip.height + 1, timestamp=int(time.time()) + 100,
        prev_hash=chain.tip.hash, txs=(tx,), difficulty=TEST_DIFFICULTY, miner_id="m",
    ).with_merkle_root()
    tampered = Block(
        height=block.height, timestamp=block.timestamp, prev_hash=block.prev_hash,
        txs=block.txs, difficulty=block.difficulty, miner_id=block.miner_id,
        nonce=block.nonce, merkle_root_hex="00" * 32, hash=block.hash,
    )
    mined = mine(tampered, max_attempts=5_000_000)
    with pytest.raises(ChainError, match="merkle root"):
        chain.add_block(mined)


def test_rule_timestamp_must_be_monotonic() -> None:
    chain, admins, _k, _i, _kid = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    stale_block = mined_block(chain, (tx,), timestamp=chain.tip.timestamp)  # not > tip
    with pytest.raises(ChainError, match="timestamp"):
        chain.add_block(stale_block)


def test_rule_timestamp_not_too_far_in_future() -> None:
    chain, admins, _k, _i, _kid = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    future_block = mined_block(chain, (tx,), timestamp=int(time.time()) + 10_000)
    with pytest.raises(ChainError, match="future"):
        chain.add_block(future_block, now=time.time())


def test_rule_tx_signature_must_be_valid() -> None:
    """For issuer-signed tx types (e.g. CERT_ANCHORED), the signer's own
    signature must verify -- unlike admin-action txs, which are authorized via
    the embedded k-of-n approvals instead of the outer signature.
    """
    chain, _admins, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    other_key = provider.rsa_generate(1024)
    payload = {
        "cert_id": "cert-1", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
        "issuer_id": issuer_id, "key_id": key_id, "status_index": 0,
    }
    tx = make_tx(provider, TxType.CERT_ANCHORED, payload, key_id, other_key)
    with pytest.raises(ChainError, match="invalid signature"):
        chain.add_block(mined_block(chain, (tx,)))


def test_rule_signer_must_be_authorized_for_tx_type() -> None:
    chain, _admins, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    # An issuer key is not registered to any issuer under a cert-anchoring role
    # for an unrelated issuer_id -- the CERT_ANCHORED tx must be signed by a key
    # actually registered in state.keys; an unregistered signer is rejected.
    tx = make_tx(
        provider, TxType.CERT_ANCHORED,
        {
            "cert_id": "cert-x", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
            "issuer_id": issuer_id, "key_id": "unregistered-key", "status_index": 0,
        },
        "unregistered-key", issuer_key,
    )
    with pytest.raises(ChainError, match="not registered to any issuer"):
        chain.add_block(mined_block(chain, (tx,)))


def test_rule_no_duplicate_tx_id_within_block() -> None:
    chain, admins, _k, _i, _kid = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving,
    )
    tx_dup = make_tx(
        provider, tx.type, tx.payload, tx.signer_id, admins["admin-1"], tx_id=tx.tx_id,
    )
    with pytest.raises(ChainError, match="duplicate tx_id"):
        chain.add_block(mined_block(chain, (tx, tx_dup)))


def test_rule_nonce_replay_rejected_across_blocks() -> None:
    chain, admins, _k, _i, _kid = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    chain.add_block(mined_block(chain, (tx,)))
    tx_replay = make_tx(
        provider, tx.type, {"issuer_id": "ORG-Y"}, tx.signer_id, admins["admin-1"],
        nonce=tx.nonce,
    )
    with pytest.raises(ChainError, match="replayed nonce"):
        chain.add_block(mined_block(chain, (tx_replay,)))


def test_rule_no_reinstating_revoked_cert() -> None:
    chain, _admins, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    anchor_payload = {
        "cert_id": "cert-1", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
        "issuer_id": issuer_id, "key_id": key_id, "status_index": 0,
    }
    tx = make_tx(provider, TxType.CERT_ANCHORED, anchor_payload, key_id, issuer_key)
    chain.add_block(mined_block(chain, (tx,)))

    revoke_tx = make_tx(
        provider, TxType.CERT_STATUS_CHANGED,
        {"cert_id": "cert-1", "new_status": "REVOKED", "issuer_id": issuer_id, "key_id": key_id},
        key_id, issuer_key,
    )
    chain.add_block(mined_block(chain, (revoke_tx,)))
    assert chain.state.certs["cert-1"].status == "REVOKED"

    reinstate_tx = make_tx(
        provider, TxType.CERT_STATUS_CHANGED,
        {"cert_id": "cert-1", "new_status": "ACTIVE", "issuer_id": issuer_id, "key_id": key_id},
        key_id, issuer_key,
    )
    with pytest.raises(ChainError, match="revoked"):
        chain.add_block(mined_block(chain, (reinstate_tx,)))


def test_rule_key_revoked_blocks_future_anchoring_at_or_after_effective_height() -> None:
    chain, admins, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    revoke_tx = make_admin_action_tx(
        provider, TxType.KEY_REVOKED,
        {"key_id": key_id, "effective_height": chain.tip.height + 1, "reason": "rotated"},
        approving,
    )
    chain.add_block(mined_block(chain, (revoke_tx,)))

    anchor_payload = {
        "cert_id": "cert-after-revoke", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
        "issuer_id": issuer_id, "key_id": key_id, "status_index": 0,
    }
    tx = make_tx(provider, TxType.CERT_ANCHORED, anchor_payload, key_id, issuer_key)
    with pytest.raises(ChainError, match="already revoked"):
        chain.add_block(mined_block(chain, (tx,)))
