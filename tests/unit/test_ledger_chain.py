import time

import pytest

from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.block import Block
from credsys.ledger.chain import Chain, ChainError
from credsys.ledger.pow import mine
from credsys.ledger.tx import TxType

from .ledger_helpers import TEST_DIFFICULTY, make_tx, mined_block, setup_chain_with_issuer

provider = ScratchProvider()


def test_genesis_block_is_valid_starting_point() -> None:
    admin_key = provider.rsa_generate(1024)
    chain = Chain({"admin-1": RSAKeyData(n=admin_key.n, e=admin_key.e)}, provider)
    assert chain.tip.height == 0


def test_issuer_registration_and_key_add() -> None:
    chain, _admin, _issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    assert issuer_id in chain.state.issuers
    assert key_id in chain.state.keys


def test_cert_anchoring_and_duplicate_rejected() -> None:
    chain, _admin, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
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


# --- One test per block validation rule (brief Section 5.1) -----------------


def test_rule_prev_hash_must_match_tip() -> None:
    chain, admin_key, _k, issuer_id, _kid = setup_chain_with_issuer(provider)
    tx = make_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", admin_key)
    bad_block = Block(
        height=chain.tip.height + 1, timestamp=int(time.time()) + 100,
        prev_hash="00" * 32, txs=(tx,), difficulty=TEST_DIFFICULTY, miner_id="m",
    ).with_merkle_root()
    mined = mine(bad_block, max_attempts=5_000_000)
    with pytest.raises(ChainError, match="prev_hash"):
        chain.add_block(mined)


def test_rule_pow_target_enforced() -> None:
    chain, admin_key, _k, _i, _kid = setup_chain_with_issuer(provider)
    tx = make_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", admin_key)
    block = Block(
        height=chain.tip.height + 1, timestamp=int(time.time()) + 100,
        prev_hash=chain.tip.hash, txs=(tx,), difficulty=TEST_DIFFICULTY, miner_id="m",
    ).with_merkle_root()
    unmined = block.with_nonce_and_hash(0)  # almost certainly fails an 8-bit target
    # Only proceed if truly unmined (guards against the 1/256 chance nonce=0 happens to work).
    from credsys.ledger.pow import hash_meets_target

    if hash_meets_target(bytes.fromhex(unmined.hash), TEST_DIFFICULTY):
        pytest.skip("nonce=0 happened to satisfy the target; flaky guard")
    with pytest.raises(ChainError, match="proof-of-work"):
        chain.add_block(unmined)


def test_rule_merkle_root_must_match_txs() -> None:
    chain, admin_key, _k, _i, _kid = setup_chain_with_issuer(provider)
    tx = make_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", admin_key)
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
    chain, admin_key, _k, _i, _kid = setup_chain_with_issuer(provider)
    tx = make_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", admin_key)
    stale_block = mined_block(chain, (tx,), timestamp=chain.tip.timestamp)  # not > tip
    with pytest.raises(ChainError, match="timestamp"):
        chain.add_block(stale_block)


def test_rule_timestamp_not_too_far_in_future() -> None:
    chain, admin_key, _k, _i, _kid = setup_chain_with_issuer(provider)
    tx = make_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", admin_key)
    future_block = mined_block(chain, (tx,), timestamp=int(time.time()) + 10_000)
    with pytest.raises(ChainError, match="future"):
        chain.add_block(future_block, now=time.time())


def test_rule_tx_signature_must_be_valid() -> None:
    chain, admin_key, _k, _i, _kid = setup_chain_with_issuer(provider)
    other_key = provider.rsa_generate(1024)
    tx = make_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", other_key)
    with pytest.raises(ChainError, match="invalid signature"):
        chain.add_block(mined_block(chain, (tx,)))


def test_rule_signer_must_be_authorized_for_tx_type() -> None:
    chain, _admin, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    # An issuer key cannot register a new issuer (not an admin key).
    tx = make_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, key_id, issuer_key)
    with pytest.raises(ChainError, match="not a known admin key"):
        chain.add_block(mined_block(chain, (tx,)))


def test_rule_no_duplicate_tx_id_within_block() -> None:
    chain, admin_key, _k, _i, _kid = setup_chain_with_issuer(provider)
    tx = make_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", admin_key,
        tx_id="fixed-tx-id",
    )
    tx_dup = make_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-Y"}, "admin-1", admin_key,
        tx_id="fixed-tx-id",
    )
    with pytest.raises(ChainError, match="duplicate tx_id"):
        chain.add_block(mined_block(chain, (tx, tx_dup)))


def test_rule_nonce_replay_rejected_across_blocks() -> None:
    chain, admin_key, _k, _i, _kid = setup_chain_with_issuer(provider)
    tx = make_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, "admin-1", admin_key,
        nonce="fixed-nonce",
    )
    chain.add_block(mined_block(chain, (tx,)))
    tx_replay = make_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-Y"}, "admin-1", admin_key,
        nonce="fixed-nonce",
    )
    with pytest.raises(ChainError, match="replayed nonce"):
        chain.add_block(mined_block(chain, (tx_replay,)))


def test_rule_no_reinstating_revoked_cert() -> None:
    chain, _admin, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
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
    chain, admin_key, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    revoke_tx = make_tx(
        provider, TxType.KEY_REVOKED,
        {"key_id": key_id, "effective_height": chain.tip.height + 1, "reason": "rotated"},
        "admin-1", admin_key,
    )
    chain.add_block(mined_block(chain, (revoke_tx,)))

    anchor_payload = {
        "cert_id": "cert-after-revoke", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
        "issuer_id": issuer_id, "key_id": key_id, "status_index": 0,
    }
    tx = make_tx(provider, TxType.CERT_ANCHORED, anchor_payload, key_id, issuer_key)
    with pytest.raises(ChainError, match="already revoked"):
        chain.add_block(mined_block(chain, (tx,)))
