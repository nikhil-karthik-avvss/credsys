import time

from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.block import Block, genesis_block
from credsys.ledger.inclusion import build_tx_inclusion_proof, verify_tx_inclusion
from credsys.ledger.pow import hash_meets_target, mine, verify_pow
from credsys.ledger.tx import TxType

from .ledger_helpers import TEST_DIFFICULTY, make_tx, mined_block, setup_chain_with_issuer

provider = ScratchProvider()


def test_genesis_block_passes_pow_verification() -> None:
    assert verify_pow(genesis_block())


def test_mine_produces_hash_meeting_target() -> None:
    block = Block(
        height=1, timestamp=int(time.time()), prev_hash=genesis_block().hash,
        txs=(), difficulty=TEST_DIFFICULTY, miner_id="m",
    ).with_merkle_root()
    mined = mine(block, max_attempts=5_000_000)
    assert verify_pow(mined)
    assert hash_meets_target(bytes.fromhex(mined.hash), TEST_DIFFICULTY)


def test_tampered_block_fails_pow_verification() -> None:
    block = Block(
        height=1, timestamp=int(time.time()), prev_hash=genesis_block().hash,
        txs=(), difficulty=TEST_DIFFICULTY, miner_id="m",
    ).with_merkle_root()
    mined = mine(block, max_attempts=5_000_000)
    tampered = Block(
        height=mined.height, timestamp=mined.timestamp + 1, prev_hash=mined.prev_hash,
        txs=mined.txs, difficulty=mined.difficulty, miner_id=mined.miner_id,
        nonce=mined.nonce, merkle_root_hex=mined.merkle_root_hex, hash=mined.hash,
    )
    assert not verify_pow(tampered)  # timestamp changed but hash wasn't recomputed


def test_higher_difficulty_requires_more_leading_zero_bits() -> None:
    assert hash_meets_target(b"\x00\xff" + b"\xff" * 30, 8)
    assert not hash_meets_target(b"\x00\xff" + b"\xff" * 30, 9)
    assert hash_meets_target(b"\x00\x00" + b"\xff" * 30, 9)


def test_inclusion_proof_for_anchored_cert() -> None:
    chain, _admin, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    payload = {
        "cert_id": "cert-1", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
        "issuer_id": issuer_id, "key_id": key_id, "status_index": 0,
    }
    tx = make_tx(provider, TxType.CERT_ANCHORED, payload, key_id, issuer_key)
    block = mined_block(chain, (tx,))
    chain.add_block(block)

    proof = build_tx_inclusion_proof(chain, tx.tx_id)
    assert proof is not None
    assert verify_tx_inclusion(block, proof)


def test_inclusion_proof_fails_for_wrong_block() -> None:
    chain, _admin, issuer_key, issuer_id, key_id = setup_chain_with_issuer(provider)
    payload = {
        "cert_id": "cert-1", "header_hash": "aa" * 32, "claims_root": "bb" * 32,
        "issuer_id": issuer_id, "key_id": key_id, "status_index": 0,
    }
    tx = make_tx(provider, TxType.CERT_ANCHORED, payload, key_id, issuer_key)
    block = mined_block(chain, (tx,))
    chain.add_block(block)
    proof = build_tx_inclusion_proof(chain, tx.tx_id)
    assert proof is not None
    assert not verify_tx_inclusion(chain.blocks[0], proof)  # genesis, wrong block


def test_inclusion_proof_missing_tx_returns_none() -> None:
    chain, *_ = setup_chain_with_issuer(provider)
    assert build_tx_inclusion_proof(chain, "nonexistent-tx-id") is None
