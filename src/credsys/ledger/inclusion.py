"""Merkle inclusion proofs for ledger transactions (brief Section 5.4): a
verifier can check that a tx is included in a given block's merkle_root
without trusting the serving node -- it only needs the scratch hash/Merkle
code and the block header + proof path (ideally itself checked against a
signed checkpoint; see ledger/checkpoint.py in M6).
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.crypto.scratch.merkle import ProofStep, build_proof, verify_inclusion
from credsys.ledger.block import Block, tx_leaf
from credsys.ledger.chain import Chain


@dataclass(frozen=True)
class InclusionProof:
    block_header: dict[str, object]
    block_hash: str
    proof: list[ProofStep]
    tx_index: int


def build_tx_inclusion_proof(chain: Chain, tx_id: str) -> InclusionProof | None:
    found = chain.find_tx(tx_id)
    if found is None:
        return None
    block, index = found
    leaves = [tx_leaf(tx) for tx in block.txs]
    proof = build_proof(leaves, index)
    return InclusionProof(
        block_header=block.header_dict(), block_hash=block.hash, proof=proof, tx_index=index
    )


def verify_tx_inclusion(block_from_chain: Block, proof: InclusionProof) -> bool:
    """Depends only on the scratch Merkle code and the block's own header
    fields -- callers should additionally check block_hash is covered by a
    trusted checkpoint before relying on this (brief Section 5.4).
    """
    if proof.block_hash != block_from_chain.hash:
        return False
    leaf = tx_leaf(block_from_chain.txs[proof.tx_index])
    return verify_inclusion(leaf, proof.proof, bytes.fromhex(block_from_chain.merkle_root_hex))
