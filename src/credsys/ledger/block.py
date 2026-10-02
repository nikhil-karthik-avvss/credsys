"""Block structure (brief Section 5.1). Block hashing and the Merkle root over
transaction hashes both use the fixed scratch SHA-256 / Merkle implementation
regardless of CREDSYS_CRYPTO (same rationale as credential commitments --
see DECISIONS.md): PoW and inclusion proofs are structural, not provider-dispatched.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from credsys.crypto.canonical import canonicalize
from credsys.crypto.scratch.merkle import leaf_hash, merkle_root
from credsys.crypto.scratch.sha256 import sha256
from credsys.ledger.tx import Transaction, TxType


def tx_leaf(tx: Transaction) -> bytes:
    return leaf_hash(canonicalize(tx.to_canonical_dict() | {"signature": tx.signature.hex()}))


def compute_merkle_root(txs: list[Transaction]) -> bytes:
    return merkle_root([tx_leaf(tx) for tx in txs])


@dataclass(frozen=True)
class Block:
    height: int
    timestamp: int  # unix seconds
    prev_hash: str  # hex
    txs: tuple[Transaction, ...]
    difficulty: int  # required leading zero bits
    miner_id: str
    nonce: int = 0
    merkle_root_hex: str = field(default="")
    hash: str = field(default="")

    def header_dict(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root_hex,
            "difficulty": self.difficulty,
            "miner_id": self.miner_id,
            "nonce": self.nonce,
        }

    def header_hash(self) -> bytes:
        return sha256(canonicalize(self.header_dict())).digest()

    def with_merkle_root(self) -> Block:
        return Block(
            height=self.height,
            timestamp=self.timestamp,
            prev_hash=self.prev_hash,
            txs=self.txs,
            difficulty=self.difficulty,
            miner_id=self.miner_id,
            nonce=self.nonce,
            merkle_root_hex=compute_merkle_root(list(self.txs)).hex(),
            hash=self.hash,
        )

    def with_nonce_and_hash(self, nonce: int) -> Block:
        candidate = Block(
            height=self.height,
            timestamp=self.timestamp,
            prev_hash=self.prev_hash,
            txs=self.txs,
            difficulty=self.difficulty,
            miner_id=self.miner_id,
            nonce=nonce,
            merkle_root_hex=self.merkle_root_hex,
            hash="",
        )
        return Block(
            height=candidate.height,
            timestamp=candidate.timestamp,
            prev_hash=candidate.prev_hash,
            txs=candidate.txs,
            difficulty=candidate.difficulty,
            miner_id=candidate.miner_id,
            nonce=candidate.nonce,
            merkle_root_hex=candidate.merkle_root_hex,
            hash=candidate.header_hash().hex(),
        )


GENESIS_PREV_HASH = "00" * 32


def genesis_block() -> Block:
    """A fixed, deterministic genesis block (height 0, no txs, trivial PoW)."""
    block = Block(
        height=0,
        timestamp=0,
        prev_hash=GENESIS_PREV_HASH,
        txs=(),
        difficulty=0,
        miner_id="genesis",
    ).with_merkle_root()
    return block.with_nonce_and_hash(0)


__all__ = [
    "Block",
    "GENESIS_PREV_HASH",
    "TxType",
    "compute_merkle_root",
    "genesis_block",
    "tx_leaf",
]
