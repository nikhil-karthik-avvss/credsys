"""Proof-of-work mining and verification (brief Section 5.1), SHA-256 based.

Difficulty is the number of required leading zero *bits* in the block header
hash. Default difficulty is tuned (see chain.py DEFAULT_DIFFICULTY) so a demo
block takes roughly 0.2-2s on a typical laptop, per the brief's demo-usability
note -- this is far below any real-world security margin and is explicitly a
teaching difficulty, not a production one (see docs/LIMITATIONS.md).
"""

from __future__ import annotations

from credsys.ledger.block import Block


def hash_meets_target(digest: bytes, difficulty_bits: int) -> bool:
    if difficulty_bits <= 0:
        return True
    value = int.from_bytes(digest, "big")
    target = 1 << (len(digest) * 8 - difficulty_bits)
    return value < target


def mine(block: Block, max_attempts: int | None = None) -> Block:
    """Increment nonce until the header hash meets `block.difficulty`. Returns
    a new Block with the winning nonce and hash set. Raises if max_attempts
    is given and exceeded (used only in tests to bound runtime).
    """
    nonce = 0
    while max_attempts is None or nonce < max_attempts:
        candidate = block.with_nonce_and_hash(nonce)
        if hash_meets_target(bytes.fromhex(candidate.hash), block.difficulty):
            return candidate
        nonce += 1
    raise RuntimeError(f"failed to mine block within {max_attempts} attempts")


def verify_pow(block: Block) -> bool:
    recomputed = block.header_hash().hex()
    if recomputed != block.hash:
        return False
    return hash_meets_target(bytes.fromhex(block.hash), block.difficulty)
