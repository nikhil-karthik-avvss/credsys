"""Attack 4: Ledger rewrite (single historical block).

Expected: re-validating the chain from genesis fails at exactly the tampered
block's height (PoW/hash mismatch caught immediately), not silently accepted.
"""

from __future__ import annotations

import time

from attacks.common import AttackResult, report
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.block import Block, genesis_block
from credsys.ledger.chain import ChainError, new_state, validate_block
from credsys.ledger.pow import mine


def run() -> AttackResult:
    provider = ScratchProvider()
    gen = genesis_block()
    blocks = [gen]
    state = new_state({})
    tip = gen
    for h in range(1, 4):
        block = Block(
            height=h, timestamp=int(time.time()) + h, prev_hash=tip.hash, txs=(),
            difficulty=8, miner_id="m",
        ).with_merkle_root()
        mined = mine(block, max_attempts=5_000_000)
        state = validate_block(provider, state, mined, tip)
        blocks.append(mined)
        tip = mined

    # Attacker tampers block at height 2 (changes miner_id, does NOT re-mine).
    victim = blocks[2]
    tampered = Block(
        height=victim.height, timestamp=victim.timestamp, prev_hash=victim.prev_hash,
        txs=victim.txs, difficulty=victim.difficulty, miner_id="attacker",
        nonce=victim.nonce, merkle_root_hex=victim.merkle_root_hex, hash=victim.hash,
    )
    blocks[2] = tampered

    # Re-validate the whole chain from genesis; first failure must be at height 2.
    first_bad_height = None
    state2 = new_state({})
    tip2 = blocks[0]
    for block in blocks[1:]:
        try:
            state2 = validate_block(provider, state2, block, tip2)
            tip2 = block
        except ChainError:
            first_bad_height = block.height
            break

    return AttackResult(
        name="04 Ledger rewrite (single block)",
        description="A historical block's miner_id is changed without re-mining.",
        expected="validation fails at height 2",
        actual=f"validation fails at height {first_bad_height}",
        detected=first_bad_height == 2,
    )


if __name__ == "__main__":
    report(run())
