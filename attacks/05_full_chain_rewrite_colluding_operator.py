"""Attack 5: Full-chain rewrite with PoW recomputation by a colluding operator.

An operator controlling all validators can rewrite history and recompute
PoW for every block -- the resulting chain is *internally* self-consistent
(every rule in chain.py passes). Expected: NOT detected by the ledger's own
data alone; DETECTED only by comparing against an independent external
witness log recorded before the rewrite (brief Section 5.3).
"""

from __future__ import annotations

import time

from attacks.common import AttackResult, report
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.block import Block, genesis_block
from credsys.ledger.chain import new_state, validate_block
from credsys.ledger.pow import mine, verify_pow
from credsys.ledger.witness import WitnessLog


def _build_chain(seed: str) -> list[Block]:
    gen = genesis_block()
    blocks = [gen]
    tip = gen
    for h in range(1, 4):
        block = Block(
            height=h, timestamp=int(time.time()) + h, prev_hash=tip.hash, txs=(),
            difficulty=8, miner_id=f"{seed}-{h}",
        ).with_merkle_root()
        mined = mine(block, max_attempts=5_000_000)
        blocks.append(mined)
        tip = mined
    return blocks


def run() -> AttackResult:
    provider = ScratchProvider()
    honest_chain = _build_chain("honest")

    witness = WitnessLog(provider=provider)
    for block in honest_chain[1:]:
        witness.record(block.height, block.hash)

    # Colluding operator rewrites history from height 1 onward and
    # recomputes valid PoW for every block -- internally perfect.
    rewritten_chain = _build_chain("colluder")
    all_blocks_individually_valid = all(verify_pow(b) for b in rewritten_chain)
    state = new_state({})
    tip = rewritten_chain[0]
    chain_validates_cleanly = True
    for block in rewritten_chain[1:]:
        try:
            state = validate_block(provider, state, block, tip)
            tip = block
        except Exception:
            chain_validates_cleanly = False
            break

    not_detected_by_ledger_alone = all_blocks_individually_valid and chain_validates_cleanly
    detected_by_witness = any(
        witness.detect_rewrite(b.height, b.hash) for b in rewritten_chain[1:]
    )

    return AttackResult(
        name="05 Full-chain rewrite (colluding operator)",
        description="All validators are controlled by one operator and rewrite + re-mine history.",
        expected="undetected by ledger rules alone; detected by comparing against the witness log",
        actual=(
            f"ledger-alone detection={not not_detected_by_ledger_alone}, "
            f"witness detection={detected_by_witness}"
        ),
        detected=not_detected_by_ledger_alone and detected_by_witness,
    )


if __name__ == "__main__":
    report(run())
