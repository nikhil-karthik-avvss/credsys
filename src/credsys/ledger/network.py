"""Multi-validator gossip and longest-valid-chain selection (brief Section 5.2),
simulated as in-process objects on one machine (honestly documented as such --
see docs/LIMITATIONS.md). Each `Validator` independently validates every
block and tx; it never trusts a peer's claim that a chain is valid.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.ledger.block import Block
from credsys.ledger.chain import ChainError, State, new_state, validate_block


def chain_work(blocks: list[Block]) -> int:
    """Cumulative proof-of-work (brief: 'heaviest cumulative work'), excluding
    the trivial genesis block.
    """
    return sum(2**b.difficulty for b in blocks[1:])


@dataclass
class Validator:
    validator_id: str
    provider: CryptoProvider
    admin_keys: dict[str, RSAKeyData]
    admin_approval_threshold: int
    genesis: Block
    blocks: list[Block] = field(init=False)
    state: State = field(init=False)
    finalized_height: int = 0

    def __post_init__(self) -> None:
        self.blocks = [self.genesis]
        self.state = new_state(self.admin_keys, self.admin_approval_threshold)

    @property
    def tip(self) -> Block:
        return self.blocks[-1]

    def receive_block(self, block: Block) -> bool:
        """Extend the current chain by one block if valid. Returns False
        (never raises) on any validation failure -- a malicious/faulty peer's
        bad block is simply rejected, not fatal.
        """
        try:
            new_state_ = validate_block(self.provider, self.state, block, self.tip)
        except ChainError:
            return False
        self.blocks.append(block)
        self.state = new_state_
        return True

    def try_adopt_chain(self, candidate_blocks: list[Block]) -> bool:
        """Full chain replacement (reorg) if `candidate_blocks` (a)
        shares this validator's genesis, (b) agrees with every block up to
        `finalized_height` (never reorg past finality), (c) is fully valid
        from genesis under independent replay, and (d) has strictly greater
        cumulative work than the current chain. Returns whether it adopted.
        """
        if not candidate_blocks or candidate_blocks[0].hash != self.genesis.hash:
            return False
        for i in range(min(self.finalized_height, len(self.blocks) - 1) + 1):
            if i >= len(candidate_blocks) or candidate_blocks[i].hash != self.blocks[i].hash:
                return False  # would rewrite already-finalized history
        if chain_work(candidate_blocks) <= chain_work(self.blocks):
            return False

        trial_state = new_state(self.admin_keys, self.admin_approval_threshold)
        tip = candidate_blocks[0]
        try:
            for block in candidate_blocks[1:]:
                trial_state = validate_block(self.provider, trial_state, block, tip)
                tip = block
        except ChainError:
            return False  # candidate chain contains an invalid block/tx somewhere

        self.blocks = list(candidate_blocks)
        self.state = trial_state
        return True

    def finalize_up_to(self, height: int) -> None:
        """Mark blocks up to `height` as checkpoint-final (brief Section 5.2);
        callers should only do this once a real checkpoint reached threshold
        signatures (see checkpoint.py).
        """
        self.finalized_height = max(self.finalized_height, min(height, self.tip.height))

    def restart_from_blocks(self, persisted_blocks: list[Block]) -> None:
        """Simulates a validator process restarting and resyncing from its own
        persisted block log (brief M6 gate: 'a node that restarts and resyncs').
        Fully re-validates from genesis rather than trusting the saved state.
        """
        self.blocks = [persisted_blocks[0]]
        self.state = new_state(self.admin_keys, self.admin_approval_threshold)
        tip = persisted_blocks[0]
        for block in persisted_blocks[1:]:
            self.state = validate_block(self.provider, self.state, block, tip)
            self.blocks.append(block)
            tip = block


def gossip_block(block: Block, validators: list[Validator]) -> dict[str, bool]:
    """Push a new block to every validator; returns which ones accepted it."""
    return {v.validator_id: v.receive_block(block) for v in validators}
