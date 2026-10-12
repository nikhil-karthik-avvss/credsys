"""Running ledger for the live system: three in-process validators (brief
Section 5.2, simulated on one machine -- see docs/LIMITATIONS.md), each
independently validating every block it is gossiped; a validator-signed
checkpoint after every block (2-of-3 signatures => final); and the external
witness log recording every finalized head (brief Section 5.3).

Every query the rest of the system makes about trust, anchoring and status
goes through here, and is answered from validator-1's replayed state -- the
audit() method additionally cross-checks all three validators, the witness
log and every checkpoint.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, replace
from typing import Any

from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.crypto.scratch.merkle import ProofStep, build_proof, verify_inclusion
from credsys.ledger import checkpoint as cp
from credsys.ledger.block import Block, genesis_block, tx_leaf
from credsys.ledger.chain import ChainError, State, apply_tx, new_state, validate_block
from credsys.ledger.network import Validator, gossip_block
from credsys.ledger.pow import mine
from credsys.ledger.tx import Transaction, TxType
from credsys.ledger.witness import WitnessLog

DEMO_DIFFICULTY = 8  # leading zero bits; ~0.5s/block with the scratch SHA-256


@dataclass(frozen=True)
class CheckpointRecord:
    height: int
    block_hash: str
    signers: tuple[str, ...]
    final: bool


@dataclass(frozen=True)
class AuditCheck:
    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class TamperStep:
    attempt: str
    detected: bool
    detail: str


def new_tx(
    tx_type: TxType, payload: dict[str, Any], signer_id: str, prev_event_hash: str | None = None
) -> Transaction:
    """Unsigned transaction with a fresh tx_id and replay nonce."""
    return Transaction(
        tx_id=str(uuid.uuid4()), type=tx_type, payload=payload, prev_event_hash=prev_event_hash,
        nonce=uuid.uuid4().hex, signer_id=signer_id,
    )


class LedgerService:
    def __init__(
        self,
        provider: CryptoProvider,
        admin_public_keys: dict[str, RSAKeyData],
        validator_keys: dict[str, RSAKeyData],
        *,
        difficulty: int = DEMO_DIFFICULTY,
        admin_threshold: int = 2,
        finality_threshold: int = cp.DEFAULT_FINALITY_THRESHOLD,
    ) -> None:
        self._provider = provider
        self._admin_keys = dict(admin_public_keys)
        self._admin_threshold = admin_threshold
        self._finality_threshold = finality_threshold
        self.difficulty = difficulty
        self.genesis = genesis_block()
        # Each validator's own checkpoint-signing key (validator-held, never
        # shared); the public halves are what anyone checks checkpoints with.
        self._validator_keys = dict(validator_keys)
        self.validator_public_keys = {
            vid: RSAKeyData(n=k.n, e=k.e) for vid, k in validator_keys.items()
        }
        self.validators = [
            Validator(vid, provider, dict(admin_public_keys), admin_threshold, self.genesis)
            for vid in validator_keys
        ]
        self.checkpoints: list[CheckpointRecord] = []
        self.witness = WitnessLog(provider)
        self._lock = threading.RLock()
        self._blocks_mined = 0

    # --- Reads ------------------------------------------------------------

    @property
    def primary(self) -> Validator:
        return self.validators[0]

    @property
    def state(self) -> State:
        return self.primary.state

    @property
    def tip(self) -> Block:
        return self.primary.tip

    @property
    def blocks(self) -> list[Block]:
        return list(self.primary.blocks)

    @property
    def finalized_height(self) -> int:
        return self.primary.finalized_height

    def block(self, height: int) -> Block | None:
        blocks = self.primary.blocks
        return blocks[height] if 0 <= height < len(blocks) else None

    def is_final(self, height: int) -> bool:
        return height <= self.finalized_height

    def confirmations(self, height: int) -> int:
        """Number of validators whose own chain contains the same block at
        `height` as validator-1 -- i.e. how many independent nodes accepted it.
        """
        ref = self.block(height)
        if ref is None:
            return 0
        return sum(
            1 for v in self.validators
            if height < len(v.blocks) and v.blocks[height].hash == ref.hash
        )

    def witness_mismatch(self, height: int) -> bool:
        block = self.block(height)
        if block is None:
            return True
        if not self.witness.verify_self_consistency():
            return True
        return self.witness.detect_rewrite(height, block.hash)

    def find_tx(self, tx_id: str) -> tuple[Block, int] | None:
        for block in self.primary.blocks:
            for i, tx in enumerate(block.txs):
                if tx.tx_id == tx_id:
                    return block, i
        return None

    def find_cert_anchor(self, cert_id: str) -> tuple[str, int] | None:
        """(tx_id, height) of the CERT_ANCHORED tx for `cert_id`, if any."""
        for block in self.primary.blocks:
            for tx in block.txs:
                if tx.type is TxType.CERT_ANCHORED and tx.payload.get("cert_id") == cert_id:
                    return tx.tx_id, block.height
        return None

    def txs_for_cert(self, cert_id: str) -> list[tuple[int, Transaction]]:
        out = []
        for block in self.primary.blocks:
            for tx in block.txs:
                if tx.payload.get("cert_id") == cert_id:
                    out.append((block.height, tx))
        return out

    def issuer_names(self) -> dict[str, str]:
        names: dict[str, str] = {}
        for block in self.primary.blocks:
            for tx in block.txs:
                if tx.type is TxType.ISSUER_REGISTERED:
                    issuer_id = tx.payload["issuer_id"]
                    names[issuer_id] = str(tx.payload.get("name", issuer_id))
        return names

    def inclusion_proof(self, tx_id: str) -> dict[str, Any] | None:
        """Merkle inclusion proof for a tx, self-verified before returning,
        plus the finality status of the block it is in (brief Section 5.4).
        """
        found = self.find_tx(tx_id)
        if found is None:
            return None
        block, index = found
        leaves = [tx_leaf(tx) for tx in block.txs]
        proof = build_proof(leaves, index)
        ok = verify_inclusion(leaves[index], proof, bytes.fromhex(block.merkle_root_hex))
        return {
            "tx_id": tx_id,
            "tx_index": index,
            "leaf": leaves[index].hex(),
            "proof": [{"hash": s.hash.hex(), "is_right": s.is_right} for s in proof],
            "block_height": block.height,
            "block_hash": block.hash,
            "merkle_root": block.merkle_root_hex,
            "verified": ok,
            "final": self.is_final(block.height),
        }

    @staticmethod
    def check_inclusion_proof(leaf_hex: str, proof: list[dict[str, Any]], root_hex: str) -> bool:
        steps = [
            ProofStep(hash=bytes.fromhex(p["hash"]), is_right=bool(p["is_right"])) for p in proof
        ]
        return verify_inclusion(bytes.fromhex(leaf_hex), steps, bytes.fromhex(root_hex))

    # --- Writes -----------------------------------------------------------

    def commit(self, txs: list[Transaction]) -> Block:
        """Mine `txs` into a new block, gossip it to every validator (each
        validates independently), then run a checkpoint round. Raises
        ChainError -- before any mining work -- if the txs would be rejected.
        """
        with self._lock:
            tip = self.tip
            trial = self.state.clone()
            for tx in txs:
                apply_tx(self._provider, trial, tx, tip.height + 1)

            miner = self.validators[self._blocks_mined % len(self.validators)]
            block = Block(
                height=tip.height + 1, timestamp=max(int(time.time()), tip.timestamp + 1),
                prev_hash=tip.hash, txs=tuple(txs), difficulty=self.difficulty,
                miner_id=miner.validator_id,
            ).with_merkle_root()
            mined = mine(block)
            accepted = gossip_block(mined, self.validators)
            if not all(accepted.values()):
                rejected = [vid for vid, ok in accepted.items() if not ok]
                raise ChainError(f"block {mined.height} rejected by {rejected}")
            self._blocks_mined += 1
            self._checkpoint(mined)
            return mined

    def _checkpoint(self, block: Block) -> None:
        ckpt = cp.Checkpoint(height=block.height, block_hash=block.hash)
        attestations: list[tuple[str, bytes]] = []
        for v in self.validators:
            if v.tip.hash == block.hash:  # each validator only attests its own head
                key = self._validator_keys[v.validator_id]
                attestations.append((v.validator_id, cp.sign_checkpoint(self._provider, key, ckpt)))
        final = cp.is_final(
            self._provider, self.validator_public_keys, ckpt, attestations,
            threshold=self._finality_threshold,
        )
        if final:
            for v in self.validators:
                v.finalize_up_to(block.height)
            self.witness.record(block.height, block.hash)
        self.checkpoints.append(
            CheckpointRecord(
                height=block.height, block_hash=block.hash,
                signers=tuple(vid for vid, _ in attestations), final=final,
            )
        )

    # --- Integrity audit + tamper lab -------------------------------------

    def _replay(self, blocks: list[Block]) -> str | None:
        """Independently replay `blocks` from genesis. Returns None if valid,
        otherwise the first ChainError message (with its height).
        """
        if not blocks or blocks[0].hash != self.genesis.hash:
            return "genesis mismatch"
        state = new_state(self._admin_keys, self._admin_threshold)
        tip = blocks[0]
        for block in blocks[1:]:
            try:
                state = validate_block(self._provider, state, block, tip, now=time.time() + 3600)
            except ChainError as exc:
                return f"block {block.height}: {exc}"
            tip = block
        return None

    def _witness_detects(self, blocks: list[Block]) -> list[int]:
        return [b.height for b in blocks if self.witness.detect_rewrite(b.height, b.hash)]

    def audit(self) -> list[AuditCheck]:
        checks: list[AuditCheck] = []
        for v in self.validators:
            err = self._replay(v.blocks)
            checks.append(
                AuditCheck(
                    f"{v.validator_id} full replay from genesis", err is None,
                    err
                    or f"{len(v.blocks) - 1} blocks re-validated (PoW, merkle, signatures, rules)",
                )
            )
        heads = {v.validator_id: v.tip.hash for v in self.validators}
        agree = len(set(heads.values())) == 1
        checks.append(
            AuditCheck(
                "validators agree on head", agree,
                f"head {self.tip.hash[:16]}... at height {self.tip.height}"
                if agree else str(heads),
            )
        )
        bad_ckpts = []
        for c in self.checkpoints:
            if not c.final:
                bad_ckpts.append(c.height)
        checks.append(
            AuditCheck(
                "checkpoints final (>= 2 of 3 validator signatures)", not bad_ckpts,
                f"{len(self.checkpoints)} checkpoints"
                if not bad_ckpts else f"not final: {bad_ckpts}",
            )
        )
        checks.append(
            AuditCheck(
                "witness log hash chain intact", self.witness.verify_self_consistency(),
                f"{len(self.witness.entries)} witnessed heads",
            )
        )
        rewritten = self._witness_detects(self.primary.blocks)
        checks.append(
            AuditCheck(
                "chain matches witnessed heads", not rewritten,
                "every finalized block matches the witness" if not rewritten
                else f"rewrite detected at heights {rewritten}",
            )
        )
        return checks

    def simulate_edit(self, height: int) -> list[TamperStep]:
        """Tamper lab, run on a private *copy* of the chain (the live ledger is
        never modified): edit a transaction inside block `height` and show
        which layer catches each progressively stronger attempt.
        """
        blocks = self.blocks
        if not (1 <= height < len(blocks)) or not blocks[height].txs:
            raise ValueError("pick a non-genesis block that contains transactions")
        steps: list[TamperStep] = []
        target = blocks[height]
        tx0 = target.txs[0]
        forged_payload = dict(tx0.payload)
        forged_payload["tampered"] = "yes"
        forged_tx = replace(tx0, payload=forged_payload)
        forged_txs = (forged_tx, *target.txs[1:])

        # 1. Edit the tx in place, leave the header alone.
        edited = replace(target, txs=forged_txs)
        copy1 = [*blocks[:height], edited, *blocks[height + 1 :]]
        err = self._replay(copy1)
        steps.append(TamperStep("edit tx in place", err is not None, err or "not detected"))

        # 2. Also recompute the merkle root and re-mine the block's PoW.
        remined = mine(replace(target, txs=forged_txs).with_merkle_root())
        copy2 = [*blocks[:height], remined, *blocks[height + 1 :]]
        err = self._replay(copy2)
        steps.append(
            TamperStep(
                "recompute merkle root + re-mine PoW", err is not None, err or "not detected"
            )
        )
        return steps

    def simulate_rewrite(self, tx_id: str) -> list[TamperStep]:
        """The colluding-operator attack (brief Section 5.3 / attack demo 5),
        on a private copy: erase a genuine tx (e.g. a revocation) from history
        and re-mine every block after it. The rewritten chain is internally
        valid -- only the external witness catches it.
        """
        found = self.find_tx(tx_id)
        if found is None:
            raise ValueError("unknown tx_id")
        target, _ = found
        blocks = self.blocks
        rewritten = blocks[: target.height]
        for original in blocks[target.height :]:
            txs = tuple(t for t in original.txs if t.tx_id != tx_id)
            candidate = replace(
                original, txs=txs, prev_hash=rewritten[-1].hash, nonce=0, hash=""
            ).with_merkle_root()
            rewritten.append(mine(candidate))
        steps: list[TamperStep] = []
        err = self._replay(rewritten)
        steps.append(
            TamperStep(
                f"drop tx {tx_id[:8]}... and re-mine blocks {target.height}..{blocks[-1].height}",
                err is not None,
                err or "rewritten chain replays as fully VALID (PoW, merkle, signatures all ok)",
            )
        )
        detected = self._witness_detects(rewritten)
        steps.append(
            TamperStep(
                "compare against external witness log", bool(detected),
                f"witness disagrees at heights {detected}" if detected else "not detected",
            )
        )
        return steps
