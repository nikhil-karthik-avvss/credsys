"""Validator-signed checkpoints (brief Section 5.2): every N blocks, each
validator signs (height, block_hash) under the CHECKPOINT domain tag. A
checkpoint with signatures from >= `threshold` of the known validators is
"final" -- honest validators must never reorg past a final checkpoint's
height (enforced in network.py's try_adopt_chain).
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.credential import domain_tags
from credsys.crypto.provider import CryptoProvider, RSAKeyData

DEFAULT_CHECKPOINT_INTERVAL = 5
DEFAULT_FINALITY_THRESHOLD = 2  # "2 of 3" validators


@dataclass(frozen=True)
class Checkpoint:
    height: int
    block_hash: str


def checkpoint_hash(provider: CryptoProvider, checkpoint: Checkpoint) -> bytes:
    payload = {"height": checkpoint.height, "block_hash": checkpoint.block_hash}
    return domain_tags.domain_hash(provider, domain_tags.CHECKPOINT, payload)


def sign_checkpoint(
    provider: CryptoProvider, validator_key: RSAKeyData, checkpoint: Checkpoint
) -> bytes:
    return provider.rsa_pss_sign(validator_key, checkpoint_hash(provider, checkpoint))


def count_valid_distinct_signatures(
    provider: CryptoProvider,
    validator_keys: dict[str, RSAKeyData],
    checkpoint: Checkpoint,
    attestations: list[tuple[str, bytes]],
) -> int:
    digest = checkpoint_hash(provider, checkpoint)
    seen: set[str] = set()
    valid = 0
    for validator_id, signature in attestations:
        if validator_id in seen:
            continue
        seen.add(validator_id)
        key = validator_keys.get(validator_id)
        if key is None:
            continue
        if provider.rsa_pss_verify(key, digest, signature):
            valid += 1
    return valid


def is_final(
    provider: CryptoProvider,
    validator_keys: dict[str, RSAKeyData],
    checkpoint: Checkpoint,
    attestations: list[tuple[str, bytes]],
    threshold: int = DEFAULT_FINALITY_THRESHOLD,
) -> bool:
    valid = count_valid_distinct_signatures(provider, validator_keys, checkpoint, attestations)
    return valid >= threshold
