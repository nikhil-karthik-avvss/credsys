"""Merkle tree with domain separation, from scratch, over scratch SHA-256.

Leaf hash:  H(0x00 || data)
Node hash:  H(0x01 || left || right)

Domain separation between leaf and internal node hashes defeats the classic
"attacker relabels an internal node as a leaf" second-preimage trick
(cf. CVE-2012-2459, Bitcoin's duplicate-leaf vulnerability): without it, an
internal node's hash H(left||right) could be presented as a leaf whose data
happens to equal left||right, forging an inclusion proof.

Odd node count at any level is handled by promoting the lone node unchanged
to the next level (no duplication) -- this is what prevents the
duplicate-leaf attack from applying to this implementation.
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.crypto.scratch.sha256 import sha256

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return sha256(_LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(_NODE_PREFIX + left + right).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Leaves must already be leaf hashes (output of leaf_hash), in final order."""
    if not leaves:
        return sha256(b"").digest()
    level = list(leaves)
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level) - 1, 2):
            next_level.append(node_hash(level[i], level[i + 1]))
        if len(level) % 2 == 1:
            next_level.append(level[-1])
        level = next_level
    return level[0]


@dataclass(frozen=True)
class ProofStep:
    hash: bytes
    is_right: bool  # True if this sibling is the right operand


def build_proof(leaves: list[bytes], index: int) -> list[ProofStep]:
    """Inclusion proof for leaves[index] against merkle_root(leaves)."""
    if not (0 <= index < len(leaves)):
        raise IndexError("leaf index out of range")
    proof: list[ProofStep] = []
    level = list(leaves)
    idx = index
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level) - 1, 2):
            next_level.append(node_hash(level[i], level[i + 1]))
            if i == idx or i + 1 == idx:
                if idx == i:
                    proof.append(ProofStep(hash=level[i + 1], is_right=True))
                else:
                    proof.append(ProofStep(hash=level[i], is_right=False))
                idx = len(next_level) - 1
        if len(level) % 2 == 1:
            next_level.append(level[-1])
            if idx == len(level) - 1:
                idx = len(next_level) - 1
        level = next_level
    return proof


def verify_inclusion(leaf: bytes, proof: list[ProofStep], root: bytes) -> bool:
    """Depends only on scratch sha256 and the proof/leaf/root bytes -- does not
    trust any node; callers recompute from a signed/checkpointed root.
    """
    current = leaf
    for step in proof:
        current = node_hash(current, step.hash) if step.is_right else node_hash(step.hash, current)
    return current == root
