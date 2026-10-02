"""Salted claim commitments + Merkle root, with selective disclosure
(brief Section 4.1). Claims are sorted by name for a deterministic leaf order;
salts and plaintext claim values stay off-chain (encrypted store + holder
wallet, wired up in storage/ in M7) -- only the Merkle root goes on the ledger.
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.crypto.canonical import canonicalize
from credsys.crypto.scratch.merkle import (
    ProofStep,
    build_proof,
    leaf_hash,
    merkle_root,
    verify_inclusion,
)
from credsys.crypto.scratch.randutil import random_bytes

SALT_SIZE = 32

ClaimValue = str | int | bool | None


@dataclass(frozen=True)
class Claim:
    name: str
    value: ClaimValue


@dataclass(frozen=True)
class SaltedClaim:
    claim: Claim
    salt: bytes

    def leaf(self) -> bytes:
        return leaf_hash(_leaf_bytes(self.claim.name, self.claim.value, self.salt))


@dataclass(frozen=True)
class Disclosure:
    claim: Claim
    salt: bytes
    proof: list[ProofStep]


def _leaf_bytes(name: str, value: ClaimValue, salt: bytes) -> bytes:
    return salt + canonicalize([name, value])


def salt_claims(claims: list[Claim]) -> list[SaltedClaim]:
    """Sort by claim name (deterministic leaf order) and attach a fresh
    32-byte salt to each claim.
    """
    sorted_claims = sorted(claims, key=lambda c: c.name)
    if len({c.name for c in sorted_claims}) != len(sorted_claims):
        raise ValueError("duplicate claim names are not allowed")
    return [SaltedClaim(claim=c, salt=random_bytes(SALT_SIZE)) for c in sorted_claims]


def commit_claims(salted: list[SaltedClaim]) -> bytes:
    """Compute the claims_root over salted leaves, in their stored (sorted) order."""
    return merkle_root([sc.leaf() for sc in salted])


def build_disclosure(salted: list[SaltedClaim], name: str) -> Disclosure:
    leaves = [sc.leaf() for sc in salted]
    try:
        idx = next(i for i, sc in enumerate(salted) if sc.claim.name == name)
    except StopIteration as exc:
        raise KeyError(f"no claim named {name!r} in this credential") from exc
    sc = salted[idx]
    return Disclosure(claim=sc.claim, salt=sc.salt, proof=build_proof(leaves, idx))


def verify_disclosure(disclosure: Disclosure, claims_root: bytes) -> bool:
    """Recompute the leaf from the disclosed (name, value, salt) and check its
    Merkle path against the signed claims_root -- reveals nothing about any
    other claim (brief Section 4.1 selective disclosure requirement).
    """
    leaf = leaf_hash(_leaf_bytes(disclosure.claim.name, disclosure.claim.value, disclosure.salt))
    return verify_inclusion(leaf, disclosure.proof, claims_root)


class ClaimShredStore:
    """Minimal in-memory off-chain claim store supporting crypto-shredding
    (brief Section 4.1): the real, persistent version (SQLite-backed, envelope
    encrypted) is built in M7 as `storage/`; this class defines the interface
    and is used directly by tests and by the storage layer's shred() method.

    Deleting a credential's salts+plaintext claims here makes its on-chain
    claims_root permanently unlinkable/unverifiable -- the ledger keeps the
    root forever (immutability), but nothing can reconstruct a leaf from it
    without the salt (erasure). See docs/LIMITATIONS.md for where this does
    and does not satisfy an erasure request (e.g. DPDP Act 2023 Section 12).
    """

    def __init__(self) -> None:
        self._claims: dict[str, list[SaltedClaim]] = {}

    def put(self, cert_id: str, salted: list[SaltedClaim]) -> None:
        self._claims[cert_id] = salted

    def get(self, cert_id: str) -> list[SaltedClaim] | None:
        return self._claims.get(cert_id)

    def shred(self, cert_id: str) -> bool:
        """Irreversibly deletes the salts and claim values for `cert_id`.
        Returns False if nothing was stored for that id.
        """
        return self._claims.pop(cert_id, None) is not None

    def is_shredded(self, cert_id: str) -> bool:
        return cert_id not in self._claims
