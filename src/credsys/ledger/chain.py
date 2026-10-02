"""Single-node ledger: block validation rules and chain state (brief Section 5.1).

State is derived purely from replaying transactions -- there is no other
source of truth for issuer/key/certificate status (verification must never
trust an off-chain DB field; see verify.py in M9).
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field

from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.ledger import pow as pow_mod
from credsys.ledger import trust_registry
from credsys.ledger.block import Block, compute_merkle_root, genesis_block
from credsys.ledger.tx import Transaction, TxType, verify_tx_signature

DEFAULT_DIFFICULTY = 16  # ~tunable; see pow.py docstring for demo-speed rationale
MAX_FUTURE_SKEW_SECONDS = 120


class ChainError(ValueError):
    """Raised on any block/tx validation failure; message names the first
    failing rule and, where relevant, the offending height/tx_id.
    """


@dataclass
class KeyRecord:
    issuer_id: str
    public_key: RSAKeyData
    effective_revocation_height: int | None = None
    suspected_compromise_height: int | None = None


@dataclass
class CertRecord:
    issuer_id: str
    key_id: str
    header_hash: str
    claims_root: str
    anchored_height: int
    status: str = "ACTIVE"  # ACTIVE | SUSPENDED | REVOKED


@dataclass
class StatusListRecord:
    issuer_id: str
    version: int
    list_hash: str


@dataclass
class State:
    admin_keys: dict[str, RSAKeyData] = field(default_factory=dict)
    admin_approval_threshold: int = trust_registry.DEFAULT_THRESHOLD
    issuers: set[str] = field(default_factory=set)
    keys: dict[str, KeyRecord] = field(default_factory=dict)  # key_id -> record
    certs: dict[str, CertRecord] = field(default_factory=dict)  # cert_id -> record
    status_lists: dict[str, StatusListRecord] = field(default_factory=dict)  # list_id -> record
    seen_tx_ids: set[str] = field(default_factory=set)
    seen_nonces: set[tuple[str, str]] = field(default_factory=set)  # (signer_id, nonce)

    def clone(self) -> State:
        return copy.deepcopy(self)


def new_state(
    admin_public_keys: dict[str, RSAKeyData],
    admin_approval_threshold: int = trust_registry.DEFAULT_THRESHOLD,
) -> State:
    return State(
        admin_keys=dict(admin_public_keys), admin_approval_threshold=admin_approval_threshold
    )


def _is_key_valid_at_height(record: KeyRecord, height: int) -> bool:
    """A credential anchored at `height` is valid under this key only if the
    key had not yet been revoked as of that height (brief Section 5.6).
    """
    if record.effective_revocation_height is None:
        return True
    return height < record.effective_revocation_height


def needs_revalidation(record: KeyRecord, anchored_height: int) -> bool:
    if record.suspected_compromise_height is None:
        return False
    return anchored_height >= record.suspected_compromise_height


def apply_tx(provider: CryptoProvider, state: State, tx: Transaction, height: int) -> None:
    """Validate and apply a single transaction to `state` in place. Raises
    ChainError on any violation (rule 5-8 from brief Section 5.1).
    """
    if tx.tx_id in state.seen_tx_ids:
        raise ChainError(f"duplicate tx_id: {tx.tx_id}")
    if (tx.signer_id, tx.nonce) in state.seen_nonces:
        raise ChainError(f"replayed nonce for signer {tx.signer_id}: {tx.nonce}")

    if tx.type in (TxType.ISSUER_REGISTERED, TxType.KEY_ADDED, TxType.KEY_REVOKED):
        _apply_admin_tx(provider, state, tx, height)
    elif tx.type in (
        TxType.CERT_ANCHORED,
        TxType.STATUS_LIST_PUBLISHED,
        TxType.CERT_STATUS_CHANGED,
    ):
        _apply_issuer_tx(provider, state, tx, height)
    elif tx.type in (TxType.ADMIN_PROPOSAL, TxType.ADMIN_APPROVAL):
        _verify_signer_is_admin(provider, state, tx)
    else:  # pragma: no cover - exhaustive enum
        raise ChainError(f"unknown tx type: {tx.type}")

    state.seen_tx_ids.add(tx.tx_id)
    state.seen_nonces.add((tx.signer_id, tx.nonce))


def _verify_signer_is_admin(provider: CryptoProvider, state: State, tx: Transaction) -> None:
    admin_key = state.admin_keys.get(tx.signer_id)
    if admin_key is None:
        raise ChainError(f"signer {tx.signer_id} is not a known admin key")
    if not verify_tx_signature(provider, admin_key, tx):
        raise ChainError(f"invalid signature on {tx.type.value} tx {tx.tx_id}")


def _apply_admin_tx(provider: CryptoProvider, state: State, tx: Transaction, height: int) -> None:
    """ISSUER_REGISTERED / KEY_ADDED / KEY_REVOKED all require k-of-n admin
    approval (brief Section 5.5): the tx's own top-level signer/signature is
    NOT trusted for authorization here -- only the `approvals` list embedded
    in the payload counts, each checked against a distinct known admin key.
    No single admin key can ever satisfy `admin_approval_threshold >= 2` alone.
    """
    payload = dict(tx.payload)
    approvals = payload.pop("approvals", [])
    valid = trust_registry.count_valid_distinct_approvals(
        provider, state.admin_keys, tx.type.value, payload, approvals
    )
    if valid < state.admin_approval_threshold:
        raise ChainError(
            f"{tx.type.value} requires {state.admin_approval_threshold} distinct valid admin "
            f"approvals, got {valid}"
        )

    if tx.type is TxType.ISSUER_REGISTERED:
        issuer_id = payload["issuer_id"]
        if issuer_id in state.issuers:
            raise ChainError(f"issuer {issuer_id} already registered")
        state.issuers.add(issuer_id)

    elif tx.type is TxType.KEY_ADDED:
        issuer_id = payload["issuer_id"]
        key_id = payload["key_id"]
        if issuer_id not in state.issuers:
            raise ChainError(f"cannot add key for unregistered issuer {issuer_id}")
        if key_id in state.keys:
            raise ChainError(f"key {key_id} already registered")
        pub = RSAKeyData(n=payload["n"], e=payload["e"])
        state.keys[key_id] = KeyRecord(issuer_id=issuer_id, public_key=pub)

    elif tx.type is TxType.KEY_REVOKED:
        key_id = payload["key_id"]
        record = state.keys.get(key_id)
        if record is None:
            raise ChainError(f"cannot revoke unknown key {key_id}")
        if record.effective_revocation_height is not None:
            raise ChainError(f"key {key_id} already revoked")
        record.effective_revocation_height = payload["effective_height"]
        record.suspected_compromise_height = payload.get("suspected_compromise_height")


def _apply_issuer_tx(provider: CryptoProvider, state: State, tx: Transaction, height: int) -> None:
    key_id = tx.signer_id
    record = state.keys.get(key_id)
    if record is None:
        raise ChainError(f"signer key {key_id} is not registered to any issuer")
    if not verify_tx_signature(provider, record.public_key, tx):
        raise ChainError(f"invalid signature on {tx.type.value} tx {tx.tx_id}")
    if not _is_key_valid_at_height(record, height):
        raise ChainError(f"key {key_id} was already revoked at height {height}")

    payload = tx.payload
    if tx.type is TxType.CERT_ANCHORED:
        cert_id = payload["cert_id"]
        if cert_id in state.certs:
            raise ChainError(f"cert {cert_id} already anchored (no re-anchoring; reissue instead)")
        state.certs[cert_id] = CertRecord(
            issuer_id=record.issuer_id,
            key_id=key_id,
            header_hash=payload["header_hash"],
            claims_root=payload["claims_root"],
            anchored_height=height,
        )

    elif tx.type is TxType.STATUS_LIST_PUBLISHED:
        list_id = payload["list_id"]
        existing = state.status_lists.get(list_id)
        if existing is not None and payload["version"] <= existing.version:
            raise ChainError(f"status list {list_id} version must increase monotonically")
        state.status_lists[list_id] = StatusListRecord(
            issuer_id=record.issuer_id, version=payload["version"], list_hash=payload["list_hash"]
        )

    elif tx.type is TxType.CERT_STATUS_CHANGED:
        cert_id = payload["cert_id"]
        cert = state.certs.get(cert_id)
        if cert is None:
            raise ChainError(f"cannot change status of unanchored cert {cert_id}")
        new_status = payload["new_status"]
        if cert.status == "REVOKED":
            raise ChainError(f"cert {cert_id} is revoked; status can never change again")
        if new_status == "ACTIVE" and cert.status == "SUSPENDED":
            pass  # reinstatement from SUSPENDED only, allowed
        elif new_status in ("SUSPENDED", "REVOKED"):
            pass
        else:
            raise ChainError(f"invalid status transition {cert.status} -> {new_status}")
        cert.status = new_status


def validate_block(
    provider: CryptoProvider, state: State, block: Block, tip: Block, now: float | None = None
) -> State:
    """Validate `block` against `tip` and `state`. Returns the *new* state if
    valid (the input `state` is left untouched); raises ChainError naming the
    first failing rule otherwise.
    """
    now = time.time() if now is None else now

    if block.prev_hash != tip.hash:
        raise ChainError(f"prev_hash mismatch: expected {tip.hash}, got {block.prev_hash}")
    if block.height != tip.height + 1:
        raise ChainError(f"height must be {tip.height + 1}, got {block.height}")
    if not pow_mod.verify_pow(block):
        raise ChainError("block hash does not meet proof-of-work target")
    if compute_merkle_root(list(block.txs)).hex() != block.merkle_root_hex:
        raise ChainError("merkle root does not match transactions")
    if block.timestamp <= tip.timestamp:
        raise ChainError("timestamp must be strictly greater than previous block's")
    if block.timestamp > now + MAX_FUTURE_SKEW_SECONDS:
        raise ChainError("timestamp too far in the future")

    tx_ids_in_block = [tx.tx_id for tx in block.txs]
    if len(tx_ids_in_block) != len(set(tx_ids_in_block)):
        raise ChainError("duplicate tx_id within the same block")

    trial = state.clone()
    for tx in block.txs:
        apply_tx(provider, trial, tx, block.height)
    return trial


class Chain:
    """A single validator's view of the ledger (brief Section 5.1-5.2;
    multi-validator gossip/reorg is layered on top in M6's network.py).
    """

    def __init__(self, admin_public_keys: dict[str, RSAKeyData], provider: CryptoProvider) -> None:
        self._provider = provider
        self.blocks: list[Block] = [genesis_block()]
        self.state = new_state(admin_public_keys)

    @property
    def tip(self) -> Block:
        return self.blocks[-1]

    def add_block(self, block: Block, now: float | None = None) -> None:
        new_state_ = validate_block(self._provider, self.state, block, self.tip, now)
        self.blocks.append(block)
        self.state = new_state_

    def find_tx(self, tx_id: str) -> tuple[Block, int] | None:
        """Returns (block, index_within_block) for inclusion-proof construction."""
        for block in self.blocks:
            for i, tx in enumerate(block.txs):
                if tx.tx_id == tx_id:
                    return block, i
        return None


__all__ = [
    "DEFAULT_DIFFICULTY",
    "Chain",
    "ChainError",
    "CertRecord",
    "KeyRecord",
    "State",
    "StatusListRecord",
    "apply_tx",
    "needs_revalidation",
    "new_state",
    "validate_block",
]
