"""Ledger transaction types and domain-tagged signing (brief Section 5.1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from credsys.credential import domain_tags
from credsys.crypto.provider import CryptoProvider, RSAKeyData


class TxType(StrEnum):
    ISSUER_REGISTERED = "ISSUER_REGISTERED"
    KEY_ADDED = "KEY_ADDED"
    KEY_REVOKED = "KEY_REVOKED"
    CERT_ANCHORED = "CERT_ANCHORED"
    STATUS_LIST_PUBLISHED = "STATUS_LIST_PUBLISHED"
    CERT_STATUS_CHANGED = "CERT_STATUS_CHANGED"
    ADMIN_PROPOSAL = "ADMIN_PROPOSAL"
    ADMIN_APPROVAL = "ADMIN_APPROVAL"


@dataclass(frozen=True)
class Transaction:
    tx_id: str
    type: TxType
    payload: dict[str, Any]
    prev_event_hash: str | None  # hex, chains events for the same certificate/entity
    nonce: str
    signer_id: str
    signature: bytes = field(default=b"")

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "tx_id": self.tx_id,
            "type": self.type.value,
            "payload": self.payload,
            "prev_event_hash": self.prev_event_hash,
            "nonce": self.nonce,
            "signer_id": self.signer_id,
        }

    def with_signature(self, signature: bytes) -> Transaction:
        return Transaction(
            tx_id=self.tx_id,
            type=self.type,
            payload=self.payload,
            prev_event_hash=self.prev_event_hash,
            nonce=self.nonce,
            signer_id=self.signer_id,
            signature=signature,
        )


def tx_hash(provider: CryptoProvider, tx: Transaction) -> bytes:
    return domain_tags.domain_hash(provider, domain_tags.LEDGER_TX, tx.to_canonical_dict())


def sign_tx(provider: CryptoProvider, signing_key: RSAKeyData, tx: Transaction) -> Transaction:
    signature = provider.rsa_pss_sign(signing_key, tx_hash(provider, tx))
    return tx.with_signature(signature)


def verify_tx_signature(provider: CryptoProvider, public_key: RSAKeyData, tx: Transaction) -> bool:
    if not tx.signature:
        return False
    return provider.rsa_pss_verify(public_key, tx_hash(provider, tx), tx.signature)
