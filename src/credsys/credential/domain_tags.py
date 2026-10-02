"""Domain-separation tags for every signed message type in the system
(brief Section 4.2): a signature produced for one message type must never
verify as a signature for another, even if the underlying bytes coincide.

Each tag is hashed as a prefix of the message before signing:
    digest = SHA-256(tag || JCS(payload))
and verification recomputes the same prefixed digest. Tags are deliberately
distinct ASCII strings with a trailing NUL to prevent prefix-concatenation
collisions between tags of different lengths.
"""

from __future__ import annotations

from credsys.crypto.canonical import canonicalize
from credsys.crypto.provider import CryptoProvider

CERT_HEADER = b"credsys/1/cert-header\x00"
LEDGER_TX = b"credsys/1/ledger-tx\x00"
CHECKPOINT = b"credsys/1/checkpoint\x00"
DH_TRANSCRIPT = b"credsys/1/dh-transcript\x00"
STATUS_LIST = b"credsys/1/status-list\x00"
PROOF_OF_POSSESSION = b"credsys/1/pop\x00"
WITNESS_HEAD = b"credsys/1/witness-head\x00"
APPROVAL_TOKEN = b"credsys/1/approval-token\x00"
SIGNER_LOG_ENTRY = b"credsys/1/signer-log\x00"


def domain_hash(provider: CryptoProvider, tag: bytes, payload: object) -> bytes:
    """Canonicalize `payload` (if not already bytes) and hash it with `tag` as
    a domain-separation prefix. `payload` may be a JSON-serializable structure
    (dict/list/str/int/bool/None) or raw bytes.
    """
    body = payload if isinstance(payload, bytes) else canonicalize(payload)
    return provider.sha256(tag + body)
