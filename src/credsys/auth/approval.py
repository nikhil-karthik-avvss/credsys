"""Maker-checker approval tokens (brief Section 6.2): a maker drafts a signing
request; a distinct checker approves it, producing a short-lived signed token
the signer service requires before it will sign. The same user can never be
both maker and checker for the same action.
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.credential import domain_tags
from credsys.crypto.provider import CryptoProvider, RSAKeyData

DEFAULT_TTL_SECONDS = 300


class SeparationOfDutiesError(ValueError):
    """Raised when the same identity attempts to act as both maker and checker."""


@dataclass(frozen=True)
class ApprovalToken:
    token_id: str
    maker_id: str
    checker_id: str
    domain_tag_name: str
    payload_hash_hex: str
    issued_at: int
    expires_at: int
    signature: bytes = b""

    def to_canonical_dict(self) -> dict[str, object]:
        return {
            "token_id": self.token_id,
            "maker_id": self.maker_id,
            "checker_id": self.checker_id,
            "domain_tag_name": self.domain_tag_name,
            "payload_hash_hex": self.payload_hash_hex,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def with_signature(self, signature: bytes) -> ApprovalToken:
        return ApprovalToken(
            token_id=self.token_id,
            maker_id=self.maker_id,
            checker_id=self.checker_id,
            domain_tag_name=self.domain_tag_name,
            payload_hash_hex=self.payload_hash_hex,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            signature=signature,
        )


def issue_approval(
    provider: CryptoProvider,
    checker_key: RSAKeyData,
    *,
    token_id: str,
    maker_id: str,
    checker_id: str,
    domain_tag_name: str,
    payload_hash: bytes,
    issued_at: int,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> ApprovalToken:
    if maker_id == checker_id:
        raise SeparationOfDutiesError("the same identity cannot be both maker and checker")
    token = ApprovalToken(
        token_id=token_id,
        maker_id=maker_id,
        checker_id=checker_id,
        domain_tag_name=domain_tag_name,
        payload_hash_hex=payload_hash.hex(),
        issued_at=issued_at,
        expires_at=issued_at + ttl_seconds,
    )
    digest = domain_tags.domain_hash(
        provider, domain_tags.APPROVAL_TOKEN, token.to_canonical_dict()
    )
    return token.with_signature(provider.rsa_pss_sign(checker_key, digest))


def verify_approval(
    provider: CryptoProvider,
    checker_public_key: RSAKeyData,
    token: ApprovalToken,
    expected_payload_hash: bytes,
    expected_domain_tag_name: str,
    now: int,
) -> bool:
    if token.expires_at <= now:
        return False
    if token.payload_hash_hex != expected_payload_hash.hex():
        return False
    if token.domain_tag_name != expected_domain_tag_name:
        return False
    digest = domain_tags.domain_hash(
        provider, domain_tags.APPROVAL_TOKEN, token.to_canonical_dict()
    )
    return provider.rsa_pss_verify(checker_public_key, digest, token.signature)
