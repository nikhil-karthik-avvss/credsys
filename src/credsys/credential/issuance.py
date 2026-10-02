"""Credential header signing/verification primitives.

This is the cryptographic core of issuance only -- domain-tagged hash, then
RSA-PSS sign/verify. The full issuance state machine (DRAFT -> ... -> ACTIVE),
maker-checker approvals, the isolated signer service, and the outbox pattern
are built in M7 on top of this.
"""

from __future__ import annotations

from credsys.credential import domain_tags
from credsys.credential.model import CredentialHeader
from credsys.crypto.provider import CryptoProvider, RSAKeyData


def header_hash(provider: CryptoProvider, header: CredentialHeader) -> bytes:
    return domain_tags.domain_hash(provider, domain_tags.CERT_HEADER, header.to_canonical_dict())


def sign_header(
    provider: CryptoProvider, issuer_key: RSAKeyData, header: CredentialHeader
) -> bytes:
    return provider.rsa_pss_sign(issuer_key, header_hash(provider, header))


def verify_header_signature(
    provider: CryptoProvider,
    issuer_public_key: RSAKeyData,
    header: CredentialHeader,
    signature: bytes,
) -> bool:
    return provider.rsa_pss_verify(issuer_public_key, header_hash(provider, header), signature)
