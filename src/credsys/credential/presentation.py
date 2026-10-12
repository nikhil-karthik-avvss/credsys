"""Holder proof-of-possession (PoP): a verifier-issued, single-use, short-lived
nonce challenge that only the real holder's private key can answer (brief
Section 4.4). Defeats a copied PDF/QR presented without the holder's wallet.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from credsys.credential import domain_tags
from credsys.crypto.canonical import canonicalize
from credsys.crypto.provider import CryptoProvider, RSAKeyData

NONCE_SIZE = 16  # 128 bits
DEFAULT_TTL_SECONDS = 60


@dataclass
class _NonceRecord:
    verifier_id: str
    expires_at: float
    consumed: bool = False


class NonceStore:
    """In-memory nonce ledger for a single verifier-facing process. Each nonce
    is single-use, TTL-bounded, and bound to the verifier_id that issued it --
    a nonce issued to verifier A cannot be redeemed against verifier B.
    """

    def __init__(self, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._nonces: dict[str, _NonceRecord] = {}

    def issue(self, provider: CryptoProvider, verifier_id: str, now: float | None = None) -> bytes:
        now = time.time() if now is None else now
        nonce = provider.random_bytes(NONCE_SIZE)
        self._nonces[nonce.hex()] = _NonceRecord(
            verifier_id=verifier_id, expires_at=now + self._ttl
        )
        return nonce

    def consume(self, nonce: bytes, verifier_id: str, now: float | None = None) -> bool:
        """Returns True exactly once per valid nonce; False on replay, expiry,
        wrong verifier binding, or unknown nonce.
        """
        now = time.time() if now is None else now
        record = self._nonces.get(nonce.hex())
        if record is None or record.consumed:
            return False
        if record.verifier_id != verifier_id:
            return False
        if now > record.expires_at:
            return False
        record.consumed = True
        return True


@dataclass(frozen=True)
class PoPResponse:
    nonce: bytes
    cert_id: str
    verifier_id: str
    signature: bytes


def holder_key_fingerprint(provider: CryptoProvider, public_key: RSAKeyData) -> str:
    """The value an issuer puts in a credential's `holder_pub` field: a SHA-256
    fingerprint of the holder's public key. A verifier recomputes it from the
    key presented alongside a PoP response, so a valid PoP from *some other*
    key cannot satisfy holder binding.
    """
    body = canonicalize({"e": public_key.e, "n": format(public_key.n, "x")})
    return provider.sha256(body).hex()


def _pop_payload(nonce: bytes, cert_id: str, verifier_id: str) -> bytes:
    return nonce + cert_id.encode() + b"\x00" + verifier_id.encode()


def respond_to_challenge(
    provider: CryptoProvider,
    holder_private_key: RSAKeyData,
    nonce: bytes,
    cert_id: str,
    verifier_id: str,
) -> PoPResponse:
    digest = domain_tags.domain_hash(
        provider, domain_tags.PROOF_OF_POSSESSION, _pop_payload(nonce, cert_id, verifier_id)
    )
    signature = provider.rsa_pss_sign(holder_private_key, digest)
    return PoPResponse(nonce=nonce, cert_id=cert_id, verifier_id=verifier_id, signature=signature)


def verify_pop(
    provider: CryptoProvider,
    holder_public_key: RSAKeyData,
    response: PoPResponse,
    nonce_store: NonceStore,
) -> bool:
    """Verifies the signature AND atomically consumes the nonce. A replayed
    response (same nonce reused) fails even with a correct signature.
    """
    if not nonce_store.consume(response.nonce, response.verifier_id):
        return False
    digest = domain_tags.domain_hash(
        provider,
        domain_tags.PROOF_OF_POSSESSION,
        _pop_payload(response.nonce, response.cert_id, response.verifier_id),
    )
    return provider.rsa_pss_verify(holder_public_key, digest, response.signature)
