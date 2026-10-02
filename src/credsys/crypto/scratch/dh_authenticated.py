"""Authenticated Diffie-Hellman: sign the (A, B) transcript with RSA-PSS so
an active man-in-the-middle cannot substitute their own public value without
detection (fixes the MITM demonstrated in attacks/12_dh_mitm.py).

Domain tag is distinct from every other signed message type in the system
(cert headers, ledger txs, checkpoints, status lists) -- see
credential/domain_tags.py and PROTOCOLS.md.
"""

from __future__ import annotations

from credsys.crypto.scratch.pss import rsa_pss_sign, rsa_pss_verify
from credsys.crypto.scratch.rsa import RSAPrivateKey, RSAPublicKey
from credsys.crypto.scratch.sha256 import sha256

DOMAIN_TAG = b"credsys/1/dh-transcript\x00"


def _transcript_hash(initiator_public: int, responder_public: int) -> bytes:
    data = initiator_public.to_bytes(256, "big") + responder_public.to_bytes(256, "big")
    return sha256(DOMAIN_TAG + data).digest()


def sign_transcript(
    signing_key: RSAPrivateKey, initiator_public: int, responder_public: int
) -> bytes:
    return rsa_pss_sign(signing_key, _transcript_hash(initiator_public, responder_public))


def verify_transcript(
    verify_key: RSAPublicKey,
    initiator_public: int,
    responder_public: int,
    signature: bytes,
) -> bool:
    return rsa_pss_verify(
        verify_key, _transcript_hash(initiator_public, responder_public), signature
    )
