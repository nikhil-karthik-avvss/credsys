"""Envelope encryption for documents/claims at rest (brief Section 6.4):
each document gets a fresh random 32-byte data key, which encrypts the
document via the system AEAD; the data key itself is then encrypted
("wrapped") under a master key (itself derived via HKDF from a passphrase or
env secret -- never hardcoded). Only the wrapped data key and the sealed
document are persisted; the raw data key never touches disk.
"""

from __future__ import annotations

from dataclasses import dataclass

from credsys.crypto.provider import CryptoProvider

DATA_KEY_SIZE = 32


@dataclass(frozen=True)
class EnvelopeSealedDocument:
    wrapped_data_key: bytes  # master_key-sealed data key
    sealed_document: bytes  # data_key-sealed plaintext


def derive_master_key(provider: CryptoProvider, passphrase: bytes, salt: bytes) -> bytes:
    """HKDF-derive a 32-byte master key from a passphrase + salt. The salt
    should be a fixed, non-secret per-deployment value (e.g. stored alongside
    the encrypted DB, not secret itself -- the passphrase is the secret).
    """
    return provider.hkdf_sha256(salt, passphrase, b"credsys/1/envelope-master", 32)


def seal_document(
    provider: CryptoProvider, master_key: bytes, plaintext: bytes, associated_data: bytes = b""
) -> EnvelopeSealedDocument:
    data_key = provider.random_bytes(DATA_KEY_SIZE)
    sealed_document = provider.aead_seal(data_key, plaintext, associated_data)
    wrapped_data_key = provider.aead_seal(master_key, data_key, associated_data)
    return EnvelopeSealedDocument(
        wrapped_data_key=wrapped_data_key, sealed_document=sealed_document
    )


def open_document(
    provider: CryptoProvider,
    master_key: bytes,
    envelope: EnvelopeSealedDocument,
    associated_data: bytes = b"",
) -> bytes:
    data_key = provider.aead_open(master_key, envelope.wrapped_data_key, associated_data)
    return provider.aead_open(data_key, envelope.sealed_document, associated_data)
