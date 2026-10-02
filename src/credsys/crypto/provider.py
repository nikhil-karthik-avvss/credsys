"""CryptoProvider: a single interface implemented by both the from-scratch lab
crypto (ScratchProvider) and the vetted-library crypto (LibraryProvider), so
the rest of the system can run identically under either (brief Section 3.1).

Selection: `CREDSYS_CRYPTO=scratch|library` env var, default `library` for the
running system; `scratch` for lab demos and `--crypto scratch` CLI flag.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class DHKeyPairData:
    private: int
    public: int


@dataclass(frozen=True)
class RSAKeyData:
    """Opaque-ish RSA key bundle; fields mirror PKCS#1 so either provider can
    produce/consume them interchangeably (needed for cross-provider tests).
    """

    n: int
    e: int
    d: int | None = None
    p: int | None = None
    q: int | None = None
    dp: int | None = None
    dq: int | None = None
    qinv: int | None = None

    @property
    def is_private(self) -> bool:
        return self.d is not None


@runtime_checkable
class CryptoProvider(Protocol):
    def sha1(self, data: bytes) -> bytes: ...
    def md5(self, data: bytes) -> bytes: ...
    def sha256(self, data: bytes) -> bytes: ...

    def hmac_sha256(self, key: bytes, message: bytes) -> bytes: ...
    def hkdf_sha256(self, salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes: ...

    def aes_encrypt(self, key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
        """AES-CTR encryption (keystream XOR); used as the AEAD building block."""
        ...

    def aes_decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes) -> bytes: ...

    def aead_seal(self, key: bytes, plaintext: bytes, associated_data: bytes = b"") -> bytes: ...
    def aead_open(self, key: bytes, sealed: bytes, associated_data: bytes = b"") -> bytes: ...

    def des_encrypt_block(self, key: bytes, block: bytes) -> bytes:
        """Lab/demo only -- never used for real confidentiality."""
        ...

    def des_decrypt_block(self, key: bytes, block: bytes) -> bytes: ...

    def rsa_generate(self, bits: int) -> RSAKeyData: ...
    def rsa_pss_sign(self, key: RSAKeyData, message: bytes) -> bytes: ...
    def rsa_pss_verify(self, key: RSAKeyData, message: bytes, signature: bytes) -> bool: ...
    def rsa_oaep_encrypt(self, key: RSAKeyData, plaintext: bytes) -> bytes: ...
    def rsa_oaep_decrypt(self, key: RSAKeyData, ciphertext: bytes) -> bytes: ...

    def dh_generate(self) -> DHKeyPairData: ...
    def dh_shared(self, own_private: int, peer_public: int) -> bytes:
        """Returns a derived session key (HKDF over the raw shared secret), not
        the raw secret, so callers never handle undifferentiated DH output.
        """
        ...

    def random_bytes(self, n: int) -> bytes: ...


def get_provider(name: str | None = None) -> CryptoProvider:
    """Resolve a CryptoProvider by name, env var CREDSYS_CRYPTO, or default 'library'."""
    choice = name or os.environ.get("CREDSYS_CRYPTO", "library")
    if choice == "scratch":
        from credsys.crypto.scratch_provider import ScratchProvider

        return ScratchProvider()
    if choice == "library":
        from credsys.crypto.library_provider import LibraryProvider

        return LibraryProvider()
    raise ValueError(f"unknown crypto provider: {choice!r} (expected 'scratch' or 'library')")
