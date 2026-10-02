"""CryptoProvider backed by vetted libraries (hashlib, hmac, cryptography).

This is the default provider for the running system (CREDSYS_CRYPTO=library).
Wire format for aead_seal/aead_open mirrors scratch's (nonce || ct || tag) but
the two providers are not required to be cross-compatible -- each is
internally consistent, and differential tests compare primitive-level outputs.
"""

from __future__ import annotations

import hashlib
import hmac as std_hmac
import os

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES as _LibDES
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers import modes as lib_modes

from credsys.crypto.provider import DHKeyPairData, RSAKeyData

# RFC 3526 Group 14 parameters, shared with the scratch implementation so
# dh_shared results are directly comparable in differential tests.
from credsys.crypto.scratch.dh import G, P

_NONCE_SIZE = 8
_TAG_SIZE = 32


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = std_hmac.new(salt, ikm, hashlib.sha256).digest()
    t = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        t = std_hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


class LibraryProvider:
    def sha1(self, data: bytes) -> bytes:
        return hashlib.sha1(data, usedforsecurity=False).digest()

    def md5(self, data: bytes) -> bytes:
        return hashlib.md5(data, usedforsecurity=False).digest()

    def sha256(self, data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    def hmac_sha256(self, key: bytes, message: bytes) -> bytes:
        return std_hmac.new(key, message, hashlib.sha256).digest()

    def hkdf_sha256(self, salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
        return _hkdf(salt, ikm, info, length)

    def _ctr(self, key: bytes, nonce: bytes, data: bytes) -> bytes:
        full_nonce = nonce + bytes(16 - len(nonce))
        cipher = Cipher(algorithms.AES(key), lib_modes.CTR(full_nonce))
        enc = cipher.encryptor()
        return enc.update(data) + enc.finalize()

    def aes_encrypt(self, key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
        return self._ctr(key, nonce, plaintext)

    def aes_decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
        return self._ctr(key, nonce, ciphertext)

    def aead_seal(self, key: bytes, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("AEAD master key must be 32 bytes")
        enc_key = self.hkdf_sha256(b"", key, b"credsys/1/aead-enc", 32)
        mac_key = self.hkdf_sha256(b"", key, b"credsys/1/aead-mac", 32)
        nonce = os.urandom(_NONCE_SIZE)
        ciphertext = self.aes_encrypt(enc_key, nonce, plaintext)
        tag = self.hmac_sha256(mac_key, nonce + ciphertext + associated_data)
        return nonce + ciphertext + tag

    def aead_open(self, key: bytes, sealed: bytes, associated_data: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("AEAD master key must be 32 bytes")
        if len(sealed) < _NONCE_SIZE + _TAG_SIZE:
            raise ValueError("sealed message too short")
        nonce = sealed[:_NONCE_SIZE]
        tag = sealed[-_TAG_SIZE:]
        ciphertext = sealed[_NONCE_SIZE:-_TAG_SIZE]
        enc_key = self.hkdf_sha256(b"", key, b"credsys/1/aead-enc", 32)
        mac_key = self.hkdf_sha256(b"", key, b"credsys/1/aead-mac", 32)
        expected = self.hmac_sha256(mac_key, nonce + ciphertext + associated_data)
        if not std_hmac.compare_digest(tag, expected):
            raise ValueError("AEAD tag verification failed: ciphertext rejected")
        return self.aes_decrypt(enc_key, nonce, ciphertext)

    def des_encrypt_block(self, key: bytes, block: bytes) -> bytes:
        cipher = Cipher(_LibDES(key + key + key), lib_modes.ECB())
        enc = cipher.encryptor()
        return enc.update(block) + enc.finalize()

    def des_decrypt_block(self, key: bytes, block: bytes) -> bytes:
        cipher = Cipher(_LibDES(key + key + key), lib_modes.ECB())
        dec = cipher.decryptor()
        return dec.update(block) + dec.finalize()

    def rsa_generate(self, bits: int) -> RSAKeyData:
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        nums = key.private_numbers()
        return RSAKeyData(
            n=nums.public_numbers.n,
            e=nums.public_numbers.e,
            d=nums.d,
            p=nums.p,
            q=nums.q,
            dp=nums.dmp1,
            dq=nums.dmq1,
            qinv=nums.iqmp,
        )

    def _lib_private_key(self, key: RSAKeyData) -> rsa.RSAPrivateKey:
        assert key.d is not None
        assert key.p is not None and key.q is not None
        assert key.dp is not None and key.dq is not None and key.qinv is not None
        pub_numbers = rsa.RSAPublicNumbers(e=key.e, n=key.n)
        priv_numbers = rsa.RSAPrivateNumbers(
            p=key.p, q=key.q, d=key.d, dmp1=key.dp, dmq1=key.dq, iqmp=key.qinv,
            public_numbers=pub_numbers,
        )
        return priv_numbers.private_key()

    def _lib_public_key(self, key: RSAKeyData) -> rsa.RSAPublicKey:
        return rsa.RSAPublicNumbers(e=key.e, n=key.n).public_key()

    def rsa_pss_sign(self, key: RSAKeyData, message: bytes) -> bytes:
        priv = self._lib_private_key(key)
        return priv.sign(
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )

    def rsa_pss_verify(self, key: RSAKeyData, message: bytes, signature: bytes) -> bool:
        pub = self._lib_public_key(key)
        try:
            pub.verify(
                signature,
                message,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False

    def rsa_oaep_encrypt(self, key: RSAKeyData, plaintext: bytes) -> bytes:
        pub = self._lib_public_key(key)
        return pub.encrypt(
            plaintext,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )

    def rsa_oaep_decrypt(self, key: RSAKeyData, ciphertext: bytes) -> bytes:
        priv = self._lib_private_key(key)
        return priv.decrypt(
            ciphertext,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )

    def dh_generate(self) -> DHKeyPairData:
        private = int.from_bytes(os.urandom(32), "big") % (P - 2) + 2
        public = pow(G, private, P)
        return DHKeyPairData(private=private, public=public)

    def dh_shared(self, own_private: int, peer_public: int) -> bytes:
        secret = pow(peer_public, own_private, P)
        secret_bytes = secret.to_bytes((P.bit_length() + 7) // 8, "big")
        return self.hkdf_sha256(b"", secret_bytes, b"credsys/1/dh-session", 32)

    def random_bytes(self, n: int) -> bytes:
        return os.urandom(n)
