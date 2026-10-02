"""CryptoProvider backed entirely by the from-scratch lab implementations."""

from __future__ import annotations

from credsys.crypto.provider import DHKeyPairData, RSAKeyData
from credsys.crypto.scratch import aead as _aead
from credsys.crypto.scratch import des as _des
from credsys.crypto.scratch import dh as _dh
from credsys.crypto.scratch import hkdf as _hkdf
from credsys.crypto.scratch import hmac_ as _hmac
from credsys.crypto.scratch import md5 as _md5
from credsys.crypto.scratch import modes as _modes
from credsys.crypto.scratch import oaep as _oaep
from credsys.crypto.scratch import pss as _pss
from credsys.crypto.scratch import randutil as _randutil
from credsys.crypto.scratch import rsa as _rsa
from credsys.crypto.scratch import sha1 as _sha1
from credsys.crypto.scratch import sha256 as _sha256
from credsys.crypto.scratch.aes import AES


def _to_rsa_key(key: _rsa.RSAPublicKey | _rsa.RSAPrivateKey) -> RSAKeyData:
    if isinstance(key, _rsa.RSAPrivateKey):
        return RSAKeyData(
            n=key.n, e=key.e, d=key.d, p=key.p, q=key.q, dp=key.dp, dq=key.dq, qinv=key.qinv
        )
    return RSAKeyData(n=key.n, e=key.e)


def _from_rsa_key(key: RSAKeyData) -> _rsa.RSAPublicKey | _rsa.RSAPrivateKey:
    if key.is_private:
        assert key.d is not None and key.p is not None and key.q is not None
        assert key.dp is not None and key.dq is not None and key.qinv is not None
        return _rsa.RSAPrivateKey(
            n=key.n, e=key.e, d=key.d, p=key.p, q=key.q, dp=key.dp, dq=key.dq, qinv=key.qinv
        )
    return _rsa.RSAPublicKey(n=key.n, e=key.e)


class ScratchProvider:
    def sha1(self, data: bytes) -> bytes:
        return _sha1.sha1(data).digest()

    def md5(self, data: bytes) -> bytes:
        return _md5.md5(data).digest()

    def sha256(self, data: bytes) -> bytes:
        return _sha256.sha256(data).digest()

    def hmac_sha256(self, key: bytes, message: bytes) -> bytes:
        return _hmac.hmac_digest(key, message, _sha256.sha256)

    def hkdf_sha256(self, salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
        return _hkdf.hkdf(salt, ikm, info, length)

    def aes_encrypt(self, key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
        return _modes.ctr_encrypt(AES(key), nonce, plaintext)

    def aes_decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
        return _modes.ctr_decrypt(AES(key), nonce, ciphertext)

    def aead_seal(self, key: bytes, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        return _aead.seal(key, plaintext, associated_data)

    def aead_open(self, key: bytes, sealed: bytes, associated_data: bytes = b"") -> bytes:
        return _aead.open_(key, sealed, associated_data)

    def des_encrypt_block(self, key: bytes, block: bytes) -> bytes:
        return _des.DES(key).encrypt_block(block)

    def des_decrypt_block(self, key: bytes, block: bytes) -> bytes:
        return _des.DES(key).decrypt_block(block)

    def rsa_generate(self, bits: int) -> RSAKeyData:
        return _to_rsa_key(_rsa.generate_keypair(bits))

    def rsa_pss_sign(self, key: RSAKeyData, message: bytes) -> bytes:
        priv = _from_rsa_key(key)
        assert isinstance(priv, _rsa.RSAPrivateKey)
        return _pss.rsa_pss_sign(priv, message)

    def rsa_pss_verify(self, key: RSAKeyData, message: bytes, signature: bytes) -> bool:
        pub = _from_rsa_key(RSAKeyData(n=key.n, e=key.e))
        assert isinstance(pub, _rsa.RSAPublicKey)
        return _pss.rsa_pss_verify(pub, message, signature)

    def rsa_oaep_encrypt(self, key: RSAKeyData, plaintext: bytes) -> bytes:
        pub = _from_rsa_key(RSAKeyData(n=key.n, e=key.e))
        assert isinstance(pub, _rsa.RSAPublicKey)
        return _oaep.rsa_oaep_encrypt(pub, plaintext)

    def rsa_oaep_decrypt(self, key: RSAKeyData, ciphertext: bytes) -> bytes:
        priv = _from_rsa_key(key)
        assert isinstance(priv, _rsa.RSAPrivateKey)
        return _oaep.rsa_oaep_decrypt(priv, ciphertext)

    def dh_generate(self) -> DHKeyPairData:
        kp = _dh.generate_keypair()
        return DHKeyPairData(private=kp.private, public=kp.public)

    def dh_shared(self, own_private: int, peer_public: int) -> bytes:
        secret = _dh.compute_shared_secret(own_private, peer_public)
        return _dh.derive_session_key(secret, b"credsys/1/dh-session")

    def random_bytes(self, n: int) -> bytes:
        return _randutil.random_bytes(n)
