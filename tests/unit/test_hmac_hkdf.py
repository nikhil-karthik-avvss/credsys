import hmac as std_hmac

from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch.hkdf import hkdf, hkdf_expand, hkdf_extract
from credsys.crypto.scratch.hmac_ import constant_time_compare, hmac_digest
from credsys.crypto.scratch.sha256 import sha256

# RFC 4231 test case 1
RFC4231_KEY = bytes.fromhex("0b" * 20)
RFC4231_DATA = b"Hi There"
RFC4231_HMAC_SHA256 = bytes.fromhex(
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
)

# RFC 5869 Appendix A.1 (SHA-256)
RFC5869_IKM = bytes.fromhex("0b" * 22)
RFC5869_SALT = bytes.fromhex("000102030405060708090a0b0c")
RFC5869_INFO = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
RFC5869_PRK = bytes.fromhex(
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
)
RFC5869_OKM = bytes.fromhex(
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
)


def test_hmac_rfc4231_case1() -> None:
    assert hmac_digest(RFC4231_KEY, RFC4231_DATA, sha256) == RFC4231_HMAC_SHA256


def test_hkdf_rfc5869_case1() -> None:
    assert hkdf_extract(RFC5869_SALT, RFC5869_IKM) == RFC5869_PRK
    assert hkdf_expand(RFC5869_PRK, RFC5869_INFO, 42) == RFC5869_OKM
    assert hkdf(RFC5869_SALT, RFC5869_IKM, RFC5869_INFO, 42) == RFC5869_OKM


@given(key=st.binary(max_size=200), msg=st.binary(max_size=500))
def test_hmac_differential_vs_stdlib(key: bytes, msg: bytes) -> None:
    import hashlib

    assert hmac_digest(key, msg, sha256) == std_hmac.new(key, msg, hashlib.sha256).digest()


def test_constant_time_compare() -> None:
    assert constant_time_compare(b"abc", b"abc")
    assert not constant_time_compare(b"abc", b"abd")
    assert not constant_time_compare(b"abc", b"abcd")
